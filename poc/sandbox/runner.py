"""Sandbox runner: one admitted task, one fresh sandbox, always torn down."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..evidence.schema import DECISION_DENY, DEFAULT_ACTOR, DEFAULT_AGENT
from .substrate import AdmissionRefused, PostRunError, RunResult, SandboxHandle, SandboxSubstrate, TaskSpec

if TYPE_CHECKING:
    from ..evidence import EvidenceWriter

STATUS_REFUSED = "refused"  # outcome status of a task whose admission was refused
STATUS_ERROR = "error"  # outcome status of a task whose run raised

# Outcome detail keys present when the substrate's final observation of the
# sandbox was missing or incomplete -- and on every ``error`` outcome: then "no
# egress_attempt records" does not mean "no attempts". A run whose final probe
# was complete carries neither.
EGRESS_NOT_OBSERVED = "egress_not_observed"
LAST_PROBE_SEQ = "last_probe_seq"


class SandboxRunner:
    """Drives the admit -> run -> teardown lifecycle on a substrate.

    Teardown always runs, so the sandbox is destroyed whether the task
    completed, failed, was killed for exceeding a limit, or the substrate raised.
    It never replaces the error that got there: a teardown that fails after an
    error is added to that error as a note.

    With an ``evidence`` writer, each task leaves a complete chain in the
    evidence log (R-EVIDENCE-CHAIN): its admission, one ``egress_attempt``
    denial per blocked egress the substrate observed (R-EGRESS-GATEWAY), and
    its terminal outcome -- also when the substrate raised mid-run, with the
    attempts observed until then. The outcome carries ``egress_not_observed``
    and ``last_probe_seq`` when the substrate did not observe the run to its
    end, which an ``error`` outcome never did.
    A refused admission (``AdmissionRefused``: an image off the allowlist, a
    credential-shaped env name, an engine below the floor) is recorded as an
    ``admission`` denial naming what was refused, closed by a ``refused`` outcome.

    If the task ran to a ``RunResult`` but recording its outcome or the teardown
    then fails, ``PostRunError`` is raised with the result in ``.result``: the
    failure is loud and the result is not lost.
    """

    def __init__(
        self,
        substrate: SandboxSubstrate,
        evidence: EvidenceWriter | None = None,
        *,
        actor: str = DEFAULT_ACTOR,
        agent: str = DEFAULT_AGENT,
    ) -> None:
        self.substrate = substrate
        self.evidence = evidence
        self.actor = actor
        self.agent = agent

    def run_task(self, spec: TaskSpec) -> RunResult:
        try:
            handle = self.substrate.admit(spec)
        except AdmissionRefused as refused:
            self._record_refusal(refused)
            raise
        try:
            result = self._run_recorded(handle)
        except BaseException as exc:
            try:
                self.substrate.teardown(handle)
            except Exception as cleanup:
                exc.add_note(f"sandbox teardown also failed: {cleanup}")
            raise
        try:
            self.substrate.teardown(handle)
        except Exception as exc:
            raise PostRunError(f"sandbox teardown failed after the task ran: {exc}", result) from exc
        return result

    def _run_recorded(self, handle: SandboxHandle) -> RunResult:
        """Admission record, run, outcome record; the sandbox is still up."""
        self._record_admission(handle)
        try:
            result = self.substrate.run(handle)
        except BaseException as exc:
            try:
                self._record_error(handle)
            except Exception as write_error:
                exc.add_note(f"recording the error outcome also failed: {write_error}")
            raise
        try:
            self._record_run(handle, result)
        except Exception as exc:
            raise PostRunError(f"recording the task outcome failed: {exc}", result) from exc
        return result

    # -- evidence --------------------------------------------------------------

    def _ids(self, handle: SandboxHandle) -> dict[str, str]:
        return {"task_id": handle.task_id, "actor": self.actor, "agent": self.agent}

    def _record_admission(self, handle: SandboxHandle) -> None:
        if self.evidence is None:
            return
        self.evidence.admission(
            **self._ids(handle),
            target=f"sandbox:{handle.substrate}",
            detail={"ref": handle.ref, "issued_at": handle.identity.issued_at},
        )

    def _record_refusal(self, refused: AdmissionRefused) -> None:
        if self.evidence is None:
            return
        ids = {"task_id": refused.identity.task_id, "actor": self.actor, "agent": self.agent}
        self.evidence.admission(
            **ids,
            decision=DECISION_DENY,
            target=refused.target,
            reason=refused.reason,
            detail={"substrate": self.substrate.name, "issued_at": refused.identity.issued_at, "error": str(refused)},
        )
        self.evidence.outcome(**ids, detail={"status": STATUS_REFUSED})

    def _record_attempts(self, ids: dict[str, str], ref: str, attempts) -> None:
        for attempt in attempts:
            self.evidence.egress_attempt(
                **ids,
                decision=DECISION_DENY,
                target=attempt.target,
                reason=attempt.reason,
                detail={"count": attempt.count, "observed_by": attempt.observed_by, "ref": ref},
            )

    def _record_error(self, handle: SandboxHandle) -> None:
        """The run raised: what was observed until then, and an ``error`` outcome.

        The run was not observed to its end whatever the substrate can report,
        so the outcome always carries the marker; ``observed_egress`` (if the
        substrate implements it) fills in the attempts, the last complete probe
        and any limit already found exceeded."""
        if self.evidence is None:
            return
        ids = self._ids(handle)
        detail: dict[str, object] = {"status": STATUS_ERROR, EGRESS_NOT_OBSERVED: True, LAST_PROBE_SEQ: None}
        try:
            observed = self.substrate.observed_egress(handle)
        except Exception:  # the contract says it must not raise; never let it lose the outcome
            observed = None
        if observed is not None:
            self._record_attempts(ids, handle.ref, observed.attempts)
            detail["egress_attempts"] = len(observed.attempts)
            detail[LAST_PROBE_SEQ] = observed.last_probe_seq
            if observed.limits_exceeded:
                detail["limits_exceeded"] = list(observed.limits_exceeded)
        self.evidence.outcome(**ids, detail=detail)

    def _record_run(self, handle: SandboxHandle, result: RunResult) -> None:
        if self.evidence is None:
            return
        ids = self._ids(handle)
        self._record_attempts(ids, result.ref, result.egress_attempts)
        detail: dict[str, object] = {
            "status": result.outcome,
            "exit_code": result.exit_code,
            "limits_exceeded": list(result.limits_exceeded),
            "egress_attempts": len(result.egress_attempts),
        }
        if not result.egress_observed:
            detail.update({EGRESS_NOT_OBSERVED: True, LAST_PROBE_SEQ: result.last_probe_seq})
        self.evidence.outcome(**ids, detail=detail)
