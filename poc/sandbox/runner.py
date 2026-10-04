"""Sandbox runner: one admitted task, one fresh sandbox, always torn down."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..evidence.schema import DECISION_DENY
from .substrate import RunResult, SandboxHandle, SandboxSubstrate, TaskSpec

if TYPE_CHECKING:
    from ..evidence import EvidenceWriter

DEFAULT_ACTOR = "platform-operator"
DEFAULT_AGENT = "agent-task"


class SandboxRunner:
    """Drives the admit -> run -> teardown lifecycle on a substrate.

    Teardown runs in ``finally``, so the sandbox is destroyed whether the task
    completed, failed, was killed for exceeding a limit, or the substrate raised.

    With an ``evidence`` writer, each task leaves a complete chain in the
    evidence log (R-EVIDENCE-CHAIN): its admission, one ``egress_attempt``
    denial per blocked egress the substrate observed (R-EGRESS-GATEWAY), and
    its terminal outcome -- also when the substrate raised mid-run.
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
        handle = self.substrate.admit(spec)
        try:
            self._record_admission(handle)
            result: RunResult | None = None
            try:
                result = self.substrate.run(handle)
            finally:
                self._record_run(handle, result)
            return result
        finally:
            self.substrate.teardown(handle)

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

    def _record_run(self, handle: SandboxHandle, result: RunResult | None) -> None:
        if self.evidence is None:
            return
        ids = self._ids(handle)
        if result is None:
            self.evidence.outcome(**ids, detail={"status": "error"})
            return
        for attempt in result.egress_attempts:
            self.evidence.egress_attempt(
                **ids,
                decision=DECISION_DENY,
                target=attempt.target,
                reason=attempt.reason,
                detail={"count": attempt.count, "observed_by": attempt.observed_by, "ref": result.ref},
            )
        self.evidence.outcome(
            **ids,
            detail={
                "status": result.outcome,
                "exit_code": result.exit_code,
                "limits_exceeded": list(result.limits_exceeded),
                "egress_attempts": len(result.egress_attempts),
            },
        )
