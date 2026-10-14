"""Evidence-chain reconciliation check (R-EVIDENCE-CHAIN).

A log reconciles when every task chain is exactly::

    one admission, then zero or more tool_call / egress_attempt records, then one outcome

and every record is schema-conformant. Anything else is a ``Finding``. The log
order (line order of the append-only file) is the chain order.

**Lost records** (``evidence_gap``). A writer that numbers its records lets
the check see one that was never written. The MCP gateway puts
``detail.session`` (a random id per gateway instance) and ``detail.seq`` (1, 2,
3, ... per task within that session) on every ``tool_call`` record, and a
record whose write failed still uses up its number. Every number from 1 to the
highest one seen must then be present exactly once per task and session; a
missing, repeated or malformed number is an ``evidence_gap`` finding. A record
lost *after* the last one written leaves nothing to compare against, so the
gateway also counts its failed writes (see ``poc.gateway``). Records without
``detail.seq`` (other writers, older logs) are not numbered and are skipped.

A task id is *known* once its admission has been recorded. If the caller also
supplies ``expected_task_ids`` (e.g. the set of tasks the runner launched), the
known set is narrowed to those ids and any expected task missing from the log
is reported too.

**Several writers** (``reconcile_sources``). When the chain is written by
writers that do not trust each other, each writes its own file and may only
write the event types it owns (``WRITER_EVENTS``): the sandbox runner owns
admission, egress_attempt and outcome; the MCP gateway owns tool_call. A record
of another writer's type is a ``wrong_writer`` finding and is left out of the
chain, so it can neither complete nor close a task. The files are merged in
timestamp order, each record placed by its own timestamp; a timestamp that goes
backwards within one file is itself a finding. The merged chain must then
satisfy the rules above. A writer's file is only as trustworthy as
the writer: the split stops one writer forging or removing *another* writer's
records; it cannot stop a compromised writer rewriting its own file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Mapping, Sequence

from .log import iter_lines, parse_line
from .schema import (
    EVENT_ADMISSION,
    EVENT_EGRESS_ATTEMPT,
    EVENT_OUTCOME,
    EVENT_TOOL_CALL,
    EvidenceError,
    EvidenceRecord,
)

MALFORMED_RECORD = "malformed_record"
UNKNOWN_TASK_ID = "unknown_task_id"
MISSING_ADMISSION = "missing_admission"
MISSING_OUTCOME = "missing_outcome"
DUPLICATE_ADMISSION = "duplicate_admission"
DUPLICATE_OUTCOME = "duplicate_outcome"
OUT_OF_ORDER = "out_of_order"
WRONG_WRITER = "wrong_writer"
EVIDENCE_GAP = "evidence_gap"

SEQ_KEY = "seq"  # detail key of a numbered record
SESSION_KEY = "session"  # detail key of the numbering's session
_MAX_LISTED_GAPS = 5  # missing numbers named in one finding
_MAX_SESSION_TEXT = 64  # a session id is quoted in a finding up to this length

# Writers of a multi-source chain and the only event types each may write.
WRITER_RUNNER = "runner"
WRITER_GATEWAY = "gateway"
WRITER_EVENTS: Mapping[str, frozenset[str]] = {
    WRITER_RUNNER: frozenset({EVENT_ADMISSION, EVENT_EGRESS_ATTEMPT, EVENT_OUTCOME}),
    WRITER_GATEWAY: frozenset({EVENT_TOOL_CALL}),
}


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    task_id: str | None = None
    line: int | None = None
    source: str | None = None  # the writer whose file the line is in (multi-source only)

    def __str__(self) -> str:
        where = f"line {self.line}" if self.line is not None else "log"
        if self.source is not None:
            where = f"{self.source} {where}"
        task = f" task={self.task_id}" if self.task_id is not None else ""
        return f"{self.code} [{where}{task}]: {self.message}"


def reconcile(
    records: Iterable[tuple[int | None, EvidenceRecord] | tuple[int | None, EvidenceRecord, str | None]],
    expected_task_ids: Iterable[str] | None = None,
) -> list[Finding]:
    """Check chain completeness over ``(line, record)`` pairs given in log order.

    An item may carry a third element, the writer (source) of its line, which
    the findings then name.
    """
    expected = set(expected_task_ids) if expected_task_ids is not None else None
    findings: list[Finding] = []
    ordered: list[tuple[int | None, EvidenceRecord]] = []
    sources: list[str | None] = []
    for item in records:
        ordered.append((item[0], item[1]))
        sources.append(item[2] if len(item) > 2 else None)  # type: ignore[misc]

    # Pass 1: where each task's admission(s) and outcome(s) sit in the log.
    admissions: dict[str, list[int]] = {}
    outcomes: dict[str, list[int]] = {}
    for pos, (_, rec) in enumerate(ordered):
        if rec.event == EVENT_ADMISSION:
            admissions.setdefault(rec.task_id, []).append(pos)
        elif rec.event == EVENT_OUTCOME:
            outcomes.setdefault(rec.task_id, []).append(pos)

    known = set(admissions) if expected is None else set(admissions) & expected

    # Pass 2: per-record checks, in log order.
    for pos, (line, rec) in enumerate(ordered):
        tid = rec.task_id
        src = sources[pos]
        if tid not in known:
            if rec.event != EVENT_ADMISSION:
                findings.append(
                    Finding(UNKNOWN_TASK_ID, f"{rec.event} record references unknown task id", tid, line, src)
                )
            elif expected is not None:
                findings.append(
                    Finding(UNKNOWN_TASK_ID, "admission for a task id that was not expected", tid, line, src)
                )
            continue

        first_admission = admissions[tid][0]
        if rec.event == EVENT_ADMISSION:
            if pos != first_admission:
                findings.append(Finding(DUPLICATE_ADMISSION, "task was admitted more than once", tid, line, src))
            continue

        if pos < first_admission:
            findings.append(
                Finding(OUT_OF_ORDER, f"{rec.event} record precedes the task's admission", tid, line, src)
            )
        first_outcome = outcomes.get(tid, [None])[0]
        if rec.event == EVENT_OUTCOME:
            if pos != first_outcome:
                findings.append(Finding(DUPLICATE_OUTCOME, "task has more than one terminal outcome", tid, line, src))
        elif first_outcome is not None and pos > first_outcome:
            findings.append(Finding(OUT_OF_ORDER, f"{rec.event} record follows the task's outcome", tid, line, src))

    # Pass 3: numbered records (a record whose write failed leaves a hole).
    findings.extend(_sequence_findings(ordered, sources))

    # Pass 4: per-task completeness.
    seen = {rec.task_id for _, rec in ordered}
    tasks = seen | expected if expected is not None else seen
    for tid in sorted(tasks):
        if tid not in admissions:
            findings.append(Finding(MISSING_ADMISSION, "task has no admission record", tid))
        if tid not in outcomes:
            findings.append(Finding(MISSING_OUTCOME, "task has no terminal outcome record", tid))

    return findings


def _sequence_findings(
    ordered: Sequence[tuple[int | None, EvidenceRecord]], sources: Sequence[str | None]
) -> list[Finding]:
    """``evidence_gap`` findings for numbered ``tool_call`` records (see the module doc)."""
    findings: list[Finding] = []
    numbered: dict[tuple[str, str], list[int]] = {}
    for pos, (line, rec) in enumerate(ordered):
        detail = rec.detail
        if rec.event != EVENT_TOOL_CALL or detail is None or (SEQ_KEY not in detail and SESSION_KEY not in detail):
            continue
        seq, session = detail.get(SEQ_KEY), detail.get(SESSION_KEY)
        # type() is not isinstance(): a JSON true must not count as 1.
        if type(seq) is not int or seq < 1 or not isinstance(session, str) or not session:
            findings.append(
                Finding(EVIDENCE_GAP, "tool_call record has a malformed sequence number", rec.task_id, line, sources[pos])
            )
            continue
        numbered.setdefault((rec.task_id, session), []).append(seq)
    for (tid, session), seqs in sorted(numbered.items()):
        label = session[:_MAX_SESSION_TEXT]
        unique = sorted(set(seqs))
        if len(unique) != len(seqs):
            findings.append(
                Finding(EVIDENCE_GAP, f"gateway session {label!r}: {len(seqs) - len(unique)} repeated record number(s)", tid)
            )
        # Count, and name the first few holes, without materialising 1..max:
        # a forged seq of 10**18 must not cost memory.
        missing = unique[-1] - len(unique)
        if missing:
            holes: list[int] = []
            expected = 1
            for seq in unique:
                while expected < seq and len(holes) < _MAX_LISTED_GAPS:
                    holes.append(expected)
                    expected += 1
                if len(holes) >= _MAX_LISTED_GAPS:
                    break
                expected = seq + 1
            listed = ", ".join(str(h) for h in holes) + (", ..." if missing > len(holes) else "")
            findings.append(
                Finding(
                    EVIDENCE_GAP,
                    f"gateway session {label!r}: {missing} record(s) were never written (seq {listed})",
                    tid,
                )
            )
    return findings


def reconcile_file(
    path: str | os.PathLike[str],
    expected_task_ids: Iterable[str] | None = None,
) -> list[Finding]:
    """Reconcile a JSONL evidence log; malformed lines are findings, not crashes."""
    findings: list[Finding] = []
    records: list[tuple[int | None, EvidenceRecord]] = []
    for lineno, text in iter_lines(path):
        try:
            records.append((lineno, parse_line(text)))
        except EvidenceError as exc:
            findings.append(Finding(MALFORMED_RECORD, str(exc), None, lineno))
    findings.extend(reconcile(records, expected_task_ids))
    return findings


# -- several writers ---------------------------------------------------------------------


@dataclass(frozen=True)
class SourcedRecord:
    """One record of a multi-source chain, with where it was read from."""

    source: str  # the writer, e.g. WRITER_RUNNER
    line: int
    record: EvidenceRecord


def _ts(item: SourcedRecord) -> datetime:
    return datetime.fromisoformat(item.record.ts)  # validated as ISO-8601 UTC by the schema


def load_source(path: str | os.PathLike[str], writer: str) -> tuple[list[SourcedRecord], list[Finding]]:
    """Read one writer's file: its admissible records, plus findings for the rest.

    A malformed line is a ``malformed_record`` finding. A record of an event
    type ``writer`` does not own is a ``wrong_writer`` finding and is not
    returned, so it never becomes part of a chain.
    """
    if writer not in WRITER_EVENTS:
        raise ValueError(f"unknown writer {writer!r}; one of {sorted(WRITER_EVENTS)}")
    allowed = WRITER_EVENTS[writer]
    records: list[SourcedRecord] = []
    findings: list[Finding] = []
    for lineno, text in iter_lines(path):
        try:
            record = parse_line(text)
        except EvidenceError as exc:
            findings.append(Finding(MALFORMED_RECORD, str(exc), None, lineno, writer))
            continue
        if record.event not in allowed:
            findings.append(
                Finding(
                    WRONG_WRITER,
                    f"{record.event} record in the {writer} log; only {sorted(allowed)} may be written there",
                    record.task_id,
                    lineno,
                    writer,
                )
            )
            continue
        item = SourcedRecord(writer, lineno, record)
        if records and _ts(item) < _ts(records[-1]):
            findings.append(
                Finding(
                    OUT_OF_ORDER,
                    "timestamp is earlier than the previous record in the same append-only log",
                    record.task_id,
                    lineno,
                    writer,
                )
            )
        records.append(item)
    return records, findings


def merge_sources(streams: Sequence[Sequence[SourcedRecord]]) -> list[SourcedRecord]:
    """Every record placed by its own timestamp (ties: stream order, then line).

    Not a streaming merge: a record whose timestamp is out of step with its own
    file is still placed by that timestamp, so it cannot hide inside another
    record's window.
    """
    keyed = [(_ts(r), i, r.line, r) for i, stream in enumerate(streams) for r in stream]
    return [r for *_, r in sorted(keyed, key=lambda k: k[:3])]


def read_sources(
    sources: Mapping[str, str | os.PathLike[str]],
) -> tuple[list[SourcedRecord], list[Finding]]:
    """Load every ``writer -> path`` and merge them; findings for bad or misplaced lines."""
    streams = []
    findings: list[Finding] = []
    for writer, path in sources.items():
        records, bad = load_source(path, writer)
        streams.append(records)
        findings.extend(bad)
    return merge_sources(streams), findings


def reconcile_sources(
    sources: Mapping[str, str | os.PathLike[str]],
    expected_task_ids: Iterable[str] | None = None,
) -> list[Finding]:
    """Reconcile a chain written by several writers, each to its own file.

    ``sources`` maps each writer (``WRITER_RUNNER``, ``WRITER_GATEWAY``) to its
    file. Besides the single-log rules, every record must come from the writer
    that owns its event type (``WRITER_EVENTS``).
    """
    merged, findings = read_sources(sources)
    findings.extend(reconcile([(r.line, r.record, r.source) for r in merged], expected_task_ids))
    return findings


def read_merged_chain(
    sources: Mapping[str, str | os.PathLike[str]], task_id: str
) -> list[SourcedRecord]:
    """One task's merged chain: only records its rightful writers wrote, in merged order."""
    merged, _ = read_sources(sources)
    return [r for r in merged if r.record.task_id == task_id]
