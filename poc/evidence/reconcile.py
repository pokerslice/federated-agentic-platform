"""Evidence-chain reconciliation check (R-EVIDENCE-CHAIN).

A log reconciles when every task chain is exactly::

    one admission, then zero or more tool_call / egress_attempt records, then one outcome

and every record is schema-conformant. Anything else is a ``Finding``. The log
order (line order of the append-only file) is the chain order.

A task id is *known* once its admission has been recorded. If the caller also
supplies ``expected_task_ids`` (e.g. the set of tasks the runner launched), the
known set is narrowed to those ids and any expected task missing from the log
is reported too.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable

from .log import iter_lines, parse_line
from .schema import EVENT_ADMISSION, EVENT_OUTCOME, EvidenceError, EvidenceRecord

MALFORMED_RECORD = "malformed_record"
UNKNOWN_TASK_ID = "unknown_task_id"
MISSING_ADMISSION = "missing_admission"
MISSING_OUTCOME = "missing_outcome"
DUPLICATE_ADMISSION = "duplicate_admission"
DUPLICATE_OUTCOME = "duplicate_outcome"
OUT_OF_ORDER = "out_of_order"


@dataclass(frozen=True)
class Finding:
    code: str
    message: str
    task_id: str | None = None
    line: int | None = None

    def __str__(self) -> str:
        where = f"line {self.line}" if self.line is not None else "log"
        task = f" task={self.task_id}" if self.task_id is not None else ""
        return f"{self.code} [{where}{task}]: {self.message}"


def reconcile(
    records: Iterable[tuple[int | None, EvidenceRecord]],
    expected_task_ids: Iterable[str] | None = None,
) -> list[Finding]:
    """Check chain completeness over ``(line, record)`` pairs given in log order."""
    expected = set(expected_task_ids) if expected_task_ids is not None else None
    findings: list[Finding] = []
    ordered = list(records)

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
        if tid not in known:
            if rec.event != EVENT_ADMISSION:
                findings.append(
                    Finding(UNKNOWN_TASK_ID, f"{rec.event} record references unknown task id", tid, line)
                )
            elif expected is not None:
                findings.append(Finding(UNKNOWN_TASK_ID, "admission for a task id that was not expected", tid, line))
            continue

        first_admission = admissions[tid][0]
        if rec.event == EVENT_ADMISSION:
            if pos != first_admission:
                findings.append(Finding(DUPLICATE_ADMISSION, "task was admitted more than once", tid, line))
            continue

        if pos < first_admission:
            findings.append(Finding(OUT_OF_ORDER, f"{rec.event} record precedes the task's admission", tid, line))
        first_outcome = outcomes.get(tid, [None])[0]
        if rec.event == EVENT_OUTCOME:
            if pos != first_outcome:
                findings.append(Finding(DUPLICATE_OUTCOME, "task has more than one terminal outcome", tid, line))
        elif first_outcome is not None and pos > first_outcome:
            findings.append(Finding(OUT_OF_ORDER, f"{rec.event} record follows the task's outcome", tid, line))

    # Pass 3: per-task completeness.
    seen = {rec.task_id for _, rec in ordered}
    tasks = seen | expected if expected is not None else seen
    for tid in sorted(tasks):
        if tid not in admissions:
            findings.append(Finding(MISSING_ADMISSION, "task has no admission record", tid))
        if tid not in outcomes:
            findings.append(Finding(MISSING_OUTCOME, "task has no terminal outcome record", tid))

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
