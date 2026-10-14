"""Append-only JSONL evidence writer and reader (R-EVIDENCE-CHAIN).

The writer only ever appends: the file is opened ``O_APPEND`` for every record
and each record is emitted as a single ``write`` of one complete line, so
concurrent writers cannot interleave partial lines and nothing already written
is rewritten or truncated. Records are validated before they are written — a
non-conformant record (e.g. a denial without a reason) never reaches the log.

Every way a record can fail to become one line of UTF-8 (not JSON-serialisable,
a non-finite number, nested too deeply, an unpaired surrogate) is an
``EvidenceError`` raised before the file is opened, so a caller handling
``EvidenceError``/``OSError`` handles every write failure. Each append ends
with ``fsync``; async callers run it in a worker thread
(``anyio.to_thread.run_sync``), never on the event loop.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator

from .schema import (
    DECISION_ALLOW,
    EVENT_ADMISSION,
    EVENT_EGRESS_ATTEMPT,
    EVENT_OUTCOME,
    EVENT_TOOL_CALL,
    EvidenceError,
    EvidenceRecord,
    utc_now,
)


def serialise(record: EvidenceRecord) -> str:
    """One record as one JSON line (no trailing newline), keys in schema order."""
    try:
        return json.dumps(record.to_dict(), separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise EvidenceError(f"record is not JSON-serialisable: {str(exc)[:200]}") from exc
    except RecursionError as exc:
        raise EvidenceError("record is not JSON-serialisable: nested too deeply") from exc


def encode_line(record: EvidenceRecord) -> bytes:
    """One record as the exact bytes appended: a UTF-8 JSON line with its newline."""
    text = serialise(record) + "\n"
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:  # an unpaired surrogate in a string field
        raise EvidenceError(f"record is not UTF-8 encodable: {exc.reason} at position {exc.start}") from exc


class EvidenceWriter:
    """Appends validated evidence records to a JSONL file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        # Reentrant: record() holds it while it timestamps and appends, so with
        # concurrent writers the timestamps in the file never go backwards.
        self._lock = threading.RLock()

    def append(self, record: EvidenceRecord) -> EvidenceRecord:
        line = encode_line(record)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                written = os.write(fd, line)
                if written != len(line):
                    raise OSError(f"short write to evidence log ({written}/{len(line)} bytes)")
                os.fsync(fd)
            finally:
                os.close(fd)
        return record

    def record(
        self,
        *,
        task_id: str,
        actor: str,
        agent: str,
        event: str,
        decision: str | None = None,
        target: str | None = None,
        reason: str | None = None,
        detail: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> EvidenceRecord:
        """Build, validate and append one record; raises ``EvidenceError`` if invalid.

        Without an explicit ``ts`` the timestamp is taken under the writer's
        lock, together with the append, so file order is timestamp order.
        """
        with self._lock:
            return self.append(
                EvidenceRecord(
                    ts=ts if ts is not None else utc_now(),
                    task_id=task_id,
                    actor=actor,
                    agent=agent,
                    event=event,
                    decision=decision,
                    target=target,
                    reason=reason,
                    detail=detail,
                )
            )

    def admission(
        self, *, task_id: str, actor: str, agent: str, decision: str = DECISION_ALLOW, **kw: Any
    ) -> EvidenceRecord:
        return self.record(task_id=task_id, actor=actor, agent=agent, event=EVENT_ADMISSION, decision=decision, **kw)

    def tool_call(
        self, *, task_id: str, actor: str, agent: str, decision: str, target: str, **kw: Any
    ) -> EvidenceRecord:
        return self.record(
            task_id=task_id, actor=actor, agent=agent, event=EVENT_TOOL_CALL, decision=decision, target=target, **kw
        )

    def egress_attempt(
        self, *, task_id: str, actor: str, agent: str, decision: str, target: str, **kw: Any
    ) -> EvidenceRecord:
        return self.record(
            task_id=task_id,
            actor=actor,
            agent=agent,
            event=EVENT_EGRESS_ATTEMPT,
            decision=decision,
            target=target,
            **kw,
        )

    def outcome(self, *, task_id: str, actor: str, agent: str, **kw: Any) -> EvidenceRecord:
        return self.record(task_id=task_id, actor=actor, agent=agent, event=EVENT_OUTCOME, **kw)


def iter_lines(path: str | os.PathLike[str]) -> Iterator[tuple[int, str | bytes]]:
    """Yield ``(line_number, text)`` for every non-blank line (1-based numbering).

    The file is read as bytes and each line decoded on its own: a line that is
    not valid UTF-8 is yielded as its raw ``bytes``, which ``parse_line``
    rejects, so one bad line is one malformed record, never an aborted read.
    """
    with open(path, "rb") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                yield lineno, line.decode("utf-8")
            except UnicodeDecodeError:
                yield lineno, line


def parse_line(text: str | bytes) -> EvidenceRecord:
    """Parse and validate one JSONL line; raises ``EvidenceError`` if invalid.

    Every way a line can be unreadable ends as ``EvidenceError``: not UTF-8,
    not JSON (including numbers beyond Python's integer-digit limit), nested
    beyond the recursion limit, or carrying an unpaired surrogate escape that
    could not be written back out as UTF-8.
    """
    if isinstance(text, bytes):
        raise EvidenceError("line is not valid UTF-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"not valid JSON: {exc.msg}") from exc
    except ValueError as exc:  # e.g. an integer over sys.get_int_max_str_digits()
        raise EvidenceError(f"not valid JSON: {str(exc)[:200]}") from exc
    except RecursionError as exc:
        raise EvidenceError("not valid JSON: nested too deeply") from exc
    try:
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise EvidenceError("record contains an unpaired surrogate escape") from exc
    except RecursionError as exc:  # pragma: no cover - json.loads would have failed first
        raise EvidenceError("not valid JSON: nested too deeply") from exc
    return EvidenceRecord.from_dict(data)


def read_records(path: str | os.PathLike[str]) -> list[EvidenceRecord]:
    """Read every record in log order; raises ``EvidenceError`` on the first bad line."""
    records = []
    for lineno, text in iter_lines(path):
        try:
            records.append(parse_line(text))
        except EvidenceError as exc:
            raise EvidenceError(f"{path}:{lineno}: {exc}") from exc
    return records


def read_chain(path: str | os.PathLike[str], task_id: str) -> list[EvidenceRecord]:
    """Every record for one task (correlation id), in the order it was appended."""
    return [r for r in read_records(path) if r.task_id == task_id]
