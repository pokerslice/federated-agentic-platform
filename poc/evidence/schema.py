"""Evidence record schema (R-EVIDENCE-CHAIN).

One evidence record is one JSON object on one line of an append-only JSONL log.
The record shape is fixed — exactly these keys, no more, no fewer:

    {"ts":       ISO-8601 UTC timestamp,
     "task_id":  str   (the correlation id shared by every record of a task),
     "actor":    str,
     "agent":    str,
     "event":    "admission" | "tool_call" | "egress_attempt" | "outcome",
     "decision": "allow" | "deny" | null,
     "target":   str | null,
     "reason":   str | null,
     "detail":   object | null}

Record-level rules enforced here (chain-level rules live in ``reconcile``):

* ``task_id``, ``actor`` and ``agent`` are non-empty strings.
* ``tool_call`` and ``egress_attempt`` records are decisions about a target, so
  they carry a non-null ``decision`` and ``target``.
* Every denial (``decision == "deny"``) carries a non-null ``reason`` code and
  the denied ``target``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

EVENT_ADMISSION = "admission"
EVENT_TOOL_CALL = "tool_call"
EVENT_EGRESS_ATTEMPT = "egress_attempt"
EVENT_OUTCOME = "outcome"

EVENTS = (EVENT_ADMISSION, EVENT_TOOL_CALL, EVENT_EGRESS_ATTEMPT, EVENT_OUTCOME)
INTERMEDIATE_EVENTS = (EVENT_TOOL_CALL, EVENT_EGRESS_ATTEMPT)

DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
DECISIONS = (DECISION_ALLOW, DECISION_DENY)

# Field order is the serialisation order; keep it stable.
FIELDS = ("ts", "task_id", "actor", "agent", "event", "decision", "target", "reason", "detail")
IDENTITY_FIELDS = ("task_id", "actor", "agent")

# Who a record is attributed to when the operator names no one. Shared by the
# sandbox runner and the MCP gateway, so neither has to import the other.
DEFAULT_ACTOR = "platform-operator"
DEFAULT_AGENT = "agent-task"


class EvidenceError(ValueError):
    """A record violates the evidence schema."""


def utc_now() -> str:
    """Current time as an ISO-8601 UTC timestamp with a ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _require_str(name: str, value: Any, *, nullable: bool) -> None:
    if value is None:
        if not nullable:
            raise EvidenceError(f"{name} is required")
        return
    if not isinstance(value, str) or not value.strip():
        raise EvidenceError(f"{name} must be a non-empty string, got {value!r}")


def require_identity(task_id: Any, actor: Any, agent: Any) -> None:
    """Raise ``EvidenceError`` unless each identity field is a non-empty string.

    The one rule for the ids every record carries; anything that binds a task
    identity before records are written (e.g. the gateway's ``TaskContext``)
    checks it here too.
    """
    for name, value in zip(IDENTITY_FIELDS, (task_id, actor, agent)):
        _require_str(name, value, nullable=False)


def _require_utc_timestamp(value: Any) -> None:
    _require_str("ts", value, nullable=False)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise EvidenceError(f"ts is not ISO-8601: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise EvidenceError(f"ts must be UTC with an explicit offset, got {value!r}")


@dataclass(frozen=True)
class EvidenceRecord:
    ts: str
    task_id: str
    actor: str
    agent: str
    event: str
    decision: str | None = None
    target: str | None = None
    reason: str | None = None
    detail: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        validate(self.to_dict())

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in FIELDS}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceRecord":
        validate(data)
        return cls(**{name: data[name] for name in FIELDS})


def validate(data: Any) -> None:
    """Raise ``EvidenceError`` unless ``data`` is a schema-conformant record."""
    if not isinstance(data, Mapping):
        raise EvidenceError(f"record must be a JSON object, got {type(data).__name__}")

    keys = set(data)
    missing = [f for f in FIELDS if f not in keys]
    extra = sorted(keys - set(FIELDS))
    if missing:
        raise EvidenceError(f"record is missing fields: {', '.join(missing)}")
    if extra:
        raise EvidenceError(f"record has unknown fields: {', '.join(extra)}")

    _require_utc_timestamp(data["ts"])
    require_identity(*(data[name] for name in IDENTITY_FIELDS))

    event = data["event"]
    if event not in EVENTS:
        raise EvidenceError(f"event must be one of {EVENTS}, got {event!r}")

    decision = data["decision"]
    if decision is not None and decision not in DECISIONS:
        raise EvidenceError(f"decision must be one of {DECISIONS} or null, got {decision!r}")

    _require_str("target", data["target"], nullable=True)
    _require_str("reason", data["reason"], nullable=True)

    detail = data["detail"]
    if detail is not None and not isinstance(detail, Mapping):
        raise EvidenceError(f"detail must be an object or null, got {type(detail).__name__}")

    if event in INTERMEDIATE_EVENTS:
        if decision is None:
            raise EvidenceError(f"{event} record must carry a decision")
        if data["target"] is None:
            raise EvidenceError(f"{event} record must name its target")

    if decision == DECISION_DENY:
        if data["reason"] is None:
            raise EvidenceError("denial must carry a reason code")
        if data["target"] is None:
            raise EvidenceError("denial must name the denied target")
