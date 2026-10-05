"""Append-only evidence log and chain reconciliation (R-EVIDENCE-CHAIN)."""

from .log import EvidenceWriter, read_chain, read_records
from .reconcile import (
    WRITER_EVENTS,
    WRITER_GATEWAY,
    WRITER_RUNNER,
    WRONG_WRITER,
    Finding,
    SourcedRecord,
    read_merged_chain,
    read_sources,
    reconcile,
    reconcile_file,
    reconcile_sources,
)
from .schema import (
    DECISION_ALLOW,
    DECISION_DENY,
    EVENT_ADMISSION,
    EVENT_EGRESS_ATTEMPT,
    EVENT_OUTCOME,
    EVENT_TOOL_CALL,
    EvidenceError,
    EvidenceRecord,
    validate,
)

__all__ = [
    "DECISION_ALLOW",
    "DECISION_DENY",
    "EVENT_ADMISSION",
    "EVENT_EGRESS_ATTEMPT",
    "EVENT_OUTCOME",
    "EVENT_TOOL_CALL",
    "WRITER_EVENTS",
    "WRITER_GATEWAY",
    "WRITER_RUNNER",
    "WRONG_WRITER",
    "EvidenceError",
    "EvidenceRecord",
    "EvidenceWriter",
    "Finding",
    "SourcedRecord",
    "read_chain",
    "read_merged_chain",
    "read_records",
    "read_sources",
    "reconcile",
    "reconcile_file",
    "reconcile_sources",
    "validate",
]
