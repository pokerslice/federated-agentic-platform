"""Append-only evidence log and chain reconciliation (R-EVIDENCE-CHAIN)."""

from .log import EvidenceWriter, read_chain, read_records
from .reconcile import Finding, reconcile, reconcile_file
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
    "EvidenceError",
    "EvidenceRecord",
    "EvidenceWriter",
    "Finding",
    "read_chain",
    "read_records",
    "reconcile",
    "reconcile_file",
    "validate",
]
