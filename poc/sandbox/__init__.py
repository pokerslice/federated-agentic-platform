"""Ephemeral, limited sandboxes for agent tasks (SAD §6 runtime isolation).

Substrate-neutral interface in ``substrate``; adapters live in subpackages
(``docker`` today; ``aca`` in a later story). ``SandboxRunner`` drives the
admit -> run -> teardown lifecycle and, given an evidence writer, records each
task's chain including blocked egress (R-EGRESS-GATEWAY).
"""

from .runner import DEFAULT_ACTOR, DEFAULT_AGENT, SandboxRunner
from .substrate import (
    EGRESS_NO_ROUTE,
    EGRESS_NOT_GATEWAY,
    EGRESS_NOT_GATEWAY_PROTOCOL,
    KILLED_PREFIX,
    LIMIT_CPU,
    LIMIT_MEMORY,
    LIMIT_PIDS,
    LIMIT_PRECEDENCE,
    LIMIT_TIME,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
    TARGET_OFF_NETWORK,
    TARGET_UDP,
    EgressAttempt,
    Limits,
    RunResult,
    SandboxError,
    SandboxHandle,
    SandboxInfo,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    classify_outcome,
)

__all__ = [
    "DEFAULT_ACTOR",
    "DEFAULT_AGENT",
    "EGRESS_NOT_GATEWAY",
    "EGRESS_NOT_GATEWAY_PROTOCOL",
    "EGRESS_NO_ROUTE",
    "KILLED_PREFIX",
    "LIMIT_CPU",
    "LIMIT_MEMORY",
    "LIMIT_PIDS",
    "LIMIT_PRECEDENCE",
    "LIMIT_TIME",
    "OUTCOME_COMPLETED",
    "OUTCOME_FAILED",
    "TARGET_OFF_NETWORK",
    "TARGET_UDP",
    "EgressAttempt",
    "Limits",
    "RunResult",
    "SandboxError",
    "SandboxHandle",
    "SandboxInfo",
    "SandboxRunner",
    "SandboxSubstrate",
    "TaskIdentity",
    "TaskSpec",
    "classify_outcome",
]
