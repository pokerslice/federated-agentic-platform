"""Ephemeral, limited sandboxes for agent tasks (SAD §6 runtime isolation).

Substrate-neutral interface in ``substrate``; adapters live in subpackages
(``docker`` today; ``aca`` in a later story). ``SandboxRunner`` drives the
admit -> run -> teardown lifecycle.
"""

from .runner import SandboxRunner
from .substrate import (
    KILLED_PREFIX,
    LIMIT_CPU,
    LIMIT_MEMORY,
    LIMIT_PIDS,
    LIMIT_PRECEDENCE,
    LIMIT_TIME,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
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
    "KILLED_PREFIX",
    "LIMIT_CPU",
    "LIMIT_MEMORY",
    "LIMIT_PIDS",
    "LIMIT_PRECEDENCE",
    "LIMIT_TIME",
    "OUTCOME_COMPLETED",
    "OUTCOME_FAILED",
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
