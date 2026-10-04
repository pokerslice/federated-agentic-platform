"""Substrate-neutral sandbox interface.

A *substrate* is whatever actually hosts an agent task (a local Docker container,
an Azure Container Apps Job execution, ...). Every substrate implements the same
four operations so the runner and the tests never depend on a specific one:

    admit(spec)       -> SandboxHandle   create a fresh sandbox for one task
    run(handle)       -> RunResult       execute the task inside it, enforce limits
    teardown(handle)  -> None            destroy the sandbox (idempotent)
    inspect(task_id?) -> [SandboxInfo]   the operator's view of the sandbox inventory

Outcome vocabulary recorded in ``RunResult.outcome``:

    completed        the task exited 0 and stayed within every limit
    failed           the task exited non-zero and stayed within every limit
    killed:<limit>   the task exceeded a limit and was terminated; <limit> is one of
                     memory | pids | cpu | time (first by LIMIT_PRECEDENCE)

Blocked egress (R-EGRESS-GATEWAY) is reported in ``RunResult.egress_attempts``:
each ``EgressAttempt`` is something the substrate itself observed (kernel
counters, neighbour table), never something the task reported.
"""

from __future__ import annotations

import re
import uuid
from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType

LIMIT_MEMORY = "memory"
LIMIT_PIDS = "pids"
LIMIT_CPU = "cpu"
LIMIT_TIME = "time"

# When several limits trip in one run, the most specific resource cause wins:
# a fork bomb that is finally stopped by the wall clock is reported as `pids`.
LIMIT_PRECEDENCE: tuple[str, ...] = (LIMIT_MEMORY, LIMIT_PIDS, LIMIT_CPU, LIMIT_TIME)

OUTCOME_COMPLETED = "completed"
OUTCOME_FAILED = "failed"
KILLED_PREFIX = "killed:"

# Reason codes for blocked egress (recorded as the evidence ``reason``).
EGRESS_NO_ROUTE = "EGRESS_NO_ROUTE"  # destination outside the sandbox network: no route exists
EGRESS_NOT_GATEWAY = "EGRESS_NOT_GATEWAY"  # on-network address that is not the gateway
EGRESS_NOT_GATEWAY_PROTOCOL = "EGRESS_NOT_GATEWAY_PROTOCOL"  # datagrams: name lookups, raw UDP
# Target for attempts whose destination address the kernel does not retain.
TARGET_OFF_NETWORK = "off-network"
TARGET_UDP = "udp"

# Env names the substrate owns; a task spec may not override them.
RESERVED_ENV_PREFIX = "SANDBOX_"
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class SandboxError(RuntimeError):
    """The substrate could not admit, run, inspect or tear down a sandbox."""


@dataclass(frozen=True)
class Limits:
    """Resource and time limits applied to one sandbox.

    cpus         processor rate cap (fraction of cores); exceeding it throttles.
    memory_mb    memory cap, swap disabled; exceeding it is an OOM kill.
    pids         max processes/threads in the sandbox (includes the substrate's
                 own supervisor, which needs a few).
    timeout_s    wall-clock budget for the task.
    cpu_seconds  optional processor-time budget; exceeding it terminates the task.
    """

    cpus: float = 1.0
    memory_mb: int = 256
    pids: int = 64
    timeout_s: float = 60.0
    cpu_seconds: float | None = None

    def __post_init__(self) -> None:
        if not self.cpus > 0:
            raise ValueError("cpus must be > 0")
        if self.memory_mb < 8:
            raise ValueError("memory_mb must be >= 8")
        if self.pids < 4:
            raise ValueError("pids must be >= 4 (the sandbox supervisor needs headroom)")
        if not self.timeout_s > 0:
            raise ValueError("timeout_s must be > 0")
        if self.cpu_seconds is not None and not self.cpu_seconds > 0:
            raise ValueError("cpu_seconds must be > 0 when set")


@dataclass(frozen=True)
class TaskSpec:
    """What the Platform Operator admits: one command plus its limits."""

    command: tuple[str, ...]
    limits: Limits = field(default_factory=Limits)
    image: str | None = None  # None -> the substrate's default image
    env: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.command, str) or not isinstance(self.command, Iterable):
            raise TypeError("command must be a sequence of argv strings, not a string")
        command = tuple(self.command)
        if not command or not all(isinstance(a, str) for a in command):
            raise ValueError("command must be a non-empty sequence of strings")
        object.__setattr__(self, "command", command)
        for name in self.env:
            if not _ENV_NAME.match(name):
                raise ValueError(f"invalid env name: {name!r}")
            if name.startswith(RESERVED_ENV_PREFIX):
                raise ValueError(f"env names starting with {RESERVED_ENV_PREFIX} are reserved")
        object.__setattr__(self, "env", MappingProxyType(dict(self.env)))


@dataclass(frozen=True)
class TaskIdentity:
    """Identity issued to exactly one task run; never reused."""

    task_id: str
    issued_at: str

    @classmethod
    def issue(cls) -> TaskIdentity:
        return cls(
            task_id=uuid.uuid4().hex,
            issued_at=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        )


@dataclass(frozen=True)
class SandboxHandle:
    """An admitted sandbox: the task identity plus the substrate-native reference."""

    identity: TaskIdentity
    spec: TaskSpec
    substrate: str
    ref: str  # e.g. a container name or a job-execution name

    @property
    def task_id(self) -> str:
        return self.identity.task_id


@dataclass(frozen=True)
class SandboxInfo:
    """One entry of the sandbox inventory."""

    task_id: str
    ref: str
    state: str


@dataclass(frozen=True)
class EgressAttempt:
    """A blocked attempt to reach something other than the registered gateway.

    target       the denied destination (an address), or TARGET_OFF_NETWORK /
                 TARGET_UDP when the kernel keeps only a count, not the address.
    reason       one of the EGRESS_* reason codes.
    count        how many attempts the observation covers; None if unknown.
    observed_by  which substrate-side observation produced it.
    """

    target: str
    reason: str
    count: int | None
    observed_by: str


@dataclass(frozen=True)
class RunResult:
    """Structured record of a task run; ``outcome`` is the recorded task outcome.

    ``stdout``/``stderr`` hold at most the substrate's per-stream output cap;
    ``*_discarded_bytes`` count what the task wrote beyond it (0 = complete).
    """

    task_id: str
    substrate: str
    ref: str
    outcome: str
    exit_code: int | None
    limits_exceeded: tuple[str, ...]
    duration_s: float
    stdout: str
    stderr: str
    stdout_discarded_bytes: int = 0
    stderr_discarded_bytes: int = 0
    egress_attempts: tuple[EgressAttempt, ...] = ()

    @property
    def killed(self) -> bool:
        return self.outcome.startswith(KILLED_PREFIX)

    @property
    def output_truncated(self) -> bool:
        return self.stdout_discarded_bytes > 0 or self.stderr_discarded_bytes > 0

    @property
    def succeeded(self) -> bool:
        return self.outcome == OUTCOME_COMPLETED


def order_limits(limits: Iterable[str]) -> tuple[str, ...]:
    """Deduplicate and order exceeded limits by LIMIT_PRECEDENCE."""
    seen = set(limits)
    unknown = seen.difference(LIMIT_PRECEDENCE)
    if unknown:
        raise ValueError(f"unknown limit(s): {sorted(unknown)}")
    return tuple(name for name in LIMIT_PRECEDENCE if name in seen)


def classify_outcome(exit_code: int | None, limits_exceeded: Iterable[str]) -> str:
    """Map an exit code plus any exceeded limits onto the outcome vocabulary."""
    ordered = order_limits(limits_exceeded)
    if ordered:
        return KILLED_PREFIX + ordered[0]
    if exit_code == 0:
        return OUTCOME_COMPLETED
    return OUTCOME_FAILED


class SandboxSubstrate(ABC):
    """The interface every sandbox substrate adapter implements."""

    name: str

    @abstractmethod
    def admit(self, spec: TaskSpec) -> SandboxHandle:
        """Issue a fresh task identity and create a sandbox for that task alone.

        Returns once the sandbox is ready to run the task. On failure the partly
        created sandbox is removed before the error is raised.
        """

    @abstractmethod
    def run(self, handle: SandboxHandle) -> RunResult:
        """Run the admitted task, enforcing its limits.

        A task that exceeds any limit is terminated and reported as
        ``killed:<limit>``; it is not an exception.
        """

    @abstractmethod
    def teardown(self, handle: SandboxHandle) -> None:
        """Destroy the sandbox and everything written inside it. Idempotent."""

    @abstractmethod
    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        """List sandboxes this substrate owns, optionally for one task id."""
