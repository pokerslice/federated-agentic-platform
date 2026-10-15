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
                     memory | pids | cpu | probe | time (first by LIMIT_PRECEDENCE);
                     ``probe`` means the substrate lost sight of the sandbox's
                     counters for too long and stopped it rather than run blind

Blocked egress (R-EGRESS-GATEWAY) is reported in ``RunResult.egress_attempts``:
each ``EgressAttempt`` is something the substrate itself observed (kernel
counters, neighbour table), never something the task reported. Whether the
substrate actually saw the whole run is ``RunResult.egress_observed``: an empty
``egress_attempts`` means "no attempt" only when it is True.
"""

from __future__ import annotations

import math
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
# Not a resource: the substrate's own observation failed (too many consecutive
# probes missing or incomplete), so the task was stopped rather than run unobserved.
LIMIT_PROBE = "probe"

# When several limits trip in one run, the most specific resource cause wins:
# a fork bomb that is finally stopped by the wall clock is reported as `pids`.
LIMIT_PRECEDENCE: tuple[str, ...] = (LIMIT_MEMORY, LIMIT_PIDS, LIMIT_CPU, LIMIT_PROBE, LIMIT_TIME)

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
# Target of the one aggregate record for on-network addresses beyond the
# per-address cap (its ``count`` is how many addresses it stands for).
TARGET_ON_NETWORK_MORE = "on-network:more"

# Env names the substrate owns; a task spec may not override them.
RESERVED_ENV_PREFIX = "SANDBOX_"
# Validators are applied with fullmatch and ASCII classes only: ``$`` would also
# accept a trailing newline, and ``\d`` / ``str.isdigit`` accept non-ASCII digits.
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Reason codes for a refused admission (recorded as the evidence ``reason`` of
# an ``admission`` denial; the denied ``target`` names what was refused).
ADMISSION_IMAGE_NOT_PINNED = "IMAGE_NOT_PINNED"  # a tag, or not an image reference at all
ADMISSION_IMAGE_NOT_ALLOWLISTED = "IMAGE_NOT_ALLOWLISTED"  # pinned, but no allowlist entry names it
ADMISSION_IMAGE_ALLOWLIST_UNAVAILABLE = "IMAGE_ALLOWLIST_UNAVAILABLE"  # allowlist missing or malformed
ADMISSION_IMAGE_NOT_RESOLVED = "IMAGE_NOT_RESOLVED"  # the engine's image is absent or is not the entry
ADMISSION_CREDENTIAL_ENV = "CREDENTIAL_ENV_NAME"  # a credential-shaped env name
ADMISSION_IMAGE_CONFIG_REFUSED = "IMAGE_CONFIG_REFUSED"  # the image declares volumes or a loader (LD_*) env
ADMISSION_ENGINE_BELOW_FLOOR = "ENGINE_BELOW_FLOOR"  # the engine's version is too old, a pre-release or unrecognised
ADMISSION_ENGINE_UNREACHABLE = "ENGINE_UNREACHABLE"  # the engine did not answer (absent, refused, timed out)
ADMISSION_ERROR = "ADMISSION_ERROR"  # admission itself failed unexpectedly: refused, never admitted

# Caller-supplied text (an image reference, an error message) is cut to this
# many characters before it is put in an exception or the evidence log.
MAX_SHOWN_CHARS = 300


def shown(value: object, limit: int = MAX_SHOWN_CHARS) -> str:
    """``value`` as text, cut to ``limit`` characters (marked) for errors and evidence."""
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."

# Credential-shaped env names (matched case-insensitively). This is a
# guardrail, a heuristic on the *name*: the control is that credentials live
# with the gateway and nothing hands them to a sandbox. A name is refused if it
# contains one of the substrings, or if one of its words (split on anything
# that is not an ASCII letter or digit) is one of the words.
CREDENTIAL_ENV_SUBSTRINGS: tuple[str, ...] = (
    "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE_KEY", "CONNECTION_STRING",
)
CREDENTIAL_ENV_WORDS: frozenset[str] = frozenset({
    "TOKEN", "KEY", "APIKEY", "PAT", "PASS", "PWD", "AUTH", "OAUTH", "BEARER", "COOKIE", "SAS", "JWT", "CREDS",
})


def credential_env_names(names: Iterable[str]) -> list[str]:
    """The credential-shaped names among ``names`` (pure; unit-tested)."""
    hits = []
    for name in names:
        upper = str(name).upper()
        words = re.split(r"[^A-Z0-9]+", upper)
        if any(s in upper for s in CREDENTIAL_ENV_SUBSTRINGS) or CREDENTIAL_ENV_WORDS.intersection(words):
            hits.append(name)
    return hits


class SandboxError(RuntimeError):
    """The substrate could not admit, run, inspect or tear down a sandbox."""


class PostRunError(SandboxError):
    """The task ran to a ``RunResult``, but a step after it failed: recording the
    outcome in the evidence log, or tearing the sandbox down.

    ``result`` keeps the completed result, so the failure never loses it; the
    step's own error is the ``__cause__``.
    """

    def __init__(self, message: str, result: RunResult) -> None:
        super().__init__(shown(message))
        self.result = result


class AdmissionRefused(SandboxError):
    """Admission refused the task before any sandbox was created.

    ``identity`` is the task identity issued for the refused request, so the
    refusal can be recorded as that task's chain; ``reason`` is one of the
    ADMISSION_* codes and ``target`` names what was refused (the image
    reference, ``env:<NAME>``, ``engine:<version>``) -- never a secret value.
    Both ``target`` and the message are cut to MAX_SHOWN_CHARS.
    """

    def __init__(self, identity: TaskIdentity, reason: str, target: object, message: str) -> None:
        super().__init__(shown(message))
        self.identity = identity
        self.reason = reason
        self.target = shown(target) if target not in (None, "") else "<none>"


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
        # Odd values fail here, not later as a crash halfway through admission:
        # counts are real ints, rates and budgets finite numbers.
        for name in ("memory_mb", "pids"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an int, got {value!r}")
        for name in ("cpus", "timeout_s", "cpu_seconds"):
            value = getattr(self, name)
            if value is None and name == "cpu_seconds":
                continue
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number, got {value!r}")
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
    image: str | None = None  # None -> the substrate's configured image
    env: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.command, str) or not isinstance(self.command, Iterable):
            raise TypeError("command must be a sequence of argv strings, not a string")
        command = tuple(self.command)
        if not command or not all(isinstance(a, str) for a in command):
            raise ValueError("command must be a non-empty sequence of strings")
        if any("\x00" in a for a in command):
            raise ValueError("command arguments may not contain NUL bytes")
        object.__setattr__(self, "command", command)
        if self.image is not None and not isinstance(self.image, str):
            raise TypeError(f"image must be a string or None, got {type(self.image).__name__}")
        for name in self.env:
            if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
                raise ValueError(f"invalid env name: {name!r}")
            if name.startswith(RESERVED_ENV_PREFIX):
                raise ValueError(f"env names starting with {RESERVED_ENV_PREFIX} are reserved")
            value = self.env[name]
            if not isinstance(value, str) or "\x00" in value:
                raise ValueError(f"env value for {name} must be a string without NUL bytes")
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
class EgressObservation:
    """What a substrate observed of a run so far (for a run that raised).

    attempts         blocked attempts seen up to the last complete probe.
    last_probe_seq   the sequence number of that probe; None if none was taken.
    limits_exceeded  limits already found exceeded before the run raised.
    """

    attempts: tuple[EgressAttempt, ...]
    last_probe_seq: int | None
    limits_exceeded: tuple[str, ...] = ()


@dataclass(frozen=True)
class RunResult:
    """Structured record of a task run; ``outcome`` is the recorded task outcome.

    ``stdout``/``stderr`` hold at most the substrate's per-stream output cap;
    ``*_discarded_bytes`` count what the task wrote beyond it (0 = complete).

    ``egress_observed`` is True only if the substrate's *final* observation of
    the sandbox was complete, so ``egress_attempts`` covers the whole run. It is
    False -- the default, for a substrate that does not observe egress -- when
    the final probe was missing or incomplete (``egress_attempts`` then holds
    what was seen up to ``last_probe_seq``, the last complete probe).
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
    egress_observed: bool = False
    last_probe_seq: int | None = None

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

    def observed_egress(self, handle: SandboxHandle) -> EgressObservation | None:
        """Egress observed so far for an admitted task whose ``run`` raised.

        Called before teardown. None (the default) if the substrate observes
        nothing; it must not raise.
        """
        return None
