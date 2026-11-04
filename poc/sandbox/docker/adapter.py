"""Docker substrate: one `docker run` sandbox per task, driven via the CLI.

Lifecycle per task:

0. ``admit`` first decides whether the task may run at all, before any
   container or network exists and in this order: no credential-shaped env
   name; the image is digest-pinned and on the approved allowlist
   (``catalogue/images.json``, see ``poc/sandbox/images.py``); the engine is at
   least MIN_ENGINE_VERSION; the engine's image for that reference resolves to
   the allowlisted digest and declares no volumes and no loader (``LD_*``)
   environment. A refusal raises ``AdmissionRefused`` (the runner records it as
   an admission denial), and so does any unexpected failure during admission.
   The container is then started from the *resolved image id*, with
   ``--pull never``, so what was checked is what runs. The first admission of a
   substrate also reaps what a crashed runner left behind (``reap_stale``).
1. ``admit``: issue a task identity and start a fresh container whose PID 1 is
   the supervisor (``supervisor.sh``) running as SUPERVISOR_UID. The image's
   own ENTRYPOINT, CMD and HEALTHCHECK are overridden. Isolation is
   set by the container runtime before any agent code exists: non-root,
   read-only rootfs, ``--cap-drop=ALL``, ``no-new-privileges``, no mounts besides
   a private tmpfs workdir, plus CPU/memory/pids caps, and private IPC and
   cgroup namespaces. Network: ``none``, or, when a gateway is registered, a
   fresh per-task internal network whose only other member is the gateway (see
   ``network.py``); membership is verified before admission succeeds. A complete
   baseline probe (cgroup and egress counters) is taken, or admission fails.
2. ``run``: ``docker exec`` the task command as AGENT_UID. While it runs, the
   runner polls the sandbox's cgroup and network counters (via the supervisor)
   and the wall clock. On any breach -- including MAX_MISSED_PROBES consecutive
   probes missing or incomplete (``killed:probe``) -- the whole container is
   killed and the outcome is ``killed:<limit>``. If the sandbox stops by itself
   (its supervisor was OOM-killed), the engine's ``State.OOMKilled`` makes it
   ``killed:memory``; if it ended with exit code 137 but the flag is not there
   yet, the state is re-read for up to ``oom_flag_grace_s`` (the engine does not
   order its exit and OOM events). Blocked egress observed by the probes is
   returned in ``RunResult.egress_attempts``; ``RunResult.egress_observed`` says
   whether the final probe was complete.
3. ``teardown``: ``docker rm --force --volumes``, detach the gateway and remove
   the task network, and wait until both are gone. The container is not started
   with ``--rm``: its record must outlive PID 1 so ``run`` can read how it
   ended. The workdir, ``/dev/shm`` and ``/dev/mqueue`` live in the container's
   own tmpfs and IPC namespace, so nothing written survives it.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Collection
from datetime import datetime
from pathlib import Path

from .. import images as image_allowlist
from ..substrate import (
    ADMISSION_CREDENTIAL_ENV,
    ADMISSION_ENGINE_BELOW_FLOOR,
    ADMISSION_ENGINE_UNREACHABLE,
    ADMISSION_ERROR,
    ADMISSION_IMAGE_ALLOWLIST_UNAVAILABLE,
    ADMISSION_IMAGE_CONFIG_REFUSED,
    ADMISSION_IMAGE_NOT_ALLOWLISTED,
    ADMISSION_IMAGE_NOT_PINNED,
    ADMISSION_IMAGE_NOT_RESOLVED,
    LIMIT_CPU,
    LIMIT_MEMORY,
    LIMIT_PIDS,
    LIMIT_PROBE,
    LIMIT_TIME,
    AdmissionRefused,
    EgressAttempt,
    EgressObservation,
    Limits,
    RunResult,
    SandboxError,
    SandboxHandle,
    SandboxInfo,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    classify_outcome,
    credential_env_names,
    order_limits,
    shown,
)
from .network import (
    INHIBIT_IPV4_OPTION,
    NETWORK_GATEWAY,
    NETWORK_LABEL,
    NETWORK_NONE,
    Counters,
    GatewayBinding,
    GatewayRoute,
    build_network_create_args,
    egress_attempts,
    merge_probe,
    network_name,
    probe_complete,
    resolve_network_mode,
    subnet_gateway_addresses,
)

logger = logging.getLogger(__name__)

# PID 1 is always this shell running the supervisor script, whatever the
# image's ENTRYPOINT/CMD say. An absolute path: the image's PATH is not used.
SUPERVISOR_SHELL = "/bin/sh"
# Oldest engine admitted. 26.0.2 fixes CVE-2024-32473 (IPv6 left enabled on an
# IPv4-only/ipv6=false network) and carries the CVE-2024-29018 fix (external
# DNS from --internal networks); gateway-only egress relies on both.
# Pre-release engines (any version with a ``-`` suffix) are never admitted.
MIN_ENGINE_VERSION: tuple[int, int, int] = (26, 0, 2)
# How long admission waits for each engine call before refusing.
ADMISSION_TIMEOUT_S = 30.0
SANDBOX_LABEL = "fa.sandbox"
TASK_ID_LABEL = "fa.task-id"
CONTAINER_PREFIX = "fa-sbx-"
SUPERVISOR_UID = 10000
AGENT_UID = 10001
WORKDIR = "/work"
WORKDIR_SIZE_MB = 16
# The supervisor self-destructs this long after the task's own timeout, so a
# sandbox never outlives a crashed runner by more than this.
DEADLINE_GRACE_S = 30
# A sandbox that stopped by itself with exit code 137 (SIGKILL) may have been
# taken by the OOM killer. The engine learns of an exit and of an OOM kill from
# separate events and does not order them, so ``State.OOMKilled`` can show up a
# moment after the container is seen stopped. The runner re-reads the state for
# at most this long before it stops looking for the flag (WI#54).
OOM_FLAG_GRACE_S = 3.0
EXIT_CODE_SIGKILL = 137
# Per-stream cap on task output kept on the host. Bytes beyond it are read and
# discarded (only counted), so a chatty task cannot grow the runner's memory.
OUTPUT_LIMIT_BYTES = 64 * 1024
READ_CHUNK_BYTES = 64 * 1024
# Once the exec client has exited: how long its output may take to reach EOF.
# Its whole process group is killed first, so only a process that left the
# group can still hold a pipe; that stream is then left to its reader thread.
DRAIN_TIMEOUT_S = 5.0
# Consecutive probes that may be missing or incomplete before the task is
# stopped as ``killed:probe``: the runner never keeps a task running blind.
MAX_MISSED_PROBES = 3
# Teardown re-checks with exponential backoff between these bounds (seconds).
TEARDOWN_POLL_S = (0.1, 1.0)
# A stopped sandbox, or a task network without one, is reaped once it is this
# old. A live admission or teardown holds either state for seconds only.
REAP_AFTER_S = 300.0

# Probe statuses (``_probe``).
PROBE_OK = "ok"  # complete: every required counter is present
PROBE_INCOMPLETE = "incomplete"  # answered (``@@end``) but required counters are missing
PROBE_MISSED = "missed"  # no answer in time, or the engine could not be asked
PROBE_GONE = "gone"  # the sandbox container is not running any more
# Final only: agent processes outlived the task command and could not be shown
# gone, so later egress by them would be unobserved.
PROBE_UNSETTLED = "unsettled"

SUPERVISOR_SCRIPT = Path(__file__).with_name("supervisor.sh").read_text(encoding="utf-8")

# Validators: fullmatch (``$`` would accept a trailing newline), ASCII [0-9]
# (``\d`` and ``str.isdigit`` accept non-ASCII digits such as full-width ones).
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# MAJOR.MINOR.PATCH, optionally +build-metadata (e.g. a distro's ``+dfsg1``).
# A ``-`` suffix is a pre-release and does not match: refused.
_ENGINE_VERSION = re.compile(r"([0-9]+)\.([0-9]+)\.([0-9]+)(\+[0-9A-Za-z.]+)?")
# Build metadata is split into its alphabetic words; a pre-release word refuses it
# (``+dev``, ``+rc1``), a word merely containing one does not (``+arc1``, ``+tpm``).
_PRERELEASE_WORDS = frozenset({"rc", "beta", "alpha", "dev", "tp", "pre", "nightly", "snapshot"})
_COUNTER = re.compile(r"-?[0-9]+")
_PROBE_END = re.compile(r"@@end ([0-9]+)")
# ``docker logs --timestamps`` prefix (the daemon's clock, RFC 3339 UTC); a
# cursor taken from it is replayed with ``--since``, never compared to the host clock.
_LOG_LINE = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z) (.*)")
_DOCKER_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})"
)
# cgroup v2 counters ``breaches`` reads, and the task count the final check
# reads. A probe without them cannot show a breach, so it is incomplete --
# never read as "within limits".
_REQUIRED_CGROUP = (
    ("memory.events", "oom_kill"), ("pids.events", "max"), ("cpu.stat", "usage_usec"), ("pids.current", "current"),
)
# Image config the sandbox must not inherit: a declared VOLUME becomes a
# writable anonymous volume despite --read-only; LD_* steers the dynamic loader
# of every process, the supervisor included.
_LOADER_ENV = re.compile(r"LD_[A-Za-z0-9_]*", re.IGNORECASE)
# Labels the platform sets and later trusts (inventory, teardown, the demo's
# stale sweep). Image labels are inherited by the container, so an image may
# not carry them. Other labels (e.g. the demo's fa.demo-image) are fine.
# The two gateway labels are the demo's (poc/agent/demo.py); a test keeps them equal.
PLATFORM_LABELS = frozenset({SANDBOX_LABEL, TASK_ID_LABEL, NETWORK_LABEL, "fa.gateway", "fa.gateway.deadline"})


def engine_version_problem(version: str, floor: tuple[int, int, int] = MIN_ENGINE_VERSION) -> str | None:
    """Why ``version`` (the engine's ``Server.Version``) is not admitted; None if it is.

    Fails closed: anything but ``MAJOR.MINOR.PATCH[+metadata]`` in ASCII is
    refused, so is any pre-release (``26.1.0-rc1``, ``27.0.0-dev``, or build
    metadata naming one), and so is anything older than the floor (pure).
    """
    match = _ENGINE_VERSION.fullmatch(version) if isinstance(version, str) else None
    floor_s = ".".join(map(str, floor))
    if match is None:
        return f"unrecognised or pre-release engine version {shown(version)!r}; need a release >= {floor_s}"
    if match.group(4) and _PRERELEASE_WORDS.intersection(w.lower() for w in re.findall(r"[A-Za-z]+", match.group(4))):
        return f"engine {version} is a pre-release build; need a release >= {floor_s}"
    triple = tuple(int(match.group(i)) for i in (1, 2, 3))
    if triple < floor:
        return f"engine {version} is older than {floor_s}"
    return None


def image_config_problem(image: dict) -> str | None:
    """Why an image's own config may not run in a sandbox; None if it may (pure).

    Refused: any declared ``VOLUME``, any ``LD_*`` variable in its ``Env``, and
    any platform-owned label (PLATFORM_LABELS).
    """
    config = image.get("Config") or {}
    if not isinstance(config, dict):
        return "image config is unreadable"
    volumes = config.get("Volumes")
    if volumes:
        return f"image declares volumes {shown(sorted(volumes) if isinstance(volumes, dict) else volumes)}"
    env = config.get("Env") or []
    if not isinstance(env, list):
        return "image env is unreadable"
    loader = [str(e).split("=", 1)[0] for e in env if _LOADER_ENV.fullmatch(str(e).split("=", 1)[0])]
    if loader:
        return f"image sets dynamic-loader variables {shown(loader)}"
    labels = config.get("Labels") or {}
    if not isinstance(labels, dict):
        return "image labels are unreadable"
    owned = sorted(PLATFORM_LABELS.intersection(labels))
    if owned:
        return f"image carries platform-owned labels {shown(owned)}"
    return None


def container_name(task_id: str) -> str:
    return f"{CONTAINER_PREFIX}{task_id}"


def shm_size_mb(limits: Limits) -> int:
    """The sandbox's ``/dev/shm`` size: half the memory limit (``memory_mb`` >= 8)."""
    return limits.memory_mb // 2


def build_run_args(
    identity: TaskIdentity,
    limits: Limits,
    image: str,
    network: str = NETWORK_NONE,
    gateway: GatewayBinding | None = None,
) -> list[str]:
    """``docker`` argv that creates the sandbox for one task (pure; unit-tested).

    ``image`` must be a resolved image id (``sha256:<64 hex>``): admission has
    already checked it against the allowlist, and an id cannot be repointed.
    The image's ENTRYPOINT is replaced by SUPERVISOR_SHELL and its CMD by the
    supervisor script, and ``--`` ends the options before the image.

    ``network`` is ``none`` or this task's own gateway network (which then needs
    the resolved ``gateway``); anything else is refused, never passed through.

    No ``--rm``: teardown removes the container, and until then its record
    keeps how PID 1 ended (``State.OOMKilled``). IPC and cgroup namespaces are
    pinned ``private`` whatever the daemon's defaults: ``/dev/shm`` and
    ``/dev/mqueue`` belong to this container alone, and the supervisor's
    ``/sys/fs/cgroup`` is the sandbox's own cgroup. ``/dev/shm`` is at most half
    the memory limit, so filling it alone cannot use up the sandbox's memory.
    """
    if not isinstance(image, str) or not _IMAGE_ID.fullmatch(image):
        raise ValueError(f"sandbox image must be a resolved sha256 image id, got {shown(image)!r}")
    task_id = identity.task_id
    deadline_s = math.ceil(limits.timeout_s) + DEADLINE_GRACE_S
    gateway_args: list[str] = []
    if network == NETWORK_NONE:
        if gateway is not None:
            raise ValueError("a gateway binding needs the task's gateway network, not 'none'")
    elif network == network_name(task_id):
        if gateway is None:
            raise ValueError(f"network {network!r} needs a gateway binding")
        gateway_args = [
            # Pinned, so reaching the gateway needs no name lookup.
            "--add-host", f"{gateway.alias}:{gateway.ip}",
            "--env", f"SANDBOX_GATEWAY_HOST={gateway.alias}",
            "--env", f"SANDBOX_GATEWAY_PORT={gateway.port}",
        ]
    else:
        raise ValueError(
            f"refusing sandbox network {network!r}: only 'none' or the task's own "
            f"gateway network ({network_name(task_id)!r}) are allowed"
        )
    return [
        "run",
        "--detach",
        "--name", container_name(task_id),
        "--hostname", f"sbx-{task_id[:12]}",
        "--label", f"{SANDBOX_LABEL}=1",
        "--label", f"{TASK_ID_LABEL}={task_id}",
        "--env", f"SANDBOX_TASK_ID={task_id}",
        "--env", f"SANDBOX_ISSUED_AT={identity.issued_at}",
        "--user", f"{SUPERVISOR_UID}:{SUPERVISOR_UID}",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--cpus", f"{limits.cpus:g}",
        "--memory", f"{limits.memory_mb}m",
        "--memory-swap", f"{limits.memory_mb}m",  # equal to --memory: no swap
        "--pids-limit", str(limits.pids),
        "--ipc", "private",
        "--shm-size", f"{shm_size_mb(limits)}m",
        "--cgroupns", "private",
        "--network", network,
        *gateway_args,
        "--tmpfs",
        f"{WORKDIR}:rw,nosuid,nodev,noexec,size={WORKDIR_SIZE_MB}m,"
        f"uid={AGENT_UID},gid={AGENT_UID},mode=0700",
        # The supervisor's probe channel is the container log.
        "--log-driver", "json-file",
        "--log-opt", "max-size=1m",
        # Keep the previous chunk on rotation, so a probe straddling the
        # boundary is still read whole.
        "--log-opt", "max-file=2",
        # The image cannot put anything else in the sandbox: not its own PID 1,
        # not a health-check process.
        "--entrypoint", SUPERVISOR_SHELL,
        "--no-healthcheck",
        # Never fetch anything at run time: the image admitted is the local one.
        "--pull", "never",
        "--",
        image,
        "-c", SUPERVISOR_SCRIPT, "sandbox-supervisor", str(deadline_s),
    ]


def build_exec_args(handle: SandboxHandle) -> list[str]:
    """``docker`` argv that runs the task command as the agent uid (pure)."""
    leaked = credential_env_names(handle.spec.env)
    if leaked:  # admission refuses these first; never let one reach an argv
        raise ValueError(f"credential-shaped env names: {leaked}")
    args = [
        "exec",
        "--user", f"{AGENT_UID}:{AGENT_UID}",
        "--workdir", WORKDIR,
        "--env", f"HOME={WORKDIR}",
        "--env", f"TMPDIR={WORKDIR}",
    ]
    for name, value in handle.spec.env.items():
        args += ["--env", f"{name}={value}"]
    return [*args, handle.ref, *handle.spec.command]


def parse_probe(log: str, seq: int) -> dict[str, dict[str, int]] | None:
    """Extract probe ``seq`` from the supervisor log; None until its ``@@end`` arrived."""
    counters: dict[str, dict[str, int]] = {}
    complete = False
    prefix = f"@@probe {seq} "
    for line in log.splitlines():
        if line.startswith(prefix):
            parts = line[len(prefix):].split()
            if len(parts) == 3 and _COUNTER.fullmatch(parts[2]):
                counters.setdefault(parts[0], {})[parts[1]] = int(parts[2])
        elif line.strip() == f"@@end {seq}":
            complete = True
    return counters if complete else None


def new_probes(log: str, after: int) -> list[tuple[int, dict[str, dict[str, int]]]]:
    """Every probe in ``log`` whose ``@@end`` arrived and whose sequence number
    is above ``after``, in sequence order (pure).

    Which of them answers the signal just sent is the caller's decision
    (``DockerSubstrate._probe``): a late answer to an earlier signal is still
    real kernel data, but never the answer to the current one.
    """
    ends = {int(m.group(1)) for line in log.splitlines() if (m := _PROBE_END.fullmatch(line.strip()))}
    found = []
    for seq in sorted(n for n in ends if n > after):
        counters = parse_probe(log, seq)
        if counters is not None:
            found.append((seq, counters))
    return found


def probe_is_complete(counters: Counters) -> bool:
    """Whether a probe carries every counter limits and egress are judged on:
    the cgroup v2 counters ``breaches`` reads and the IPv4 egress counters.

    A probe without them -- a cgroup file the supervisor could not read, lines
    lost to log rotation -- is incomplete: it can neither show a breach nor
    rule one out (pure)."""
    return probe_complete(counters) and all(key in counters.get(group, {}) for group, key in _REQUIRED_CGROUP)


def split_log(text: str) -> list[tuple[str, str]]:
    """``docker logs --timestamps`` output -> ``[(daemon timestamp, line)]`` (pure).

    A line without the timestamp prefix is dropped (the supervisor writes none)."""
    return [(m.group(1), m.group(2)) for line in text.splitlines() if (m := _LOG_LINE.fullmatch(line))]


def docker_time(text: object) -> float:
    """Unix time from a Docker timestamp (RFC 3339, nanoseconds, any offset); ValueError otherwise."""
    match = _DOCKER_TIME.fullmatch(text) if isinstance(text, str) else None
    if match is None:
        raise ValueError(f"not a Docker timestamp: {shown(text)!r}")
    base, frac, zone = match.groups()
    return datetime.fromisoformat(base + (frac or "")[:7] + ("+00:00" if zone == "Z" else zone)).timestamp()


_NEVER = "0001-01-01T00:00:00Z"  # Docker's zero time: e.g. FinishedAt of a container that never ran


def stale_sandbox_resources(
    stopped: list[dict],
    networks: list[dict],
    task_ids_with_container: set[str],
    now: float,
    min_age_s: float = REAP_AFTER_S,
    task_ids: Collection[str] | None = None,
) -> tuple[list[str], list[str]]:
    """``(container ids, network names)`` a crashed runner left behind (pure; from ``docker inspect``).

    * a sandbox container (``fa.sandbox=1``, named ``fa-sbx-<its task id>``)
      that is not running -- created, exited or dead -- and stopped (or, never
      started, was created) more than ``min_age_s`` ago;
    * a task network (``fa.sandbox-net=1``, named ``fa-net-<its task id>``)
      older than ``min_age_s`` whose task has no container left once those are
      removed.

    ``now`` must be the engine's own clock (timestamps are the engine's). With
    ``task_ids``, only those tasks' resources are considered. A running
    sandbox is never picked, nor is anything younger, misnamed or without a
    parsable timestamp, so a concurrent live runner is never disturbed.
    """
    reaped: list[str] = []
    reaped_tasks: set[str] = set()
    for container in stopped:
        state = container.get("State") or {}
        labels = (container.get("Config") or {}).get("Labels") or {}
        if state.get("Running") or state.get("Status") not in ("created", "exited", "dead"):
            continue
        task_id = labels.get(TASK_ID_LABEL)
        if labels.get(SANDBOX_LABEL) != "1" or not isinstance(task_id, str):
            continue
        if container.get("Name") != f"/{container_name(task_id)}":
            continue
        if task_ids is not None and task_id not in task_ids:
            continue
        finished = state.get("FinishedAt")
        stamp = finished if finished and finished != _NEVER else container.get("Created")
        try:
            age = now - docker_time(stamp)
        except ValueError:
            continue
        if age > min_age_s:
            reaped.append(container["Id"])
            reaped_tasks.add(task_id)
    remaining = set(task_ids_with_container) - reaped_tasks
    orphaned: list[str] = []
    for net in networks:
        labels = net.get("Labels") or {}
        task_id = labels.get(TASK_ID_LABEL)
        if labels.get(NETWORK_LABEL) != "1" or not isinstance(task_id, str) or task_id in remaining:
            continue
        if net.get("Name") != network_name(task_id) or (task_ids is not None and task_id not in task_ids):
            continue
        try:
            age = now - docker_time(net.get("Created"))
        except ValueError:
            continue
        if age > min_age_s:
            orphaned.append(net["Name"])
    return reaped, orphaned


def breaches(counters: Counters, limits: Limits) -> set[str]:
    """Limits the counters show as exceeded (pure; unit-tested)."""
    exceeded: set[str] = set()
    memory = counters.get("memory.events", {})
    if memory.get("oom_kill", 0) > 0 or memory.get("oom", 0) > 0:
        exceeded.add(LIMIT_MEMORY)
    if counters.get("pids.events", {}).get("max", 0) > 0:
        exceeded.add(LIMIT_PIDS)
    if limits.cpu_seconds is not None:
        usage_usec = counters.get("cpu.stat", {}).get("usage_usec", 0)
        if usage_usec >= limits.cpu_seconds * 1_000_000:
            exceeded.add(LIMIT_CPU)
    return exceeded


class BoundedReader:
    """Drain a byte stream on a background thread, keeping at most ``limit`` bytes.

    The stream is read to EOF in chunks of at most ``chunk`` bytes so the
    producer never blocks on a full pipe; only the first ``limit`` bytes are
    retained, the rest are counted in ``discarded`` and dropped. Host memory
    held per stream is therefore bounded by ``limit + chunk`` regardless of how
    much the task writes.
    """

    def __init__(self, stream, limit: int = OUTPUT_LIMIT_BYTES, chunk: int = READ_CHUNK_BYTES) -> None:
        self._stream = stream
        self.limit = limit
        self._chunk = chunk
        self._data = bytearray()
        self.discarded = 0
        self._thread = threading.Thread(target=self._drain, daemon=True)
        self._thread.start()

    def _drain(self) -> None:
        read = getattr(self._stream, "read1", None) or self._stream.read
        try:
            while True:
                block = read(self._chunk)
                if not block:
                    break
                kept = block[: self.limit - len(self._data)]
                self._data += kept
                self.discarded += len(block) - len(kept)
        except (OSError, ValueError):
            pass  # stream closed under us (e.g. the process was killed)

    def join(self, timeout: float | None = None) -> bool:
        """Wait for EOF; True if the stream was drained completely."""
        self._thread.join(timeout)
        return not self._thread.is_alive()

    @property
    def data(self) -> bytes:
        return bytes(self._data)

    @property
    def text(self) -> str:
        # Sliced as bytes before decoding; a multibyte char cut at the limit
        # decodes to U+FFFD.
        return self.data.decode("utf-8", errors="replace")


class DockerSubstrate(SandboxSubstrate):
    """Sandbox substrate backed by the local Docker daemon (CLI, no SDK).

    ``network`` is ``"none"`` or ``"gateway"`` (default: ``"gateway"`` when a
    ``gateway`` route is registered, else ``"none"``). Any other value --
    ``host``, ``bridge``, ``container:<id>``, a named network -- raises
    ``ValueError``: it would give the sandbox a route around the gateway.
    """

    name = "docker"

    def __init__(
        self,
        image: str | None = None,
        network: str | None = None,
        docker_bin: str = "docker",
        poll_interval_s: float = 0.5,
        ready_timeout_s: float = 30.0,
        probe_timeout_s: float = 5.0,
        teardown_timeout_s: float = 30.0,
        oom_flag_grace_s: float = OOM_FLAG_GRACE_S,
        gateway: GatewayRoute | None = None,
        admission_timeout_s: float = ADMISSION_TIMEOUT_S,
        max_missed_probes: int = MAX_MISSED_PROBES,
    ) -> None:
        if isinstance(max_missed_probes, bool) or not isinstance(max_missed_probes, int) or max_missed_probes < 1:
            raise ValueError(f"max_missed_probes must be an int >= 1, got {max_missed_probes!r}")
        self.image = image  # used when a TaskSpec names no image; there is no built-in default
        self.admission_timeout_s = admission_timeout_s
        self.network = resolve_network_mode(network, gateway)
        self.gateway = gateway
        self.docker_bin = docker_bin
        self.poll_interval_s = poll_interval_s
        self.ready_timeout_s = ready_timeout_s
        self.probe_timeout_s = probe_timeout_s
        self.teardown_timeout_s = teardown_timeout_s
        self.oom_flag_grace_s = oom_flag_grace_s
        self.max_missed_probes = max_missed_probes
        self._reaped = False
        # Per sandbox ref: USR1 signals sent, the newest supervisor probe number
        # seen, the newest complete answer, and the daemon timestamp of the log
        # line read up to.
        self._sent: dict[str, int] = {}
        self._last_seq: dict[str, int] = {}
        self._complete_seq: dict[str, int] = {}
        self._log_cursor: dict[str, str] = {}
        # Per sandbox ref: egress baseline probe, the accumulated view of every
        # later probe, the latest fresh answer, the task count at rest (the
        # baseline's pids.current), the gateway's address on the task network and
        # the addresses always recorded individually.
        self._egress_baseline: dict[str, Counters] = {}
        self._egress_latest: dict[str, Counters] = {}
        self._last_answer: dict[str, Counters] = {}
        self._baseline_pids: dict[str, int] = {}
        self._gateway_ip: dict[str, str] = {}
        self._priority_ips: dict[str, frozenset[str]] = {}
        # Per sandbox ref: limits found exceeded so far in the current run.
        self._exceeded: dict[str, set[str]] = {}

    # -- interface -------------------------------------------------------------

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        identity = TaskIdentity.issue()
        image = self._admission(identity, spec)  # refuses before anything is created
        self._reap_once()
        handle = SandboxHandle(
            identity=identity,
            spec=spec,
            substrate=self.name,
            ref=container_name(identity.task_id),
        )
        try:
            network, binding, gateway_id = NETWORK_NONE, None, None
            if self.network == NETWORK_GATEWAY:
                network = network_name(identity.task_id)
                binding, gateway_id = self._provision_network(identity.task_id)
                self._gateway_ip[handle.ref] = binding.ip
            started = self._docker(*build_run_args(identity, spec.limits, image, network, binding))
            self._wait_ready(handle)
            if gateway_id is not None:
                self._priority_ips[handle.ref] = self._verify_network(network, started.stdout.strip(), gateway_id)
            status, seq, baseline = self._probe(handle)
            if status != PROBE_OK or baseline is None:
                # Without a complete baseline, a breach or blocked egress could
                # go unrecorded: fail closed.
                raise SandboxError(
                    f"sandbox {handle.ref}: no complete baseline probe ({status}): "
                    "cgroup or egress counters missing"
                )
            self._egress_baseline[handle.ref] = baseline
            self._complete_seq[handle.ref] = seq
            self._baseline_pids[handle.ref] = baseline["pids.current"]["current"]
        except BaseException as exc:
            # Never let a failed cleanup replace the error that caused it.
            try:
                self.teardown(handle)
            except Exception as cleanup:
                exc.add_note(f"tearing down the half-admitted sandbox also failed: {cleanup}")
            raise
        return handle

    def run(self, handle: SandboxHandle) -> RunResult:
        limits = handle.spec.limits
        started = time.monotonic()
        deadline = started + limits.timeout_s
        exceeded = self._exceeded[handle.ref] = set()  # also read by observed_egress if run raises
        final = PROBE_MISSED  # status of the last probe taken
        missed = 0  # consecutive probes missing or incomplete

        # Its own session: the client and anything it spawned form one process
        # group, killed as a whole once it is done (``_stop_client``), so no
        # host-side descendant can keep the output pipes open.
        proc = subprocess.Popen(
            [self.docker_bin, *build_exec_args(handle)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            # Drain both streams incrementally into bounded buffers (never
            # communicate(), which keeps every byte the task prints in host memory).
            out = BoundedReader(proc.stdout)
            err = BoundedReader(proc.stderr)
            while True:
                try:
                    proc.wait(timeout=self.poll_interval_s)
                    break
                except subprocess.TimeoutExpired:
                    pass
                final, hit = self._check(handle)
                exceeded |= hit
                if final == PROBE_GONE:
                    break  # the sandbox stopped by itself (e.g. its supervisor was OOM-killed)
                missed = 0 if final == PROBE_OK else missed + 1
                if missed >= self.max_missed_probes:
                    exceeded.add(LIMIT_PROBE)  # never keep running blind
                if time.monotonic() >= deadline:
                    exceeded.add(LIMIT_TIME)
                if exceeded:
                    break

            if proc.returncode is None:
                if final != PROBE_GONE:
                    # Breach: terminate the whole sandbox, not just the exec'd
                    # process, so no background process of the task survives.
                    # The probe that found it was taken just before.
                    self._kill(handle)
                try:
                    proc.wait(timeout=self.teardown_timeout_s)
                except subprocess.TimeoutExpired:
                    self._stop_client(proc)
            else:
                # The task exited on its own; this is the final probe, and a
                # limit may still have tripped on the way (e.g. an OOM-killed
                # child, a refused fork).
                final, hit = self._check(handle)
                exceeded |= hit
                if final != PROBE_GONE and not (final == PROBE_OK and self._at_rest(handle)):
                    # Agent processes outlived the task command (or the answer
                    # was not complete): "observed" must stay true after this
                    # outcome is recorded, so stop them and look again.
                    final = self._settle(handle, exceeded)
                    if final == PROBE_UNSETTLED:
                        # Agent processes survived the kill: the runner cannot
                        # vouch for what happens next. Not a completion.
                        exceeded.add(LIMIT_PROBE)
            self._stop_client(proc)
            state = self._container_state(handle)
            if final == PROBE_GONE and LIMIT_MEMORY not in exceeded:
                state = self._await_oom_flag(handle, state)
            if state is not None and state.get("OOMKilled") is True:
                # The engine saw an OOM kill in the sandbox -- also one that took
                # the supervisor (PID 1) and with it every later probe.
                exceeded.add(LIMIT_MEMORY)
            if final == PROBE_GONE:
                # The sandbox stopped by itself. Without an OOM kill there is no
                # resource to name, but it is never a plain completion: the
                # runner lost its view of the sandbox.
                if LIMIT_MEMORY not in exceeded:
                    exceeded.add(LIMIT_PROBE)
                if time.monotonic() >= deadline:
                    exceeded.add(LIMIT_TIME)
            for reader, stream in ((out, proc.stdout), (err, proc.stderr)):
                # Closed only once drained: closing a buffered stream another
                # thread is reading blocks on that reader (never bufsize=0 plus
                # an unconditional close instead, which risks fd reuse).
                if reader.join(DRAIN_TIMEOUT_S):
                    stream.close()
        except BaseException:
            self._stop_client(proc)  # no stray exec client outlives a failed run
            raise

        ordered = order_limits(exceeded)
        return RunResult(
            task_id=handle.task_id,
            substrate=self.name,
            ref=handle.ref,
            outcome=classify_outcome(proc.returncode, ordered),
            exit_code=proc.returncode,
            limits_exceeded=ordered,
            duration_s=round(time.monotonic() - started, 3),
            stdout=out.text,
            stderr=err.text,
            stdout_discarded_bytes=out.discarded,
            stderr_discarded_bytes=err.discarded,
            egress_attempts=self._egress_attempts(handle),
            egress_observed=final == PROBE_OK,
            last_probe_seq=self._complete_seq.get(handle.ref),
        )

    def teardown(self, handle: SandboxHandle) -> None:
        for per_ref in (
            self._sent, self._last_seq, self._complete_seq, self._log_cursor,
            self._egress_baseline, self._egress_latest, self._last_answer, self._baseline_pids,
            self._gateway_ip, self._priority_ips, self._exceeded,
        ):
            per_ref.pop(handle.ref, None)
        with_network = self.network == NETWORK_GATEWAY
        give_up = time.monotonic() + self.teardown_timeout_s
        delay = TEARDOWN_POLL_S[0]
        container_left, network_left = True, with_network
        last_error: SandboxError | None = None
        while True:
            # Idempotent: a container or network that is already gone (or was
            # never created) is simply not found. A daemon error in one round
            # is retried until the deadline, with backoff.
            try:
                if container_left:
                    # --volumes: no anonymous volume outlives the sandbox
                    # (admission already refuses images that declare one).
                    self._docker("rm", "--force", "--volumes", handle.ref, check=False)
                    container_left = self._exists(handle)
                if not container_left and network_left:
                    if self._network_exists(handle.task_id):
                        self._remove_network(handle.task_id)
                        network_left = self._network_exists(handle.task_id)
                    else:
                        network_left = False
                if not container_left and not network_left:
                    return
            except SandboxError as exc:
                last_error = exc
            if time.monotonic() >= give_up:
                what = "sandbox" if container_left else "sandbox network"
                note = f" (last error: {last_error})" if last_error is not None else ""
                raise SandboxError(f"{what} for {handle.ref} still present after teardown{note}")
            time.sleep(delay)
            delay = min(delay * 2, TEARDOWN_POLL_S[1])

    def observed_egress(self, handle: SandboxHandle) -> EgressObservation | None:
        try:
            return EgressObservation(
                self._egress_attempts(handle),
                self._complete_seq.get(handle.ref),
                order_limits(self._exceeded.get(handle.ref, ())),
            )
        except Exception:  # an observation must never mask the run's own error
            logger.exception("reading the observed egress of %s failed", handle.ref)
            return None

    def reap_stale(
        self,
        *,
        now: float | None = None,
        min_age_s: float = REAP_AFTER_S,
        task_ids: Collection[str] | None = None,
    ) -> tuple[list[str], list[str]]:
        """Remove what a crashed runner left behind (``stale_sandbox_resources``).

        Ages are measured on the engine's clock (``docker info`` ``SystemTime``),
        never the host's, unless ``now`` is given. ``task_ids`` limits the pass
        to those tasks. Returns ``(container ids, network names)`` removed.
        Removal is best effort (each call's failure is ignored); the listing
        calls raise ``SandboxError`` if the engine cannot be asked.
        """
        now = self.engine_time() if now is None else now
        stopped = self._docker(
            "ps", "--all", "--quiet", "--no-trunc", "--filter", f"label={SANDBOX_LABEL}=1",
            "--filter", "status=created", "--filter", "status=exited", "--filter", "status=dead",
        ).stdout.split()
        with_container = set(
            self._docker(
                "ps", "--all", "--filter", f"label={SANDBOX_LABEL}=1", "--format", f'{{{{.Label "{TASK_ID_LABEL}"}}}}'
            ).stdout.split()
        )
        nets = self._docker("network", "ls", "--quiet", "--filter", f"label={NETWORK_LABEL}=1").stdout.split()
        networks = self._inspect_many("network", nets)
        containers, orphaned = stale_sandbox_resources(
            self._inspect_many("container", stopped), networks, with_container, now, min_age_s, task_ids
        )
        for cid in containers:
            self._docker_quietly("rm", "--force", "--volumes", cid)
        members = {n.get("Name"): (n.get("Containers") or {}) for n in networks}
        for name in orphaned:
            for member in members.get(name, {}):
                self._docker_quietly("network", "disconnect", "--force", name, member)
            self._docker_quietly("network", "rm", name)
        return containers, orphaned

    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        args = ["ps", "--all", "--no-trunc", "--filter", f"label={SANDBOX_LABEL}=1"]
        if task_id is not None:
            args += ["--filter", f"label={TASK_ID_LABEL}={task_id}"]
        args += ["--format", f'{{{{.Names}}}}\t{{{{.Label "{TASK_ID_LABEL}"}}}}\t{{{{.State}}}}']
        out = self._docker(*args).stdout
        infos = []
        for line in out.splitlines():
            if not line.strip():
                continue
            name, tid, state = (line.split("\t") + ["", ""])[:3]
            infos.append(SandboxInfo(task_id=tid, ref=name, state=state))
        return infos

    # -- admission -------------------------------------------------------------

    def _admission(self, identity: TaskIdentity, spec: TaskSpec) -> str:
        """Every admission check; returns the resolved image id to run.

        The checks that need no engine call come first, so a refused env name
        or image reference never reaches the engine at all. Any failure that is
        not already an ``AdmissionRefused`` is turned into one (ADMISSION_ERROR),
        so every refusal can be recorded.
        """
        try:
            leaked = credential_env_names(spec.env)
            if leaked:
                raise AdmissionRefused(
                    identity, ADMISSION_CREDENTIAL_ENV, f"env:{leaked[0]}",
                    f"refusing credential-shaped env name(s) {leaked}: credentials stay with the gateway",
                )
            requested = spec.image if spec.image is not None else self.image
            entry = self._allowlisted(identity, requested)
            self._check_engine(identity)
            return self._resolve_image(identity, requested, entry)
        except AdmissionRefused:
            raise
        except Exception as exc:
            raise AdmissionRefused(
                identity, ADMISSION_ERROR, spec.image if spec.image is not None else self.image,
                f"admission failed ({type(exc).__name__}: {exc}); refusing",
            ) from exc

    def _allowlisted(self, identity: TaskIdentity, requested: str | None) -> image_allowlist.ImageEntry:
        try:
            ref = image_allowlist.parse_image_ref(requested)
        except ValueError as exc:
            raise AdmissionRefused(identity, ADMISSION_IMAGE_NOT_PINNED, requested, str(exc)) from exc
        try:
            allowlist = image_allowlist.load_image_allowlist()
        except image_allowlist.ImageAllowlistError as exc:
            raise AdmissionRefused(
                identity, ADMISSION_IMAGE_ALLOWLIST_UNAVAILABLE, requested, f"refusing every image: {exc}"
            ) from exc
        entry = allowlist.match(ref)
        if entry is None:
            raise AdmissionRefused(
                identity, ADMISSION_IMAGE_NOT_ALLOWLISTED, requested,
                f"image {shown(requested)!r} is not on the approved image allowlist",
            )
        return entry

    def engine_time(self) -> float:
        """The engine's own clock (``docker info`` ``SystemTime``) as unix time."""
        proc = self._docker("info", "--format", "{{.SystemTime}}", check=False, timeout=self.admission_timeout_s)
        if proc.returncode != 0:
            raise SandboxError(f"docker info failed: {shown(proc.stderr.strip())}")
        try:
            return docker_time(proc.stdout.strip())
        except ValueError as exc:
            raise SandboxError(str(exc)) from exc

    def engine_version(self) -> str:
        """The engine's own version (``Server.Version``), as the engine reports it."""
        proc = self._docker("version", "--format", "{{.Server.Version}}", check=False, timeout=self.admission_timeout_s)
        if proc.returncode != 0:
            raise SandboxError(f"docker version failed: {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _check_engine(self, identity: TaskIdentity) -> str:
        """Fail closed unless the engine answers and is a release >= MIN_ENGINE_VERSION."""
        try:
            version = self.engine_version()
        except SandboxError as exc:
            raise AdmissionRefused(identity, ADMISSION_ENGINE_UNREACHABLE, "engine:unreachable", str(exc)) from exc
        problem = engine_version_problem(version)
        if problem is not None:
            raise AdmissionRefused(identity, ADMISSION_ENGINE_BELOW_FLOOR, f"engine:{version or 'unknown'}", problem)
        return version

    def _resolve_image(self, identity: TaskIdentity, requested: str, entry: image_allowlist.ImageEntry) -> str:
        """The engine's image id for ``requested``, if it is the allowlisted image
        and its config may run in a sandbox."""
        try:
            proc = self._docker("image", "inspect", requested, check=False, timeout=self.admission_timeout_s)
        except SandboxError as exc:
            raise AdmissionRefused(identity, ADMISSION_ENGINE_UNREACHABLE, requested, str(exc)) from exc
        image: dict = {}
        if proc.returncode == 0:
            try:
                (image,) = json.loads(proc.stdout)
            except (ValueError, TypeError):
                image = {}
        image_id = image.get("Id") if isinstance(image, dict) else None
        if not isinstance(image_id, str) or not _IMAGE_ID.fullmatch(image_id):
            raise AdmissionRefused(
                identity, ADMISSION_IMAGE_NOT_RESOLVED, requested,
                f"image {shown(requested)!r} is not present on the engine (admission never pulls)",
            )
        if not image_allowlist.resolved_matches(entry, image):
            raise AdmissionRefused(
                identity, ADMISSION_IMAGE_NOT_RESOLVED, requested,
                f"image {shown(requested)!r} resolves to {image_id}, which does not carry the allowlisted digest",
            )
        problem = image_config_problem(image)
        if problem is not None:
            raise AdmissionRefused(identity, ADMISSION_IMAGE_CONFIG_REFUSED, requested, problem)
        return image_id

    # -- internals -------------------------------------------------------------

    def _docker(
        self, *args: str, check: bool = True, timeout: float = 120.0
    ) -> subprocess.CompletedProcess[str]:
        try:
            proc = subprocess.run(
                [self.docker_bin, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            raise SandboxError(f"docker CLI not found: {self.docker_bin}") from exc
        except OSError as exc:  # e.g. PermissionError: the CLI is not executable
            raise SandboxError(f"docker CLI could not be started: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxError(f"docker {args[0]} timed out after {timeout}s") from exc
        if check and proc.returncode != 0:
            raise SandboxError(f"docker {args[0]} failed: {proc.stderr.strip()}")
        return proc

    def _docker_quietly(self, *args: str, timeout: float = 120.0) -> None:
        """A best-effort call: its failure, even a timeout, is logged and ignored."""
        try:
            self._docker(*args, check=False, timeout=timeout)
        except SandboxError as exc:
            logger.warning("%s", shown(str(exc)))

    def _logs(self, ref: str, since: str | None = None) -> list[tuple[str, str]] | None:
        """The container log as ``[(daemon timestamp, line)]``, from ``since``
        (inclusive) if given; None if it cannot be read."""
        args = ["logs", "--timestamps", *(("--since", since) if since is not None else ()), ref]
        try:
            proc = self._docker(*args, check=False, timeout=30.0)
        except SandboxError:
            return None
        return split_log(proc.stdout) if proc.returncode == 0 else None

    def _exists(self, handle: SandboxHandle) -> bool:
        out = self._docker(
            "ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={handle.task_id}"
        ).stdout
        return bool(out.strip())

    def _container_state(self, handle: SandboxHandle) -> dict | None:
        """The container's ``State``; ``{"Status": "removed", "Running": False}``
        if it no longer exists; None if the engine could not tell."""
        try:
            proc = self._docker("container", "inspect", "--format", "{{json .State}}", handle.ref, check=False)
        except SandboxError:
            return None
        if proc.returncode != 0:
            return {"Status": "removed", "Running": False} if "No such" in proc.stderr else None
        try:
            state = json.loads(proc.stdout)
        except ValueError:
            return None
        return state if isinstance(state, dict) else None

    def _await_oom_flag(self, handle: SandboxHandle, state: dict | None) -> dict | None:
        """The state of a sandbox that stopped by itself, re-read for up to
        ``oom_flag_grace_s`` while it ended with SIGKILL's exit code but carries no
        OOM flag yet. Stops at once on the flag, on any other way of ending, or
        when the engine cannot tell. Only the engine's own record counts: nothing
        the task wrote, and no guess from the exit code alone."""
        give_up = time.monotonic() + self.oom_flag_grace_s
        while (
            state is not None
            and state.get("Running") is not True
            and state.get("OOMKilled") is not True
            and state.get("ExitCode") == EXIT_CODE_SIGKILL
            and time.monotonic() < give_up
        ):
            time.sleep(0.05)
            state = self._container_state(handle)
        return state

    def _wait_ready(self, handle: SandboxHandle) -> None:
        """Wait for the supervisor's ``@@ready``; fail as soon as the container stops."""
        give_up = time.monotonic() + self.ready_timeout_s
        while True:
            ready = [ts for ts, line in self._logs(handle.ref) or () if line == "@@ready"]
            if ready:
                self._log_cursor[handle.ref] = ready[0]  # probes read the log from here on
                return
            state = self._container_state(handle)
            if state is not None and state.get("Running") is not True and state.get("Status") != "created":
                raise SandboxError(
                    f"sandbox {handle.ref} stopped before it became ready "
                    f"(status {shown(state.get('Status'))}, exit code {shown(state.get('ExitCode'))})"
                )
            if time.monotonic() >= give_up:
                raise SandboxError(f"sandbox {handle.ref} did not become ready")
            time.sleep(0.05)

    def _probe(self, handle: SandboxHandle) -> tuple[str, int | None, dict[str, dict[str, int]] | None]:
        """Signal the supervisor and wait for its answer: ``(status, sequence number, counters)``.

        The supervisor numbers its probes itself, one per USR1 it handles, so
        the answer to the k-th signal sent carries a number of at least k. Only
        a probe numbered above the signals sent *before* this one is taken as
        its answer: a late answer to an earlier signal that timed out is never
        mistaken for a fresh one (nor for the final one). If signals coalesced
        and the supervisor's numbering fell behind, no answer qualifies and the
        probe times out as missed -- fail closed, so ``MAX_MISSED_PROBES`` stops
        a task whose supervisor cannot keep up.

        Every complete probe read, late or not, is folded into the accumulated
        view (kernel counters and neighbour entries are never discarded). Only
        log lines from the last probe's ``@@end`` on are read (``--since`` a
        daemon timestamp, so the cursor never depends on the host clock).
        """
        ref = handle.ref
        sent_before = self._sent.get(ref, 0)
        # Counted before sending: a CLI that fails or times out after the
        # signal was delivered must not leave the count behind (a count behind
        # would take a late answer for a fresh one). A count ahead only makes
        # answers miss -- fail closed.
        self._sent[ref] = sent_before + 1
        try:
            sent = self._docker("kill", "--signal", "USR1", ref, check=False, timeout=self.probe_timeout_s)
        except SandboxError:
            return PROBE_MISSED, None, None
        if sent.returncode != 0:
            state = self._container_state(handle)
            stopped = state is not None and state.get("Running") is not True
            return (PROBE_GONE if stopped else PROBE_MISSED), None, None
        give_up = time.monotonic() + self.probe_timeout_s
        while True:
            entries = self._logs(ref, self._log_cursor.get(ref))
            if entries is not None:
                answer = None
                for seq, counters in new_probes("\n".join(line for _, line in entries), self._last_seq.get(ref, 0)):
                    self._egress_latest[ref] = merge_probe(self._egress_latest.get(ref), counters)
                    self._last_seq[ref] = seq
                    end = f"@@end {seq}"
                    self._log_cursor[ref] = next(ts for ts, line in entries if line.strip() == end)
                    if seq > sent_before:
                        answer = (seq, counters)
                if answer is not None:
                    seq, counters = answer
                    self._last_answer[ref] = counters
                    return (PROBE_OK if probe_is_complete(counters) else PROBE_INCOMPLETE), seq, counters
            if time.monotonic() >= give_up:
                return PROBE_MISSED, None, None
            time.sleep(0.05)

    def _check(self, handle: SandboxHandle) -> tuple[str, set[str]]:
        """One probe: its status, and the limits the accumulated view shows as exceeded.

        The accumulated view holds every probe read (an incomplete one too:
        merge_probe never lowers or drops an earlier value). Counters only grow,
        so a breach any probe showed stays visible. An incomplete or missing
        answer still counts as a missed probe in ``run``.
        """
        status, seq, _ = self._probe(handle)
        if status == PROBE_OK:
            self._complete_seq[handle.ref] = seq
        view = self._egress_latest.get(handle.ref)
        return status, (breaches(view, handle.spec.limits) if view else set())

    def _at_rest(self, handle: SandboxHandle) -> bool:
        """Whether the latest answer shows no task in the sandbox but the supervisor's own."""
        rest = self._baseline_pids.get(handle.ref)
        current = (self._last_answer.get(handle.ref) or {}).get("pids.current", {}).get("current")
        return rest is not None and current is not None and current <= rest

    def _kill_agent_processes(self, handle: SandboxHandle) -> None:
        """SIGKILL every process of the agent uid in the sandbox (best effort).

        Run as the agent uid, ``kill -KILL -1`` reaches every process that uid
        owns -- but not the supervisor (another uid) nor the caller itself.
        Bounded by ``probe_timeout_s``: a task can stop the exec's shell (it runs
        as the agent uid), and settling must not wait on it."""
        self._docker_quietly(
            "exec", "--user", f"{AGENT_UID}:{AGENT_UID}", handle.ref, SUPERVISOR_SHELL, "-c", "kill -KILL -1",
            timeout=self.probe_timeout_s,
        )

    def _settle(self, handle: SandboxHandle, exceeded: set[str]) -> str:
        """Stop what outlived the task command, then probe until the sandbox is
        at rest: ``PROBE_OK`` only then. ``PROBE_UNSETTLED`` if that cannot be
        shown within ``probe_timeout_s`` (egress is then not observed)."""
        self._kill_agent_processes(handle)
        give_up = time.monotonic() + self.probe_timeout_s
        while True:
            status, hit = self._check(handle)
            exceeded |= hit
            if status == PROBE_GONE:
                return status
            if status == PROBE_OK and self._at_rest(handle):
                return PROBE_OK
            if time.monotonic() >= give_up:
                return PROBE_UNSETTLED
            time.sleep(0.05)

    def _egress_attempts(self, handle: SandboxHandle) -> tuple[EgressAttempt, ...]:
        baseline = self._egress_baseline.get(handle.ref, {})
        latest = self._egress_latest.get(handle.ref, baseline)
        return egress_attempts(
            baseline, latest, self._gateway_ip.get(handle.ref), self._priority_ips.get(handle.ref, frozenset())
        )

    @staticmethod
    def _stop_client(proc: subprocess.Popen) -> None:
        """Kill the exec client's whole process group and reap the client.

        ``killpg`` after the leader has been reaped still reaches the rest of
        its group: a group id is not reused while any member is alive."""
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # nothing left in the group
        if proc.returncode is None:
            try:
                proc.wait(timeout=DRAIN_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                logger.warning("docker exec client %s did not exit after SIGKILL", proc.pid)

    def _reap_once(self) -> None:
        """``reap_stale`` once per substrate, at its first admission; never blocks one."""
        if self._reaped:
            return
        self._reaped = True
        try:
            self.reap_stale()
        except Exception as exc:  # hygiene only
            logger.warning("reaping stale sandbox resources failed: %s", shown(str(exc)))

    # -- gateway network -------------------------------------------------------

    def _inspect_json(self, kind: str, ref: str) -> dict:
        proc = self._docker(kind, "inspect", ref)
        try:
            (obj,) = json.loads(proc.stdout)
        except (ValueError, TypeError) as exc:
            raise SandboxError(f"docker {kind} inspect {ref}: unexpected output") from exc
        return obj

    def _inspect_many(self, kind: str, refs: list[str]) -> list[dict]:
        """``docker <kind> inspect`` of every ref that still exists (one call)."""
        if not refs:
            return []
        proc = self._docker(kind, "inspect", *refs, check=False)
        try:
            objs = json.loads(proc.stdout) if proc.stdout.strip() else []
        except ValueError as exc:
            raise SandboxError(f"docker {kind} inspect: unexpected output") from exc
        return [o for o in objs if isinstance(o, dict)] if isinstance(objs, list) else []

    def _provision_network(self, task_id: str) -> tuple[GatewayBinding, str]:
        """Create the task network and attach the registered gateway to it."""
        if self.gateway is None:
            raise SandboxError("no gateway registered")
        net = network_name(task_id)
        self._docker(*build_network_create_args(task_id, TASK_ID_LABEL))
        self._docker("network", "connect", net, self.gateway.container)
        gw = self._inspect_json("container", self.gateway.container)
        if not gw.get("State", {}).get("Running"):
            raise SandboxError(f"gateway {self.gateway.container} is not running")
        endpoint = (gw.get("NetworkSettings", {}).get("Networks") or {}).get(net) or {}
        try:
            binding = GatewayBinding(self.gateway.alias, endpoint.get("IPAddress", ""), self.gateway.port)
        except ValueError as exc:
            raise SandboxError(f"gateway {self.gateway.container} has no IPv4 address on {net}") from exc
        return binding, gw["Id"]

    def _verify_network(self, net: str, sandbox_id: str, gateway_id: str) -> frozenset[str]:
        """Fail closed unless the task network is exactly what R-EGRESS-GATEWAY needs.

        Returns the subnet's gateway address(es), recorded individually if reached."""
        info = self._inspect_json("network", net)
        members = set((info.get("Containers") or {}).keys())
        problems = []
        if info.get("Driver") != "bridge":
            problems.append(f"driver is {info.get('Driver')!r}, not 'bridge'")
        if (info.get("Options") or {}).get(INHIBIT_IPV4_OPTION) != "true":
            problems.append("host address not inhibited (inhibit_ipv4 is not set)")
        if info.get("Internal") is not True:
            problems.append("not internal")
        if info.get("EnableIPv6"):
            problems.append("IPv6 enabled")
        if any(c.get("Gateway") for c in (info.get("IPAM", {}).get("Config") or [])):
            problems.append("host holds an address on the network")
        if members != {sandbox_id, gateway_id}:
            problems.append(f"members are not exactly sandbox + gateway ({len(members)} members)")
        sandbox = self._inspect_json("container", sandbox_id)
        attached = set((sandbox.get("NetworkSettings", {}).get("Networks") or {}).keys())
        if attached != {net}:
            problems.append(f"sandbox attached to {sorted(attached)}")
        if problems:
            raise SandboxError(f"sandbox network {net} rejected: {'; '.join(problems)}")
        return subnet_gateway_addresses(info)

    def _network_exists(self, task_id: str) -> bool:
        out = self._docker(
            "network", "ls", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}"
        ).stdout
        return bool(out.strip())

    def _remove_network(self, task_id: str) -> None:
        net = network_name(task_id)
        if self.gateway is not None:
            self._docker("network", "disconnect", "--force", net, self.gateway.container, check=False)
        self._docker("network", "rm", net, check=False)

    def _kill(self, handle: SandboxHandle) -> None:
        self._docker("kill", handle.ref, check=False)


__all__ = [
    "ADMISSION_TIMEOUT_S",
    "AGENT_UID",
    "MAX_MISSED_PROBES",
    "MIN_ENGINE_VERSION",
    "OUTPUT_LIMIT_BYTES",
    "PLATFORM_LABELS",
    "REAP_AFTER_S",
    "SANDBOX_LABEL",
    "SUPERVISOR_SHELL",
    "SUPERVISOR_UID",
    "TASK_ID_LABEL",
    "WORKDIR",
    "BoundedReader",
    "DockerSubstrate",
    "breaches",
    "build_exec_args",
    "build_run_args",
    "container_name",
    "docker_time",
    "engine_version_problem",
    "image_config_problem",
    "new_probes",
    "parse_probe",
    "probe_is_complete",
    "shm_size_mb",
    "split_log",
    "stale_sandbox_resources",
]
