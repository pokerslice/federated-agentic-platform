"""Docker substrate: one `docker run --rm` sandbox per task, driven via the CLI.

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
   ``--pull never``, so what was checked is what runs.
1. ``admit``: issue a task identity and start a fresh container whose PID 1 is
   the supervisor (``supervisor.sh``) running as SUPERVISOR_UID. The image's
   own ENTRYPOINT, CMD and HEALTHCHECK are overridden. Isolation is
   set by the container runtime before any agent code exists: non-root,
   read-only rootfs, ``--cap-drop=ALL``, ``no-new-privileges``, no mounts besides
   a private tmpfs workdir, plus CPU/memory/pids caps. Network: ``none``, or,
   when a gateway is registered, a fresh per-task internal network whose only
   other member is the gateway (see ``network.py``); membership is verified
   before admission succeeds. A baseline egress probe is taken.
2. ``run``: ``docker exec`` the task command as AGENT_UID. While it runs, the
   runner polls the sandbox's cgroup and network counters (via the supervisor)
   and the wall clock. On any breach, the whole container is killed and the
   outcome is ``killed:<limit>``. Blocked egress observed by the probes is
   returned in ``RunResult.egress_attempts``.
3. ``teardown``: ``docker rm -f``, detach the gateway and remove the task
   network, and wait until both are gone. The workdir is a tmpfs, so nothing
   written survives the container.
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import threading
import time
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
    LIMIT_TIME,
    AdmissionRefused,
    Limits,
    RunResult,
    SandboxError,
    SandboxHandle,
    SandboxInfo,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    EgressAttempt,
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
    GatewayBinding,
    GatewayRoute,
    build_network_create_args,
    egress_attempts,
    merge_probe,
    network_name,
    probe_complete,
    resolve_network_mode,
)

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
# Per-stream cap on task output kept on the host. Bytes beyond it are read and
# discarded (only counted), so a chatty task cannot grow the runner's memory.
OUTPUT_LIMIT_BYTES = 64 * 1024
READ_CHUNK_BYTES = 64 * 1024

SUPERVISOR_SCRIPT = Path(__file__).with_name("supervisor.sh").read_text(encoding="utf-8")

Counters = dict[str, dict[str, int]]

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
        "--rm",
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


def parse_probe(log: str, seq: int) -> Counters | None:
    """Extract probe ``seq`` from the supervisor log; None if not complete yet."""
    counters: Counters = {}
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
        gateway: GatewayRoute | None = None,
        admission_timeout_s: float = ADMISSION_TIMEOUT_S,
    ) -> None:
        self.image = image  # used when a TaskSpec names no image; there is no built-in default
        self.admission_timeout_s = admission_timeout_s
        self.network = resolve_network_mode(network, gateway)
        self.gateway = gateway
        self.docker_bin = docker_bin
        self.poll_interval_s = poll_interval_s
        self.ready_timeout_s = ready_timeout_s
        self.probe_timeout_s = probe_timeout_s
        self.teardown_timeout_s = teardown_timeout_s
        self._probe_seq: dict[str, int] = {}
        # Per sandbox ref: egress baseline probe, the accumulated view of later
        # probes, and the gateway's address on the task network.
        self._egress_baseline: dict[str, Counters] = {}
        self._egress_latest: dict[str, Counters] = {}
        self._gateway_ip: dict[str, str] = {}

    # -- interface -------------------------------------------------------------

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        identity = TaskIdentity.issue()
        image = self._admission(identity, spec)  # refuses before anything is created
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
                self._verify_network(network, started.stdout.strip(), gateway_id)
            baseline = self._probe(handle)
            if baseline is None or not probe_complete(baseline):
                # Without a baseline, blocked egress could go unrecorded: fail closed.
                raise SandboxError(f"sandbox {handle.ref}: no complete egress baseline probe")
            self._egress_baseline[handle.ref] = baseline
        except BaseException:
            self.teardown(handle)
            raise
        return handle

    def run(self, handle: SandboxHandle) -> RunResult:
        limits = handle.spec.limits
        started = time.monotonic()
        deadline = started + limits.timeout_s
        exceeded: set[str] = set()

        proc = subprocess.Popen(
            [self.docker_bin, *build_exec_args(handle)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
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
            exceeded |= self._check(handle)
            if time.monotonic() >= deadline:
                exceeded.add(LIMIT_TIME)
            if exceeded:
                break

        if proc.returncode is None:
            # Breach: terminate the whole sandbox, not just the exec'd process,
            # so no background process of the task survives.
            self._kill(handle)
            try:
                proc.wait(timeout=self.teardown_timeout_s)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        else:
            # The task exited on its own; a limit may still have tripped on the
            # way (e.g. an OOM-killed child, a refused fork).
            exceeded |= self._check(handle)
        out.join(self.teardown_timeout_s)
        err.join(self.teardown_timeout_s)
        proc.stdout.close()
        proc.stderr.close()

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
        )

    def teardown(self, handle: SandboxHandle) -> None:
        self._probe_seq.pop(handle.ref, None)
        self._egress_baseline.pop(handle.ref, None)
        self._egress_latest.pop(handle.ref, None)
        self._gateway_ip.pop(handle.ref, None)
        # Ignore the results: the container may already be gone (--rm) or
        # mid-removal, the network may never have been created; the loop below
        # is the source of truth.
        # --volumes: no anonymous volume outlives the sandbox (admission already
        # refuses images that declare one; this is the second layer).
        self._docker("rm", "--force", "--volumes", handle.ref, check=False)
        with_network = self.network == NETWORK_GATEWAY
        give_up = time.monotonic() + self.teardown_timeout_s
        while True:
            container_left = self._exists(handle)
            network_left = with_network and self._network_exists(handle.task_id)
            if not container_left and not network_left:
                return
            if time.monotonic() >= give_up:
                what = "sandbox" if container_left else "sandbox network"
                raise SandboxError(f"{what} for {handle.ref} still present after teardown")
            if network_left and not container_left:
                self._remove_network(handle.task_id)
            time.sleep(0.1)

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

    def _logs(self, ref: str) -> str | None:
        proc = self._docker("logs", ref, check=False, timeout=30.0)
        return proc.stdout if proc.returncode == 0 else None

    def _exists(self, handle: SandboxHandle) -> bool:
        out = self._docker(
            "ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={handle.task_id}"
        ).stdout
        return bool(out.strip())

    def _wait_ready(self, handle: SandboxHandle) -> None:
        give_up = time.monotonic() + self.ready_timeout_s
        while time.monotonic() < give_up:
            log = self._logs(handle.ref)
            if log is not None and "@@ready" in log.splitlines():
                return
            time.sleep(0.05)
        raise SandboxError(f"sandbox {handle.ref} did not become ready")

    def _probe(self, handle: SandboxHandle) -> Counters | None:
        """Ask the supervisor for the sandbox's cgroup counters."""
        seq = self._probe_seq.get(handle.ref, 0) + 1
        self._probe_seq[handle.ref] = seq
        sent = self._docker("kill", "--signal", "USR1", handle.ref, check=False)
        if sent.returncode != 0:
            return None  # sandbox already gone
        give_up = time.monotonic() + self.probe_timeout_s
        while time.monotonic() < give_up:
            log = self._logs(handle.ref)
            if log is None:
                return None
            counters = parse_probe(log, seq)
            if counters is not None:
                return counters
            time.sleep(0.05)
        return None

    def _check(self, handle: SandboxHandle) -> set[str]:
        counters = self._probe(handle)
        if not counters:
            return set()
        # An incomplete probe (probe_complete is False) is still folded in:
        # merge_probe never lowers or drops an earlier value, and discarding it
        # would lose the neighbour entries it does carry.
        self._egress_latest[handle.ref] = merge_probe(self._egress_latest.get(handle.ref), counters)
        return breaches(counters, handle.spec.limits)

    def _egress_attempts(self, handle: SandboxHandle) -> tuple[EgressAttempt, ...]:
        baseline = self._egress_baseline.get(handle.ref, {})
        latest = self._egress_latest.get(handle.ref, baseline)
        return egress_attempts(baseline, latest, self._gateway_ip.get(handle.ref))

    # -- gateway network -------------------------------------------------------

    def _inspect_json(self, kind: str, ref: str) -> dict:
        proc = self._docker(kind, "inspect", ref)
        try:
            (obj,) = json.loads(proc.stdout)
        except (ValueError, TypeError) as exc:
            raise SandboxError(f"docker {kind} inspect {ref}: unexpected output") from exc
        return obj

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

    def _verify_network(self, net: str, sandbox_id: str, gateway_id: str) -> None:
        """Fail closed unless the task network is exactly what R-EGRESS-GATEWAY needs."""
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
    "MIN_ENGINE_VERSION",
    "OUTPUT_LIMIT_BYTES",
    "PLATFORM_LABELS",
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
    "engine_version_problem",
    "image_config_problem",
    "parse_probe",
]
