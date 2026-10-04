"""Docker substrate: one `docker run --rm` sandbox per task, driven via the CLI.

Lifecycle per task:

1. ``admit``: issue a task identity and start a fresh container whose PID 1 is
   the supervisor (``supervisor.sh``) running as SUPERVISOR_UID. Isolation is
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
import subprocess
import threading
import time
from pathlib import Path

from ..substrate import (
    LIMIT_CPU,
    LIMIT_MEMORY,
    LIMIT_PIDS,
    LIMIT_TIME,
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
    order_limits,
)
from .network import (
    NETWORK_GATEWAY,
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

DEFAULT_IMAGE = "alpine:3.20"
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

    ``network`` is ``none`` or this task's own gateway network (which then needs
    the resolved ``gateway``); anything else is refused, never passed through.
    """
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
        image,
        "sh", "-c", SUPERVISOR_SCRIPT, "sandbox-supervisor", str(deadline_s),
    ]


def build_exec_args(handle: SandboxHandle) -> list[str]:
    """``docker`` argv that runs the task command as the agent uid (pure)."""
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
            if len(parts) == 3 and parts[2].lstrip("-").isdigit():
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
        image: str = DEFAULT_IMAGE,
        network: str | None = None,
        docker_bin: str = "docker",
        poll_interval_s: float = 0.5,
        ready_timeout_s: float = 30.0,
        probe_timeout_s: float = 5.0,
        teardown_timeout_s: float = 30.0,
        gateway: GatewayRoute | None = None,
    ) -> None:
        self.image = image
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
        image = spec.image or self.image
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
        self._docker("rm", "--force", handle.ref, check=False)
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
    "AGENT_UID",
    "DEFAULT_IMAGE",
    "OUTPUT_LIMIT_BYTES",
    "SANDBOX_LABEL",
    "SUPERVISOR_UID",
    "TASK_ID_LABEL",
    "WORKDIR",
    "BoundedReader",
    "DockerSubstrate",
    "breaches",
    "build_exec_args",
    "build_run_args",
    "container_name",
    "parse_probe",
]
