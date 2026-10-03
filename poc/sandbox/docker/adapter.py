"""Docker substrate: one `docker run --rm` sandbox per task, driven via the CLI.

Lifecycle per task:

1. ``admit``: issue a task identity and start a fresh container whose PID 1 is
   the supervisor (``supervisor.sh``) running as SUPERVISOR_UID. Isolation is
   set by the container runtime before any agent code exists: non-root,
   read-only rootfs, ``--cap-drop=ALL``, ``no-new-privileges``, no mounts besides
   a private tmpfs workdir, ``--network none`` by default, plus CPU/memory/pids caps.
2. ``run``: ``docker exec`` the task command as AGENT_UID. While it runs, the
   runner polls the sandbox's cgroup counters (via the supervisor) and the wall
   clock. On any breach, the whole container is killed and the outcome is
   ``killed:<limit>``.
3. ``teardown``: ``docker rm -f`` and wait until the container is gone. The
   workdir is a tmpfs, so nothing written survives the container.
"""

from __future__ import annotations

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
    classify_outcome,
    order_limits,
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
    network: str = "none",
) -> list[str]:
    """``docker`` argv that creates the sandbox for one task (pure; unit-tested)."""
    task_id = identity.task_id
    deadline_s = math.ceil(limits.timeout_s) + DEADLINE_GRACE_S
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
        "--tmpfs",
        f"{WORKDIR}:rw,nosuid,nodev,noexec,size={WORKDIR_SIZE_MB}m,"
        f"uid={AGENT_UID},gid={AGENT_UID},mode=0700",
        # The supervisor's probe channel is the container log.
        "--log-driver", "json-file",
        "--log-opt", "max-size=1m",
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
    """Sandbox substrate backed by the local Docker daemon (CLI, no SDK)."""

    name = "docker"

    def __init__(
        self,
        image: str = DEFAULT_IMAGE,
        network: str = "none",
        docker_bin: str = "docker",
        poll_interval_s: float = 0.5,
        ready_timeout_s: float = 30.0,
        probe_timeout_s: float = 5.0,
        teardown_timeout_s: float = 30.0,
    ) -> None:
        self.image = image
        self.network = network
        self.docker_bin = docker_bin
        self.poll_interval_s = poll_interval_s
        self.ready_timeout_s = ready_timeout_s
        self.probe_timeout_s = probe_timeout_s
        self.teardown_timeout_s = teardown_timeout_s
        self._probe_seq: dict[str, int] = {}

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
            self._docker(*build_run_args(identity, spec.limits, image, self.network))
            self._wait_ready(handle)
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
        )

    def teardown(self, handle: SandboxHandle) -> None:
        self._probe_seq.pop(handle.ref, None)
        # Ignore the result: the container may already be gone (--rm) or
        # mid-removal; the loop below is the source of truth.
        self._docker("rm", "--force", handle.ref, check=False)
        give_up = time.monotonic() + self.teardown_timeout_s
        while self._exists(handle):
            if time.monotonic() >= give_up:
                raise SandboxError(f"sandbox {handle.ref} still present after teardown")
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
        return breaches(counters, handle.spec.limits) if counters else set()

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
