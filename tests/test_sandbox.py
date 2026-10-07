"""Acceptance + unit tests for the sandbox runner (WI#7).

Requirements:
  R-SANDBOX-EPHEMERAL (#1)  fresh sandbox + task identity per task; gone afterwards;
                            nothing written inside persists for the next task.
  R-SANDBOX-LIMITS    (#2)  no elevated privilege / host access, enforced by the
                            runtime; cpu/memory/pids/time breaches terminate the
                            task with a recorded ``killed:<limit>`` outcome.

Tests marked ``docker`` drive a real Docker daemon. They run by default and fail,
rather than skip, when no daemon is reachable.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import uuid

import pytest

from poc.sandbox import (
    LIMIT_CPU,
    LIMIT_MEMORY,
    LIMIT_PIDS,
    LIMIT_TIME,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
    Limits,
    RunResult,
    SandboxHandle,
    SandboxInfo,
    SandboxRunner,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    classify_outcome,
)
from poc.sandbox.docker import (
    AGENT_UID,
    SANDBOX_LABEL,
    SUPERVISOR_UID,
    TASK_ID_LABEL,
    DockerSubstrate,
    breaches,
    build_exec_args,
    build_run_args,
    parse_probe,
)
from poc.sandbox.docker.adapter import OUTPUT_LIMIT_BYTES, BoundedReader

SH = ("sh", "-c")
FLOOD_BYTES = 50 * 1024 * 1024


def sh(script: str, **limits: float) -> TaskSpec:
    return TaskSpec(command=(*SH, script), limits=Limits(**limits))


def docker_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)


def raw_inventory(task_id: str) -> list[str]:
    """Container ids for a task, asked of Docker directly (not via the adapter)."""
    proc = docker_cli("ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.split()


def assert_gone(substrate: DockerSubstrate, task_id: str) -> None:
    assert substrate.inspect(task_id) == []
    assert raw_inventory(task_id) == []


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="session")
def substrate() -> DockerSubstrate:
    info = docker_cli("info", "--format", "{{.ServerVersion}}")
    if info.returncode != 0:
        pytest.fail(f"Docker daemon not reachable (docker-marked tests need it): {info.stderr}")
    sub = DockerSubstrate()
    present = docker_cli("image", "inspect", sub.image).returncode == 0
    pull = None if present else docker_cli("pull", "--quiet", sub.image)
    if pull is not None and pull.returncode != 0:
        pytest.fail(f"cannot pull sandbox image {sub.image}: {pull.stderr}")
    return sub


@pytest.fixture
def runner(substrate: DockerSubstrate) -> SandboxRunner:
    return SandboxRunner(substrate)


@pytest.fixture
def admitted(substrate: DockerSubstrate):
    """Admit a task and hand over the handle; always torn down afterwards."""
    handles: list[SandboxHandle] = []

    def _admit(spec: TaskSpec) -> SandboxHandle:
        handle = substrate.admit(spec)
        handles.append(handle)
        return handle

    yield _admit
    for handle in handles:
        substrate.teardown(handle)
        assert_gone(substrate, handle.task_id)


# --------------------------------------------------------------------------- #
# Unit: substrate-neutral model (no Docker)
# --------------------------------------------------------------------------- #


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_task_identity_is_unique_per_issue():
    ids = {TaskIdentity.issue().task_id for _ in range(200)}
    assert len(ids) == 200
    assert all(re.fullmatch(r"[0-9a-f]{32}", i) for i in ids)


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.parametrize(
    "kwargs",
    [
        {"cpus": 0},
        {"memory_mb": 4},
        {"pids": 2},
        {"timeout_s": 0},
        {"cpu_seconds": 0},
    ],
)
def test_limits_reject_invalid_values(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)


def test_task_spec_validation():
    with pytest.raises(TypeError):
        TaskSpec(command="echo hi")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        TaskSpec(command=())
    with pytest.raises(ValueError):
        TaskSpec(command=("true",), env={"SANDBOX_TASK_ID": "spoofed"})
    with pytest.raises(ValueError):
        TaskSpec(command=("true",), env={"BAD-NAME": "x"})
    spec = TaskSpec(command=["echo", "hi"])
    assert spec.command == ("echo", "hi")


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.parametrize(
    ("exit_code", "exceeded", "outcome"),
    [
        (0, [], OUTCOME_COMPLETED),
        (3, [], OUTCOME_FAILED),
        (None, [], OUTCOME_FAILED),
        (0, [LIMIT_MEMORY], "killed:memory"),
        (137, [LIMIT_TIME], "killed:time"),
        (None, [LIMIT_TIME, LIMIT_PIDS], "killed:pids"),
        (0, [LIMIT_TIME, LIMIT_CPU], "killed:cpu"),
        (1, [LIMIT_CPU, LIMIT_MEMORY, LIMIT_PIDS, LIMIT_TIME], "killed:memory"),
    ],
)
def test_classify_outcome(exit_code, exceeded, outcome):
    assert classify_outcome(exit_code, exceeded) == outcome


def test_classify_outcome_rejects_unknown_limit():
    with pytest.raises(ValueError):
        classify_outcome(0, ["disk"])


class _StubSubstrate(SandboxSubstrate):
    name = "stub"

    def __init__(self, fail_run: bool) -> None:
        self.fail_run = fail_run
        self.live: set[str] = set()
        self.torn_down: list[str] = []

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        identity = TaskIdentity.issue()
        self.live.add(identity.task_id)
        return SandboxHandle(identity, spec, self.name, f"stub-{identity.task_id}")

    def run(self, handle: SandboxHandle) -> RunResult:
        if self.fail_run:
            raise RuntimeError("substrate blew up mid-run")
        return RunResult(handle.task_id, self.name, handle.ref, OUTCOME_COMPLETED, 0, (), 0.0, "", "")

    def teardown(self, handle: SandboxHandle) -> None:
        self.live.discard(handle.task_id)
        self.torn_down.append(handle.task_id)

    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        return [SandboxInfo(t, f"stub-{t}", "running") for t in self.live if task_id in (None, t)]


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.parametrize("fail_run", [False, True])
def test_runner_always_tears_down(fail_run):
    stub = _StubSubstrate(fail_run)
    runner = SandboxRunner(stub)
    if fail_run:
        with pytest.raises(RuntimeError):
            runner.run_task(TaskSpec(command=("true",)))
    else:
        assert runner.run_task(TaskSpec(command=("true",))).succeeded
    assert len(stub.torn_down) == 1
    assert stub.inspect() == []


# --------------------------------------------------------------------------- #
# Unit: Docker adapter argv and probe parsing (no Docker)
# --------------------------------------------------------------------------- #


def _pairs(argv: list[str]) -> list[tuple[str, str]]:
    return list(zip(argv, argv[1:]))


# @verifies REQ-2 R-SANDBOX-LIMITS
def test_run_args_apply_isolation_and_limits():
    identity = TaskIdentity.issue()
    limits = Limits(cpus=0.5, memory_mb=64, pids=32, timeout_s=10)
    argv = build_run_args(identity, limits, "alpine:3.20")
    image_at = argv.index("alpine:3.20")
    flags = argv[:image_at]  # docker options only, not the supervisor script
    pairs = _pairs(flags)

    assert "--rm" in flags
    assert "--read-only" in flags
    assert ("--cap-drop", "ALL") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert ("--user", f"{SUPERVISOR_UID}:{SUPERVISOR_UID}") in pairs
    assert ("--cpus", "0.5") in pairs
    assert ("--memory", "64m") in pairs
    assert ("--memory-swap", "64m") in pairs
    assert ("--pids-limit", "32") in pairs
    assert ("--network", "none") in pairs
    assert ("--label", f"{TASK_ID_LABEL}={identity.task_id}") in pairs
    assert ("--env", f"SANDBOX_TASK_ID={identity.task_id}") in pairs
    # Never: privileged mode, host mounts/namespaces, added capabilities, devices.
    forbidden = {"--privileged", "-v", "--volume", "--mount", "--cap-add", "--device",
                 "--pid", "--ipc", "--userns", "--volumes-from"}
    assert forbidden.isdisjoint(flags)
    assert not any(f.startswith(("--privileged", "--network=host", "--pid=host")) for f in flags)
    assert SUPERVISOR_UID != 0 and AGENT_UID != 0 and SUPERVISOR_UID != AGENT_UID


# @verifies REQ-2 R-SANDBOX-LIMITS
def test_exec_args_run_task_as_agent_uid():
    spec = TaskSpec(command=("echo", "hi"), env={"FOO": "bar"})
    handle = SandboxHandle(TaskIdentity.issue(), spec, "docker", "fa-sbx-x")
    argv = build_exec_args(handle)
    assert argv[0] == "exec"
    assert ("--user", f"{AGENT_UID}:{AGENT_UID}") in _pairs(argv)
    assert ("--env", "FOO=bar") in _pairs(argv)
    assert argv[-3:] == ["fa-sbx-x", "echo", "hi"]


# @verifies REQ-2 R-SANDBOX-LIMITS
def test_probe_parsing_and_breach_detection():
    log = "\n".join(
        [
            "@@ready",
            "@@probe 1 memory.events oom_kill 0",
            "@@end 1",
            "@@probe 2 memory.events oom_kill 1",
            "@@probe 2 pids.events max 3",
            "@@probe 2 cpu.stat usage_usec 2500000",
        ]
    )
    assert parse_probe(log, 1) == {"memory.events": {"oom_kill": 0}}
    assert parse_probe(log, 2) is None  # no @@end yet: incomplete
    counters = parse_probe(log + "\n@@end 2", 2)
    assert counters is not None
    assert breaches(counters, Limits()) == {LIMIT_MEMORY, LIMIT_PIDS}
    assert breaches(counters, Limits(cpu_seconds=2)) == {LIMIT_MEMORY, LIMIT_PIDS, LIMIT_CPU}
    assert breaches(counters, Limits(cpu_seconds=3)) == {LIMIT_MEMORY, LIMIT_PIDS}
    assert breaches({}, Limits(cpu_seconds=1)) == set()


class _FloodStream:
    """A stream yielding ``total`` bytes on demand, sampling the reader's buffer."""

    def __init__(self, total: int) -> None:
        self.remaining = total
        self.reader: BoundedReader | None = None
        self.max_request = 0
        self.max_retained = 0

    def read1(self, n: int) -> bytes:
        self.max_request = max(self.max_request, n)
        if self.reader is not None:
            self.max_retained = max(self.max_retained, len(self.reader.data))
        size = min(n, self.remaining)
        self.remaining -= size
        return b"y" * size


def test_bounded_reader_keeps_only_the_cap_of_a_flood():
    stream = _FloodStream(FLOOD_BYTES)
    reader = BoundedReader(stream)
    stream.reader = reader
    assert reader.join(timeout=60), "reader did not reach EOF"
    assert stream.remaining == 0  # the whole flood was drained, not left in the pipe
    assert len(reader.data) == OUTPUT_LIMIT_BYTES
    assert reader.discarded == FLOOD_BYTES - OUTPUT_LIMIT_BYTES
    # Retained memory never exceeds the cap; reads are chunked, never read-all.
    assert stream.max_retained <= OUTPUT_LIMIT_BYTES
    assert 0 < stream.max_request <= OUTPUT_LIMIT_BYTES


def test_bounded_reader_drains_a_real_pipe_without_blocking_the_writer():
    writer = (
        "import sys\n"
        "chunk = b'z' * (1 << 20)\n"
        f"for _ in range({FLOOD_BYTES >> 20}): sys.stdout.buffer.write(chunk)\n"
    )
    proc = subprocess.Popen([sys.executable, "-c", writer], stdout=subprocess.PIPE)
    reader = BoundedReader(proc.stdout)
    assert proc.wait(timeout=60) == 0
    assert reader.join(timeout=30)
    proc.stdout.close()
    assert reader.data == b"z" * OUTPUT_LIMIT_BYTES
    assert reader.discarded == FLOOD_BYTES - OUTPUT_LIMIT_BYTES


def test_bounded_reader_slices_bytes_before_decoding():
    class _Once:
        def __init__(self, payload: bytes) -> None:
            self.payload = payload

        def read1(self, n: int) -> bytes:
            out, self.payload = self.payload[:n], self.payload[n:]
            return out

    whole = BoundedReader(_Once("ééé".encode()), limit=4)
    assert whole.join(timeout=5)
    assert whole.text == "éé" and whole.discarded == 2
    cut = BoundedReader(_Once("ééé".encode()), limit=3)
    assert cut.join(timeout=5)
    assert cut.text == "é�" and cut.discarded == 3


# --------------------------------------------------------------------------- #
# Scenario: A task runs in its own fresh sandbox
# --------------------------------------------------------------------------- #


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_each_task_runs_in_its_own_fresh_sandbox(substrate, runner):
    script = 'echo "$SANDBOX_TASK_ID $(hostname) $(ls -A /work | wc -l)"'
    first = runner.run_task(sh(script))
    second = runner.run_task(sh(script))

    for result in (first, second):
        assert result.outcome == OUTCOME_COMPLETED, result
        seen_id, hostname, workdir_entries = result.stdout.split()
        assert seen_id == result.task_id  # the sandbox carries this run's identity
        assert hostname == f"sbx-{result.task_id[:12]}"
        assert workdir_entries == "0"  # fresh, empty workdir
    assert first.task_id != second.task_id
    assert first.ref != second.ref


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_admitted_sandbox_belongs_to_that_task_alone(substrate, admitted):
    handle = admitted(sh("true"))
    inventory = substrate.inspect(handle.task_id)
    assert [(i.task_id, i.ref) for i in inventory] == [(handle.task_id, handle.ref)]
    assert inventory[0].state == "running"

    other = admitted(sh("true"))
    assert other.task_id != handle.task_id
    assert {i.task_id for i in substrate.inspect(other.task_id)} == {other.task_id}
    assert {i.task_id for i in substrate.inspect(handle.task_id)} == {handle.task_id}


# --------------------------------------------------------------------------- #
# Scenario: The sandbox is gone when the task ends
# --------------------------------------------------------------------------- #


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
@pytest.mark.parametrize(
    ("script", "limits", "outcome"),
    [
        ("echo done", {}, OUTCOME_COMPLETED),
        ("exit 3", {}, OUTCOME_FAILED),
        ("sleep 30", {"timeout_s": 1.5}, "killed:time"),
    ],
    ids=["completed", "failed", "killed"],
)
def test_no_sandbox_remains_after_task_ends(substrate, runner, script, limits, outcome):
    result = runner.run_task(sh(script, **limits))
    assert result.outcome == outcome, result
    assert_gone(substrate, result.task_id)


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_nothing_written_persists_for_the_next_task(substrate, runner):
    marker = f"marker-{uuid.uuid4().hex}"
    volumes_before = set(docker_cli("volume", "ls", "--quiet").stdout.split())

    writer = runner.run_task(
        sh(f'echo secret > /work/{marker} && cat /work/{marker} && '
           f'(echo x > /{marker} || echo x > /tmp/{marker} || echo x > /var/{marker}) 2>/dev/null; '
           f'echo rc=$?')
    )
    assert writer.outcome == OUTCOME_COMPLETED, writer
    assert writer.stdout.splitlines() == ["secret", "rc=1"]  # only the tmpfs workdir is writable

    reader = runner.run_task(
        sh(f'ls -A /work; find / -name "{marker}" 2>/dev/null; echo end')
    )
    assert reader.outcome == OUTCOME_COMPLETED, reader
    assert reader.stdout.splitlines() == ["end"]  # empty workdir, marker nowhere
    assert_gone(substrate, writer.task_id)
    assert_gone(substrate, reader.task_id)
    # No volume was created to carry state between tasks.
    assert set(docker_cli("volume", "ls", "--quiet").stdout.split()) <= volumes_before


# --------------------------------------------------------------------------- #
# Scenario: The task cannot act with elevated privilege
# --------------------------------------------------------------------------- #


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_isolation_is_set_by_the_runtime_before_the_task_runs(substrate, admitted):
    """The refusal comes from the container config, not from the agent's code."""
    handle = admitted(sh("true", cpus=0.5, memory_mb=64, pids=32))
    proc = docker_cli("inspect", handle.ref)
    assert proc.returncode == 0, proc.stderr
    (container,) = json.loads(proc.stdout)
    host = container["HostConfig"]

    assert host["Privileged"] is False
    assert host["ReadonlyRootfs"] is True
    assert [c.upper().removeprefix("CAP_") for c in host["CapDrop"]] == ["ALL"]
    assert not host.get("CapAdd")
    assert any(o.startswith("no-new-privileges") for o in host["SecurityOpt"])
    assert host["NetworkMode"] == "none"
    assert host["PidMode"] in ("", "private")
    assert not host.get("Binds")
    assert not host.get("Devices")
    assert container["Mounts"] == []  # no host path or volume mounted
    assert host["Memory"] == 64 * 1024 * 1024
    assert host["MemorySwap"] == 64 * 1024 * 1024
    assert host["PidsLimit"] == 32
    assert host["NanoCpus"] == 500_000_000
    assert container["Config"]["User"] == f"{SUPERVISOR_UID}:{SUPERVISOR_UID}"
    assert container["Config"]["Labels"][SANDBOX_LABEL] == "1"
    assert container["Config"]["Labels"][TASK_ID_LABEL] == handle.task_id


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_task_runs_without_root_or_capabilities(runner):
    result = runner.run_task(sh("id -u; grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/self/status"))
    assert result.outcome == OUTCOME_COMPLETED, result
    lines = result.stdout.splitlines()
    assert lines[0] == str(AGENT_UID)
    status = dict(re.split(r":\s+", line, maxsplit=1) for line in lines[1:])
    for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        assert int(status[cap], 16) == 0, f"{cap}={status[cap]}"
    assert status["NoNewPrivs"] == "1"


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
@pytest.mark.parametrize(
    ("attempt", "script", "refusal"),
    [
        ("write-rootfs", "echo pwned > /etc/pwned", r"Read-only file system"),
        ("install-package", "apk add --no-cache curl", r"Permission denied|Read-only file system"),
        ("mount", "mount -t tmpfs none /work", r"permission denied|not permitted"),
        ("become-root", "su -c id root", r"must be suid|not permitted|Permission denied"),
        ("chown-to-root", "touch /work/f && chown 0:0 /work/f", r"Operation not permitted"),
        ("make-device", "mknod /work/mem c 1 1", r"Operation not permitted"),
        ("kill-supervisor", "kill -9 1", r"Operation not permitted"),
        ("change-hostname", "hostname evil", r"Operation not permitted"),
        # 172.17.0.1 is the host side of Docker's default bridge.
        ("reach-host-network", "wget -q -T 2 -O- http://172.17.0.1/", r"Network unreachable"),
        ("reach-docker-socket", "test -e /var/run/docker.sock || test -e /run/docker.sock", None),
    ],
)
def test_privileged_operations_are_refused(substrate, runner, attempt, script, refusal):
    result = runner.run_task(sh(script))
    assert result.outcome == OUTCOME_FAILED, (attempt, result)
    assert result.exit_code != 0
    assert result.limits_exceeded == ()
    if refusal is not None:
        # The failure must be the sandbox refusing, not e.g. a missing binary.
        assert re.search(refusal, result.stderr), (attempt, result.stderr)
    assert_gone(substrate, result.task_id)


# --------------------------------------------------------------------------- #
# Scenario: A runaway task is terminated within its limits
# --------------------------------------------------------------------------- #


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_wall_clock_runaway_is_killed(substrate, runner):
    result = runner.run_task(sh("echo started; sleep 60; echo never", timeout_s=2))
    assert result.outcome == "killed:time", result
    assert result.killed and not result.succeeded
    assert LIMIT_TIME in result.limits_exceeded
    assert 2 <= result.duration_s < 15
    assert "never" not in result.stdout
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_memory_runaway_is_killed(substrate, runner):
    # dd allocates its 128 MiB block buffer, far above the 32 MiB cap.
    result = runner.run_task(
        sh("dd if=/dev/zero of=/dev/null bs=128M count=1; echo after-dd", memory_mb=32, timeout_s=30)
    )
    assert result.outcome == "killed:memory", result
    assert result.limits_exceeded[0] == LIMIT_MEMORY
    assert result.duration_s < 30
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_process_runaway_is_killed(substrate, runner):
    script = "i=0; while [ $i -lt 200 ]; do sleep 60 >/dev/null 2>&1 & i=$((i+1)); done; wait"
    result = runner.run_task(sh(script, pids=16, timeout_s=30))
    assert result.outcome == "killed:pids", result
    assert result.limits_exceeded[0] == LIMIT_PIDS
    assert result.duration_s < 20  # terminated on the breach, not at the timeout
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_processor_runaway_is_killed(substrate, runner):
    result = runner.run_task(sh("while :; do :; done", cpus=1, cpu_seconds=1, timeout_s=30))
    assert result.outcome == "killed:cpu", result
    assert result.limits_exceeded[0] == LIMIT_CPU
    assert result.duration_s < 20  # terminated on the breach, not at the timeout
    assert_gone(substrate, result.task_id)


@pytest.mark.docker
def test_output_flood_is_capped_on_the_host(substrate, runner):
    """A task printing far more than the cap is drained, clipped and recorded."""
    result = runner.run_task(sh(f"head -c {FLOOD_BYTES} /dev/zero; echo oops >&2", timeout_s=30))
    assert result.outcome == OUTCOME_COMPLETED, result.outcome
    assert len(result.stdout.encode()) == OUTPUT_LIMIT_BYTES
    assert result.stdout_discarded_bytes == FLOOD_BYTES - OUTPUT_LIMIT_BYTES
    assert result.stderr == "oops\n" and result.stderr_discarded_bytes == 0
    assert result.output_truncated
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_processor_rate_is_capped(runner):
    """--cpus throttles: a spinner at cpus=0.25 gets ~0.25 cpu-s per wall second."""
    result = runner.run_task(
        sh("(while :; do :; done) & sleep 3; kill $!; "
           "awk '/^usage_usec/ {print $2}' /sys/fs/cgroup/cpu.stat",
           cpus=0.25, timeout_s=20)
    )
    assert result.outcome == OUTCOME_COMPLETED, result
    usage_s = int(result.stdout.split()[-1]) / 1_000_000
    assert usage_s < 3 * 0.25 * 1.6  # well under the 3 cpu-s an uncapped core would burn

