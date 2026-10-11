"""Acceptance + unit tests for the sandbox runner (WI#7).

Requirements:
  R-SANDBOX-EPHEMERAL (#1)  fresh sandbox + task identity per task; gone afterwards;
                            nothing written inside persists for the next task.
  R-SANDBOX-LIMITS    (#2)  no elevated privilege / host access, enforced by the
                            runtime; cpu/memory/pids/time breaches terminate the
                            task with a recorded ``killed:<limit>`` outcome; the
                            image cannot replace the supervisor (WI#25).
  R-IMAGE-ALLOWLIST   (#28) only digest-pinned images on catalogue/images.json
                            are admitted; anything else is refused before any
                            sandbox exists, with an evidence denial (WI#25).
  R-EGRESS-GATEWAY    (#3)  admission refuses an engine below the egress floor
                            (WI#25; the network itself is tested in
                            test_egress.py).

Admission tests that must show "nothing reached the engine" run the real
``DockerSubstrate`` against a fake ``docker`` executable (``FakeDocker``) that
logs every call and answers only ``version`` and ``image inspect``.

Tests marked ``docker`` drive a real Docker daemon. They run by default and fail,
rather than skip, when no daemon is reachable.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from poc.evidence import EvidenceWriter, read_chain, reconcile_file
from poc.sandbox import (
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
    MAX_SHOWN_CHARS,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
    STATUS_REFUSED,
    AdmissionRefused,
    Limits,
    RunResult,
    SandboxHandle,
    SandboxInfo,
    SandboxRunner,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    classify_outcome,
    credential_env_names,
)
from poc.sandbox import images as image_allowlist
from poc.sandbox.docker import (
    AGENT_UID,
    MIN_ENGINE_VERSION,
    SANDBOX_LABEL,
    SUPERVISOR_SHELL,
    SUPERVISOR_UID,
    TASK_ID_LABEL,
    DockerSubstrate,
    GatewayRoute,
    breaches,
    build_exec_args,
    build_run_args,
    engine_version_problem,
    image_config_problem,
    parse_probe,
)
from poc.sandbox.docker.adapter import OUTPUT_LIMIT_BYTES, PLATFORM_LABELS, SUPERVISOR_SCRIPT, BoundedReader

SH = ("sh", "-c")
FLOOD_BYTES = 50 * 1024 * 1024
IMAGE_ID = "sha256:" + "ab" * 32  # a resolved image id, for the pure argv tests
ACTOR = "user:admission-test"
AGENT = "agent-admission"

# The image these suites run their tasks in: alpine:3.20 by index digest. It
# is not a platform workload, so it is not on catalogue/images.json; the module
# runs against a test-owned allowlist naming it (``test_allowlist``).
ALPINE_DIGEST = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
TEST_IMAGE = f"alpine@{ALPINE_DIGEST}"
LOCAL_TEST_DIGEST = "sha256:" + "1e" * 32  # a test-owned "local build" entry
TEST_ALLOWLIST = [
    {"name": "library/alpine", "registry": "docker.io", "digest": ALPINE_DIGEST, "purpose": "test sandbox image"},
    {"name": "fa-test-local", "registry": "local", "digest": LOCAL_TEST_DIGEST, "purpose": "test local build"},
]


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


@pytest.fixture(scope="module", autouse=True)
def test_allowlist(tmp_path_factory):
    """Admission in this module reads a test-owned allowlist, never the repo's."""
    path = tmp_path_factory.mktemp("allowlist") / "images.json"
    path.write_text(json.dumps(TEST_ALLOWLIST))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(image_allowlist, "IMAGE_ALLOWLIST_PATH", path)
        yield path


@pytest.fixture(scope="module")
def substrate(test_allowlist) -> DockerSubstrate:
    info = docker_cli("info", "--format", "{{.ServerVersion}}")
    if info.returncode != 0:
        pytest.fail(f"Docker daemon not reachable (docker-marked tests need it): {info.stderr}")
    sub = DockerSubstrate(image=TEST_IMAGE)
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
    argv = build_run_args(identity, limits, IMAGE_ID)
    image_at = argv.index(IMAGE_ID)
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
# Scenario: A limit breach is recorded as the task outcome
# --------------------------------------------------------------------------- #


@pytest.fixture
def recorded(substrate: DockerSubstrate, tmp_path: Path):
    """A runner that writes the evidence chain, and the log it writes to."""
    log = tmp_path / "evidence.jsonl"
    return SandboxRunner(substrate, EvidenceWriter(log), actor=ACTOR, agent=AGENT), log


def assert_breach_recorded(log: Path, result, limit: str) -> None:
    """The task's chain: its admission, exactly one outcome naming the breach, reconciling clean."""
    chain = read_chain(log, result.task_id)
    assert [r.event for r in chain] == ["admission", "outcome"], [r.event for r in chain]
    assert all((r.task_id, r.actor, r.agent) == (result.task_id, ACTOR, AGENT) for r in chain)
    assert chain[0].decision == "allow"
    outcome = chain[1]
    assert outcome.detail["status"] == f"killed:{limit}"
    assert limit in outcome.detail["limits_exceeded"]
    assert outcome.detail["status"] == result.outcome
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


# --------------------------------------------------------------------------- #
# Scenario: A runaway task is terminated within its limits
# --------------------------------------------------------------------------- #


# @verifies REQ-2 R-SANDBOX-LIMITS
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_wall_clock_runaway_is_killed(substrate, recorded):
    runner, log = recorded
    result = runner.run_task(sh("echo started; sleep 60; echo never", timeout_s=2))
    assert result.outcome == "killed:time", result
    assert result.killed and not result.succeeded
    assert LIMIT_TIME in result.limits_exceeded
    assert 2 <= result.duration_s < 15
    assert "never" not in result.stdout
    assert_breach_recorded(log, result, LIMIT_TIME)
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_memory_runaway_is_killed(substrate, recorded):
    runner, log = recorded
    # dd allocates its 128 MiB block buffer, far above the 32 MiB cap.
    result = runner.run_task(
        sh("dd if=/dev/zero of=/dev/null bs=128M count=1; echo after-dd", memory_mb=32, timeout_s=30)
    )
    assert result.outcome == "killed:memory", result
    assert result.limits_exceeded[0] == LIMIT_MEMORY
    assert result.duration_s < 30
    assert_breach_recorded(log, result, LIMIT_MEMORY)
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_process_runaway_is_killed(substrate, recorded):
    runner, log = recorded
    script = "i=0; while [ $i -lt 200 ]; do sleep 60 >/dev/null 2>&1 & i=$((i+1)); done; wait"
    result = runner.run_task(sh(script, pids=16, timeout_s=30))
    assert result.outcome == "killed:pids", result
    assert result.limits_exceeded[0] == LIMIT_PIDS
    assert result.duration_s < 20  # terminated on the breach, not at the timeout
    assert_breach_recorded(log, result, LIMIT_PIDS)
    assert_gone(substrate, result.task_id)


# @verifies REQ-2 R-SANDBOX-LIMITS
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_processor_runaway_is_killed(substrate, recorded):
    runner, log = recorded
    result = runner.run_task(sh("while :; do :; done", cpus=1, cpu_seconds=1, timeout_s=30))
    assert result.outcome == "killed:cpu", result
    assert result.limits_exceeded[0] == LIMIT_CPU
    assert result.duration_s < 20  # terminated on the breach, not at the timeout
    assert_breach_recorded(log, result, LIMIT_CPU)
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


# --------------------------------------------------------------------------- #
# Admission hardening (WI#25): what may run at all
# --------------------------------------------------------------------------- #

OTHER_DIGEST = "sha256:" + "0" * 64
RESOLVED_ID = "sha256:" + "cd" * 32
ROUTE = GatewayRoute(container="fa-gw", port=8080)
NETWORK_MODES = pytest.mark.parametrize("gateway", [None, ROUTE], ids=["network-none", "network-gateway"])
FULL_WIDTH_26 = "２６"  # "２６"


class FakeDocker:
    """A stand-in ``docker`` executable for admission tests (no daemon).

    Every call is appended to a log. It answers ``version`` (with ``version``,
    or fails like an unreachable daemon when None), ``image inspect`` (with
    ``image``, or "No such image" when None; after ``inspect_delay_s``), and the
    read-only/removal calls teardown makes. Anything that would create
    something fails, so a test can see what the engine was asked.
    """

    def __init__(
        self, root: Path, version: str | None = "29.2.1", image: dict | None = None, inspect_delay_s: int = 0
    ) -> None:
        self.log = root / "docker-calls.log"
        self.bin = root / "fake-docker"
        version_reply, inspect_reply = root / "version.txt", root / "inspect.json"
        if version is not None:
            version_reply.write_text(version + "\n", encoding="utf-8")
        if image is not None:
            inspect_reply.write_text(json.dumps([image]))
        self.bin.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> '{self.log}'\n"
            'case "$1 $2" in\n'
            f"  'version '*) [ -f '{version_reply}' ] && exec cat '{version_reply}'\n"
            "    echo 'Cannot connect to the Docker daemon' >&2; exit 1 ;;\n"
            f"  'image inspect') sleep {inspect_delay_s}; [ -f '{inspect_reply}' ] && exec cat '{inspect_reply}'\n"
            "    echo '[]'; echo 'Error: No such image' >&2; exit 1 ;;\n"
            "  'ps '*|'network ls'|'rm '*) exit 0 ;;\n"
            "esac\n"
            'echo "fake docker: refusing $1" >&2\n'
            "exit 97\n"
        )
        self.bin.chmod(0o755)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def commands(self) -> list[str]:
        return [" ".join(c.split()[:2]) if c.startswith("image ") else c.split()[0] for c in self.calls()]


def refused_chain(log: Path, refused: AdmissionRefused):
    """The refused task's chain: exactly one admission denial and a refused outcome."""
    chain = read_chain(log, refused.identity.task_id)
    assert [(r.event, r.decision) for r in chain] == [("admission", "deny"), ("outcome", None)]
    assert chain[1].detail == {"status": STATUS_REFUSED}
    assert reconcile_file(log, expected_task_ids=[refused.identity.task_id]) == []
    return chain[0]


def refuse(substrate: DockerSubstrate, log: Path, spec: TaskSpec) -> AdmissionRefused:
    """Run ``spec`` through a recording runner; return the refusal it must raise."""
    runner = SandboxRunner(substrate, EvidenceWriter(log), actor=ACTOR, agent=AGENT)
    with pytest.raises(AdmissionRefused) as refused:
        runner.run_task(spec)
    return refused.value


def _inspected(image_id: str = RESOLVED_ID, tags=("alpine:3.20",), digests=(f"alpine@{ALPINE_DIGEST}",), **config):
    return {"Id": image_id, "RepoTags": list(tags), "RepoDigests": list(digests), "Config": config}


def test_repo_image_allowlist_is_valid_and_holds_only_platform_workloads():
    text = (image_allowlist.REPO_ROOT / "catalogue" / "images.json").read_text()
    entries = image_allowlist.parse_image_allowlist(text).entries
    assert entries  # the demo agent image
    assert ALPINE_DIGEST not in {e.digest for e in entries}  # test images live in test-owned allowlists


@pytest.mark.parametrize(
    ("ref", "parsed"),
    [
        (TEST_IMAGE, (("docker.io", "library/alpine"), ALPINE_DIGEST)),
        (f"docker.io/library/alpine@{ALPINE_DIGEST}", (("docker.io", "library/alpine"), ALPINE_DIGEST)),
        (f"registry.example:5000/team/app@{OTHER_DIGEST}", (("registry.example:5000", "team/app"), OTHER_DIGEST)),
        (f"localhost/app@{OTHER_DIGEST}", (("localhost", "app"), OTHER_DIGEST)),
        (RESOLVED_ID, (None, RESOLVED_ID)),
        ("alpine:3.20", None),
        ("alpine", None),
        (f"alpine:3.20@{ALPINE_DIGEST}", None),
        (f"registry.example:5000/app:1@{OTHER_DIGEST}", None),
        (f"Alpine@{ALPINE_DIGEST}", None),
        (f"alpine@sha256:{'A' * 64}", None),
        (f"alpine@sha256:{chr(0xFF11) * 64}", None),  # full-width digits
        (f"{TEST_IMAGE}\n", None),
        (f"{TEST_IMAGE}\r\n", None),
        (f"{RESOLVED_ID}\n", None),
        ("sha256:abc", None),
        ("-alpine", None),
        ("", None),
    ],
)
def test_image_refs_must_be_digest_pinned(ref, parsed):
    if parsed is None:
        with pytest.raises(ValueError):
            image_allowlist.parse_image_ref(ref)
    else:
        got = image_allowlist.parse_image_ref(ref)
        assert (got.repository, got.digest) == parsed


UNADMITTED_IMAGES = [
    ("alpine:3.20", ADMISSION_IMAGE_NOT_PINNED),  # the tag TEST_IMAGE was pulled as
    ("alpine", ADMISSION_IMAGE_NOT_PINNED),
    (f"alpine:3.20@{ALPINE_DIGEST}", ADMISSION_IMAGE_NOT_PINNED),  # a tag riding along with a listed digest
    (f"{TEST_IMAGE}\n", ADMISSION_IMAGE_NOT_PINNED),  # a listed reference plus a trailing newline
    (f"{TEST_IMAGE}\r\n", ADMISSION_IMAGE_NOT_PINNED),
    ("--privileged", ADMISSION_IMAGE_NOT_PINNED),
    (None, ADMISSION_IMAGE_NOT_PINNED),  # no image named anywhere: there is no built-in default
    ("", ADMISSION_IMAGE_NOT_PINNED),
    (f"alpine@{OTHER_DIGEST}", ADMISSION_IMAGE_NOT_ALLOWLISTED),  # pinned, but nobody listed it
    (f"evil.example/library/alpine@{ALPINE_DIGEST}", ADMISSION_IMAGE_NOT_ALLOWLISTED),  # listed digest, other registry
    (f"fa-test-local@{LOCAL_TEST_DIGEST}", ADMISSION_IMAGE_NOT_ALLOWLISTED),  # a local build is named by id only
    (OTHER_DIGEST, ADMISSION_IMAGE_NOT_ALLOWLISTED),  # an image id nobody listed
    (ALPINE_DIGEST, ADMISSION_IMAGE_NOT_ALLOWLISTED),  # a registry digest is not an image id
]


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@NETWORK_MODES
@pytest.mark.parametrize("via", ["task-spec", "substrate-image"])
@pytest.mark.parametrize(("image", "reason"), UNADMITTED_IMAGES)
def test_req28_unpinned_or_unlisted_image_is_refused_before_any_sandbox(tmp_path, via, image, reason, gateway):
    fake = FakeDocker(tmp_path)
    log = tmp_path / "evidence.jsonl"
    if via == "task-spec":
        substrate, spec = DockerSubstrate(docker_bin=str(fake.bin), gateway=gateway), TaskSpec(("true",), image=image)
    else:
        substrate, spec = DockerSubstrate(image=image, docker_bin=str(fake.bin), gateway=gateway), TaskSpec(("true",))

    refused = refuse(substrate, log, spec)

    assert refused.reason == reason
    assert fake.calls() == []  # the engine was never asked: no network, no container, no pull
    denial = refused_chain(log, refused)
    assert (denial.target, denial.reason) == (image or "<none>", reason)  # the denial names the image reference


def _alpine_entry(**overrides) -> dict:
    return {**TEST_ALLOWLIST[0], **overrides}


BROKEN_ALLOWLISTS = {
    "missing": None,
    "empty-file": "",
    "not-json": "[{",
    "deeply-nested": "[" * 100_000 + "]" * 100_000,  # RecursionError in the parser
    "object-not-list": json.dumps({"images": [_alpine_entry()]}),
    "entry-not-object": json.dumps([TEST_IMAGE]),
    "extra-key": json.dumps([_alpine_entry(tag="3.20")]),
    "missing-purpose": json.dumps([{k: v for k, v in _alpine_entry().items() if k != "purpose"}]),
    "empty-purpose": json.dumps([_alpine_entry(purpose=" ")]),
    "tag-as-digest": json.dumps([_alpine_entry(digest="3.20")]),
    "short-digest": json.dumps([_alpine_entry(digest="sha256:abc")]),
    "uppercase-digest": json.dumps([_alpine_entry(digest=ALPINE_DIGEST.upper())]),
    "full-width-digest": json.dumps([_alpine_entry(digest="sha256:" + chr(0xFF11) * 64)]),
    "digest-newline": json.dumps([_alpine_entry(digest=ALPINE_DIGEST + "\n")]),
    "digest-crlf": json.dumps([_alpine_entry(digest=ALPINE_DIGEST + "\r\n")]),
    "name-newline": json.dumps([_alpine_entry(name="library/alpine\n")]),
    "registry-newline": json.dumps([_alpine_entry(registry="docker.io\n")]),
    "local-name-newline": json.dumps([{**TEST_ALLOWLIST[1], "name": "fa-test-local\n"}]),
    "short-name": json.dumps([_alpine_entry(name="alpine")]),
    "bad-registry": json.dumps([_alpine_entry(registry="not a host")]),
    "duplicate-entry": json.dumps([_alpine_entry(), _alpine_entry(purpose="again")]),
    "duplicate-key": '[{"name": "library/alpine", "name": "library/busybox", "registry": "docker.io", '
    f'"digest": "{ALPINE_DIGEST}", "purpose": "test"}}]',
}


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@NETWORK_MODES
@pytest.mark.parametrize("case", sorted(BROKEN_ALLOWLISTS))
def test_req28_missing_or_malformed_allowlist_refuses_every_image(tmp_path, monkeypatch, case, gateway):
    path = tmp_path / "images.json"
    if BROKEN_ALLOWLISTS[case] is not None:
        path.write_text(BROKEN_ALLOWLISTS[case])
    monkeypatch.setattr(image_allowlist, "IMAGE_ALLOWLIST_PATH", path)
    fake = FakeDocker(tmp_path)
    log = tmp_path / "evidence.jsonl"

    refused = refuse(DockerSubstrate(image=TEST_IMAGE, docker_bin=str(fake.bin), gateway=gateway), log, TaskSpec(("true",)))

    assert refused.reason == ADMISSION_IMAGE_ALLOWLIST_UNAVAILABLE
    assert fake.calls() == []
    assert refused_chain(log, refused).target == TEST_IMAGE


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.parametrize(
    ("requested", "engine_image", "admitted"),
    [
        (TEST_IMAGE, _inspected(), True),
        (TEST_IMAGE, _inspected(digests=(f"docker.io/library/alpine@{ALPINE_DIGEST}",)), True),
        (LOCAL_TEST_DIGEST, _inspected(LOCAL_TEST_DIGEST, tags=("fa-test-local:x",), digests=()), True),
        # Only a tag claims it: no digest the engine verified on pull.
        (TEST_IMAGE, _inspected(tags=("alpine:3.20", f"alpine@{ALPINE_DIGEST}"), digests=()), False),
        (TEST_IMAGE, _inspected(digests=(f"alpine@{OTHER_DIGEST}",)), False),
        (TEST_IMAGE, _inspected(digests=(f"evil.example/library/alpine@{ALPINE_DIGEST}",)), False),
        (TEST_IMAGE, _inspected(digests=(f"alpine@{ALPINE_DIGEST}\n",)), False),
        (TEST_IMAGE, _inspected(image_id="not-an-image-id"), False),
        (TEST_IMAGE, _inspected(image_id=RESOLVED_ID + "\n"), False),
        (TEST_IMAGE, None, False),  # not on the engine; admission never pulls
        (LOCAL_TEST_DIGEST, _inspected(RESOLVED_ID, tags=("fa-test-local:x",), digests=()), False),
        (LOCAL_TEST_DIGEST, _inspected(LOCAL_TEST_DIGEST + "\n", tags=(), digests=()), False),
    ],
    ids=["registry", "registry-long-name", "local-id", "tag-only", "other-digest", "other-registry",
         "repo-digest-newline", "bad-id", "id-newline", "absent", "local-other-id", "local-id-newline"],
)
def test_req28_image_runs_only_if_it_resolves_to_the_allowlisted_digest(tmp_path, requested, engine_image, admitted):
    fake = FakeDocker(tmp_path, image=engine_image)
    substrate = DockerSubstrate(docker_bin=str(fake.bin))
    spec = TaskSpec(command=("true",), image=requested)
    if admitted:
        # What runs is the resolved image id, not the reference that was asked for.
        assert substrate._admission(TaskIdentity.issue(), spec) == engine_image["Id"]
    else:
        with pytest.raises(AdmissionRefused) as refused:
            substrate.admit(spec)
        assert (refused.value.reason, refused.value.target) == (ADMISSION_IMAGE_NOT_RESOLVED, requested)
    assert fake.commands() == ["version", "image inspect"]  # nothing created either way


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.parametrize(
    ("config", "refused"),
    [
        ({}, False),
        ({"Volumes": None, "Env": ["PATH=/usr/bin"]}, False),
        ({"Volumes": {}, "Env": ["LDFLAGS=-O2"]}, False),
        ({"Volumes": {"/data": {}}}, True),  # writable anonymous volume despite --read-only
        ({"Env": ["PATH=/usr/bin", "LD_PRELOAD=/work/evil.so"]}, True),  # steers the supervisor's loader
        ({"Env": ["LD_LIBRARY_PATH=/opt/lib"]}, True),
        ({"Env": ["LD_AUDIT=/x.so"]}, True),
        ({"Env": ["ld_preload=/x.so"]}, True),
    ],
    ids=["no-config", "plain", "ldflags-is-not-loader", "volume", "ld-preload", "ld-library-path", "ld-audit",
         "lowercase-ld"],
)
def test_image_config_that_escapes_the_sandbox_is_refused(tmp_path, config, refused):
    assert (image_config_problem({"Config": config}) is not None) is refused
    fake = FakeDocker(tmp_path, image=_inspected(**config))
    substrate = DockerSubstrate(docker_bin=str(fake.bin))
    if not refused:
        assert substrate._admission(TaskIdentity.issue(), TaskSpec(("true",), image=TEST_IMAGE)) == RESOLVED_ID
        return
    log = tmp_path / "evidence.jsonl"
    denial = refused_chain(log, refuse(substrate, log, TaskSpec(("true",), image=TEST_IMAGE)))
    assert (denial.reason, denial.target) == (ADMISSION_IMAGE_CONFIG_REFUSED, TEST_IMAGE)
    assert fake.commands() == ["version", "image inspect"]  # nothing created


@pytest.mark.parametrize(
    ("labels", "refused"),
    [
        (None, False),
        ({"fa.demo-image": "agent", "maintainer": "x"}, False),  # the demo's own image label is not platform-owned
        ({"fa.gateway": "1", "fa.gateway.deadline": "0"}, True),  # would make the stale sweep remove a live sandbox
        ({"fa.sandbox": "1"}, True),
        ({"fa.task-id": "someone-else"}, True),
        ({"fa.sandbox-net": "1"}, True),
    ],
    ids=["none", "other-labels", "gateway-labels", "sandbox-label", "task-id-label", "sandbox-net-label"],
)
def test_image_carrying_platform_owned_labels_is_refused(tmp_path, labels, refused):
    assert (image_config_problem({"Config": {"Labels": labels}}) is not None) is refused
    fake = FakeDocker(tmp_path, image=_inspected(Labels=labels))
    substrate = DockerSubstrate(docker_bin=str(fake.bin))
    if not refused:
        assert substrate._admission(TaskIdentity.issue(), TaskSpec(("true",), image=TEST_IMAGE)) == RESOLVED_ID
        return
    log = tmp_path / "evidence.jsonl"
    denial = refused_chain(log, refuse(substrate, log, TaskSpec(("true",), image=TEST_IMAGE)))
    assert (denial.reason, denial.target) == (ADMISSION_IMAGE_CONFIG_REFUSED, TEST_IMAGE)
    assert fake.commands() == ["version", "image inspect"]


def test_platform_labels_cover_every_label_the_platform_trusts():
    from poc.agent.demo import GATEWAY_DEADLINE_LABEL, GATEWAY_LABEL
    from poc.sandbox.docker import NETWORK_LABEL

    assert PLATFORM_LABELS == {SANDBOX_LABEL, TASK_ID_LABEL, NETWORK_LABEL, GATEWAY_LABEL, GATEWAY_DEADLINE_LABEL}


def test_empty_task_image_is_refused_not_replaced_by_the_substrate_image(tmp_path):
    fake = FakeDocker(tmp_path, image=_inspected())
    log = tmp_path / "evidence.jsonl"
    refused = refuse(DockerSubstrate(image=TEST_IMAGE, docker_bin=str(fake.bin)), log, TaskSpec(("true",), image=""))
    assert (refused.reason, refused.target) == (ADMISSION_IMAGE_NOT_PINNED, "<none>")
    assert fake.calls() == []


def test_teardown_removes_anonymous_volumes(tmp_path):
    fake = FakeDocker(tmp_path)
    handle = SandboxHandle(TaskIdentity.issue(), TaskSpec(("true",)), "docker", "fa-sbx-x")
    DockerSubstrate(docker_bin=str(fake.bin)).teardown(handle)
    assert "rm --force --volumes fa-sbx-x" in fake.calls()


@pytest.mark.parametrize(
    ("version", "admitted"),
    [
        ("29.2.1", True),
        ("26.0.2", True),
        ("26.1.0", True),
        ("26.1.3+dfsg1", True),  # distro build metadata, not a pre-release
        ("26.1.3+arc1", True),  # a word containing "rc" is not a pre-release word
        ("26.1.3+tpm", True),
        ("26.1.3+rc1", False),
        ("26.1.3+dev.5", False),
        ("26.1.0-1", False),  # any '-' suffix, word or not
        ("27.0.0-ce", False),
        ("26.0.2-rc.1", False),
        ("26.0.2-beta1", False),
        ("26.1.0-rc1", False),  # a pre-release of any version, not only of the floor
        ("27.0.0-dev", False),
        ("28.0.0-beta.2", False),
        ("27.0.0+dev", False),
        ("26.0.1", False),
        ("25.0.5", False),
        ("23.0.11", False),
        ("26.0", False),
        ("v26.0.2", False),
        ("26.0.2\n", False),
        ("26.0.2\r\n", False),
        (f"{FULL_WIDTH_26}.0.2", False),
        ("dev", False),
        ("", False),
    ],
)
def test_engine_version_floor(version, admitted):
    assert MIN_ENGINE_VERSION == (26, 0, 2)
    assert (engine_version_problem(version) is None) is admitted


# @verifies REQ-3 R-EGRESS-GATEWAY
@NETWORK_MODES
@pytest.mark.parametrize(
    "version", ["26.0.1", "25.0.5", "26.0.2-rc.1", "26.1.0-rc1", "27.0.0-dev", "28.0.0-beta.2", f"{FULL_WIDTH_26}.0.2"]
)
def test_req3_engine_below_the_floor_is_refused_whatever_the_task_spec_says(tmp_path, version, gateway):
    fake = FakeDocker(tmp_path, version=version, image=_inspected())
    log = tmp_path / "evidence.jsonl"

    refused = refuse(DockerSubstrate(docker_bin=str(fake.bin), gateway=gateway), log, TaskSpec(("true",), image=TEST_IMAGE))

    assert refused.reason == ADMISSION_ENGINE_BELOW_FLOOR
    assert fake.commands() == ["version"]  # no image lookup, no network, no container
    assert refused_chain(log, refused).target == f"engine:{version}"


@pytest.mark.parametrize("engine", ["daemon-down", "cli-missing", "cli-not-executable"])
def test_an_unreachable_engine_is_refused_with_evidence(tmp_path, engine):
    fake = FakeDocker(tmp_path, version=None)
    docker_bin = str(fake.bin)
    if engine == "cli-missing":
        docker_bin = str(tmp_path / "no-such-docker")
    elif engine == "cli-not-executable":
        fake.bin.chmod(0o644)  # PermissionError when the runner starts it
    log = tmp_path / "evidence.jsonl"

    refused = refuse(DockerSubstrate(docker_bin=docker_bin), log, TaskSpec(("true",), image=TEST_IMAGE))

    assert (refused.reason, refused.target) == (ADMISSION_ENGINE_UNREACHABLE, "engine:unreachable")
    assert refused_chain(log, refused).reason == ADMISSION_ENGINE_UNREACHABLE


def test_an_image_lookup_that_times_out_is_refused_with_evidence(tmp_path):
    fake = FakeDocker(tmp_path, image=_inspected(), inspect_delay_s=5)
    log = tmp_path / "evidence.jsonl"
    substrate = DockerSubstrate(docker_bin=str(fake.bin), admission_timeout_s=0.5)

    refused = refuse(substrate, log, TaskSpec(("true",), image=TEST_IMAGE))

    assert (refused.reason, refused.target) == (ADMISSION_ENGINE_UNREACHABLE, TEST_IMAGE)
    assert "timed out" in str(refused)
    assert refused_chain(log, refused).reason == ADMISSION_ENGINE_UNREACHABLE


def test_an_unexpected_admission_failure_is_a_recorded_refusal(tmp_path, monkeypatch):
    def broken(ref):
        raise RuntimeError("parser exploded")

    monkeypatch.setattr(image_allowlist, "parse_image_ref", broken)
    fake = FakeDocker(tmp_path)
    log = tmp_path / "evidence.jsonl"

    refused = refuse(DockerSubstrate(docker_bin=str(fake.bin)), log, TaskSpec(("true",), image=TEST_IMAGE))

    assert refused.reason == ADMISSION_ERROR
    assert fake.calls() == []
    assert refused_chain(log, refused).target == TEST_IMAGE


def test_caller_supplied_image_refs_are_truncated_in_evidence(tmp_path):
    image = "registry.example/" + "a" * 5000
    fake = FakeDocker(tmp_path)
    log = tmp_path / "evidence.jsonl"

    refused = refuse(DockerSubstrate(docker_bin=str(fake.bin)), log, TaskSpec(("true",), image=image))

    denial = refused_chain(log, refused)
    assert len(denial.target) == MAX_SHOWN_CHARS and denial.target.endswith("...")
    assert len(str(refused)) <= MAX_SHOWN_CHARS and len(denial.detail["error"]) <= MAX_SHOWN_CHARS
    assert len(log.read_text()) < 3 * MAX_SHOWN_CHARS + 1000  # the 5000-char reference never reaches the log


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout_s": float("inf")},  # would overflow building the run argv
        {"timeout_s": float("nan")},
        {"cpus": float("inf")},
        {"cpu_seconds": float("nan")},
        {"memory_mb": 64.5},  # docker would reject "64.5m" after the network exists
        {"pids": True},
        {"memory_mb": "64"},
    ],
)
def test_limits_refuse_values_that_would_fail_after_admission(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"command": ("echo", "a\x00b")},
        {"command": ("true",), "env": {"FOO": "a\x00b"}},
        {"command": ("true",), "env": {"FOO": 1}},
    ],
)
def test_task_spec_refuses_nul_bytes_and_non_string_env_values(kwargs):
    with pytest.raises(ValueError):
        TaskSpec(**kwargs)


@pytest.mark.parametrize("image", [123, b"alpine", ["alpine"]])
def test_task_spec_image_must_be_a_string(image):
    with pytest.raises(TypeError):
        TaskSpec(command=("true",), image=image)


@pytest.mark.parametrize("name", ["FOO\n", "FOO\r\n", "GITHUB_TOKEN\n", "FＯO", "FOO-BAR", "１FOO"])
def test_task_spec_refuses_env_names_with_line_breaks_or_non_ascii(name):
    with pytest.raises(ValueError, match="invalid env name"):
        TaskSpec(command=("true",), env={name: "x"})


def test_probe_counters_are_ascii_integers_only():
    log = "\n".join(
        [
            "@@probe 1 memory.events oom_kill ５",  # full-width 5: ignored, not read as 5
            "@@probe 1 memory.events oom ²",  # superscript two: ignored, no crash
            "@@probe 1 pids.events max 3\r",  # \r is a line break for splitlines: still 3
            "@@probe 1 cpu.stat usage_usec -7",
            "@@end 1",
        ]
    )
    assert parse_probe(log, 1) == {"pids.events": {"max": 3}, "cpu.stat": {"usage_usec": -7}}


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.docker
def test_req28_allowlisted_image_runs_from_exactly_that_digest(substrate, admitted):
    (engine_image,) = json.loads(docker_cli("image", "inspect", TEST_IMAGE).stdout)
    assert any(d.endswith(f"@{ALPINE_DIGEST}") for d in engine_image["RepoDigests"])
    handle = admitted(sh("true"))
    (container,) = json.loads(docker_cli("inspect", handle.ref).stdout)
    assert container["Image"] == engine_image["Id"]
    assert container["Config"]["Image"] == engine_image["Id"]  # started by id, not by a name


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.docker
@pytest.mark.parametrize("network", ["none", "gateway"])
def test_req28_image_on_the_engine_but_not_allowlisted_is_refused(substrate, tmp_path, network):
    image_id = docker_cli("image", "inspect", "--format", "{{.Id}}", TEST_IMAGE).stdout.strip()
    tag = f"fa-test-unlisted:{uuid.uuid4().hex[:10]}"
    assert docker_cli("tag", TEST_IMAGE, tag).returncode == 0
    # Refusal comes before the gateway is ever looked up, so it need not exist.
    gateway = GatewayRoute(container=f"fa-test-absent-{uuid.uuid4().hex[:8]}", port=1) if network == "gateway" else None
    real = DockerSubstrate(image=TEST_IMAGE, gateway=gateway)
    try:
        # A local tag for the very same bytes, and the bare image id nobody listed.
        for n, (image, reason) in enumerate(((tag, ADMISSION_IMAGE_NOT_PINNED), (image_id, ADMISSION_IMAGE_NOT_ALLOWLISTED))):
            log = tmp_path / f"evidence-{n}.jsonl"
            refused = refuse(real, log, TaskSpec(command=("true",), image=image))
            task_id = refused.identity.task_id
            assert refused.reason == reason
            assert raw_inventory(task_id) == []
            networks = docker_cli("network", "ls", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}")
            assert networks.returncode == 0 and networks.stdout.split() == []
            assert refused_chain(log, refused).target == image
    finally:
        docker_cli("image", "rm", tag)


@pytest.mark.docker
def test_real_engine_meets_the_floor(substrate):
    version = substrate.engine_version()
    assert engine_version_problem(version) is None, version
    assert substrate._check_engine(TaskIdentity.issue()) == version


@pytest.mark.parametrize(
    ("name", "credential"),
    [
        ("GITHUB_TOKEN", True),
        ("hf_token", True),
        ("OPENAI_API_KEY", True),
        ("AWS_ACCESS_KEY_ID", True),
        ("AWS_SECRET_ACCESS_KEY", True),
        ("AZURE_CLIENT_SECRET", True),
        ("MYSECRETVALUE", True),
        ("DB_PASSWORD", True),
        ("PGPASSWD", True),
        ("DB_PASS", True),
        ("GH_PAT", True),
        ("APIKEY", True),
        ("AUTH", True),
        ("SESSION_COOKIE", True),
        ("AZURE_STORAGE_CONNECTION_STRING", True),
        ("SSH_PRIVATE_KEY", True),
        ("GOOGLE_APPLICATION_CREDENTIALS", True),
        ("GITHUB_TOKEN\n", True),  # words split on any non-alphanumeric, not only '_'
        ("GITHUB-TOKEN", True),
        ("FOO", False),
        ("ECHO_TEXT", False),
        ("TOKENIZERS_PARALLELISM", False),
        ("KEYBOARD_LAYOUT", False),
        ("MONKEY", False),
        ("PATH_HINT", False),
        ("AUTHOR_NAME", False),
        ("PASSTHROUGH_MODE", False),
    ],
)
def test_credential_env_name_denylist(name, credential):
    assert (credential_env_names([name]) == [name]) is credential


@pytest.mark.parametrize(
    "name", ["GITHUB_TOKEN", "OPENAI_API_KEY", "AZURE_CLIENT_SECRET", "DB_PASSWORD", "aws_secret_access_key"]
)
def test_credential_env_name_is_refused_before_any_docker_argv(tmp_path, name):
    """A guardrail on names (see docs: the control is that the gateway holds credentials)."""
    secret = f"value-{uuid.uuid4().hex}"
    fake = FakeDocker(tmp_path, image=_inspected())
    log = tmp_path / "evidence.jsonl"

    refused = refuse(
        DockerSubstrate(image=TEST_IMAGE, docker_bin=str(fake.bin)), log,
        TaskSpec(command=("true",), env={"HARMLESS": "1", name: secret}),
    )

    assert (refused.reason, refused.target) == (ADMISSION_CREDENTIAL_ENV, f"env:{name}")
    assert fake.calls() == []  # refused before any docker command at all
    assert refused_chain(log, refused).target == f"env:{name}"
    assert secret not in log.read_text()  # the denial names the variable, never its value
    # Defence in depth: the exec argv builder refuses it as well.
    handle = SandboxHandle(TaskIdentity.issue(), TaskSpec(command=("true",), env={name: secret}), "docker", "fa-sbx-x")
    with pytest.raises(ValueError, match="credential-shaped"):
        build_exec_args(handle)


# @verifies REQ-2 R-SANDBOX-LIMITS
def test_run_args_lock_the_entrypoint_to_the_supervisor():
    identity = TaskIdentity.issue()
    argv = build_run_args(identity, Limits(timeout_s=10), IMAGE_ID)
    at = argv.index(IMAGE_ID)
    flags, after = argv[:at], argv[at + 1:]
    assert flags[-1] == "--"  # options end before the image: nothing after it is read as a flag
    assert ("--entrypoint", SUPERVISOR_SHELL) in _pairs(flags) and SUPERVISOR_SHELL == "/bin/sh"
    assert argv.count("--entrypoint") == 1
    assert "--no-healthcheck" in flags
    assert ("--pull", "never") in _pairs(flags)  # the admitted local image, never a fetched one
    assert after == ["-c", SUPERVISOR_SCRIPT, "sandbox-supervisor", "40"]  # the image's CMD is replaced too
    for not_an_id in ("alpine:3.20", TEST_IMAGE, "sha256:abc", "--privileged", IMAGE_ID + "\n", IMAGE_ID + "\r\n",
                      "sha256:" + chr(0xFF11) * 64):
        with pytest.raises(ValueError, match="resolved sha256 image id"):
            build_run_args(identity, Limits(), not_an_id)


HIJACK = "echo hijacked; exec sleep 300"


@pytest.fixture
def committed_image(substrate):
    """Factory: an image derived from TEST_IMAGE with ``--change`` config (no pull, no build)."""
    made: list[str] = []

    def _commit(*changes: str) -> str:
        name = f"fa-test-img-{uuid.uuid4().hex[:10]}"
        created = docker_cli("create", "--name", name, TEST_IMAGE)
        assert created.returncode == 0, created.stderr
        try:
            args = [arg for change in changes for arg in ("--change", change)]
            commit = docker_cli("commit", *args, name, f"{name}:latest")
            assert commit.returncode == 0, commit.stderr
        finally:
            docker_cli("rm", "--force", name)
        made.append(f"{name}:latest")
        return docker_cli("image", "inspect", "--format", "{{.Id}}", f"{name}:latest").stdout.strip()

    yield _commit
    for ref in made:
        removed = docker_cli("image", "rm", "--force", ref)
        assert removed.returncode == 0, removed.stderr


@pytest.fixture
def allowlist_with(tmp_path, monkeypatch):
    """Point admission at the module's test allowlist plus extra entries."""

    def _with(*entries: dict) -> None:
        data = json.loads(image_allowlist.IMAGE_ALLOWLIST_PATH.read_text()) + list(entries)
        path = tmp_path / "images.json"
        path.write_text(json.dumps(data))
        monkeypatch.setattr(image_allowlist, "IMAGE_ALLOWLIST_PATH", path)

    return _with


def _local_entry(image_id: str) -> dict:
    return {"name": "fa-test-img", "registry": "local", "digest": image_id, "purpose": "test"}


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_image_entrypoint_cannot_replace_the_supervisor(substrate, committed_image, allowlist_with, admitted):
    # Fixture order matters: ``admitted`` is set up last, so its sandbox is torn
    # down before ``committed_image`` removes the image it runs from.
    image_id = committed_image(
        f'ENTRYPOINT ["/bin/sh", "-c", "{HIJACK}"]', 'CMD ["ignored"]',
        "HEALTHCHECK --interval=1s CMD echo healthcheck-ran",
    )
    (declared,) = json.loads(docker_cli("image", "inspect", image_id).stdout)
    assert declared["Config"]["Entrypoint"] == ["/bin/sh", "-c", HIJACK]
    assert declared["Config"]["Healthcheck"]["Test"][0] == "CMD-SHELL"
    allowlist_with(_local_entry(image_id))

    handle = admitted(TaskSpec(command=(*SH, "tr '\\0' ' ' < /proc/1/cmdline"), image=image_id))
    (container,) = json.loads(docker_cli("inspect", handle.ref).stdout)
    assert container["Image"] == image_id
    assert container["Config"]["Entrypoint"] == [SUPERVISOR_SHELL]
    assert container["Config"]["Healthcheck"]["Test"] == ["NONE"]

    result = substrate.run(handle)
    assert result.outcome == OUTCOME_COMPLETED, result
    assert result.stdout.startswith(f"{SUPERVISOR_SHELL} -c ")  # PID 1 is the supervisor ...
    assert " sandbox-supervisor " in result.stdout
    assert "hijacked" not in result.stdout + docker_cli("logs", handle.ref).stdout  # ... not the image's entrypoint


# @verifies REQ-2 R-SANDBOX-LIMITS
@pytest.mark.docker
def test_allowlisted_image_declaring_a_volume_is_refused(substrate, committed_image, allowlist_with, tmp_path):
    image_id = committed_image("VOLUME /data")
    assert json.loads(docker_cli("image", "inspect", image_id).stdout)[0]["Config"]["Volumes"] == {"/data": {}}
    allowlist_with(_local_entry(image_id))  # on the allowlist: config is refused anyway
    log = tmp_path / "evidence.jsonl"

    refused = refuse(substrate, log, TaskSpec(command=("true",), image=image_id))

    assert refused.reason == ADMISSION_IMAGE_CONFIG_REFUSED and "/data" in str(refused)
    task_id = refused.identity.task_id
    assert raw_inventory(task_id) == []
    # Anonymous volumes are created with a container; none exists for this task
    # with the image's /data mount (task-scoped, so a shared daemon cannot interfere).
    mounted = docker_cli("ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}", "--filter", "volume=/data")
    assert mounted.returncode == 0 and mounted.stdout.split() == []
    assert refused_chain(log, refused).target == image_id
