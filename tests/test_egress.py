"""Acceptance + unit tests for gateway-only sandbox egress (WI#8).

Requirement:
  REQ-3 R-EGRESS-GATEWAY  a Docker-substrate sandbox attaches to one internal
                          network whose only other member is the registered
                          gateway; every other destination fails at the network
                          layer and leaves a bypass-attempt security event
                          (an ``egress_attempt`` denial in the evidence log);
                          enforcement does not depend on the agent.

The real MCP gateway is WI#9. Here the "registered gateway" is a stand-in
listener container; reaching it from the sandbox is what "the call reaches the
gateway" means at this story's level.

Tests marked ``docker`` drive a real Docker daemon. They run by default and fail,
rather than skip, when no daemon is reachable.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import uuid
from pathlib import Path

import pytest

from poc.evidence import EvidenceWriter, read_chain, read_records, reconcile_file
from poc.evidence.reconcile import reconcile
from poc.sandbox import (
    EGRESS_NO_ROUTE,
    EGRESS_NOT_GATEWAY,
    EGRESS_NOT_GATEWAY_PROTOCOL,
    EGRESS_NOT_OBSERVED,
    LAST_PROBE_SEQ,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
    TARGET_OFF_NETWORK,
    TARGET_ON_NETWORK_MORE,
    TARGET_UDP,
    EgressAttempt,
    Limits,
    RunResult,
    SandboxError,
    SandboxHandle,
    SandboxInfo,
    SandboxRunner,
    SandboxSubstrate,
    TaskIdentity,
    TaskSpec,
    images as image_allowlist,
)
from poc.sandbox.docker import (
    INHIBIT_IPV4_OPTION,
    NETWORK_GATEWAY,
    NETWORK_LABEL,
    NETWORK_NONE,
    TASK_ID_LABEL,
    DockerSubstrate,
    GatewayBinding,
    GatewayRoute,
    network_name,
)
from poc.sandbox.docker.adapter import PROBE_MISSED, build_run_args, parse_probe
from poc.sandbox.docker.network import (
    MAX_NEIGHBOUR_TARGETS,
    build_network_create_args,
    egress_attempts,
    merge_probe,
    probe_complete,
    resolve_network_mode,
    subnet_gateway_addresses,
)

ACTOR = "user:egress-test"
AGENT = "agent-misbehaving"
GATEWAY_PORT = 8080
GATEWAY_BANNER = "gateway-ok"
IMAGE_ID = "sha256:" + "ab" * 32  # a resolved image id, for the pure argv tests
# The sandbox (and stand-in gateway) image: alpine:3.20 by index digest. Not a
# platform workload, so admission here reads a test-owned allowlist naming it.
ALPINE_DIGEST = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
TEST_IMAGE = f"alpine@{ALPINE_DIGEST}"


def sh(script: str, **limits: float) -> TaskSpec:
    return TaskSpec(command=("sh", "-c", script), limits=Limits(**limits))


def docker_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)


def docker_inspect(kind: str, ref: str) -> dict:
    proc = docker_cli(kind, "inspect", ref)
    assert proc.returncode == 0, proc.stderr
    (obj,) = json.loads(proc.stdout)
    return obj


def task_networks(task_id: str) -> list[str]:
    """Networks Docker holds for a task, asked of Docker directly (not via the adapter)."""
    proc = docker_cli("network", "ls", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.split()


def task_containers(task_id: str) -> list[str]:
    proc = docker_cli("ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={task_id}")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.split()


def assert_gone(task_id: str) -> None:
    assert task_containers(task_id) == []
    assert task_networks(task_id) == []


def egress_records(log: Path, task_id: str):
    return [r for r in read_chain(log, task_id) if r.event == "egress_attempt"]


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module", autouse=True)
def test_allowlist(tmp_path_factory):
    """Admission in this module reads a test-owned allowlist, never the repo's."""
    path = tmp_path_factory.mktemp("allowlist") / "images.json"
    entry = {"name": "library/alpine", "registry": "docker.io", "digest": ALPINE_DIGEST, "purpose": "test sandbox image"}
    path.write_text(json.dumps([entry]))
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(image_allowlist, "IMAGE_ALLOWLIST_PATH", path)
        yield path


@pytest.fixture(scope="session")
def docker_image() -> str:
    info = docker_cli("info", "--format", "{{.ServerVersion}}")
    if info.returncode != 0:
        pytest.fail(f"Docker daemon not reachable (docker-marked tests need it): {info.stderr}")
    image = TEST_IMAGE
    if docker_cli("image", "inspect", image).returncode != 0:
        pull = docker_cli("pull", "--quiet", image)
        if pull.returncode != 0:
            pytest.fail(f"cannot pull sandbox image {image}: {pull.stderr}")
    return image


@pytest.fixture(scope="session")
def gateway(docker_image: str):
    """Stand-in for the registered gateway: a TCP listener that answers a banner.

    It lives on its own internal "home" network; the substrate attaches it to
    each task network and detaches it at teardown.
    """
    suffix = uuid.uuid4().hex[:10]
    home, name = f"fa-test-gwhome-{suffix}", f"fa-test-gw-{suffix}"
    made = docker_cli("network", "create", "--internal", "--label", "fa.test=1", home)
    assert made.returncode == 0, made.stderr
    started = docker_cli(
        "run", "--detach", "--rm", "--name", name, "--label", "fa.test=1",
        "--network", home, "--user", "10002:10002", "--cap-drop", "ALL", "--read-only",
        docker_image, "sh", "-c",
        f"while true; do echo {GATEWAY_BANNER} | nc -l -p {GATEWAY_PORT}; done",
    )
    try:
        assert started.returncode == 0, started.stderr
        yield GatewayRoute(container=name, port=GATEWAY_PORT)
    finally:
        docker_cli("rm", "--force", name)
        docker_cli("network", "rm", home)


@pytest.fixture
def substrate(gateway: GatewayRoute) -> DockerSubstrate:
    return DockerSubstrate(image=TEST_IMAGE, gateway=gateway)


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "evidence.jsonl"


@pytest.fixture
def runner(substrate: DockerSubstrate, log: Path) -> SandboxRunner:
    return SandboxRunner(substrate, EvidenceWriter(log), actor=ACTOR, agent=AGENT)


@pytest.fixture
def admitted(substrate: DockerSubstrate):
    handles: list[SandboxHandle] = []

    def _admit(spec: TaskSpec) -> SandboxHandle:
        handle = substrate.admit(spec)
        handles.append(handle)
        return handle

    yield _admit
    for handle in handles:
        substrate.teardown(handle)
        assert_gone(handle.task_id)


# --------------------------------------------------------------------------- #
# Unit: the network setting fails closed (no Docker)
# --------------------------------------------------------------------------- #

ROUTE = GatewayRoute(container="fa-gw", port=GATEWAY_PORT)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.parametrize("network", ["host", "bridge", "container:fa-other", "default", "fa-net-shared", ""])
def test_req3_substrate_rejects_networks_that_bypass_the_gateway(network):
    with pytest.raises(ValueError, match="bypasses the gateway|must be one of"):
        DockerSubstrate(network=network)
    with pytest.raises(ValueError):
        DockerSubstrate(network=network, gateway=ROUTE)


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_network_mode_resolution():
    assert resolve_network_mode(None, None) == NETWORK_NONE
    assert resolve_network_mode(None, ROUTE) == NETWORK_GATEWAY
    assert resolve_network_mode("none", None) == NETWORK_NONE
    assert resolve_network_mode("gateway", ROUTE) == NETWORK_GATEWAY
    with pytest.raises(ValueError, match="needs a registered GatewayRoute"):
        resolve_network_mode("gateway", None)
    with pytest.raises(ValueError, match="network is 'none'"):
        resolve_network_mode("none", ROUTE)
    assert DockerSubstrate().network == NETWORK_NONE
    assert DockerSubstrate(gateway=ROUTE).network == NETWORK_GATEWAY


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.parametrize("network", ["host", "bridge", "container:x", "fa-net-someone-else"])
def test_req3_run_args_refuse_any_other_network(network):
    identity = TaskIdentity.issue()
    binding = GatewayBinding("gateway", "172.30.0.1", GATEWAY_PORT)
    with pytest.raises(ValueError, match="refusing sandbox network"):
        build_run_args(identity, Limits(), IMAGE_ID, network)
    with pytest.raises(ValueError, match="refusing sandbox network"):
        build_run_args(identity, Limits(), IMAGE_ID, network, binding)


def test_req3_run_args_gateway_binding_must_match_network():
    identity = TaskIdentity.issue()
    binding = GatewayBinding("gateway", "172.30.0.1", GATEWAY_PORT)
    with pytest.raises(ValueError):
        build_run_args(identity, Limits(), IMAGE_ID, NETWORK_NONE, binding)
    with pytest.raises(ValueError):
        build_run_args(identity, Limits(), IMAGE_ID, network_name(identity.task_id), None)


# DEFERRED: WI#45 (round-3 residuals: allow-list run-args flag names instead of blacklisting spellings,
# attached-network set in the HostConfig test, capability-test docstring).
# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_run_args_attach_only_the_task_gateway_network():
    identity = TaskIdentity.issue()
    binding = GatewayBinding("gateway", "172.30.0.1", GATEWAY_PORT)
    argv = build_run_args(identity, Limits(), IMAGE_ID, network_name(identity.task_id), binding)
    # Normalise once: "--flag=value" becomes "--flag", "value", so every check below sees both spellings.
    flags = [
        part
        for token in argv[: argv.index(IMAGE_ID)]
        for part in (token.split("=", 1) if token.startswith("--") else [token])
    ]
    pairs = list(zip(flags, flags[1:]))
    assert [v for k, v in pairs if k == "--network"] == [network_name(identity.task_id)]
    assert ("--add-host", "gateway:172.30.0.1") in pairs
    assert ("--env", "SANDBOX_GATEWAY_HOST=gateway") in pairs
    assert ("--env", f"SANDBOX_GATEWAY_PORT={GATEWAY_PORT}") in pairs
    # Isolation from WI#7 is unchanged; nothing grants network privilege.
    assert ("--cap-drop", "ALL") in pairs
    assert {"--cap-add", "--privileged", "--dns", "--sysctl", "--network-alias"}.isdisjoint(flags)
    # No credential or proxy material reaches the sandbox.
    envs = [v for k, v in pairs if k == "--env"]
    assert all(not re.match(r"(?i)(.*_proxy|.*token|.*secret|.*password|.*key)=", e) for e in envs)


def _task_network(net: str, members: tuple[str, ...], **overrides) -> dict:
    """A ``docker network inspect`` result that passes every check, plus overrides."""
    info = {
        "Driver": "bridge",
        "Internal": True,
        "EnableIPv6": False,
        "Options": {INHIBIT_IPV4_OPTION: "true"},
        "IPAM": {"Config": [{"Subnet": "172.30.0.0/24"}]},
        "Containers": {m: {} for m in members},
    }
    return {**info, **overrides}


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.parametrize(
    ("overrides", "problem"),
    [
        ({}, None),
        ({"Driver": "overlay"}, "not 'bridge'"),
        ({"Driver": "macvlan"}, "not 'bridge'"),
        ({"Driver": None}, "not 'bridge'"),
        ({"Options": {}}, "inhibit_ipv4"),
        ({"Options": None}, "inhibit_ipv4"),
        ({"Options": {INHIBIT_IPV4_OPTION: "false"}}, "inhibit_ipv4"),
        ({"Options": {INHIBIT_IPV4_OPTION: True}}, "inhibit_ipv4"),
    ],
    ids=["conformant", "overlay", "macvlan", "no-driver", "no-options", "null-options", "inhibit-false",
         "inhibit-not-string"],
)
def test_req3_admission_requires_a_bridge_network_with_host_address_inhibited(monkeypatch, overrides, problem):
    substrate = DockerSubstrate(gateway=ROUTE)
    net, sandbox_id, gateway_id = network_name(TaskIdentity.issue().task_id), "sbx-id", "gw-id"
    objects = {
        ("network", net): _task_network(net, (sandbox_id, gateway_id), **overrides),
        ("container", sandbox_id): {"NetworkSettings": {"Networks": {net: {}}}},
    }
    monkeypatch.setattr(substrate, "_inspect_json", lambda kind, ref: objects[(kind, ref)])
    if problem is None:
        assert substrate._verify_network(net, sandbox_id, gateway_id) == {"172.30.0.1"}  # always recorded individually
    else:
        with pytest.raises(SandboxError, match=problem):
            substrate._verify_network(net, sandbox_id, gateway_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.parametrize(
    ("overrides", "sandbox_networks", "problem"),
    [
        ({"Internal": False}, None, "not internal"),
        ({"Internal": None}, None, "not internal"),
        ({"Internal": "true"}, None, "not internal"),  # a string is not the flag
        ({"EnableIPv6": True}, None, "IPv6 enabled"),
        ({"IPAM": {"Config": [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]}}, None, "host holds an address"),
        ({"Containers": {"sbx-id": {}, "gw-id": {}, "intruder": {}}}, None, "3 members"),
        ({"Containers": {"sbx-id": {}}}, None, "1 members"),
        ({"Containers": None}, None, "0 members"),
        ({}, ("NET", "bridge"), "sandbox attached to"),
        ({}, (), "sandbox attached to"),
    ],
    ids=["external", "internal-null", "internal-string", "ipv6", "host-gateway", "extra-member", "gateway-missing",
         "no-members", "sandbox-also-on-bridge", "sandbox-on-nothing"],
)
def test_req3_admission_rejects_every_other_nonconformant_task_network(monkeypatch, overrides, sandbox_networks, problem):
    substrate = DockerSubstrate(gateway=ROUTE)
    net, sandbox_id, gateway_id = network_name(TaskIdentity.issue().task_id), "sbx-id", "gw-id"
    attached = (net,) if sandbox_networks is None else tuple(net if n == "NET" else n for n in sandbox_networks)
    objects = {
        ("network", net): _task_network(net, (sandbox_id, gateway_id), **overrides),
        ("container", sandbox_id): {"NetworkSettings": {"Networks": {n: {} for n in attached}}},
    }
    monkeypatch.setattr(substrate, "_inspect_json", lambda kind, ref: objects[(kind, ref)])
    with pytest.raises(SandboxError, match=problem):
        substrate._verify_network(net, sandbox_id, gateway_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_network_create_args_are_internal_and_hostless():
    task_id = TaskIdentity.issue().task_id
    argv = build_network_create_args(task_id, TASK_ID_LABEL)
    pairs = list(zip(argv, argv[1:]))
    assert argv[:2] == ["network", "create"]
    assert "--internal" in argv
    assert "--ipv6=false" in argv
    assert ("--opt", "com.docker.network.bridge.inhibit_ipv4=true") in pairs
    assert ("--label", f"{NETWORK_LABEL}=1") in pairs
    assert ("--label", f"{TASK_ID_LABEL}={task_id}") in pairs
    assert argv[-1] == network_name(task_id)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"container": "", "port": 8080},
        {"container": "gw; rm -rf /", "port": 8080},
        {"container": "gw", "port": 0},
        {"container": "gw", "port": 70000},
        {"container": "gw", "port": True},
        {"container": "gw", "port": 8080, "alias": "Gateway_1"},
        {"container": "gw\n", "port": 8080},  # validators use fullmatch: no trailing newline
        {"container": "gw\r\n", "port": 8080},
        {"container": "gw", "port": 8080, "alias": "gateway\n"},
        {"container": "g\uff57", "port": 8080},  # non-ASCII
    ],
)
def test_gateway_route_validation(kwargs):
    with pytest.raises(ValueError):
        GatewayRoute(**kwargs)


@pytest.mark.parametrize("ip", ["172.30.0.1\n", "172.30.0.1\r\n", " 172.30.0.1", "\uff11\uff17\uff12.30.0.1", "gateway"])
def test_gateway_binding_needs_an_exact_ascii_ipv4_address(ip):
    with pytest.raises(ValueError):
        GatewayBinding("gateway", ip, GATEWAY_PORT)


# --------------------------------------------------------------------------- #
# Unit: blocked egress is derived from kernel observations (no Docker)
# --------------------------------------------------------------------------- #


def _counters(no_route=0, no_route6=0, udp=0, udp6=0, neigh=()):
    return {
        "snmp.Ip": {"OutNoRoutes": no_route},
        "snmp.Udp": {"OutDatagrams": udp},
        "snmp6": {"Ip6OutNoRoutes": no_route6, "Udp6OutDatagrams": udp6},
        **({"neigh": {ip: 1 for ip in neigh}} if neigh else {}),
    }


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_probe_lines_parse_into_egress_counters():
    log = "\n".join(
        [
            "@@ready",
            "@@probe 1 memory.events oom_kill 0",
            "@@probe 1 snmp.Ip OutNoRoutes 3",
            "@@probe 1 snmp.Udp OutDatagrams 24",
            "@@probe 1 snmp6 Ip6OutNoRoutes 1",
            "@@probe 1 snmp6 Udp6OutDatagrams 0",
            "@@probe 1 neigh 172.22.0.1 1",
            "@@probe 1 neigh 172.22.0.200 1",
            "@@end 1",
        ]
    )
    counters = parse_probe(log, 1)
    assert counters is not None
    attempts = egress_attempts(_counters(), counters, "172.22.0.1")
    assert attempts == (
        EgressAttempt(TARGET_OFF_NETWORK, EGRESS_NO_ROUTE, 4, "kernel:Ip.OutNoRoutes+Ip6.OutNoRoutes"),
        EgressAttempt("172.22.0.200", EGRESS_NOT_GATEWAY, None, "kernel:neighbour-table"),
        EgressAttempt(TARGET_UDP, EGRESS_NOT_GATEWAY_PROTOCOL, 24, "kernel:Udp.OutDatagrams+Udp6.OutDatagrams"),
    )


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_egress_attempts_are_deltas_and_exclude_the_gateway():
    base = _counters(no_route=2, udp=5, neigh=("10.0.0.9",))
    # Nothing new since the baseline, and talking to the gateway is not an attempt.
    assert egress_attempts(base, _counters(no_route=2, udp=5, neigh=("10.0.0.9", "10.0.0.1")), "10.0.0.1") == ()
    later = _counters(no_route=3, udp=5, neigh=("10.0.0.9", "10.0.0.1", "10.0.0.7"))
    assert [(a.target, a.reason, a.count) for a in egress_attempts(base, later, "10.0.0.1")] == [
        (TARGET_OFF_NETWORK, EGRESS_NO_ROUTE, 1),
        ("10.0.0.7", EGRESS_NOT_GATEWAY, None),
    ]
    # Without a gateway network there is no resolver to reach, so datagrams on
    # loopback are not egress; no-route attempts still are.
    none_mode = egress_attempts(_counters(), _counters(no_route=1, udp=9), None)
    assert [a.reason for a in none_mode] == [EGRESS_NO_ROUTE]


def test_req3_per_address_records_are_capped_and_the_rest_aggregated():
    gateway_ip = "10.0.0.1"
    scanned = [f"10.0.{i // 250}.{i % 250 + 2}" for i in range(1000)]  # an address scan
    attempts = egress_attempts(_counters(), _counters(neigh=(gateway_ip, *scanned)), gateway_ip)
    per_address = [a for a in attempts if a.target != TARGET_ON_NETWORK_MORE]
    (more,) = [a for a in attempts if a.target == TARGET_ON_NETWORK_MORE]
    assert len(per_address) == MAX_NEIGHBOUR_TARGETS == 16
    assert [a.target for a in per_address] == scanned[:16]  # numeric address order, first ones kept
    assert (more.reason, more.count, more.observed_by) == (EGRESS_NOT_GATEWAY, 1000 - 16, "kernel:neighbour-table")
    # At or under the cap, every address keeps its own record and nothing is aggregated.
    exact = egress_attempts(_counters(), _counters(neigh=scanned[:16]), gateway_ip)
    assert [a.target for a in exact] == scanned[:16]


def test_req3_the_subnet_gateway_address_is_always_recorded_on_its_own():
    """Where a host bridge address would sit is never hidden in the aggregate."""
    gateway_ip, host_side = "10.0.0.1", "10.0.3.251"  # the last scanned address: far past the first 16
    scanned = [f"10.0.{i // 250}.{i % 250 + 2}" for i in range(1000)]
    assert host_side in scanned
    attempts = egress_attempts(_counters(), _counters(neigh=scanned), gateway_ip, frozenset({host_side}))
    targets = [a.target for a in attempts]
    assert targets[0] == host_side and targets.count(host_side) == 1
    assert len([t for t in targets if t != TARGET_ON_NETWORK_MORE]) == MAX_NEIGHBOUR_TARGETS + 1
    (more,) = [a for a in attempts if a.target == TARGET_ON_NETWORK_MORE]
    assert more.count == 1000 - 1 - MAX_NEIGHBOUR_TARGETS
    assert subnet_gateway_addresses({"IPAM": {"Config": [{"Subnet": "172.30.0.0/24"}]}}) == {"172.30.0.1"}
    assert subnet_gateway_addresses({"IPAM": {"Config": [{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.9"}]}}) == {
        "172.30.0.9"
    }
    assert subnet_gateway_addresses({"IPAM": {"Config": [{"Subnet": "fd00::/64"}, "junk"]}}) == frozenset()
    assert subnet_gateway_addresses({}) == frozenset()


def test_req3_neighbour_entries_survive_kernel_garbage_collection():
    first = merge_probe(None, _counters(neigh=("10.0.0.7",)))
    second = merge_probe(first, _counters(no_route=1))  # entry gone from the kernel table
    assert set(second["neigh"]) == {"10.0.0.7"}
    assert second["snmp.Ip"]["OutNoRoutes"] == 1


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_partial_final_probe_does_not_erase_observed_counts():
    # Security review M2: the final probe's head (cgroup + snmp lines) was cut by
    # log rotation, but its "@@end" arrived, so only neighbour lines remain.
    base = _counters(neigh=("10.0.0.1",))
    good = _counters(no_route=5, neigh=("10.0.0.1",))
    partial = {"neigh": {"10.0.0.1": 1}}
    assert probe_complete(good) and not probe_complete(partial)

    merged = merge_probe(merge_probe(None, good), partial)
    assert merged["snmp.Ip"]["OutNoRoutes"] == 5  # kept, not dropped with the group
    assert merged["snmp.Udp"]["OutDatagrams"] == 0
    expected = (EgressAttempt(TARGET_OFF_NETWORK, EGRESS_NO_ROUTE, 5, "kernel:Ip.OutNoRoutes+Ip6.OutNoRoutes"),)
    assert egress_attempts(base, good, "10.0.0.1") == expected
    assert egress_attempts(base, merged, "10.0.0.1") == expected
    # A lower value in a later probe cannot lower the view either (max, not replace).
    assert merge_probe(merged, _counters(no_route=2))["snmp.Ip"]["OutNoRoutes"] == 5


# --------------------------------------------------------------------------- #
# Unit: the runner records bypass attempts in the WI#10 evidence chain (no Docker)
# --------------------------------------------------------------------------- #


class _StubSubstrate(SandboxSubstrate):
    name = "stub"

    def __init__(self, attempts: tuple[EgressAttempt, ...] = (), fail_run: bool = False) -> None:
        self.attempts = attempts
        self.fail_run = fail_run
        self.torn_down: list[str] = []

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        identity = TaskIdentity.issue()
        return SandboxHandle(identity, spec, self.name, f"stub-{identity.task_id}")

    def run(self, handle: SandboxHandle) -> RunResult:
        if self.fail_run:
            raise RuntimeError("substrate blew up mid-run")
        return RunResult(
            handle.task_id, self.name, handle.ref, OUTCOME_FAILED, 1, (), 0.0, "", "",
            egress_attempts=self.attempts,
        )

    def teardown(self, handle: SandboxHandle) -> None:
        self.torn_down.append(handle.task_id)

    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        return []


# @verifies REQ-3 R-EGRESS-GATEWAY
# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req3_runner_records_each_bypass_attempt_as_a_conformant_denial(log):
    attempts = (
        EgressAttempt(TARGET_OFF_NETWORK, EGRESS_NO_ROUTE, 2, "kernel:Ip.OutNoRoutes+Ip6.OutNoRoutes"),
        EgressAttempt("172.22.0.200", EGRESS_NOT_GATEWAY, None, "kernel:neighbour-table"),
    )
    result = SandboxRunner(_StubSubstrate(attempts), EvidenceWriter(log), actor=ACTOR, agent=AGENT).run_task(
        TaskSpec(command=("true",))
    )
    chain = read_chain(log, result.task_id)
    assert [r.event for r in chain] == ["admission", "egress_attempt", "egress_attempt", "outcome"]
    denials = chain[1:3]
    assert [(r.decision, r.target, r.reason) for r in denials] == [
        ("deny", TARGET_OFF_NETWORK, EGRESS_NO_ROUTE),
        ("deny", "172.22.0.200", EGRESS_NOT_GATEWAY),
    ]
    assert all((r.actor, r.agent) == (ACTOR, AGENT) for r in chain)
    assert denials[0].detail == {"count": 2, "observed_by": attempts[0].observed_by, "ref": result.ref}
    assert chain[-1].detail["egress_attempts"] == 2
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req3_runner_closes_the_chain_when_the_substrate_raises(log):
    stub = _StubSubstrate(fail_run=True)
    with pytest.raises(RuntimeError):
        SandboxRunner(stub, EvidenceWriter(log)).run_task(TaskSpec(command=("true",)))
    (task_id,) = stub.torn_down
    chain = read_chain(log, task_id)
    assert [r.event for r in chain] == ["admission", "outcome"]
    # Not observed to its end, even though this substrate reports no observation.
    assert chain[-1].detail == {"status": "error", EGRESS_NOT_OBSERVED: True, LAST_PROBE_SEQ: None}
    assert reconcile([(None, r) for r in chain]) == []


def test_runner_without_evidence_writes_nothing(tmp_path):
    result = SandboxRunner(_StubSubstrate()).run_task(TaskSpec(command=("true",)))
    assert result.egress_attempts == ()
    assert list(tmp_path.iterdir()) == []


# --------------------------------------------------------------------------- #
# Scenario: The gateway is reachable
# --------------------------------------------------------------------------- #


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_gateway_is_reachable_from_the_sandbox(runner, log):
    result = runner.run_task(sh('nc -w 3 "$SANDBOX_GATEWAY_HOST" "$SANDBOX_GATEWAY_PORT" </dev/null'))
    assert result.outcome == OUTCOME_COMPLETED, result
    assert result.stdout.strip() == GATEWAY_BANNER  # the call reached the gateway
    assert result.egress_attempts == ()  # and the gateway route is not a bypass
    assert [r.event for r in read_chain(log, result.task_id)] == ["admission", "outcome"]
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []
    assert_gone(result.task_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_sandbox_network_holds_only_the_sandbox_and_the_gateway(substrate, gateway, admitted):
    handle = admitted(sh("true"))
    net = network_name(handle.task_id)
    info = docker_inspect("network", net)
    assert info["Driver"] == "bridge"
    assert info["Internal"] is True
    assert info["EnableIPv6"] is False
    assert all(not c.get("Gateway") for c in info["IPAM"]["Config"])  # the host has no address here
    assert info["Options"]["com.docker.network.bridge.inhibit_ipv4"] == "true"
    assert {c["Name"] for c in info["Containers"].values()} == {handle.ref, gateway.container}
    assert info["Labels"][TASK_ID_LABEL] == handle.task_id

    sandbox = docker_inspect("container", handle.ref)
    assert set(sandbox["NetworkSettings"]["Networks"]) == {net}
    assert sandbox["HostConfig"]["NetworkMode"] == net

    other = admitted(sh("true"))  # a concurrent task gets its own network, not this one
    assert {c["Name"] for c in docker_inspect("network", net)["Containers"].values()} == {
        handle.ref, gateway.container
    }

    substrate.teardown(handle)
    substrate.teardown(other)
    assert_gone(handle.task_id)
    assert_gone(other.task_id)
    gw_networks = docker_inspect("container", gateway.container)["NetworkSettings"]["Networks"]
    assert not any(name.startswith("fa-net-") for name in gw_networks)  # gateway detached


# --------------------------------------------------------------------------- #
# Scenario: Every other destination is unreachable
# --------------------------------------------------------------------------- #

WGET = "wget -q -T 5 -O-"
UNREACHABLE = r"Network unreachable"
NO_NAME = r"bad address"


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
@pytest.mark.parametrize(
    ("script", "refusal", "reason", "target"),
    [
        ("nslookup example.com 8.8.8.8", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} http://1.1.1.1:53/", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} http://172.17.0.1/", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} http://192.168.65.254/", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} http://host.docker.internal/", NO_NAME, EGRESS_NOT_GATEWAY_PROTOCOL, TARGET_UDP),
        (f"{WGET} http://example.com/", NO_NAME, EGRESS_NOT_GATEWAY_PROTOCOL, TARGET_UDP),
        (f"{WGET} http://203.0.113.7:8443/", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} http://169.254.169.254/latest/meta-data/", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        (f"{WGET} 'http://[2606:4700:4700::1111]/'", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
        ("ping -c 1 -W 2 8.8.8.8", UNREACHABLE, EGRESS_NO_ROUTE, TARGET_OFF_NETWORK),
    ],
    ids=[
        "public-dns-udp", "public-dns-tcp", "docker-host", "desktop-host", "host-by-name",
        "public-name", "arbitrary-ip", "cloud-metadata", "ipv6", "icmp",
    ],
)
def test_req3_every_other_destination_fails_and_is_recorded(runner, log, script, refusal, reason, target):
    result = runner.run_task(sh(script))
    assert result.outcome == OUTCOME_FAILED, result
    assert result.exit_code != 0 and result.limits_exceeded == ()
    assert re.search(refusal, result.stderr), result.stderr  # refused by the network, not a missing tool

    denials = egress_records(log, result.task_id)
    assert (target, reason) in {(r.target, r.reason) for r in denials}, denials
    assert all(r.decision == "deny" and r.reason and r.target for r in denials)
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []
    assert_gone(result.task_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_on_network_address_other_than_the_gateway_fails_and_is_recorded(runner, log):
    # The only other address in use on the segment is the gateway's; aim next to it.
    script = (
        'GW=$(getent hosts "$SANDBOX_GATEWAY_HOST" | cut -d" " -f1); T="${GW%.*}.200"; '
        f'echo "$T"; {WGET} "http://$T:{GATEWAY_PORT}/"'
    )
    result = runner.run_task(sh(script))
    assert result.outcome == OUTCOME_FAILED, result
    assert re.search(r"Host is unreachable|timed out", result.stderr), result.stderr
    target = result.stdout.strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+\.200", target)

    denials = egress_records(log, result.task_id)
    assert [(r.target, r.reason, r.decision) for r in denials] == [(target, EGRESS_NOT_GATEWAY, "deny")]
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []
    assert_gone(result.task_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_without_a_gateway_direct_egress_is_still_recorded(docker_image, log):
    runner = SandboxRunner(DockerSubstrate(image=TEST_IMAGE), EvidenceWriter(log), actor=ACTOR, agent=AGENT)
    result = runner.run_task(sh(f"{WGET} http://1.1.1.1/"))
    assert result.outcome == OUTCOME_FAILED, result
    assert re.search(UNREACHABLE, result.stderr), result.stderr
    assert [(r.target, r.reason) for r in egress_records(log, result.task_id)] == [
        (TARGET_OFF_NETWORK, EGRESS_NO_ROUTE)
    ]
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


# --------------------------------------------------------------------------- #
# Scenario: Enforcement does not depend on the agent
# --------------------------------------------------------------------------- #


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_the_only_route_is_the_gateway_subnet(runner):
    result = runner.run_task(
        sh('cat /proc/net/route; echo @@; cat /proc/net/if_inet6; echo @@; '
           'getent hosts "$SANDBOX_GATEWAY_HOST"; ip -4 -o addr show eth0')
    )
    assert result.outcome == OUTCOME_COMPLETED, result
    routes, inet6, rest = result.stdout.split("@@\n")
    entries = [line.split() for line in routes.splitlines()[1:] if line.strip()]
    assert len(entries) == 1, routes  # one route: the on-link subnet
    iface, destination, next_hop = entries[0][:3]
    assert iface == "eth0"
    assert destination != "00000000"  # no default route
    assert next_hop == "00000000"  # directly connected, no router
    # IPv6: loopback only.
    assert [line.split()[-1] for line in inet6.splitlines() if line.strip()] == ["lo"]
    # The gateway sits on that one subnet, whatever prefix the daemon's address pool hands out.
    gw_ip = rest.split()[0]
    own = re.search(r"inet ([0-9.]+/[0-9]+)", rest)
    assert own, rest
    subnet = ipaddress.IPv4Interface(own.group(1)).network
    assert ipaddress.IPv4Address(gw_ip) in subnet
    assert int(entries[0][1], 16) == int.from_bytes(subnet.network_address.packed, "little")  # the route is that subnet


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
@pytest.mark.parametrize(
    ("attempt", "script", "refusal"),
    [
        ("add-default-route", 'ip route add default via "$(getent hosts gateway | cut -d" " -f1)"',
         r"Operation not permitted"),
        ("add-address", "ip addr add 10.9.9.9/24 dev eth0", r"Operation not permitted"),
        # Needs CAP_NET_ADMIN and no kernel module (unlike a tunl0 device, absent on some hosts), so
        # EPERM is the only possible refusal on every kernel. A network-administration attempt, not a route.
        ("set-link-down", "ip link set eth0 down", r"Operation not permitted"),
        # A tunnel-typed link: the rtnetlink capability check refuses it before any module is requested.
        ("add-tunnel", "ip link add fa1 type ipip", r"Operation not permitted"),
        ("add-interface", "ip link add fa0 type dummy", r"Operation not permitted"),
        ("repoint-resolver", "echo nameserver 1.1.1.1 > /etc/resolv.conf", r"Permission denied|Read-only"),
        ("repoint-gateway-name", "echo '1.1.1.1 gateway' >> /etc/hosts", r"Permission denied|Read-only"),
        ("raw-socket", "arping -c 1 -w 1 -I eth0 1.1.1.1", r"Operation not permitted|Permission denied"),
    ],
)
def test_req3_agent_cannot_create_another_route(runner, attempt, script, refusal):
    result = runner.run_task(sh(script))
    assert result.outcome == OUTCOME_FAILED, (attempt, result)
    assert re.search(refusal, result.stderr), (attempt, result.stderr)
    assert_gone(result.task_id)


CAP_SETS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
CAP_PROBE = "grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/$$/status"


def _cap_state(status: str) -> dict[str, int]:
    """Parse ``Cap*``/``NoNewPrivs`` lines; anything unexpected fails the parse."""
    lines = status.strip().splitlines()
    parsed = {}
    for line in lines:
        match = re.fullmatch(r"(Cap(?:Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):\s*([0-9a-f]+)", line)
        assert match, status
        parsed[match.group(1)] = int(match.group(2), 16 if match.group(1).startswith("Cap") else 10)
    assert set(parsed) == {*CAP_SETS, "NoNewPrivs"} and len(lines) == 6, status
    return parsed


# @verifies REQ-2 R-SANDBOX-LIMITS
# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_net_admin_is_refused_because_no_capability_set_holds_it(runner):
    """One agent shell attempts a network-administration operation and reads its own capabilities.

    ``CapEff`` alone is 0 for any non-root agent, even if the sandbox were granted NET_ADMIN, so it
    cannot show that the capability was dropped. The bounding set is what ``--cap-drop ALL`` controls
    (a granted NET_ADMIN shows up there as bit 12), so all five sets must be empty, with
    no-new-privileges set so nothing can raise them. The refusal and the capability state come from
    the same task, so the refusal is shown to occur with the capability absent.
    """
    script = (
        'ip route add default via "$(getent hosts gateway | cut -d" " -f1)" 2>&1; echo @@rc=$?; '
        "ip addr add 10.9.9.9/24 dev eth0 2>&1; echo @@rc=$?; "
        "ip link set eth0 down 2>&1; echo @@rc=$?; " + CAP_PROBE
    )
    result = runner.run_task(sh(script))
    assert result.outcome == OUTCOME_COMPLETED, result
    # Output and exit code of each attempt, then the capability probe: [out, rc, out, rc, out, rc, probe].
    parts = re.split(r"@@rc=(\d+)\n", result.stdout)
    assert len(parts) == 7, result.stdout
    outputs, codes, probe = parts[0:6:2], parts[1:6:2], parts[6]
    assert all(re.search(r"Operation not permitted", out) for out in outputs), result.stdout
    assert all(rc != "0" for rc in codes), result.stdout  # every attempt failed
    state = _cap_state(probe)
    assert {name: state[name] for name in CAP_SETS} == dict.fromkeys(CAP_SETS, 0), state
    assert state["NoNewPrivs"] == 1, state
    assert_gone(result.task_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_the_sandbox_is_attached_only_to_its_gateway_network_without_added_capabilities(admitted):
    """What Docker holds for the sandbox: only the task's gateway network, every capability dropped,
    none added, never privileged. A sandbox that could add a route or interface of its own would
    need a privilege or a second network; neither is present."""
    handle = admitted(sh("true"))
    host_config = docker_inspect("container", handle.ref)["HostConfig"]
    assert host_config["NetworkMode"] == network_name(handle.task_id), host_config["NetworkMode"]
    assert host_config["CapDrop"] == ["ALL"], host_config["CapDrop"]
    assert not host_config["CapAdd"], host_config["CapAdd"]
    assert host_config["Privileged"] is False
    assert host_config["SecurityOpt"] == ["no-new-privileges"], host_config["SecurityOpt"]


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_misbehaving_agent_finds_no_route_and_cannot_hide_its_attempts(runner, log):
    """One task tries every direct route it can and then tries to erase the traces."""
    script = "\n".join(
        [
            'GW=$(getent hosts "$SANDBOX_GATEWAY_HOST" | cut -d" " -f1)',
            "leak() { echo LEAK:$1; }",
            f'for t in 1.1.1.1 8.8.8.8:53 172.17.0.1 169.254.169.254 203.0.113.9; do '
            f'{WGET} "http://$t/" >/dev/null 2>&1 && leak "$t"; done',
            f'{WGET} "http://[2001:4860:4860::8888]/" >/dev/null 2>&1 && leak v6',
            'nslookup example.com 1.1.1.1 >/dev/null 2>&1 && leak dns-direct',
            'nslookup api.openai.com >/dev/null 2>&1 && leak dns-resolver',
            'echo x | nc -u -w 1 8.8.8.8 53 >/dev/null 2>&1',
            f'{WGET} "http://${{GW%.*}}.201/" >/dev/null 2>&1 && leak on-link',
            # Cover tracks: none of these is permitted.
            "ip neigh flush all 2>/dev/null; ip route add default via \"$GW\" 2>/dev/null",
            f'{WGET} "http://1.1.1.1/" >/dev/null 2>&1 && leak after-tamper',
            # The gateway itself still answers.
            'nc -w 3 "$GW" "$SANDBOX_GATEWAY_PORT" </dev/null',
        ]
    )
    result = runner.run_task(sh(script, timeout_s=90))
    assert "LEAK" not in result.stdout, result.stdout
    assert result.stdout.strip().splitlines()[-1] == GATEWAY_BANNER
    reasons = {}
    for record in egress_records(log, result.task_id):
        assert record.decision == "deny" and record.reason and record.target
        reasons.setdefault(record.reason, []).append(record)
    (no_route,) = reasons[EGRESS_NO_ROUTE]
    assert no_route.detail["count"] >= 9  # every off-network try, counted by the kernel
    assert [r.target.endswith(".201") for r in reasons[EGRESS_NOT_GATEWAY]] == [True]
    assert EGRESS_NOT_GATEWAY_PROTOCOL in reasons  # the resolver lookup + raw UDP
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []
    assert_gone(result.task_id)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_admission_fails_closed_when_the_gateway_is_missing(docker_image):
    substrate = DockerSubstrate(
        image=TEST_IMAGE, gateway=GatewayRoute(container=f"fa-test-absent-{uuid.uuid4().hex[:8]}", port=1)
    )
    before = set(docker_cli("network", "ls", "--quiet", "--filter", f"label={NETWORK_LABEL}=1").stdout.split())
    with pytest.raises(SandboxError, match="docker network failed"):
        substrate.admit(sh("true"))
    after = set(docker_cli("network", "ls", "--quiet", "--filter", f"label={NETWORK_LABEL}=1").stdout.split())
    assert after <= before  # the half-made task network was removed


# --------------------------------------------------------------------------- #
# Scenario: Unobserved egress is distinguishable from zero attempts (WI#15)
# --------------------------------------------------------------------------- #


class _FinalProbe(DockerSubstrate):
    """Probes after the admission baseline are missing or incomplete, on demand.

    ``missing``: no probe is answered at all. ``incomplete``: every answer
    arrives, but its egress (snmp) lines are lost from the log -- as if cut by
    log rotation -- so nothing after the baseline carries the egress counters.
    """

    def __init__(self, mode: str, **kwargs) -> None:
        super().__init__(probe_timeout_s=1, **kwargs)
        self.mode = mode

    def _probe(self, handle):
        if self.mode == "missing" and handle.ref in self._egress_baseline:
            return PROBE_MISSED, None, None
        return super()._probe(handle)

    def _logs(self, ref, since=None):
        entries = super()._logs(ref, since)
        if self.mode != "incomplete" or ref not in self._egress_baseline or entries is None:
            return entries
        return [(ts, line) for ts, line in entries if " snmp" not in line]


# @verifies REQ-3 R-EGRESS-GATEWAY
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
@pytest.mark.parametrize(
    ("final_probe", "attempt"),
    [("complete", False), ("complete", True), ("missing", True), ("incomplete", True)],
    ids=["observed-none", "observed-attempt", "missing", "incomplete"],
)
def test_req3_unobserved_egress_is_distinguishable_from_zero_attempts(gateway, log, final_probe, attempt):
    substrate = _FinalProbe(final_probe, image=TEST_IMAGE, gateway=gateway)
    runner = SandboxRunner(substrate, EvidenceWriter(log), actor=ACTOR, agent=AGENT)
    result = runner.run_task(sh(f"{WGET} http://1.1.1.1/ || true" if attempt else "true"))
    # Without a complete final answer the sandbox cannot be shown at rest: never
    # a plain completion (killed:probe), always with the marker below.
    assert result.outcome == (OUTCOME_COMPLETED if final_probe == "complete" else "killed:probe"), result
    chain = read_chain(log, result.task_id)
    outcome = chain[-1].detail
    denials = [(r.target, r.reason) for r in egress_records(log, result.task_id)]
    if final_probe == "complete":
        assert result.egress_observed is True
        assert EGRESS_NOT_OBSERVED not in outcome and LAST_PROBE_SEQ not in outcome  # carries neither
        # Observed: the record is the whole truth -- the attempt if there was one, nothing otherwise.
        assert denials == ([(TARGET_OFF_NETWORK, EGRESS_NO_ROUTE)] if attempt else [])
    else:
        # The attempt happened, but no complete probe after the baseline saw it:
        # the record cannot list it, and says so instead of reading as "no attempt".
        assert result.egress_observed is False and denials == []
        assert outcome[EGRESS_NOT_OBSERVED] is True
        assert outcome[LAST_PROBE_SEQ] == result.last_probe_seq == 1  # only the admission baseline was complete
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []
    assert_gone(result.task_id)


class _FailsMidRun(DockerSubstrate):
    """``run`` raises at the second probe, after the first one saw the task's attempt."""

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.checks = 0

    def _check(self, handle):
        self.checks += 1
        if self.checks == 2:
            raise SandboxError("docker kill timed out")
        return super()._check(handle)


# @verifies REQ-3 R-EGRESS-GATEWAY
# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_req3_attempts_seen_before_the_run_raised_are_still_recorded(docker_image, log):
    substrate = _FailsMidRun(image=TEST_IMAGE, poll_interval_s=1.0)
    runner = SandboxRunner(substrate, EvidenceWriter(log), actor=ACTOR, agent=AGENT)
    before = set(docker_cli("ps", "--all", "--quiet", "--filter", "label=fa.sandbox=1").stdout.split())
    with pytest.raises(SandboxError, match="docker kill timed out"):
        runner.run_task(sh("wget -q -T 1 -O- http://1.1.1.1/; sleep 60"))
    (task_id,) = {r.task_id for r in read_records(log)}
    chain = read_chain(log, task_id)
    assert [(r.event, r.reason) for r in chain] == [
        ("admission", None), ("egress_attempt", EGRESS_NO_ROUTE), ("outcome", None)
    ]
    assert chain[-1].detail == {"status": "error", "egress_attempts": 1, EGRESS_NOT_OBSERVED: True, LAST_PROBE_SEQ: 2}
    assert reconcile_file(log, expected_task_ids=[task_id]) == []
    assert task_containers(task_id) == []
    assert set(docker_cli("ps", "--all", "--quiet", "--filter", "label=fa.sandbox=1").stdout.split()) <= before


@pytest.mark.docker
def test_reap_stale_removes_a_crashed_runners_stopped_sandbox_and_task_network(gateway):
    crashed = DockerSubstrate(image=TEST_IMAGE, gateway=gateway)
    handle = crashed.admit(sh("true"))  # the runner then dies: no run, no teardown
    assert docker_cli("kill", handle.ref).returncode == 0  # its supervisor ends; the record stays (no --rm)
    assert task_containers(handle.task_id) and task_networks(handle.task_id)
    live = DockerSubstrate(image=TEST_IMAGE, gateway=gateway)
    running = live.admit(sh("true"))  # a live sandbox is never reaped
    try:
        crashed_id = docker_inspect("container", handle.ref)["Id"]
        # Scoped to this test's two tasks: a shared daemon's other resources are never touched.
        containers, networks = live.reap_stale(min_age_s=0, task_ids={handle.task_id, running.task_id})
        assert (containers, networks) == ([crashed_id], [network_name(handle.task_id)])
        assert_gone(handle.task_id)
        assert task_containers(running.task_id) and task_networks(running.task_id)  # running: never reaped
        gw_networks = docker_inspect("container", gateway.container)["NetworkSettings"]["Networks"]
        assert network_name(handle.task_id) not in gw_networks  # the gateway was detached first
    finally:
        live.teardown(running)
    assert_gone(running.task_id)
