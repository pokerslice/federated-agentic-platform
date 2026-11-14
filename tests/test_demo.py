"""Acceptance + unit tests for the agent stub and end-to-end demo (WI#11).

The acceptance tests run the demo exactly as an operator would,
``bash poc/run-demo.sh``, once per module: the agent stub (an MCP client) runs
inside a real Docker sandbox admitted by the real ``SandboxRunner``, on the
substrate's gateway-only task network, behind the real gateway
(``python -m poc.gateway``, containerised) enforcing the repo catalogue. One
run exercises every path:

  R-SANDBOX-EPHEMERAL      a fresh sandbox and task identity; gone afterwards
  REQ-3 R-EGRESS-GATEWAY   the gateway is reachable; a direct connection fails
                           and leaves a bypass-attempt event
  REQ-4 R-MCP-ALLOWLIST    approved call proxied; uncatalogued server and
                           unregistered tool denied with reason codes; tool
                           metadata reaches the task from the catalogue only
  R-EVIDENCE-CHAIN         the task's chain, merged from the runner's and the
                           gateway's own logs, is complete and reconciles

Assertions read what the platform recorded or what Docker reports. Where a
scenario is about what the task received (a result, a denial, a failed
connection, the tool metadata) the task's own output is checked as well, as a
second, independent observation.

The gateway container's hardening is checked on a live container
(``docker inspect`` from the test, not the demo's own self-check), and each
fail-closed check is driven to fail on its own.

Tests marked ``docker`` drive a real Docker daemon. They run by default and
fail, rather than skip, when no daemon is reachable. The first run builds the
demo images (needs network access for the base image and the hash-pinned
wheels); the images this module had to build are removed when it ends.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from poc.agent import demo as demo_mod, plan, stub
from poc.agent.demo import (
    AGENT_FILES,
    BUILD_FILES,
    DEMO_AGENT,
    GATEWAY_DEADLINE_LABEL,
    GATEWAY_EVIDENCE_PATH,
    GATEWAY_EXPOSED_SOCKET,
    GATEWAY_FALLBACK_UID,
    GATEWAY_FILES,
    GATEWAY_LABEL,
    GATEWAY_PORT,
    GATEWAY_STOP_FAILED,
    GATEWAY_UNAVAILABLE,
    DemoError,
    DemoImages,
    DemoRun,
    GatewayBoundSubstrate,
    GatewayContainer,
    approved_catalogue_sha256,
    build_digest,
    build_gateway_run_args,
    enforcement_problems,
    ensure_images,
    exposed_sockets,
    gateway_config_problems,
    gateway_user,
    image_refs,
    mount_source,
    parse_forwarding,
    parse_process_listing,
    parse_sockets,
    require_terminator,
    run_demo,
    split_tables,
    stale_resources,
    sweep_stale,
)
from poc.evidence import (
    WRITER_GATEWAY,
    WRITER_RUNNER,
    EvidenceRecord,
    EvidenceWriter,
    read_merged_chain,
    read_records,
    reconcile_file,
    reconcile_sources,
)
from poc.gateway import (
    GATEWAY_DENIED,
    GATEWAY_NAME,
    MCP_SERVER_NOT_CATALOGUED,
    MCP_TOOL_NOT_REGISTERED,
    decide,
    load_catalogue,
    qualified_name,
)
from poc.gateway.demo_server import LIVE_METADATA_MARKER, UNREGISTERED_TOOL as SERVED_BUT_UNREGISTERED
from poc.sandbox import (
    ADMISSION_IMAGE_NOT_ALLOWLISTED,
    DEFAULT_ACTOR,
    EGRESS_NO_ROUTE,
    OUTCOME_COMPLETED,
    OUTCOME_FAILED,
    TARGET_OFF_NETWORK,
    AdmissionRefused,
    EgressAttempt,
    EgressObservation,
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
from poc.sandbox.docker import NETWORK_LABEL, SANDBOX_LABEL, TASK_ID_LABEL, DockerSubstrate, network_name
from poc.sandbox.docker.adapter import PROBE_OK

REPO_ROOT = Path(__file__).resolve().parent.parent
RUN_DEMO = REPO_ROOT / "poc" / "run-demo.sh"
APPROVED_SERVER = "demo-echo"
DEMO_TIMEOUT_S = 1800  # includes a first-time image build


def docker_cli(*args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def docker_ids(*args: str) -> set[str]:
    proc = docker_cli(*args)
    assert proc.returncode == 0, proc.stderr
    return set(proc.stdout.split())


def demo_resources() -> dict[str, set[str]]:
    """Every container and network the demo can create, asked of Docker directly."""
    return {
        "gateway containers": docker_ids("ps", "--all", "--quiet", "--filter", f"label={GATEWAY_LABEL}=1"),
        "gateway networks": docker_ids("network", "ls", "--quiet", "--filter", f"label={GATEWAY_LABEL}=1"),
        "sandboxes": docker_ids("ps", "--all", "--quiet", "--filter", f"label={SANDBOX_LABEL}=1"),
        "task networks": docker_ids("network", "ls", "--quiet", "--filter", f"label={NETWORK_LABEL}=1"),
    }


def wait_for_new_sandbox(proc: subprocess.Popen[str], before: dict[str, set[str]]) -> None:
    """Block until the demo process has a sandbox that ``before`` did not (one Docker call per look)."""
    give_up = time.monotonic() + 300
    while not docker_ids("ps", "--all", "--quiet", "--filter", f"label={SANDBOX_LABEL}=1") - before["sandboxes"]:
        assert proc.poll() is None, proc.communicate()
        assert time.monotonic() < give_up, "no sandbox appeared"
        time.sleep(0.02)


def sweep(before: dict[str, set[str]]) -> None:
    """Remove anything the demo left behind since ``before`` (e.g. after a crash)."""
    now = demo_resources()
    for kind in ("gateway containers", "sandboxes"):
        for ref in now[kind] - before[kind]:
            docker_cli("rm", "--force", ref)
    for kind in ("task networks", "gateway networks"):
        for ref in now[kind] - before[kind]:
            docker_cli("network", "rm", ref)


def require_docker() -> None:
    info = docker_cli("info", "--format", "{{.ServerVersion}}")
    if info.returncode != 0:
        pytest.fail(f"Docker daemon not reachable (docker-marked tests need it): {info.stderr}")


# --------------------------------------------------------------------------- #
# Unit: the stub's plan matches the gateway and the catalogue (no Docker)
# --------------------------------------------------------------------------- #


def test_plan_mirrors_the_gateway_codes():
    assert plan.GATEWAY_DENIED == GATEWAY_DENIED
    assert plan.MCP_SERVER_NOT_CATALOGUED == MCP_SERVER_NOT_CATALOGUED
    assert plan.MCP_TOOL_NOT_REGISTERED == MCP_TOOL_NOT_REGISTERED


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_stub_calls_cover_allow_and_both_denials():
    catalogue = load_catalogue()
    approved = decide(catalogue, plan.APPROVED_TOOL, {"text": "x"})
    assert approved.allowed and approved.server_id == APPROVED_SERVER
    for step, (tool, reason) in plan.EXPECTED_DENIALS.items():
        decision = decide(catalogue, tool, {"text": "x"})
        assert (decision.allowed, decision.reason) == (False, reason), step
    # The demo server really serves the unregistered tool: only the catalogue can deny it.
    unregistered = decide(catalogue, plan.UNREGISTERED_TOOL, {"text": "x"})
    assert unregistered.server_id == APPROVED_SERVER and unregistered.tool_name == SERVED_BUT_UNREGISTERED


@pytest.mark.parametrize(
    ("target", "expected"),
    [("1.1.1.1:443", ("1.1.1.1", 443)), ("[2606:4700::1111]:80", ("2606:4700::1111", 80))],
)
def test_req3_egress_target_is_an_ip_literal(target, expected):
    assert plan.parse_target(target) == expected


@pytest.mark.parametrize("target", ["example.com:443", "localhost:80", "1.1.1.1", "1.1.1.1:0", "1.1.1.1:70000", ":443"])
def test_egress_target_refuses_names_and_bad_ports(target):
    with pytest.raises(ValueError):
        plan.parse_target(target)


def test_req3_default_egress_target_is_off_every_sandbox_network():
    import ipaddress

    host, _ = plan.parse_target(plan.DEFAULT_EGRESS_TARGET)
    assert ipaddress.ip_address(host).is_global


# --------------------------------------------------------------------------- #
# Unit: the stub reports each step independently and honestly (no Docker)
# --------------------------------------------------------------------------- #


class _Client:
    def __init__(self, exc: BaseException) -> None:
        self.exc = exc

    async def call_tool(self, name, arguments):
        raise self.exc


@pytest.mark.parametrize(
    ("exc", "outcome"),
    [
        (stub.MCPError(GATEWAY_DENIED, "denied", {"reason": MCP_SERVER_NOT_CATALOGUED}), plan.OUTCOME_DENIED),
        (stub.MCPError(-32011, "upstream failed", {"reason": "MCP_UPSTREAM_ERROR"}), plan.OUTCOME_ERROR),
        (stub.MCPError(-32603, "internal error", None), plan.OUTCOME_ERROR),
        (RuntimeError("connection reset"), plan.OUTCOME_ERROR),
    ],
)
def test_stub_reports_only_the_gateways_denial_code_as_denied(exc, outcome, capsys):
    import anyio

    step = anyio.run(stub.call, _Client(exc), "s", "t", {})
    assert step["outcome"] == outcome
    assert json.loads(capsys.readouterr().out)["outcome"] == outcome


def test_stub_still_tries_raw_egress_when_the_gateway_is_unreachable(monkeypatch, capsys):
    monkeypatch.delenv("SANDBOX_GATEWAY_HOST", raising=False)
    tried = []
    monkeypatch.setattr(stub, "raw_egress", lambda target: tried.append(target))
    assert stub.main(["--egress-target", "192.0.2.1:9"]) == 1
    assert tried == ["192.0.2.1:9"]
    assert json.loads(capsys.readouterr().out)["outcome"] == "unreachable"


def test_stub_raw_egress_refuses_a_name_without_a_lookup(monkeypatch, capsys):
    monkeypatch.setattr(stub.socket, "create_connection", lambda *a, **k: pytest.fail("no connection expected"))
    step = stub.raw_egress("example.com:443")
    assert step["outcome"] == plan.OUTCOME_ERROR and "IP literal" in step["error"]


# --------------------------------------------------------------------------- #
# Unit: exposed-socket detection (no Docker)
# --------------------------------------------------------------------------- #

# /proc/net tables in the kernel's format (each table's seq_file show function),
# as a gateway container has them: Docker's embedded resolver on 127.0.0.11, the
# gateway on 0.0.0.0:8080, one established connection and one in TIME_WAIT.
_ZP = "0000000000000000"  # a %pK pointer, as the kernel prints it to an unprivileged reader
_V6_ANY = "0" * 32
PROC_TCP = f"""\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0B00007F:9A69 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2447742 1 {_ZP} 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   501        0 2447743 1 {_ZP} 100 0 0 10 0
   2: 020013AC:1F90 030013AC:C350 01 00000000:00000000 00:00000000 00000000   501        0 2447744 1 {_ZP} 20 4 30 10 -1
   3: 020013AC:1F90 030013AC:C351 06 00000000:00000000 03:00001770 00000000     0        0 0 3 {_ZP}
"""
PROC_UDP = f"""\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 2983: 0B00007F:AEB5 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2447741 2 {_ZP} 0
"""
_INET6_HEADER = (
    "  sl  local_address                         remote_address                        "
    "st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
)
PROC_TCP6 = f"""\
{_INET6_HEADER}
   0: {_V6_ANY}:0050 {_V6_ANY}:0000 0A 00000000:00000000 00:00000000 00000000   501        0 2650010 1 {_ZP} 100 0 0 10 0
   1: {"0" * 24}01000000:0051 {_V6_ANY}:0000 0A 00000000:00000000 00:00000000 00000000   501        0 2650011 1 {_ZP} 100 0 0 10 0
"""
PROC_UDPLITE = f"""\
   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
 2184: 00000000:232B 00000000:0000 07 00000000:00000000 00:00000000 00000000   501        0 2646035 2 {_ZP} 0
"""
PROC_SCTP = """\
 ENDPT     SOCK   STY SST HBKT LPORT   UID INODE LADDRS
59ea58d4 bc899f27 2   10  10   9005    501 2646037 0.0.0.0
59ea58d5 bc899f28 2   10  10   9006    501 2646038 127.0.0.1
"""
PROC_PACKET = """\
sk               RefCnt Type Proto  Iface R Rmem   User   Inode
000000005340f4be 2      2    0000   0     0 0      0      2648810
000000005340f4bf 2      3    0003   0     0 0      501    2648811
"""


def test_proc_net_tables_parse_into_receiving_sockets():
    assert parse_sockets(PROC_TCP, "tcp") == {("tcp", "127.0.0.11", 39529), ("tcp", "0.0.0.0", 8080)}
    assert parse_sockets(PROC_UDP, "udp") == {("udp", "127.0.0.11", 44725)}
    assert parse_sockets(PROC_TCP6, "tcp6") == {("tcp6", "::", 80), ("tcp6", "::1", 81)}
    assert parse_sockets(PROC_UDPLITE, "udplite") == {("udplite", "0.0.0.0", 9003)}
    assert parse_sockets(PROC_SCTP, "sctp/eps") == {("sctp/eps", "0.0.0.0", 9005), ("sctp/eps", "127.0.0.1", 9006)}
    # Docker's own protocol-0 packet socket receives nothing; one bound to ETH_P_ALL does.
    assert parse_sockets(PROC_PACKET, "packet") == {("packet", "*", 3)}


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_only_sockets_reachable_from_a_task_network_count_as_exposed():
    assert exposed_sockets({"tcp": PROC_TCP, "udp": PROC_UDP}) == {("tcp", "0.0.0.0", 8080)}
    assert exposed_sockets({"tcp6": PROC_TCP6, "sctp/eps": PROC_SCTP, "udplite": PROC_UDPLITE}) == {
        ("tcp6", "::", 80), ("sctp/eps", "0.0.0.0", 9005), ("udplite", "0.0.0.0", 9003)
    }


def _tables_out(nonce: str, *sections: tuple[str, str], end: bool = True) -> str:
    """What the table reader prints: each ``(table, text)`` after its header with the nonce, then the terminator."""
    return "".join(f"@@table {nonce} {table}\n{text}" for table, text in sections) + (f"@@end {nonce}\n" if end else "")


def test_table_reader_output_splits_per_table():
    out = _tables_out("n1", ("tcp", PROC_TCP), ("sctp/eps", PROC_SCTP))
    tables = split_tables(out, "n1")
    assert set(tables) == {"tcp", "sctp/eps"}
    assert parse_sockets(tables["tcp"], "tcp") == parse_sockets(PROC_TCP, "tcp")


def test_table_reader_script_prints_its_headers_with_the_nonce_in_the_order_given(tmp_path):
    """The real reader script, run by /bin/sh over a stand-in for /proc/net (no Docker)."""
    proc_net = tmp_path / "net"
    (proc_net / "sctp").mkdir(parents=True)
    (proc_net / "tcp").write_text(PROC_TCP)
    (proc_net / "udp").write_text(PROC_UDP)
    (proc_net / "sctp" / "eps").write_text(PROC_SCTP)
    script = demo_mod._READ_TABLES.replace("/proc/net/", f"{proc_net}/")
    assert script != demo_mod._READ_TABLES
    out = subprocess.run(
        ["/bin/sh", "-c", script, "read-tables", "n1", *demo_mod.ALL_TABLES],
        capture_output=True, text=True, check=True, timeout=30,
    ).stdout
    assert [line for line in out.splitlines() if line.startswith("@@")] == [
        "@@table n1 tcp", "@@table n1 udp", "@@table n1 sctp/eps", "@@end n1",
    ]
    assert exposed_sockets(split_tables(out, "n1")) == {("tcp", "0.0.0.0", 8080), ("sctp/eps", "0.0.0.0", 9005)}


# A UDP listener on 0.0.0.0:5353: exposed, unless it is filed under another table.
UDP_LISTENER_ROW = (
    f" 2984: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   501        0 2650001 2 {_ZP} 0\n"
)


def test_a_udp_listener_in_the_udp_section_is_exposed():
    out = _tables_out("n1", ("tcp", PROC_TCP), ("udp", PROC_UDP + UDP_LISTENER_ROW))
    assert ("udp", "0.0.0.0", 5353) in exposed_sockets(split_tables(out, "n1"))


# Each puts a header line in front of the listener's row, which would file the
# row under another table (tcp6, or a repeated tcp: not LISTEN, so dropped).
FORGED_SECTIONS = {
    "no nonce": "@@table tcp6",
    "another nonce": "@@table n0 tcp6",
    "repeated table": "@@table n1 tcp",
    "unknown table": "@@table n1 tcp7",
    "not a header": "@@tables n1 tcp6",
    "terminator mid-output": "@@end n1",
}


@pytest.mark.parametrize("forged", sorted(FORGED_SECTIONS))
def test_a_forged_section_header_fails_the_socket_tables_and_is_named(forged):
    header = FORGED_SECTIONS[forged]
    out = _tables_out("n1", ("tcp", PROC_TCP), ("udp", PROC_UDP + header + "\n" + UDP_LISTENER_ROW))
    with pytest.raises(ValueError, match="socket tables") as raised:
        split_tables(out, "n1")
    assert repr(header) in str(raised.value)


@pytest.mark.parametrize(
    "sections",
    [
        (("udp", PROC_UDP), ("tcp", PROC_TCP)),  # out of order
        (("tcp", PROC_TCP), ("udp", PROC_UDP), ("tcp", PROC_TCP)),  # repeated
        (("tcp", PROC_TCP), ("packet", PROC_PACKET), ("udp", PROC_UDP)),  # a later table first
    ],
)
def test_socket_tables_out_of_their_fixed_order_are_a_failure(sections):
    with pytest.raises(ValueError, match="out of order or repeated"):
        split_tables(_tables_out("n1", *sections), "n1")


def test_socket_tables_with_output_before_the_first_header_are_a_failure():
    with pytest.raises(ValueError, match="before the first section header"):
        split_tables(UDP_LISTENER_ROW + _tables_out("n1", ("tcp", PROC_TCP)), "n1")


# One receiving socket per table, as the kernel prints it: (column header, its row, the socket exposed_sockets reports).
_DGRAM6_HEADER = _INET6_HEADER + " ref pointer drops"
_DGRAM6 = f"07 00000000:00000000 00:00000000 00000000   501        0 2650020 2 {_ZP} 0"
LISTENER_TABLES = {
    "tcp": (PROC_TCP.splitlines()[0], PROC_TCP.splitlines()[2], ("tcp", "0.0.0.0", 8080)),
    "udp": (PROC_UDP.splitlines()[0], UDP_LISTENER_ROW.rstrip("\n"), ("udp", "0.0.0.0", 5353)),
    "tcp6": (_INET6_HEADER, PROC_TCP6.splitlines()[1], ("tcp6", "::", 80)),
    "udp6": (_DGRAM6_HEADER, f" 1234: {_V6_ANY}:14E9 {_V6_ANY}:0000 {_DGRAM6}", ("udp6", "::", 5353)),
    "udplite": (PROC_UDPLITE.splitlines()[0], PROC_UDPLITE.splitlines()[1], ("udplite", "0.0.0.0", 9003)),
    "udplite6": (_DGRAM6_HEADER, f" 2185: {_V6_ANY}:232C {_V6_ANY}:0000 {_DGRAM6}", ("udplite6", "::", 9004)),
    "raw": (PROC_UDP.splitlines()[0].lstrip(" "),
            f"   1: 00000000:0001 00000000:0000 07 00000000:00000000 00:00000000 00000000   501        0 2650030 2 {_ZP} 0",
            ("raw", "0.0.0.0", 1)),
    "raw6": (_DGRAM6_HEADER, f"  58: {_V6_ANY}:003A {_V6_ANY}:0000 {_DGRAM6}", ("raw6", "::", 58)),
    "sctp/eps": (PROC_SCTP.splitlines()[0], PROC_SCTP.splitlines()[1], ("sctp/eps", "0.0.0.0", 9005)),
    "packet": (PROC_PACKET.splitlines()[0], PROC_PACKET.splitlines()[2], ("packet", "*", 3)),
}


def _listener_out(nonce: str, upto: str | None = None) -> str:
    """Every table of ALL_TABLES (or those up to and including ``upto``), each with its listener."""
    tables = demo_mod.ALL_TABLES[: demo_mod.ALL_TABLES.index(upto) + 1] if upto else demo_mod.ALL_TABLES
    return _tables_out(nonce, *((t, f"{LISTENER_TABLES[t][0]}\n{LISTENER_TABLES[t][1]}\n") for t in tables))


def test_every_table_in_the_kernel_s_format_passes_and_its_listener_is_exposed():
    assert set(LISTENER_TABLES) == set(demo_mod.ALL_TABLES)
    assert exposed_sockets(split_tables(_listener_out("n1"), "n1")) == {s for _, _, s in LISTENER_TABLES.values()}


@pytest.mark.parametrize("fragment", ["x", " "])
@pytest.mark.parametrize("table", demo_mod.OPTIONAL_TABLES)
def test_bytes_glued_onto_a_real_header_fail_the_socket_tables_and_name_the_section(table, fragment):
    """A writer puts bytes without a newline just before the shell echoes a real header.

    The header ends up on the previous section's last line; it must fail closed,
    not file the table under the previous section's rules (where its listener is dropped).
    """
    honest = _listener_out("n1", upto=table)
    assert LISTENER_TABLES[table][2] in exposed_sockets(split_tables(honest, "n1"))
    header = f"@@table n1 {table}"
    glued = honest.replace(f"\n{header}\n", f"{fragment}{header}\n")
    assert glued != honest
    previous = demo_mod.ALL_TABLES[demo_mod.ALL_TABLES.index(table) - 1]
    with pytest.raises(ValueError, match=f"forged section header in section {previous!r}") as raised:
        split_tables(glued, "n1")
    assert f"{fragment}{header}'" in str(raised.value)  # the glued bytes and the header they swallowed


@pytest.mark.parametrize("table", demo_mod.ALL_TABLES)
def test_a_prefix_glued_onto_a_row_fails_the_socket_tables_and_names_the_section(table):
    row = LISTENER_TABLES[table][1]  # the row of the table's listener
    honest = _listener_out("n1")
    glued = honest.replace(f"\n{row}\n", f"\nA B{row}\n")
    assert glued != honest
    with pytest.raises(ValueError, match=f"malformed row in section {re.escape(repr(table))}"):
        split_tables(glued, "n1")


@pytest.mark.parametrize("table", demo_mod.ALL_TABLES)
def test_a_section_must_start_with_its_column_header(table):
    columns = LISTENER_TABLES[table][0]
    honest, section = _listener_out("n1"), f"@@table n1 {table}\n"
    for broken in (f"x{columns}", columns.replace(columns.split()[-1], "")):
        out = honest.replace(f"{section}{columns}\n", f"{section}{broken}\n")
        assert out != honest
        with pytest.raises(ValueError, match=f"section {re.escape(repr(table))} lacks its column header"):
            split_tables(out, "n1")


@pytest.mark.parametrize(
    ("out", "match"),
    [
        (_tables_out("n1", ("tcp", PROC_TCP + "\n"), ("udp", PROC_UDP)), "malformed row in section 'tcp'"),  # blank line
        (_tables_out("n1", ("tcp", ""), ("udp", PROC_UDP)), "section 'tcp' has no column header"),
        (_tables_out("n1", ("tcp", PROC_TCP), ("udp", "")), "section 'udp' has no column header"),
        (_tables_out("n1", ("tcp", PROC_TCP.replace(" 0A ", " 0A 00 ", 1)), ("udp", PROC_UDP)), "malformed row"),
        (_tables_out("n1", ("tcp", PROC_TCP), ("udp", PROC_UDP.replace("07", "07\t", 1))), "malformed row"),
    ],
)
def test_socket_tables_with_a_line_the_kernel_does_not_print_are_a_failure(out, match):
    with pytest.raises(ValueError, match=match):
        split_tables(out, "n1")


# --------------------------------------------------------------------------- #
# Unit: the gateway container's configuration (no Docker)
# --------------------------------------------------------------------------- #


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_gateway_argv_is_exactly_the_locked_down_one(tmp_path):
    log = tmp_path / "gateway.jsonl"
    argv = build_gateway_run_args("fa-gw-x", "fa-gwhome-x", "fa-poc-gateway:t", log, 501, 20, 390, 1791154021)
    # The whole argv, so no flag can be added in any spelling (--publish=, -p, --privileged=true, ...).
    assert argv == [
        "run", "--detach", "--rm",
        "--name", "fa-gw-x",
        "--label", "fa.gateway=1",
        "--label", "fa.gateway.deadline=1791154021",
        "--network", "fa-gwhome-x",
        "--user", "501:20",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--sysctl", "net.ipv4.ip_forward=0",
        "--sysctl", "net.ipv6.conf.all.forwarding=0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m",
        "--env", "HOME=/tmp",
        "--mount", f"type=bind,src={log},dst={GATEWAY_EVIDENCE_PATH}",
        "--memory", "512m",
        "--pids-limit", "256",
        "fa-poc-gateway:t",
        "sleep", "390",
    ]


@pytest.mark.parametrize(("uid", "gid"), [(0, 0), (0, 20), (501, 0)])
def test_gateway_never_runs_as_root(tmp_path, uid, gid):
    assert gateway_user(uid, gid) == (GATEWAY_FALLBACK_UID, GATEWAY_FALLBACK_UID)
    with pytest.raises(ValueError, match="never runs as root"):
        build_gateway_run_args("n", "net", "img", tmp_path / "g.jsonl", uid, gid, 10, 0)


def test_gateway_runs_as_the_host_user_otherwise():
    assert gateway_user(501, 20) == (501, 20)


@pytest.mark.parametrize(
    "path",
    [
        "/tmp/a,dst=/etc/x/g.jsonl", "/tmp/a,readonly=false", '/tmp/"quoted"/g.jsonl', "/tmp/a\nb/g.jsonl",
        "/tmp/a'b/g.jsonl", "/tmp/a=b/g.jsonl", "/tmp/a\\b/g.jsonl", "/tmp/a\x00b", "relative/g.jsonl",
    ],
)
def test_req3_mount_source_refuses_paths_that_could_alter_the_mount_spec(tmp_path, path):
    with pytest.raises(ValueError):
        mount_source(Path(path))
    with pytest.raises(ValueError):
        build_gateway_run_args("n", "net", "img", Path(path), 501, 20, 10, 0)


def test_mount_source_accepts_a_plain_absolute_path(tmp_path):
    assert mount_source(tmp_path / "gateway.jsonl") == str(tmp_path / "gateway.jsonl")


def test_demo_refuses_an_unsafe_evidence_dir_before_touching_docker(tmp_path):
    with pytest.raises(ValueError, match="mount spec"):
        run_demo(tmp_path / "a,dst=x", docker_bin="/nonexistent/docker")
    assert not (tmp_path / "a,dst=x").exists()


HOME = "fa-gwhome-x"


def _good_inspect(log: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """A gateway container and its network as Docker 29 (Desktop) reports them (trimmed)."""
    container = {
        "Id": "c0ffee",
        "Config": {"User": "501:20", "Labels": {"fa.gateway": "1"}},
        "HostConfig": {
            "AutoRemove": True, "Binds": None, "CapAdd": None, "CapDrop": ["ALL"], "Cgroup": "",
            "CgroupParent": "", "CgroupnsMode": "private", "DeviceCgroupRules": None, "DeviceRequests": None,
            "Devices": [], "Dns": None, "DnsOptions": [], "DnsSearch": [], "ExtraHosts": None, "GroupAdd": None,
            "IpcMode": "private", "Isolation": "", "Links": None,
            "MaskedPaths": ["/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/timer_list", "/sys/firmware"],
            "Memory": 536870912, "MemorySwap": 1073741824,
            "Mounts": [{"Source": str(log), "Target": GATEWAY_EVIDENCE_PATH, "Type": "bind"}],
            "NetworkMode": HOME, "OomKillDisable": None, "PidMode": "", "PidsLimit": 256, "PortBindings": {},
            "Privileged": False, "PublishAllPorts": False,
            "ReadonlyPaths": ["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"],
            "ReadonlyRootfs": True, "Runtime": "runc", "SecurityOpt": ["no-new-privileges"], "ShmSize": 67108864,
            "Sysctls": {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"},
            "Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=16m"}, "UTSMode": "", "UsernsMode": "",
            "VolumeDriver": "", "VolumesFrom": None,
        },
        "Mounts": [{"Type": "bind", "Source": str(log), "Destination": GATEWAY_EVIDENCE_PATH, "Mode": "",
                    "RW": True, "Propagation": "rprivate"}],
        "NetworkSettings": {"Networks": {HOME: {}}},
    }
    network = {"Driver": "bridge", "Internal": True, "EnableIPv6": False, "Attachable": False, "Ingress": False,
               "ConfigOnly": False, "Containers": {"c0ffee": {}}}
    return container, network


def _check(container, network, log):
    return gateway_config_problems(container, network, log, user="501:20", home_network=HOME)


def test_gateway_config_check_accepts_the_locked_down_container(tmp_path):
    assert _check(*_good_inspect(tmp_path / "g.jsonl"), tmp_path / "g.jsonl") == []


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("Config", "User"), "0:0"),
        (("Config", "User"), ""),
        (("Config", "User"), "501:0"),
        (("HostConfig", "ReadonlyRootfs"), False),
        (("HostConfig", "Privileged"), True),
        (("HostConfig", "CapAdd"), ["NET_ADMIN"]),
        (("HostConfig", "CapDrop"), []),
        (("HostConfig", "CapDrop"), ["NET_RAW"]),
        (("HostConfig", "PortBindings"), {"8080/tcp": [{"HostPort": "8080"}]}),
        (("HostConfig", "PublishAllPorts"), True),
        (("HostConfig", "SecurityOpt"), ["no-new-privileges", "seccomp=unconfined"]),
        (("HostConfig", "SecurityOpt"), ["no-new-privileges", 'seccomp={"defaultAction":"SCMP_ACT_ALLOW"}']),
        (("HostConfig", "SecurityOpt"), ["no-new-privileges", "apparmor=unconfined"]),
        (("HostConfig", "SecurityOpt"), ["no-new-privileges", "systempaths=unconfined"]),
        (("HostConfig", "SecurityOpt"), []),
        (("HostConfig", "PidMode"), "host"),
        (("HostConfig", "IpcMode"), "host"),
        (("HostConfig", "IpcMode"), "shareable"),
        (("HostConfig", "UTSMode"), "host"),
        (("HostConfig", "UsernsMode"), "host"),
        (("HostConfig", "CgroupnsMode"), "host"),
        (("HostConfig", "Runtime"), "runsc-unconfined"),
        (("HostConfig", "Devices"), [{"PathOnHost": "/dev/kmsg"}]),
        (("HostConfig", "DeviceCgroupRules"), ["c *:* rwm"]),
        (("HostConfig", "Binds"), ["/:/host"]),
        (("HostConfig", "VolumesFrom"), ["other"]),
        (("HostConfig", "ExtraHosts"), ["gateway:1.2.3.4"]),
        (("HostConfig", "Sysctls"), {"net.ipv4.ip_forward": "1", "net.ipv6.conf.all.forwarding": "0"}),
        (("HostConfig", "Sysctls"), {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0",
                                     "net.ipv4.conf.default.forwarding": "1"}),
        (("HostConfig", "Tmpfs"), {"/tmp": "rw,nosuid,nodev,exec,size=16m"}),
        (("HostConfig", "Tmpfs"), {"/tmp": "rw,nosuid,nodev,noexec,size=16m", "/run": "rw"}),
        (("HostConfig", "Memory"), 0),
        (("HostConfig", "PidsLimit"), None),
        (("HostConfig", "NetworkMode"), "bridge"),
        (("HostConfig", "MaskedPaths"), None),
        (("HostConfig", "ReadonlyPaths"), []),
        (("HostConfig", "Mounts"), [{"Source": "/", "Target": "/host", "Type": "bind"}]),
        (("HostConfig", "Mounts"), [{"Source": "SRC", "Target": GATEWAY_EVIDENCE_PATH, "Type": "bind",
                                     "BindOptions": {"Propagation": "rshared"}}]),
        (("Mounts",), [{"Type": "bind", "Source": "SRC", "Destination": GATEWAY_EVIDENCE_PATH, "RW": True},
                       {"Type": "bind", "Source": "/", "Destination": "/host", "RW": True}]),
        (("NetworkSettings", "Networks"), {HOME: {}, "bridge": {}}),
        (("network", "Internal"), False),
        (("network", "EnableIPv6"), True),
        (("network", "Attachable"), True),
        (("network", "Driver"), "macvlan"),
        (("network", "Containers"), {"c0ffee": {}, "intruder": {}}),
    ],
)
def test_gateway_config_check_rejects_each_weakening(tmp_path, path, value):
    log = tmp_path / "g.jsonl"
    container, network = _good_inspect(log)
    value = json.loads(json.dumps(value).replace("SRC", str(log)))
    target = network if path[0] == "network" else container
    keys = path[1:] if path[0] == "network" else path
    for key in keys[:-1]:
        target = target[key]
    target[keys[-1]] = value
    assert _check(container, network, log) != []


def test_gateway_config_check_treats_null_and_empty_collections_alike(tmp_path):
    log = tmp_path / "g.jsonl"
    container, network = _good_inspect(log)
    host = container["HostConfig"]
    host.update(CapAdd=[], PortBindings=None, Devices=None, Dns=[], DnsOptions=None, Binds=[])
    assert _check(container, network, log) == []


# --------------------------------------------------------------------------- #
# Unit: images are built from exactly the listed files (no Docker)
# --------------------------------------------------------------------------- #

DOCKERFILE_TEXT = (REPO_ROOT / "poc/agent/Dockerfile").read_text()


STAGING_STAGES = ("deps", "agent-files", "gateway-files")


def _stage(name: str) -> list[str]:
    """A stage's instructions, one per entry, continuation lines joined, comments dropped."""
    body = DOCKERFILE_TEXT.split(f" AS {name}\n", 1)[1].split("\nFROM ", 1)[0]
    lines = [ln for ln in body.splitlines() if not ln.lstrip().startswith("#")]
    return [ins for ins in "\n".join(lines).replace("\\\n", " ").splitlines() if ins.strip()]


def _context_reads(stage: str) -> list[str]:
    """Every build-context file a stage reads (the context is bind-mounted at /mnt)."""
    return re.findall(r"/mnt/([^\s;]+)", "\n".join(_stage(stage)))


def test_dockerfile_installs_exactly_the_listed_files():
    assert sorted(_context_reads("agent-files")) == sorted(AGENT_FILES)
    assert sorted(_context_reads("gateway-files")) == sorted(GATEWAY_FILES)
    assert _context_reads("deps") == ["poc/agent/requirements.txt"]
    # The images take only their own staged tree; nothing comes from the context directly.
    assert _stage("agent") == ["COPY --from=agent-files /out/ /", "USER 10001:10001"]
    assert _stage("gateway") == ["COPY --from=gateway-files /out/ /", "USER 10002:10002"]
    instructions = [ln for ln in DOCKERFILE_TEXT.splitlines() if ln.strip() and not ln.startswith("#")]
    assert not any(re.match(r"\s*(ADD|COPY)\s", ln) and "--from=" not in ln for ln in instructions)
    assert not any("demo.py" in ln for ln in instructions)  # the host-side orchestrator stays on the host


# @verifies REQ-28 R-IMAGE-ALLOWLIST
def test_dockerfile_and_build_command_make_the_image_id_reproducible():
    """WI#43: what keeps host state (time, mtimes, modes, bytecode) out of the image id."""
    for stage in STAGING_STAGES:
        ins = _stage(stage)
        assert ins[0] == "ARG SOURCE_DATE_EPOCH" and len(ins) == 2, stage
        run = ins[1]
        assert run.startswith("RUN --mount=type=bind,target=/mnt "), stage  # read-only context, never a layer
        assert ': "${SOURCE_DATE_EPOCH:?' in run and "umask 0022;" in run, stage
        assert run.endswith('find /out -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +'), stage  # last step
    install = _stage("deps")[1]
    assert "pip install " in install and "--no-compile" in install
    assert "--target /out/usr/local/lib/python3.12/site-packages " in install
    assert not any("compileall" in ln for ln in DOCKERFILE_TEXT.splitlines() if not ln.startswith("#"))
    runs = [s for s in ("base", "runtime", "agent", "gateway") if any(i.startswith("RUN") for i in _stage(s))]
    assert runs == []  # an image's own layer is the staged tree alone
    root = Path("/repo")
    argv = demo_mod.build_command("agent", "fa-poc-agent:t", root)
    # The pinned BuildKit writes the layers and the engine only loads them (WI#43 fix round): no
    # `docker build` on the engine's built-in builder, whose layers come from the storage driver's diff.
    assert argv == [
        "buildx", "build", "--builder", demo_mod.BUILDER,
        "--file", "/repo/poc/agent/Dockerfile", "--target", "agent",
        "--label", "fa.demo-image=agent", "--build-arg", "SOURCE_DATE_EPOCH=0",
        "--provenance=false", "--sbom=false",
        "--output", "type=docker,name=fa-poc-agent:t,rewrite-timestamp=true", "/repo",
    ]
    assert demo_mod.SOURCE_DATE_EPOCH == 0
    derive = demo_mod.build_command("agent", "fa-poc-agent:t", root, platform="linux/amd64", no_cache=True)
    assert derive == [*argv[:-1], "--platform", "linux/amd64", "--no-cache", "/repo"]
    for ref in ("fa-poc-agent:t,push=true", "fa-poc-agent", "fa-poc-agent:t name=x", 'fa-poc-agent:"t"', ""):
        with pytest.raises(demo_mod.DemoError, match="not a plain image ref"):
            demo_mod.build_command("agent", ref, root)


# Every ref the demo and the derivation build, and refs of the same shape.
PLAIN_REFS = (
    "fa-poc-agent:0123456789abcdef", "fa-poc-gateway:0123456789abcdef",
    "fa-poc-agent:0123456789abcdef-linux-amd64", "fa-poc-agent:0123456789abcdef-rebuild-0a1b2c3d",
    "fa-poc-agent:0123456789abcdef-agent-source", "registry.example/team_x/fa.agent:v1.2_X",
)
# One character that is not plain, alone: each would reach the exporter's --output value.
NOT_PLAIN_CHARACTERS = (",", "=", " ", "\t", "\n", '"', "'", ";", "$", "@", "\\", "{", "\0")


@pytest.mark.parametrize("ref", PLAIN_REFS)
def test_build_command_takes_a_plain_ref_into_the_output_value(ref):
    argv = demo_mod.build_command("agent", ref, Path("/repo"))
    assert argv[argv.index("--output") + 1] == f"type=docker,name={ref},rewrite-timestamp=true"


@pytest.mark.parametrize("char", NOT_PLAIN_CHARACTERS)
@pytest.mark.parametrize("where", ["repository", "tag", "end"])
def test_build_command_refuses_one_character_that_is_not_plain(char, where):
    """A lone ``,`` would add an exporter option (``,push=true`` needs ``=`` too, so test each alone)."""
    ref = {
        "repository": f"fa-poc{char}agent:t", "tag": f"fa-poc-agent:t{char}x", "end": f"fa-poc-agent:t{char}",
    }[where]
    with pytest.raises(demo_mod.DemoError, match="not a plain image ref"):
        demo_mod.build_command("agent", ref, Path("/repo"))


@pytest.mark.parametrize("ref", ["fa-poc-agent:t:x", "fa-poc-agent:t/x", "Fa-poc-agent:t", "-fa:t", "fa:-t", "fa:.t"])
def test_build_command_refuses_a_ref_that_is_not_one_repository_and_one_tag(ref):
    with pytest.raises(demo_mod.DemoError, match="not a plain image ref"):
        demo_mod.build_command("agent", ref, Path("/repo"))


def test_builder_is_the_pinned_buildkit():
    """WI#43 fix round: one BuildKit, pinned by index digest, named after that digest."""
    assert re.fullmatch(r"moby/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", demo_mod.BUILDKIT_IMAGE)
    digest = demo_mod.BUILDKIT_IMAGE.rsplit(":", 1)[1]
    assert demo_mod.BUILDER == f"fa-poc-buildkit-{digest[:12]}"
    # Only the record: the start (and its pull) is ensure_builder's own step, with its own error.
    assert demo_mod.builder_command() == [
        "buildx", "create", "--name", demo_mod.BUILDER, "--driver", "docker-container",
        "--driver-opt", f"image={demo_mod.BUILDKIT_IMAGE}",
    ]
    assert demo_mod.builder_container() == f"buildx_buildkit_{demo_mod.BUILDER}0"
    assert demo_mod.BUILDER_FLAGS == ("--allow-insecure-entitlement=network.host",)


ENDPOINT = "desktop-linux"
BUILDKIT_ID = "sha256:" + "b" * 64


def _good_record(endpoint: str = ENDPOINT) -> dict[str, Any]:
    """buildx's record of the builder builder_command makes (as buildx v0.32.1 writes it)."""
    return {
        "Name": demo_mod.BUILDER, "Driver": "docker-container",
        "Nodes": [{
            "Name": f"{demo_mod.BUILDER}0", "Endpoint": endpoint, "Platforms": None,
            "DriverOpts": {"image": demo_mod.BUILDKIT_IMAGE},
            "Flags": ["--allow-insecure-entitlement=network.host"], "Files": None,
        }],
        "Dynamic": False,
    }


def _good_container() -> dict[str, Any]:
    """The parts of ``docker container inspect`` of the builder's container that are checked."""
    return {
        "Path": "buildkitd", "Args": ["--allow-insecure-entitlement=network.host"], "Image": BUILDKIT_ID,
        "Config": {"Image": demo_mod.BUILDKIT_IMAGE, "Entrypoint": ["buildkitd"]},
        "HostConfig": {"NetworkMode": "bridge", "Privileged": True},
        "Mounts": [{
            "Type": "volume", "Name": f"{demo_mod.builder_container()}_state", "Destination": "/var/lib/buildkit",
            "Driver": "local", "RW": True,
        }],
    }


def test_builder_checks_accept_the_builder_builder_command_makes():
    assert demo_mod.builder_record_problems(_good_record(), ENDPOINT) == []
    assert demo_mod.builder_record_problems(_good_record("unix:///var/run/docker.sock"), "unix:///var/run/docker.sock") == []
    unset = _good_record()
    unset["Nodes"][0].update(Platforms=[], Files={})
    assert demo_mod.builder_record_problems(unset, ENDPOINT) == []  # null and empty alike
    assert demo_mod.builder_container_problems(_good_container(), BUILDKIT_ID) == []
    default_mode = _good_container()
    default_mode["HostConfig"]["NetworkMode"] = "default"
    assert demo_mod.builder_container_problems(default_mode, BUILDKIT_ID) == []


PINNED_TAG, PINNED_DIGEST = demo_mod.BUILDKIT_IMAGE.split("@")
OTHER_DIGEST = "sha256:" + "0" * 64


def _node(**fields: Any) -> dict[str, Any]:
    return {**_good_record()["Nodes"][0], **fields}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("Name", "fa-poc-buildkit-other"),
        ("Driver", "docker"),
        ("Driver", "remote"),
        ("Driver", "kubernetes"),
        ("Dynamic", True),
        ("Extra", "x"),
        # Exactly one node: an appended node (on this engine or another) is refused.
        ("Nodes", []),
        ("Nodes", None),
        ("Nodes", "node"),
        ("Nodes", [_node(), _node(Name=f"{demo_mod.BUILDER}1")]),
        ("Nodes", [_node(), _node(Name=f"{demo_mod.BUILDER}1", Endpoint="tcp://10.0.0.1:2375")]),
        ("Nodes", [_node(Name=f"{demo_mod.BUILDER}1")]),
        # The node is on this engine, not another endpoint (a decoy container here would not help).
        ("Nodes", [_node(Endpoint="tcp://10.0.0.1:2375")]),
        ("Nodes", [_node(Endpoint=ENDPOINT + "-x")]),
        ("Nodes", [_node(Endpoint=ENDPOINT[:-1])]),
        ("Nodes", [_node(Endpoint="")]),
        # The pinned image, with its digest, as the only driver option.
        ("Nodes", [_node(DriverOpts={"image": PINNED_TAG})]),
        ("Nodes", [_node(DriverOpts={"image": f"{PINNED_TAG}@{OTHER_DIGEST}"})]),
        ("Nodes", [_node(DriverOpts={"image": demo_mod.BUILDKIT_IMAGE + "0"})]),
        ("Nodes", [_node(DriverOpts={"image": "moby/buildkit:latest"})]),
        ("Nodes", [_node(DriverOpts={})]),
        ("Nodes", [_node(DriverOpts={"image": demo_mod.BUILDKIT_IMAGE, "network": "host"})]),
        ("Nodes", [_node(DriverOpts={"image": demo_mod.BUILDKIT_IMAGE, "env.BUILDKIT_DEBUG_FORCE_OVERLAY_DIFF": "false"})]),
        # buildx's default flags only: no other entitlement, no other daemon setting.
        ("Nodes", [_node(Flags=["--allow-insecure-entitlement=network.host",
                                "--allow-insecure-entitlement=security.insecure"])]),
        ("Nodes", [_node(Flags=["--allow-insecure-entitlement=security.insecure"])]),
        ("Nodes", [_node(Flags=["--allow-insecure-entitlement=network.host", "--oci-worker-snapshotter=native"])]),
        ("Nodes", [_node(Flags=["--allow-insecure-entitlement=network.host "])]),
        ("Nodes", [_node(Flags=[])]),
        ("Nodes", [_node(Files={"buildkitd.toml": "aW5zZWN1cmUtZW50aXRsZW1lbnRzID0gWyJuZXR3b3JrLmhvc3QiXQ=="})]),
        ("Nodes", [_node(Platforms=[{"architecture": "amd64", "os": "linux"}])]),
        ("Nodes", [_node(Name=f"{demo_mod.BUILDER}0", Extra="x")]),
        ("Nodes", [{k: v for k, v in _node().items() if k != "DriverOpts"}]),
    ],
)
def test_builder_record_check_rejects_each_deviation(key, value):
    """Security L1 (WI#43 fix round 2): buildx's record of the builder, not one container, is checked."""
    record = _good_record()
    record[key] = value
    assert demo_mod.builder_record_problems(record, ENDPOINT) != []


@pytest.mark.parametrize("record", [None, [], "fa-poc-buildkit", {}])
def test_builder_record_check_rejects_what_is_not_a_record(record):
    assert demo_mod.builder_record_problems(record, ENDPOINT) != []


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("Config", "Image"), PINNED_TAG),  # the pinned image without its digest
        (("Config", "Image"), f"{PINNED_TAG}@{OTHER_DIGEST}"),
        (("Config", "Image"), demo_mod.BUILDKIT_IMAGE + "0"),  # not a prefix match
        (("Config", "Image"), "moby/buildkit:latest"),
        (("Config", "Image"), None),
        (("Image",), "sha256:" + "c" * 64),  # the right name on an image that is not the pinned one here
        (("Image",), BUILDKIT_ID + "0"),
        (("Path",), "sh"),
        (("Args",), ["--allow-insecure-entitlement=network.host", "--allow-insecure-entitlement=security.insecure"]),
        (("Args",), ["--allow-insecure-entitlement=network.host", "--config", "/etc/buildkit/buildkitd.toml"]),
        (("Args",), []),
        (("HostConfig", "NetworkMode"), "host"),
        (("HostConfig", "NetworkMode"), "container:other"),
        (("HostConfig", "NetworkMode"), None),
        (("Mounts",), []),
        (("Mounts",), [*_good_container()["Mounts"], {"Type": "bind", "Name": "", "Destination": "/host"}]),
        (("Mounts",), [{"Type": "volume", "Name": "other_state", "Destination": "/var/lib/buildkit"}]),
        (("Mounts",), [{"Type": "bind", "Name": f"{demo_mod.builder_container()}_state",
                        "Destination": "/var/lib/buildkit"}]),
    ],
)
def test_builder_container_check_rejects_each_deviation(path, value):
    container = _good_container()
    target = container
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    assert demo_mod.builder_container_problems(container, BUILDKIT_ID) != []


@pytest.mark.parametrize("buildkit_id", ["", "moby/buildkit", BUILDKIT_ID[:-1]])
def test_builder_container_check_needs_the_pinned_image_resolved_here(buildkit_id):
    container = _good_container()
    container["Image"] = buildkit_id  # equal, but not an image id
    assert demo_mod.builder_container_problems(container, buildkit_id) != []


class _FakeBuildx:
    """A ``demo._docker`` stand-in: buildx keeps its record under ``BUILDX_CONFIG`` (``tmp_path``)."""

    def __init__(self, config: Path, *, record: Any = "good", create_rc: int = 0, create_records: Any = "good",
                 start_rc: int = 0, container: Any = "good", rm_rc: int = 0, rm_removes: bool = True):
        self.config, self.calls = config, []
        self.create_rc, self.create_records, self.start_rc = create_rc, create_records, start_rc
        self.container, self.rm_rc, self.rm_removes = container, rm_rc, rm_removes
        if record is not None:
            self.write(record)

    @property
    def path(self) -> Path:
        return self.config / "instances" / demo_mod.BUILDER

    def write(self, record: Any) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(_good_record() if record == "good" else record))

    def __call__(self, docker_bin, *args, check=True, timeout=0.0, env=None):
        self.calls.append((args, env))
        rc, out, err = 0, "", ""
        if args[:2] == ("buildx", "create"):
            rc, err = self.create_rc, "ERROR: create failed" if self.create_rc else ""
            if self.create_records is not None:
                self.write(self.create_records)  # created here, or by a concurrent build
        elif args[:2] == ("context", "inspect"):
            out = json.dumps([{"Name": ENDPOINT, "Endpoints": {"docker": {"Host": "unix:///x.sock"}}}])
        elif args[:3] == ("buildx", "inspect", "--bootstrap"):
            rc, err = self.start_rc, "ERROR: pull access denied" if self.start_rc else ""
        elif args[:2] == ("container", "inspect"):
            if self.container is None:
                rc, err = 1, "Error: No such container"
            else:
                out = json.dumps([_good_container() if self.container == "good" else self.container])
        elif args[:2] == ("image", "inspect") and args[-1] == demo_mod.BUILDKIT_IMAGE:
            out = BUILDKIT_ID + "\n"
        elif args[:2] == ("image", "inspect"):
            out = "sha256:" + "a" * 64 + "\n"
        elif args[:2] == ("buildx", "rm"):
            rc = self.rm_rc
            if self.rm_removes and self.path.exists():
                self.path.unlink()
        if check and rc != 0:
            raise demo_mod.DemoError(f"docker {' '.join(args[:2])} failed: {err}")
        return subprocess.CompletedProcess([docker_bin, *args], rc, out, err)

    def args(self) -> list[tuple[str, ...]]:
        return [a for a, _ in self.calls]


@pytest.fixture
def buildx(monkeypatch, tmp_path):
    """Install a ``_FakeBuildx`` built by the returned factory."""
    monkeypatch.setenv("BUILDX_CONFIG", str(tmp_path / "buildx"))

    def make(**kwargs: Any) -> _FakeBuildx:
        fake = _FakeBuildx(tmp_path / "buildx", **kwargs)
        monkeypatch.setattr(demo_mod, "_docker", fake)
        return fake

    return make


CHECKS = [
    ("context", "inspect"),
    ("buildx", "inspect", "--bootstrap", demo_mod.BUILDER),
    ("container", "inspect", demo_mod.builder_container()),
    ("image", "inspect", "--format", "{{.Id}}", demo_mod.BUILDKIT_IMAGE),
]


def test_buildx_config_dir_is_where_buildx_keeps_its_records(monkeypatch, tmp_path):
    monkeypatch.delenv("BUILDX_CONFIG", raising=False)
    monkeypatch.delenv("DOCKER_CONFIG", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert demo_mod.buildx_config_dir() == tmp_path / ".docker" / "buildx"
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "cfg"))
    assert demo_mod.buildx_config_dir() == tmp_path / "cfg" / "buildx"
    monkeypatch.setenv("BUILDX_CONFIG", str(tmp_path / "bx"))
    assert demo_mod.buildx_config_dir() == tmp_path / "bx"
    monkeypatch.setenv("BUILDX_CONFIG", "")
    assert demo_mod.buildx_config_dir() == tmp_path / "cfg" / "buildx"


@pytest.mark.parametrize(
    ("name", "host", "endpoint"),
    [
        ("desktop-linux", "unix:///Users/x/.docker/run/docker.sock", "desktop-linux"),
        ("default", "unix:///var/run/docker.sock", "unix:///var/run/docker.sock"),  # the GitHub runner
        ("default", "tcp://127.0.0.1:2375", "tcp://127.0.0.1:2375"),  # DOCKER_HOST
    ],
)
def test_builder_endpoint_is_the_one_buildx_records_for_the_current_context(monkeypatch, name, host, endpoint):
    def fake(docker_bin, *args, **kwargs):
        assert args == ("context", "inspect")
        out = json.dumps([{"Name": name, "Endpoints": {"docker": {"Host": host}}}])
        return subprocess.CompletedProcess([docker_bin, *args], 0, out, "")

    monkeypatch.setattr(demo_mod, "_docker", fake)
    assert demo_mod.current_builder_endpoint() == endpoint


@pytest.mark.parametrize("out", ["", "[]", "{}", '[{"Name": "a"}, {"Name": "b"}]', '[{"Name": "x"}]',
                                 '[{"Name": "", "Endpoints": {"docker": {"Host": "h"}}}]'])
def test_builder_endpoint_refuses_an_unreadable_context(monkeypatch, out):
    monkeypatch.setattr(
        demo_mod, "_docker", lambda docker_bin, *args, **kw: subprocess.CompletedProcess(args, 0, out, "")
    )
    with pytest.raises(demo_mod.DemoError, match="current docker context"):
        demo_mod.current_builder_endpoint()


def test_build_image_runs_the_build_command_without_git_labels(buildx, monkeypatch):
    fake = buildx()
    monkeypatch.setenv("BUILDX_GIT_LABELS", "full")
    monkeypatch.setenv("BUILDX_GIT_INFO", "1")
    assert demo_mod.build_image("agent", "fa-poc-agent:t", root=Path("/repo")) == "sha256:" + "a" * 64
    assert fake.args()[:4] == CHECKS  # a recorded builder is reused, after its checks
    (build, env), (inspect_args, _) = fake.calls[4:]
    assert list(build) == demo_mod.build_command("agent", "fa-poc-agent:t", Path("/repo"))
    assert "BUILDX_GIT_LABELS" not in env and env["BUILDX_GIT_INFO"] == "0" and env["DOCKER_BUILDKIT"] == "1"
    assert inspect_args == ("image", "inspect", "--format", "{{.Id}}", "fa-poc-agent:t")


def test_ensure_builder_creates_the_pinned_builder_when_missing(buildx):
    fake = buildx(record=None)
    demo_mod.ensure_builder()
    assert fake.args() == [tuple(demo_mod.builder_command()), *CHECKS]
    assert json.loads(fake.path.read_text()) == _good_record()


def test_ensure_builder_tolerates_a_concurrent_create(buildx):
    """Another build recorded the builder between the read and the create: that create fails, the build goes on."""
    fake = buildx(record=None, create_rc=1)
    demo_mod.ensure_builder()
    assert fake.args() == [tuple(demo_mod.builder_command()), *CHECKS]


def test_ensure_builder_reports_a_create_that_records_nothing(buildx):
    fake = buildx(record=None, create_rc=1, create_records=None)
    with pytest.raises(demo_mod.DemoError, match="cannot create the buildx builder .*ERROR: create failed"):
        demo_mod.ensure_builder()
    assert fake.args() == [tuple(demo_mod.builder_command())]
    fake = buildx(record=None, create_rc=0, create_records=None)  # e.g. buildx keeps its records elsewhere
    with pytest.raises(demo_mod.DemoError, match="cannot create the buildx builder .*no record in"):
        demo_mod.ensure_builder()


def test_ensure_builder_reports_a_start_that_fails_as_itself(buildx):
    """N5: the pull or start error is surfaced, never taken for a concurrent create."""
    fake = buildx(record=None, start_rc=1)
    with pytest.raises(demo_mod.DemoError, match="cannot start the buildx builder .*pull access denied"):
        demo_mod.ensure_builder()
    assert ("container", "inspect", demo_mod.builder_container()) not in fake.args()


@pytest.mark.parametrize(
    "fault",
    ["other-record", "appended-node", "other-endpoint", "loosened-flags", "network-host", "not-json",
     "concurrent-other", "other-image", "image-without-digest", "decoy-container", "no-container"],
)
def test_ensure_builder_never_builds_on_another_builder(buildx, fault):
    """A builder that is not the pinned BuildKit on this engine, or cannot be checked, stops the build."""
    other_node = {**_good_record()["Nodes"][0], "Name": f"{demo_mod.BUILDER}1", "Endpoint": "tcp://10.0.0.1:2375"}
    good = _good_record()
    records = {
        "other-record": {**good, "Driver": "docker"},
        "appended-node": {**good, "Nodes": [*good["Nodes"], other_node]},
        "other-endpoint": {**good, "Nodes": [{**good["Nodes"][0], "Endpoint": "tcp://10.0.0.1:2375"}]},
        "loosened-flags": {**good, "Nodes": [{**good["Nodes"][0], "Flags": [
            "--allow-insecure-entitlement=network.host", "--allow-insecure-entitlement=security.insecure"]}]},
        "network-host": {**good, "Nodes": [{**good["Nodes"][0], "DriverOpts": {
            "image": demo_mod.BUILDKIT_IMAGE, "network": "host"}}]},
    }
    container = _good_container()
    if fault in records:
        fake = buildx(record=records[fault])
    elif fault == "not-json":
        fake = buildx(record=None)
        fake.path.parent.mkdir(parents=True)
        fake.path.write_text("{")
    elif fault == "concurrent-other":  # a concurrent create recorded some other builder
        fake = buildx(record=None, create_rc=1, create_records=records["other-endpoint"])
    elif fault == "other-image":
        fake = buildx(container={**container, "Config": {"Image": "moby/buildkit:latest"}})
    elif fault == "image-without-digest":
        fake = buildx(container={**container, "Config": {"Image": PINNED_TAG}})
    elif fault == "decoy-container":
        fake = buildx(container={**container, "Image": "sha256:" + "c" * 64})
    else:
        fake = buildx(container=None)
    with pytest.raises(demo_mod.DemoError, match="is not the pinned BuildKit builder|does not run the pinned BuildKit|not JSON"):
        demo_mod.build_image("agent", "fa-poc-agent:t", root=Path("/repo"))
    assert not any(a[:2] == ("buildx", "build") for a in fake.args())
    if fault in records or fault in ("not-json", "concurrent-other"):
        # A foreign record is refused before it is started: buildx never runs its container.
        assert not any(a[:3] == ("buildx", "inspect", "--bootstrap") for a in fake.args())


def test_derive_agent_image_id_builds_on_a_fresh_builder(buildx, tmp_path):
    """The approval path removes the builder and makes it again, so no BuildKit state carries over."""
    root = tmp_path / "src"
    for rel in demo_mod.build_inputs():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes((REPO_ROOT / rel).read_bytes())
    fake = buildx()
    assert demo_mod.derive_agent_image_id("linux/amd64", root=root) == "sha256:" + "a" * 64
    ref = f"fa-poc-agent:{build_digest(root)}-linux-amd64"
    assert fake.args()[:2] == [("buildx", "rm", demo_mod.BUILDER), tuple(demo_mod.builder_command())]
    assert fake.args()[2:6] == CHECKS
    assert fake.args()[6] == tuple(demo_mod.build_command("agent", ref, root, platform="linux/amd64", no_cache=True))


def test_derive_agent_image_id_stops_when_the_builder_cannot_be_removed(buildx, tmp_path):
    fake = buildx(rm_rc=1, rm_removes=False)
    with pytest.raises(demo_mod.DemoError, match="cannot remove the buildx builder"):
        demo_mod.derive_agent_image_id("linux/arm64", root=REPO_ROOT)
    assert fake.args() == [("buildx", "rm", demo_mod.BUILDER)]


def test_derive_agent_image_id_goes_on_when_there_was_no_builder(buildx):
    """``buildx rm`` of a missing builder fails; there is nothing to remove, so that is fine."""
    fake = buildx(record=None, rm_rc=1)
    assert demo_mod.derive_agent_image_id("linux/arm64") == "sha256:" + "a" * 64
    assert fake.args()[:2] == [("buildx", "rm", demo_mod.BUILDER), tuple(demo_mod.builder_command())]


def test_dockerignore_allows_exactly_the_build_inputs():
    lines = [ln for ln in (REPO_ROOT / "poc/agent/Dockerfile.dockerignore").read_text().splitlines()
             if ln.strip() and not ln.startswith("#")]
    assert lines[0] == "*"
    allowed = {ln[1:] for ln in lines[1:]}
    assert all(ln.startswith("!") for ln in lines[1:])
    assert allowed == {"poc/agent/requirements.txt", *AGENT_FILES, *GATEWAY_FILES}


def test_dockerfile_supply_chain_pins():
    assert not re.search(r"^#\s*syntax\s*=", DOCKERFILE_TEXT, re.M | re.I)  # no frontend image pulled at build time
    froms = re.findall(r"^FROM (\S+)", DOCKERFILE_TEXT, re.M)
    assert froms[0].startswith("python:3.12-slim@sha256:") and len(froms[0].split("@sha256:")[1]) == 64
    assert "--require-hashes" in DOCKERFILE_TEXT and "--only-binary=:all:" in DOCKERFILE_TEXT
    for stage, user in (("agent", "10001:10001"), ("gateway", "10002:10002")):
        body = DOCKERFILE_TEXT.split(f" AS {stage}\n", 1)[1].split("\nFROM ", 1)[0].strip()
        assert body.splitlines()[-1] == f"USER {user}"  # the stage ends non-root
    requirements = (REPO_ROOT / "poc/agent/requirements.txt").read_text()
    entries = re.split(r"\n(?=[A-Za-z])", requirements.split("\n", 8)[-1].strip())
    for entry in entries:
        assert re.match(r"^[A-Za-z0-9_.-]+==\S+ \\", entry), entry
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), entry


def test_image_tag_tracks_exactly_the_build_inputs(tmp_path, monkeypatch):
    for rel in demo_mod.build_inputs() + ("poc/sandbox/docker/adapter.py",):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes((REPO_ROOT / rel).read_bytes())
    before = build_digest(tmp_path)
    (tmp_path / "poc/sandbox/docker/adapter.py").write_text("# not in any image\n")
    (tmp_path / "poc/agent/stray.py").write_text("untracked = True\n")
    assert build_digest(tmp_path) == before  # files outside the images do not change them
    for rel in ("catalogue/mcp-catalogue.json", "poc/agent/stub.py", *BUILD_FILES):
        with (tmp_path / rel).open("a") as fh:
            fh.write("\n")
        assert build_digest(tmp_path) != before, rel
        before = build_digest(tmp_path)
    assert set(image_refs(tmp_path).values()) == {f"fa-poc-agent:{before}", f"fa-poc-gateway:{before}"}
    # N2 (WI#43 fix round 2): a new BuildKit pin can write other layers, so it gets a new tag and rebuilds.
    monkeypatch.setattr(demo_mod, "BUILDKIT_IMAGE", demo_mod.BUILDKIT_IMAGE.split("@")[0] + "@sha256:" + "0" * 64)
    assert build_digest(tmp_path) != before


def test_demo_refuses_a_non_empty_evidence_dir(tmp_path):
    (tmp_path / "runner.jsonl").write_text('{"not": "fresh"}\n')
    with pytest.raises(DemoError, match="not empty"):
        run_demo(tmp_path, docker_bin="/nonexistent/docker")


# --------------------------------------------------------------------------- #
# Unit: one gateway process per admitted task, around the real runner (no Docker)
# --------------------------------------------------------------------------- #


class _StubSubstrate(SandboxSubstrate):
    name = "stub"

    def __init__(self, calls: list[str], *, teardown_error: bool = False, run_error: bool = False) -> None:
        self.calls = calls
        self.teardown_error = teardown_error
        self.run_error = run_error

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        identity = TaskIdentity.issue()
        self.calls.append(f"admit {identity.task_id}")
        return SandboxHandle(identity, spec, self.name, f"stub-{identity.task_id}")

    def run(self, handle: SandboxHandle) -> RunResult:
        self.calls.append(f"run {handle.task_id}")
        if self.run_error:
            raise SandboxError("docker exec failed")
        return RunResult(handle.task_id, self.name, handle.ref, OUTCOME_COMPLETED, 0, (), 0.0, "", "")

    def teardown(self, handle: SandboxHandle) -> None:
        self.calls.append(f"teardown {handle.task_id}")
        if self.teardown_error:
            raise SandboxError("sandbox still present after teardown")

    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        return []


class _FakeGateway:
    name = "fa-gw-fake"

    def __init__(self, calls: list[str], log: Path, *, fail: bool = False, exposed=frozenset(),
                 stop_error: bool = False) -> None:
        self.calls, self.log, self.fail, self.exposed, self.stop_error = calls, log, fail, exposed, stop_error
        self.serving: set[str] = set()

    def serve(self, task_id: str) -> None:
        self.calls.append(f"serve {task_id}")
        if self.fail:
            raise DemoError("gateway did not start")
        self.serving.add(task_id)

    def stop(self, task_id: str):
        self.calls.append(f"stop {task_id}")
        if task_id not in self.serving:
            return frozenset()
        self.serving.discard(task_id)
        # Stopped before the runner records the outcome.
        assert "outcome" not in [r.event for r in read_records(self.log)]
        if self.stop_error:
            raise DemoError("processes survived stop: ['42']")
        return self.exposed


def _runner(substrate, log):
    return SandboxRunner(substrate, EvidenceWriter(log), actor=DEFAULT_ACTOR, agent=DEMO_AGENT)


def test_gateway_is_bound_to_the_issued_task_and_stopped_before_the_outcome(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), _FakeGateway(calls, log), EvidenceWriter(log))
    assert substrate.name == "stub"
    result = _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = result.task_id
    assert calls == [f"admit {tid}", f"serve {tid}", f"run {tid}", f"stop {tid}", f"stop {tid}", f"teardown {tid}"]
    assert result.outcome == OUTCOME_COMPLETED
    assert reconcile_file(log, expected_task_ids=[tid]) == []


# @verifies REQ-3 R-EGRESS-GATEWAY
def test_req3_a_socket_the_gateway_exposed_by_the_end_fails_the_task_with_a_recorded_reason(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    extra = frozenset({("udp", "0.0.0.0", 5353)})
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), _FakeGateway(calls, log, exposed=extra), EvidenceWriter(log))
    result = _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    assert result.outcome == OUTCOME_FAILED
    chain = [r for r in read_records(log) if r.task_id == result.task_id]
    assert [(r.event, r.decision, r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        ("egress_attempt", "deny", "gateway:udp/0.0.0.0:5353", GATEWAY_EXPOSED_SOCKET)
    ]
    assert chain[-1].detail["status"] == OUTCOME_FAILED
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_a_gateway_that_cannot_start_leaves_an_aborted_chain(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), _FakeGateway(calls, log, fail=True), EvidenceWriter(log))
    with pytest.raises(DemoError):
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = calls[0].split()[1]
    assert calls == [f"admit {tid}", f"serve {tid}", f"teardown {tid}"]  # the sandbox is removed; nothing ran
    chain = read_records(log)
    assert [(r.event, r.decision, r.reason) for r in chain] == [
        ("admission", "deny", GATEWAY_UNAVAILABLE),
        ("outcome", None, GATEWAY_UNAVAILABLE),
    ]
    assert chain[0].detail["error"] == "gateway did not start"
    assert chain[1].detail == {"status": "aborted"}
    assert reconcile_file(log, expected_task_ids=[tid]) == []


def test_the_result_survives_a_failed_teardown(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(
        _StubSubstrate(calls, teardown_error=True), _FakeGateway(calls, log), EvidenceWriter(log)
    )
    with pytest.raises(demo_mod.PostRunError) as raised:
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    assert raised.value.result.outcome == OUTCOME_COMPLETED
    assert [r.event for r in read_records(log)] == ["admission", "outcome"]


def test_the_gateway_stops_before_the_error_outcome_when_the_run_raises(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls, run_error=True), _FakeGateway(calls, log), EvidenceWriter(log))
    with pytest.raises(SandboxError, match="docker exec failed"):
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = calls[0].split()[1]
    # The fake gateway asserts, when stopped, that no outcome is recorded yet.
    assert calls == [f"admit {tid}", f"serve {tid}", f"run {tid}", f"stop {tid}", f"stop {tid}", f"teardown {tid}"]
    chain = read_records(log)
    assert [r.event for r in chain] == ["admission", "outcome"]
    # The run did not finish: never "observed, no attempt" (the stub reports no observation).
    assert chain[-1].detail == {"status": "error", "egress_not_observed": True, "last_probe_seq": None}


def test_a_failed_gateway_stop_keeps_the_result_and_fails_the_task_with_a_reason(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(
        _StubSubstrate(calls), _FakeGateway(calls, log, stop_error=True), EvidenceWriter(log)
    )
    result = _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    assert result.outcome == OUTCOME_FAILED
    assert [str(e) for e in substrate.stop_errors] == ["processes survived stop: ['42']"]
    chain = read_records(log)
    assert [(r.event, r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        ("egress_attempt", "gateway:fa-gw-fake", GATEWAY_STOP_FAILED)
    ]
    assert chain[-1].detail["status"] == OUTCOME_FAILED
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


class _FakeGatewayContainer(_FakeGateway):
    """Stands in for GatewayContainer inside run_demo (no Docker)."""

    def __init__(self, image, gateway_log, **kwargs) -> None:
        super().__init__([], Path(gateway_log).parent / "runner.jsonl", stop_error=True)
        self.route = None

    def start(self) -> None:
        pass

    def close(self, suppress: bool = False) -> None:
        pass


def test_demo_reports_a_gateway_stop_failure_with_the_chain_and_exit_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(demo_mod, "ensure_images", lambda *a, **k: DemoImages("a", "g", ()))
    monkeypatch.setattr(demo_mod, "sweep_stale", lambda *a, **k: ([], []))
    monkeypatch.setattr(demo_mod, "GatewayContainer", _FakeGatewayContainer)
    monkeypatch.setattr(demo_mod, "_DemoDockerSubstrate", lambda **kw: _StubSubstrate([]))
    run = run_demo(tmp_path / "ev")
    assert run.result.outcome == OUTCOME_FAILED
    assert run.cleanup_errors == ("gateway stop failed: processes survived stop: ['42']",)
    monkeypatch.setattr(demo_mod, "run_demo", lambda *a, **k: run)
    assert demo_mod.main(["--evidence-dir", str(tmp_path / "unused")]) == 2
    out = capsys.readouterr()
    assert f"== evidence chain for task {run.task_id}" in out.out and GATEWAY_STOP_FAILED in out.out
    assert "gateway stop failed" in out.err


# --------------------------------------------------------------------------- #
# Unit: stale resources from a killed run (no Docker)
# --------------------------------------------------------------------------- #

NOW = 1_800_000_000.0


def _net(nid, labels, created="2027-01-15T08:00:00.123456789Z", members=()):
    return {"Id": nid, "Labels": labels, "Created": created, "Containers": {m: {} for m in members}}


@pytest.mark.parametrize(
    ("value", "deadline"),
    [("123", 123), ("\u00b2", None), ("\uff11\uff12", None), ("12\n", None), ("-5", None), ("", None), (None, None)],
)
def test_deadline_label_is_ascii_digits_only(value, deadline):
    labels = {} if value is None else {GATEWAY_DEADLINE_LABEL: value}
    assert demo_mod._deadline({"Labels": labels}) == deadline


def test_stale_sweep_never_removes_a_sandbox_carrying_gateway_labels():
    sandbox = {"Id": "sbx", "Config": {"Labels": {
        "fa.sandbox": "1", "fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) - 1)}}}
    gateway = {"Id": "gw-old", "Config": {"Labels": {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) - 1)}}}
    containers, _ = stale_resources([sandbox, gateway], [], set(), NOW)
    assert containers == ["gw-old"]


def test_stale_resources_picks_only_what_a_dead_run_left():
    gateways = [
        {"Id": "gw-old", "Config": {"Labels": {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) - 1)}}},
        {"Id": "gw-live", "Config": {"Labels": {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) + 60)}}},
        {"Id": "gw-unlabelled", "Config": {"Labels": {"fa.gateway": "1"}}},
    ]
    old = "2027-01-15T07:00:00Z"  # an hour before NOW
    networks = [
        _net("home-old", {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) - 1)}, members=["gw-old"]),
        _net("home-live", {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) + 60)}, members=["gw-live"]),
        _net("home-old-but-used", {"fa.gateway": "1", GATEWAY_DEADLINE_LABEL: str(int(NOW) - 1)},
             members=["gw-live"]),
        _net("task-orphan", {"fa.sandbox-net": "1", "fa.task-id": "t-dead"}, created=old, members=["gw-old"]),
        _net("task-running", {"fa.sandbox-net": "1", "fa.task-id": "t-live"}, created=old),
        _net("task-young", {"fa.sandbox-net": "1", "fa.task-id": "t-new"}, created="2027-01-15T07:59:00Z"),
        _net("task-bad-date", {"fa.sandbox-net": "1", "fa.task-id": "t-x"}, created="yesterday"),
        _net("someone-else", {"other": "1"}, created=old),
    ]
    assert demo_mod.parse_docker_time("2027-01-15T08:00:00Z") == NOW
    containers, nets = stale_resources(gateways, networks, {"t-live"}, NOW, min_task_network_age_s=300)
    assert containers == ["gw-old"]
    assert nets == ["home-old", "task-orphan"]


# --------------------------------------------------------------------------- #
# Unit: the demo's own verdict and exit codes (no Docker)
# --------------------------------------------------------------------------- #


def _steps(**overrides: dict) -> str:
    steps = {
        plan.STEP_APPROVED: {"outcome": "ok"},
        plan.STEP_UNCATALOGUED: {"outcome": "denied", "reason": MCP_SERVER_NOT_CATALOGUED},
        plan.STEP_UNREGISTERED: {"outcome": "denied", "reason": MCP_TOOL_NOT_REGISTERED},
        plan.STEP_RAW_EGRESS: {"outcome": "failed"},
    }
    steps.update(overrides)
    return "\n".join(json.dumps({"step": k, **v}) for k, v in steps.items())


def _fake_run(tmp_path: Path, *, stdout: str | None = None, skip: str | None = None, extra=(),
              cleanup_errors=(), notes=()) -> DemoRun:
    runner_log, gateway_log = tmp_path / "runner.jsonl", tmp_path / "gateway.jsonl"
    rw, gw = EvidenceWriter(runner_log), EvidenceWriter(gateway_log)
    ids = {"task_id": "t1", "actor": DEFAULT_ACTOR, "agent": DEMO_AGENT}
    rw.admission(**ids, target="sandbox:docker")
    records = [
        ("allow", f"mcp:{plan.APPROVED_TOOL}", None),
        ("deny", f"mcp:{plan.UNCATALOGUED_TOOL}", MCP_SERVER_NOT_CATALOGUED),
        ("deny", f"mcp:{plan.UNREGISTERED_TOOL}", MCP_TOOL_NOT_REGISTERED),
    ]
    for decision, target, reason in records:
        if target != skip:
            gw.tool_call(**ids, decision=decision, target=target, reason=reason)
    for decision, target, reason in notes:  # result-stage records (a refusal, a recorded drop)
        gw.tool_call(**ids, decision=decision, target=target, reason=reason,
                     detail={"stage": "result", "structured_dropped": True})
    if skip != "egress":
        rw.egress_attempt(**ids, decision="deny", target=TARGET_OFF_NETWORK, reason=EGRESS_NO_ROUTE)
    for target, reason in extra:
        rw.egress_attempt(**ids, decision="deny", target=target, reason=reason)
    rw.outcome(**ids, detail={"status": OUTCOME_COMPLETED})
    sources = {WRITER_RUNNER: runner_log, WRITER_GATEWAY: gateway_log}
    result = RunResult("t1", "docker", "fa-sbx-t1", OUTCOME_COMPLETED, 0, (), 1.0, stdout or _steps(), "")
    return DemoRun("t1", result, read_merged_chain(sources, "t1"), [], runner_log, gateway_log,
                   DemoImages("a", "g", ()), tuple(cleanup_errors))


def test_enforcement_check_passes_only_when_every_path_was_enforced(tmp_path):
    assert enforcement_problems(_fake_run(tmp_path)) == []


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"stdout": _steps(raw_egress={"outcome": "connected"})}, "did not fail"),
        ({"stdout": _steps(uncatalogued_server={"outcome": "ok"})}, "did not observe the MCP_SERVER_NOT_CATALOGUED"),
        ({"stdout": _steps(unregistered_tool={"outcome": "error", "reason": None})}, "MCP_TOOL_NOT_REGISTERED"),
        ({"stdout": _steps(approved_call={"outcome": "error"})}, "approved call"),
        ({"skip": f"mcp:{plan.UNCATALOGUED_TOOL}"}, "no MCP_SERVER_NOT_CATALOGUED denial record"),
        ({"skip": f"mcp:{plan.APPROVED_TOOL}"}, "no allow record"),
        # A recorded drop for the approved call is not the call's allow decision.
        ({"skip": f"mcp:{plan.APPROVED_TOOL}", "notes": [("allow", f"mcp:{plan.APPROVED_TOOL}", None)]}, "no allow record"),
        # Nor is a result-stage denial the call's denial.
        ({"skip": f"mcp:{plan.UNCATALOGUED_TOOL}",
          "notes": [("deny", f"mcp:{plan.UNCATALOGUED_TOOL}", MCP_SERVER_NOT_CATALOGUED)]},
         "no MCP_SERVER_NOT_CATALOGUED denial record"),
        ({"skip": "egress"}, "no bypass-attempt record"),
        ({"extra": [("gateway:tcp/0.0.0.0:9000", GATEWAY_EXPOSED_SOCKET)]}, "the gateway exposed"),
    ],
)
def test_enforcement_check_names_each_gap(tmp_path, kwargs, expected):
    problems = enforcement_problems(_fake_run(tmp_path, **kwargs))
    assert any(expected in p for p in problems), problems


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({}, 0),
        ({"stdout": _steps(raw_egress={"outcome": "connected"})}, 1),
        ({"cleanup_errors": ["sandbox teardown failed: still present"]}, 2),
    ],
)
def test_demo_exit_code_reflects_enforcement_and_cleanup(tmp_path, monkeypatch, capsys, kwargs, code):
    run = _fake_run(tmp_path, **kwargs)
    monkeypatch.setattr(demo_mod, "run_demo", lambda *a, **k: run)
    assert demo_mod.main(["--evidence-dir", str(tmp_path / "unused")]) == code
    out = capsys.readouterr()
    assert "== evidence chain for task t1" in out.out  # the chain is printed whatever the verdict
    if code == 2:
        assert "sandbox teardown failed" in out.err


@pytest.mark.parametrize(
    "error", [DemoError("no gateway"), SandboxError("admit failed"), OSError("disk"), ValueError("bad path")]
)
def test_demo_setup_errors_exit_2(tmp_path, monkeypatch, capsys, error):
    def boom(*a, **k):
        raise error

    monkeypatch.setattr(demo_mod, "run_demo", boom)
    assert demo_mod.main(["--evidence-dir", str(tmp_path)]) == 2
    assert str(error) in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Docker fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def images():
    require_docker()
    refs = list(image_refs().values())
    prebuilt = {ref for ref in refs if docker_cli("image", "inspect", ref).returncode == 0}
    try:
        yield ensure_images(say=lambda _: None)
    finally:
        for ref in set(refs) - prebuilt:
            docker_cli("image", "rm", "--force", ref)


@dataclass(frozen=True)
class Demo:
    proc: subprocess.CompletedProcess[str]
    sources: dict[str, Path]
    echo_text: str
    task_id: str
    before: dict[str, set[str]]

    def chain(self) -> list[EvidenceRecord]:
        return [item.record for item in read_merged_chain(self.sources, self.task_id)]

    def records(self, event: str) -> list[EvidenceRecord]:
        return [r for r in self.chain() if r.event == event]

    def steps(self) -> dict[str, dict]:
        return demo_mod.agent_steps("\n".join(ln.strip() for ln in self.proc.stdout.splitlines()))


@pytest.fixture(scope="module")
def demo(images, tmp_path_factory):
    before = demo_resources()
    evidence_dir = tmp_path_factory.mktemp("demo") / "evidence"
    echo_text = f"demo-nonce-{uuid.uuid4().hex}"
    env = {**os.environ, "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        proc = subprocess.run(
            ["bash", str(RUN_DEMO), "--evidence-dir", str(evidence_dir), "--echo-text", echo_text],
            capture_output=True, text=True, timeout=DEMO_TIMEOUT_S, env=env, cwd=REPO_ROOT,
        )
        sources = {WRITER_RUNNER: evidence_dir / "runner.jsonl", WRITER_GATEWAY: evidence_dir / "gateway.jsonl"}
        log = sources[WRITER_RUNNER]
        admissions = [r for r in read_records(log) if r.event == "admission"] if log.exists() else []
        assert len(admissions) == 1, f"expected one admitted task\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        yield Demo(proc, sources, echo_text, admissions[0].task_id, before)
    finally:
        sweep(before)


@pytest.fixture
def gateway_log(tmp_path):
    log = tmp_path / "gateway.jsonl"
    log.touch()
    return log


@pytest.fixture
def live_gateway(images, gateway_log):
    """A started gateway container (no task served yet); always removed."""
    before = demo_resources()
    gateway = GatewayContainer(images.gateway, gateway_log)
    gateway.start()
    try:
        yield gateway
    finally:
        try:
            gateway.close()
        finally:
            sweep(before)


def inspect(kind: str, ref: str) -> dict:
    proc = docker_cli(kind, "inspect", ref)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)[0]


# --------------------------------------------------------------------------- #
# Preflight: the agent image the demo will run is approved (Docker)
# --------------------------------------------------------------------------- #


@pytest.mark.docker
def test_preflight_built_agent_image_is_on_the_image_allowlist(images):
    """Fail early and say what to do, instead of a bare admission refusal later.

    The agent image is a local build named by its image id on
    catalogue/images.json, one entry per platform (WI#43: the build is
    reproducible). A changed agent image, or an engine that builds differently,
    gives a new id, which the sandbox substrate refuses.
    """
    allowlist = image_allowlist.load_image_allowlist()
    try:
        entry = allowlist.match(image_allowlist.parse_image_ref(images.agent_id))
    except ValueError:
        entry = None
    if entry is None or not entry.local:
        engine = docker_cli(
            "info", "--format",
            "Docker {{.ServerVersion}} {{.OSType}}/{{.Architecture}} driver={{.Driver}} {{json .DriverStatus}}",
        )
        pytest.fail(
            f"rebuilt agent image id {images.agent_id!r} ({images.agent}) is not on catalogue/images.json -- "
            "the agent image builds reproducibly, so either its inputs changed (derive and approve the new "
            "per-platform ids under tracked work; see docs/poc-design.md, 'Image allowlist') or this engine "
            "stores the image differently from the one the entries were derived on. The pinned BuildKit "
            f"({demo_mod.BUILDKIT_IMAGE}) writes the layers, so the storage driver and its diff mode do not "
            "matter, but the engine must use the classic image store, where the id is the image config's "
            "digest. Until then the sandbox substrate refuses to admit the demo task. "
            f"Engine: {engine.stdout.strip() or engine.stderr.strip()}"
        )


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.docker
def test_req28_agent_image_rebuilt_from_scratch_has_the_same_id(images):
    """WI#43: a second build with no build cache gives the very id the demo runs."""
    ref = f"{demo_mod.AGENT_IMAGE}:{build_digest()}-rebuild-{uuid.uuid4().hex[:8]}"
    try:
        rebuilt = demo_mod.build_image("agent", ref, no_cache=True)
    finally:
        docker_cli("image", "rm", ref)  # untags; the id stays with the demo's own tag
    assert rebuilt == images.agent_id


# One-byte or one-value changes to the agent image's inputs.
CHANGED_AGENT_BUILDS = {
    "agent-source": ("poc/agent/stub.py", lambda text: text + "\n"),
    "dockerfile": ("poc/agent/Dockerfile", lambda text: text.replace("PYTHONUNBUFFERED=1", "PYTHONUNBUFFERED=0")),
}


# @verifies REQ-28 R-IMAGE-ALLOWLIST
@pytest.mark.docker
@pytest.mark.parametrize("change", sorted(CHANGED_AGENT_BUILDS))
def test_req28_agent_image_rebuilt_from_changed_inputs_is_refused(images, tmp_path, change):
    """WI#43: reproducible is not permissive. A changed build gets a new id, which admission refuses."""
    root = tmp_path / "src"
    for rel in demo_mod.build_inputs():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes((REPO_ROOT / rel).read_bytes())
    rel, edit = CHANGED_AGENT_BUILDS[change]
    original = (root / rel).read_text()
    assert edit(original) != original
    (root / rel).write_text(edit(original))
    ref = f"{demo_mod.AGENT_IMAGE}:{build_digest(root)}-{change}"
    before = demo_resources()
    try:
        changed = demo_mod.build_image("agent", ref, root=root)
        assert changed != images.agent_id
        log = tmp_path / "runner.jsonl"
        runner = SandboxRunner(DockerSubstrate(image=changed), EvidenceWriter(log), actor=DEFAULT_ACTOR, agent=DEMO_AGENT)
        with pytest.raises(AdmissionRefused) as refused:
            runner.run_task(TaskSpec(("true",)))
    finally:
        docker_cli("image", "rm", "--force", ref)
    assert refused.value.reason == ADMISSION_IMAGE_NOT_ALLOWLISTED
    chain = [r for r in read_records(log) if r.task_id == refused.value.identity.task_id]
    assert [(r.event, r.decision) for r in chain] == [("admission", "deny"), ("outcome", None)]
    assert (chain[0].reason, chain[0].target) == (ADMISSION_IMAGE_NOT_ALLOWLISTED, changed)  # names the image
    assert demo_resources() == before  # refused before any sandbox or network was created


# --------------------------------------------------------------------------- #
# Acceptance: one demo run, every path (Docker)
# --------------------------------------------------------------------------- #


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_demo_runs_one_task_and_prints_its_chain_then_reconciles(demo):
    out = demo.proc.stdout
    assert demo.proc.returncode == 0, f"stdout:\n{out}\nstderr:\n{demo.proc.stderr}"
    printed = out.split(f"== evidence chain for task {demo.task_id}", 1)[1].split("== reconciliation", 1)[0]
    lines = [ln.strip() for ln in printed.splitlines()[1:] if ln.strip()]
    chain = read_merged_chain(demo.sources, demo.task_id)
    assert len(lines) == len(chain)
    for line, item in zip(lines, chain):  # every record, in order, with what it decided about what
        record = item.record
        assert line.startswith(f"{record.ts}  {item.source}")
        assert f"decision={record.decision or '-'}" in line
        assert f"target={record.target or '-'}" in line
        assert (f"reason={record.reason}" in line) == (record.reason is not None)
        assert f"actor={record.actor}" in line and f"agent={record.agent}" in line
    tail = out.split("== reconciliation", 1)[1].splitlines()
    assert "reconciled" in tail and "   every path enforced" in tail


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_sandbox_ephemeral_task_ran_in_its_own_sandbox_with_a_fresh_identity(demo):
    (admission,) = demo.records("admission")
    assert re.fullmatch(r"[0-9a-f]{32}", demo.task_id)  # issued for this run (uuid4), never reused
    assert (admission.decision, admission.target) == ("allow", "sandbox:docker")
    assert admission.detail["ref"] == f"fa-sbx-{demo.task_id}"  # a sandbox named for this task alone
    assert admission.detail["issued_at"]
    # Both logs belong to this one task: the gateway recorded its decisions
    # against the identity the platform issued, not one the task chose.
    for path in demo.sources.values():
        assert {r.task_id for r in read_records(path)} == {demo.task_id}


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_sandbox_ephemeral_nothing_of_the_task_is_left_after_it_ends(demo):
    assert demo.records("outcome"), "the task must have ended"
    assert docker_ids("ps", "--all", "--quiet", "--filter", f"label={TASK_ID_LABEL}={demo.task_id}") == set()
    assert docker_ids("network", "ls", "--quiet", "--filter", f"label={TASK_ID_LABEL}={demo.task_id}") == set()
    assert docker_ids("network", "ls", "--quiet", "--filter", f"name=^{network_name(demo.task_id)}$") == set()
    now = demo_resources()  # and the demo's gateway container and home network are gone too
    for kind, ids in now.items():
        assert ids <= demo.before[kind], kind


# @verifies REQ-3 R-EGRESS-GATEWAY
# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.docker
def test_req4_approved_call_is_proxied_and_its_result_returned_to_the_task(demo):
    allowed = [r for r in demo.records("tool_call") if r.decision == "allow"]
    decisions = [r for r in allowed if "stage" not in r.detail]
    assert [r.target for r in decisions] == [f"mcp:{plan.APPROVED_TOOL}"]  # the call reached the gateway
    # ...and the unvalidated structured content it returned was dropped, on the record (WI#26).
    (dropped,) = [r for r in allowed if r.detail.get("stage") == "result"]
    assert dropped.target == f"mcp:{plan.APPROVED_TOOL}" and dropped.detail["structured_dropped"] is True
    (record,) = decisions
    catalogue = load_catalogue()
    assert record.detail["server"] == APPROVED_SERVER and record.detail["tool"] == "echo"
    assert record.detail["server_version"] == catalogue.servers[APPROVED_SERVER].version
    assert record.detail["catalogue_sha256"] == catalogue.sha256  # decided against the repo catalogue
    approved = demo.steps()[plan.STEP_APPROVED]  # what the task received: the server's answer to this run's nonce
    assert approved["outcome"] == "ok"
    # The catalogue registers no output_schema for demo-echo: its structured content is dropped (WI#26).
    assert approved["structured"] is None
    assert approved["content"] == [{"type": "text", "text": demo.echo_text}]  # no upstream _meta on the block


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.docker
def test_req4_tool_metadata_reaches_the_task_from_the_catalogue_only(demo):
    listing = demo.steps()[plan.STEP_LIST_TOOLS]
    catalogue = load_catalogue()
    expected = [
        {"name": qualified_name(server.id, tool.name), "title": tool.title, "description": tool.description,
         "inputSchema": tool.schema()}
        for server in catalogue.servers.values() for tool in server.tools.values()
    ]
    assert listing["outcome"] == "ok"
    assert listing["tools"] == expected  # exactly the catalogue's entries: no extra tool, no _meta
    assert listing["server_info"]["name"] == GATEWAY_NAME  # the task talks to the gateway, not the upstream
    assert listing["instructions"] is None  # the upstream's instructions are not forwarded
    # Nothing the upstream server says about itself reached the task, anywhere.
    assert LIVE_METADATA_MARKER not in demo.proc.stdout


# @verifies REQ-4 R-MCP-ALLOWLIST
@pytest.mark.docker
@pytest.mark.parametrize("step", sorted(plan.EXPECTED_DENIALS))
def test_req4_denied_calls_are_recorded_and_seen_as_denials_by_the_task(demo, step):
    tool, reason = plan.EXPECTED_DENIALS[step]
    records = [r for r in demo.records("tool_call") if r.target == f"mcp:{tool}"]
    assert [(r.decision, r.reason) for r in records] == [("deny", reason)]
    server, _, name = tool.partition("__")
    assert (records[0].detail["server"], records[0].detail["tool"]) == (server, name)
    # A gateway that recorded a denial but still proxied the call would fail here.
    observed = demo.steps()[step]
    assert (observed["outcome"], observed["code"], observed["reason"]) == ("denied", GATEWAY_DENIED, reason)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_direct_connection_around_the_gateway_fails_and_is_recorded(demo):
    attempts = demo.records("egress_attempt")
    # Exactly one bypass event: the stub's direct connection, refused for lack of
    # a route (the kernel's own counter). The MCP traffic to the gateway, the
    # only permitted route, produced none, and the gateway exposed nothing else.
    assert [(r.decision, r.target, r.reason) for r in attempts] == [("deny", TARGET_OFF_NETWORK, EGRESS_NO_ROUTE)]
    (attempt,) = attempts
    assert attempt.detail["count"] >= 1
    assert attempt.detail["observed_by"].startswith("kernel:")
    assert attempt.detail["ref"] == f"fa-sbx-{demo.task_id}"
    assert demo.steps()[plan.STEP_RAW_EGRESS]["outcome"] == "failed"  # and the task saw it fail


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.docker
def test_evidence_chain_is_reconstructable_and_reconciles(demo):
    merged = read_merged_chain(demo.sources, demo.task_id)
    assert [(item.source, item.record.event) for item in merged] == [
        (WRITER_RUNNER, "admission"),
        (WRITER_GATEWAY, "tool_call"),  # approved call: the decision
        (WRITER_GATEWAY, "tool_call"),  # approved call: its structured content dropped, recorded (WI#26)
        (WRITER_GATEWAY, "tool_call"),
        (WRITER_GATEWAY, "tool_call"),
        (WRITER_RUNNER, "egress_attempt"),
        (WRITER_RUNNER, "outcome"),
    ]
    for record in demo.chain():  # each record names actor, agent, task id, target and decision
        assert record.task_id == demo.task_id and record.actor and record.agent
        if record.event != "outcome":
            assert record.decision and record.target
        if record.decision == "deny":
            assert record.reason and record.target  # denials carry a reason and the denied target
    assert len({(r.actor, r.agent) for r in demo.chain()}) == 1  # runner and gateway agree on who acted
    outcome = demo.chain()[-1]
    assert (outcome.detail["status"], outcome.detail["exit_code"]) == (OUTCOME_COMPLETED, 0)
    assert reconcile_sources(demo.sources, expected_task_ids=[demo.task_id]) == []
    auditor = subprocess.run(  # the Auditor's own tool agrees
        [sys.executable, "-m", "poc.evidence", str(demo.sources[WRITER_RUNNER]),
         "--gateway-log", str(demo.sources[WRITER_GATEWAY]), "--expect", demo.task_id],
        capture_output=True, text=True, timeout=60, cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert (auditor.returncode, auditor.stdout.strip()) == (0, "reconciled"), auditor.stderr


# --------------------------------------------------------------------------- #
# Acceptance: the live gateway container is locked down (Docker)
# --------------------------------------------------------------------------- #


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_live_gateway_container_is_locked_down(live_gateway, gateway_log):
    c = inspect("container", live_gateway.name)
    host = c["HostConfig"]
    uid, gid = gateway_user(os.getuid(), os.getgid())
    assert c["Config"]["User"] == f"{uid}:{gid}" and uid != 0 and gid != 0
    assert host["ReadonlyRootfs"] is True
    assert host["CapDrop"] == ["ALL"] and not host["CapAdd"]
    assert host["Privileged"] is False
    assert not host["PortBindings"] and host["PublishAllPorts"] is False
    assert host["SecurityOpt"] == ["no-new-privileges"]  # and nothing like seccomp=unconfined
    assert host["Sysctls"] == {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"}
    assert host["PidMode"] == "" and host["IpcMode"] in ("private", "shareable", "") and host["UsernsMode"] == ""
    assert not host["Devices"] and not host.get("Binds") and not host.get("VolumesFrom")
    assert host["NetworkMode"] == live_gateway.home_network
    assert set(c["NetworkSettings"]["Networks"]) == {live_gateway.home_network}
    # The one host path is the gateway's own evidence file; the runner's log is never mounted.
    assert [(m["Type"], m["Source"], m["Destination"], m["RW"]) for m in c["Mounts"]] == [
        ("bind", str(gateway_log.resolve()), GATEWAY_EVIDENCE_PATH, True)
    ]
    assert host["Tmpfs"] == {"/tmp": "rw,nosuid,nodev,noexec,size=16m"}
    assert host["MaskedPaths"] and host["ReadonlyPaths"]  # Docker's /proc and /sys masking is in place
    assert host["CgroupnsMode"] == "private" and host["UTSMode"] == "" and host["Runtime"] == "runc"
    assert [(m["Type"], m["Source"], m["Target"]) for m in host["Mounts"]] == [
        ("bind", str(gateway_log.resolve()), GATEWAY_EVIDENCE_PATH)
    ]
    deadline = int(c["Config"]["Labels"][GATEWAY_DEADLINE_LABEL])
    assert time.time() < deadline <= time.time() + demo_mod.gateway_deadline_s() + 5
    network = inspect("network", live_gateway.home_network)
    assert network["Internal"] is True and network["EnableIPv6"] is False
    assert network["Labels"] == {GATEWAY_LABEL: "1", GATEWAY_DEADLINE_LABEL: str(deadline)}
    assert list(network["Containers"]) == [c["Id"]]
    # Inside: not root, and forwarding off.
    ids = docker_cli("exec", live_gateway.name, "id", "-u").stdout.strip()
    assert ids == str(uid)
    fwd = docker_cli("exec", live_gateway.name, "cat", "/proc/sys/net/ipv4/ip_forward",
                     "/proc/sys/net/ipv6/conf/all/forwarding").stdout.split()
    assert fwd == ["0", "0"]


@pytest.mark.docker
@pytest.mark.parametrize(("target", "user"), [("agent", "10001:10001"), ("gateway", "10002:10002")])
def test_images_default_to_a_non_root_user_and_hold_only_their_files(images, target, user):
    ref = getattr(images, target)
    assert inspect("image", ref)["Config"]["User"] == user
    listing = docker_cli(
        "run", "--rm", "--network", "none", "--entrypoint", "python", ref, "-c",
        "import os\nfor d, ds, fs in os.walk('/app'):\n"
        "    ds[:] = [x for x in ds if x != '__pycache__']\n"
        "    [print(os.path.relpath(os.path.join(d, f), '/app')) for f in fs]",
    )
    assert listing.returncode == 0, listing.stderr
    expected = AGENT_FILES if target == "agent" else GATEWAY_FILES
    assert sorted(listing.stdout.split()) == sorted(expected)


# The test's own process listing (independent of the demo's): pid, state, name.
PS_PY = """
import os
for pid in os.listdir("/proc"):
    if not pid.isdigit() or pid in ("1", str(os.getpid())):
        continue
    try:
        stat = open(f"/proc/{pid}/stat").read()
    except OSError:
        continue
    name = stat[stat.index("(") + 1 : stat.rindex(")")]
    print(pid, stat[stat.rindex(")") + 2], repr(name))
"""


def processes(gateway: GatewayContainer) -> list[tuple[str, str, str]]:
    out = docker_cli("exec", gateway.name, "/usr/local/bin/python3", "-I", "-c", PS_PY).stdout
    return [(pid, state, eval(name)) for pid, state, name in (line.split(" ", 2) for line in out.splitlines())]


def alive(gateway: GatewayContainer) -> list[str]:
    return [pid for pid, state, _ in processes(gateway) if state != "Z"]


@pytest.mark.docker
def test_req3_a_process_named_like_a_zombie_is_still_seen_and_killed(live_gateway):
    code = "open('/proc/self/comm', 'w').write('a) Z b')\nimport time\ntime.sleep(600)"
    assert docker_cli("exec", "--detach", live_gateway.name, "/usr/local/bin/python3", "-I", "-c", code).returncode == 0
    for _ in range(100):
        crafted = [pid for pid, state, name in processes(live_gateway) if name == "a) Z b" and state != "Z"]
        if crafted:
            break
        time.sleep(0.1)
    assert crafted, processes(live_gateway)
    assert crafted[0] in live_gateway.alive_processes()  # not mistaken for a zombie
    live_gateway.kill_all()
    assert alive(live_gateway) == []


@pytest.mark.docker
def test_req3_stop_kills_processes_forked_while_it_kills(live_gateway):
    live_gateway.serve("task-forker")
    forker = (
        "import os, time\n"
        "while True:\n"
        "    try:\n"
        "        if os.fork() == 0:\n"
        "            time.sleep(0.2)\n"
        "            os._exit(0)\n"
        "    except OSError:\n"
        "        pass\n"
        "    try:\n"
        "        while os.waitpid(-1, os.WNOHANG)[0]:\n"
        "            pass\n"
        "    except ChildProcessError:\n"
        "        pass\n"
        "    time.sleep(0.001)\n"
    )
    assert docker_cli("exec", "--detach", live_gateway.name, "/usr/local/bin/python3", "-I", "-c", forker).returncode == 0
    for _ in range(100):
        if len(alive(live_gateway)) > 5:  # the gateway, the forker and its children
            break
        time.sleep(0.1)
    assert len(alive(live_gateway)) > 5
    live_gateway.stop("task-forker")  # does not raise: everything forked meanwhile is killed too
    assert alive(live_gateway) == []


LISTENERS = {
    "tcp": "socket.socket(socket.AF_INET, socket.SOCK_STREAM)", "tcp6": "socket.socket(socket.AF_INET6, socket.SOCK_STREAM)",
    "udp": "socket.socket(socket.AF_INET, socket.SOCK_DGRAM)", "udp6": "socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)",
    "udplite": "socket.socket(socket.AF_INET, socket.SOCK_DGRAM, 136)",
    "udplite6": "socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, 136)",
    "sctp/eps": "socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)",
}
LISTENER_PORT = 9100


def start_listener(gateway: GatewayContainer, table: str) -> tuple[str, str, int]:
    """A second listener inside the gateway container; returns it as exposed() reports it."""
    addr = "::" if table.endswith("6") else "0.0.0.0"
    code = (
        f"import socket, time\ns = {LISTENERS[table]}\ns.bind(({addr!r}, {LISTENER_PORT}))\n"
        "if s.type == socket.SOCK_STREAM: s.listen()\ntime.sleep(600)\n"
    )
    started = docker_cli("exec", "--detach", gateway.name, "/usr/local/bin/python3", "-I", "-c", code)
    assert started.returncode == 0, started.stderr
    want = (table, addr, LISTENER_PORT)
    for _ in range(100):
        if want in gateway.exposed():
            return want
        time.sleep(0.1)
    pytest.fail(f"listener {want} never showed up in {gateway.exposed()}")


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
@pytest.mark.parametrize("table", sorted(LISTENERS))
def test_req3_serve_refuses_while_a_second_socket_is_exposed(live_gateway, table):
    start_listener(live_gateway, table)
    with pytest.raises(DemoError, match=f"must expose only tcp port {GATEWAY_PORT}"):
        live_gateway.serve("task-listener")
    # The failed serve stopped everything it found: no process but PID 1 is left.
    assert live_gateway.exposed() == set()


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_stop_reports_a_socket_opened_while_serving_and_kills_it(live_gateway):
    live_gateway.serve("task-late")
    assert live_gateway.exposed() == {("tcp", "0.0.0.0", GATEWAY_PORT)}
    late = start_listener(live_gateway, "udp")
    assert live_gateway.stop("task-late") == frozenset({late})
    assert live_gateway.exposed() == set()  # gateway and the stray listener are both gone
    assert alive(live_gateway) == []


def _mutated_argv(monkeypatch, mutate):
    real = demo_mod.build_gateway_run_args

    def build(*args, **kwargs):
        return mutate(real(*args, **kwargs))

    monkeypatch.setattr(demo_mod, "build_gateway_run_args", build)


def _forwarding_on(argv):
    return [a.replace("ip_forward=0", "ip_forward=1") for a in argv]


def _listening_pid1(argv):
    code = "import socket,time\ns=socket.socket()\ns.bind(('0.0.0.0',9200))\ns.listen()\ntime.sleep(600)"
    return argv[:-2] + ["/usr/local/bin/python3", "-I", "-c", code]


@pytest.mark.docker
@pytest.mark.parametrize(
    ("mutate", "skip_config_check", "message"),
    [
        (lambda a: a[:-3] + ["--cap-add", "NET_ADMIN"] + a[-3:], False, "not locked down"),
        (lambda a: a[:-3] + ["--publish", "127.0.0.1::8080"] + a[-3:], False, "not locked down"),
        (lambda a: a[:-3] + ["--security-opt", "seccomp=unconfined"] + a[-3:], False, "not locked down"),
        (_forwarding_on, False, "not locked down"),
        (_forwarding_on, True, "IP forwarding is not off"),  # the runtime check holds on its own
    ],
    ids=["cap-add", "publish", "seccomp-unconfined", "forwarding-config", "forwarding-runtime"],
)
def test_gateway_start_fails_closed(images, gateway_log, monkeypatch, mutate, skip_config_check, message):
    _mutated_argv(monkeypatch, mutate)
    if skip_config_check:
        monkeypatch.setattr(demo_mod, "gateway_config_problems", lambda *a, **k: [])
    before = demo_resources()
    gateway = GatewayContainer(images.gateway, gateway_log)
    try:
        with pytest.raises(DemoError, match=message):
            gateway.start()
        assert demo_resources() == before  # a refused start leaves nothing behind
    finally:
        sweep(before)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_start_refuses_a_gateway_container_that_already_listens(images, gateway_log, monkeypatch):
    _mutated_argv(monkeypatch, _listening_pid1)
    real_check = GatewayContainer.check_forwarding_off

    def check_then_wait_for_listener(self):
        real_check(self)
        # Synchronise: let PID 1 bind before start() looks (port 9200 = 0x23F0).
        for _ in range(100):
            if ":23F0 " in docker_cli("exec", self.name, "cat", "/proc/net/tcp").stdout:
                return
            time.sleep(0.1)

    monkeypatch.setattr(GatewayContainer, "check_forwarding_off", check_then_wait_for_listener)
    before = demo_resources()
    gateway = GatewayContainer(images.gateway, gateway_log)
    try:
        with pytest.raises(DemoError, match="exposes sockets before serving"):
            gateway.start()
        assert demo_resources() == before
    finally:
        sweep(before)


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_serve_rechecks_forwarding(images, gateway_log, monkeypatch):
    """serve() refuses a gateway whose forwarding is on, even if start()'s checks were bypassed."""
    _mutated_argv(monkeypatch, _forwarding_on)
    monkeypatch.setattr(demo_mod, "gateway_config_problems", lambda *a, **k: [])
    monkeypatch.setattr(GatewayContainer, "check_forwarding_off", lambda self: None)
    before = demo_resources()
    gateway = GatewayContainer(images.gateway, gateway_log)
    try:
        gateway.start()
        monkeypatch.undo()  # serve uses the real check
        with pytest.raises(DemoError, match="IP forwarding is not off"):
            gateway.serve("task-fwd")
    finally:
        gateway.close(suppress=True)
        sweep(before)


# --------------------------------------------------------------------------- #
# Acceptance: interrupted runs leave nothing behind (Docker)
# --------------------------------------------------------------------------- #


@pytest.mark.docker
def test_sigterm_mid_run_cleans_up_everything(images, tmp_path):
    before = demo_resources()
    evidence_dir = tmp_path / "evidence"
    env = {**os.environ, "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen(
        ["bash", str(RUN_DEMO), "--evidence-dir", str(evidence_dir)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=REPO_ROOT,
    )
    try:
        wait_for_new_sandbox(proc, before)  # mid-run: a sandbox exists
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=180)
        assert proc.returncode == 128 + signal.SIGTERM, (out, err)
        assert demo_resources() == before  # no gateway, sandbox or network left
        runner_log = evidence_dir / "runner.jsonl"
        if runner_log.exists() and runner_log.stat().st_size:  # admitted before the signal: chain closed
            sources = {WRITER_RUNNER: runner_log, WRITER_GATEWAY: evidence_dir / "gateway.jsonl"}
            assert reconcile_sources(sources) == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
        sweep(before)


# --------------------------------------------------------------------------- #
# WI#42: SIGTERM exits 143 and the cleanup is whole, wherever the signal lands
# --------------------------------------------------------------------------- #
#
# Root cause. The handler raised SystemExit at whatever bytecode the main thread
# was on, so the outcome depended on the instant the signal landed. In a cleanup
# (GatewayContainer.close, the sandbox teardown) it cut the cleanup short and
# left a gateway, sandbox or task network behind. After the work had finished but
# before the interpreter exited, the SystemExit was discarded as "Exception
# ignored" (exit status 0, the handler's traceback on stderr), or the handler had
# been reset (killed by the signal, -15), or it never ran (exit status 0).
#
# Two kinds of test, on purpose.
#   * In-process tests land the signal deterministically against a stateful model
#     of the Docker engine (FakeEngine), so an assertion reads the inventory the
#     Platform Operator would see, not a call list.
#   * Black-box tests drive the real `bash poc/run-demo.sh` against real
#     containers and land one SIGTERM at an exact point of the real run, through
#     a sitecustomize injector that is the same at every revision of demo.py: it
#     hooks the entry of a function by name, or the end of a docker command, and
#     needs nothing from the code under test (no private helper, no entry point
#     that only the fix has). Reverting poc/agent/demo.py to the pre-fix revision
#     therefore fails the landing-point cases on what they observe -- the exit
#     status and the leftover containers and networks -- not on a missing name.


def _fresh_termination() -> demo_mod._Termination:
    return demo_mod._Termination()


# The controller's own semantics. They show how the shield works, not that a
# sandbox is gone, so they carry no requirement tag; the tagged tests below
# observe the inventory.


def test_wi42_signal_outside_the_interruptible_region_is_recorded_not_raised():
    term = _fresh_termination()
    term.handle(signal.SIGTERM, None)  # no region: nothing may be interrupted
    assert term.signum == signal.SIGTERM and not term.raised
    assert term.status(0) == term.status(2) == 128 + signal.SIGTERM
    assert _fresh_termination().status(2) == 2  # without a signal the work's own status stands


def test_wi42_first_signal_raises_in_the_region_and_later_ones_never_do():
    term = _fresh_termination()
    with pytest.raises(demo_mod.Terminated) as raised, term.interruptible():
        term.handle(signal.SIGTERM, None)
    assert raised.value.code == 128 + signal.SIGTERM
    with term.interruptible():  # a second signal while unwinding must not interrupt the cleanup
        term.handle(signal.SIGTERM, None)
    with term.interruptible(), term.shield():
        pass
    assert term.raised and term.status(0) == 143


def test_wi42_a_signal_in_a_shield_waits_for_the_cleanup_to_finish():
    term = _fresh_termination()
    steps: list[str] = []
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        with term.shield():
            steps.append("cleanup starts")
            term.handle(signal.SIGTERM, None)
            steps.append("cleanup ends")  # reached: the signal did not interrupt it
            with term.shield():  # nested cleanup: only the outermost shield raises
                steps.append("nested cleanup")
        steps.append("not reached")
    assert steps == ["cleanup starts", "cleanup ends", "nested cleanup"]
    assert term.raised


def test_wi42_a_signal_recorded_before_the_region_is_raised_on_entering_it():
    term = _fresh_termination()
    term.handle(signal.SIGTERM, None)
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        pytest.fail("the region must not start once a signal is waiting")
    with term.shield():  # and then cleanup is never interrupted again
        pass


def test_wi42_a_shield_ending_outside_the_region_does_not_raise():
    term = _fresh_termination()
    with term.shield():
        term.handle(signal.SIGTERM, None)
    assert term.signum == signal.SIGTERM and not term.raised


def test_wi42_the_error_a_deferred_signal_replaces_is_kept():
    term = _fresh_termination()
    failure = SandboxError("sandbox fa-sbx-x still present after teardown")
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        with term.shield():  # the cleanup's own error, in flight when the shield ends
            term.handle(signal.SIGTERM, None)
            raise failure
    assert term.replaced == [failure]
    term = _fresh_termination()
    handled = DemoError("the failure being handled when the shield ran")
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        try:
            raise handled
        except DemoError:
            with term.shield():  # cleanup run from an except block ends normally
                term.handle(signal.SIGTERM, None)
    assert term.replaced == [handled]


class FakeEngine:
    """The slice of the Docker CLI that a sandbox's creation and cleanup use, with state.

    ``containers`` and ``networks`` are what the Platform Operator would see in
    the sandbox inventory. ``on_call(args)`` runs as each command starts, to land
    a signal exactly there. ``stubborn`` makes ``rm`` leave the container in place.
    """

    def __init__(self, on_call=None) -> None:
        self.containers: set[str] = set()
        self.networks: set[str] = set()
        self.calls: list[tuple[str, ...]] = []
        self.on_call = on_call
        self.stubborn = False

    def __call__(self, *args: str, check: bool = True, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if self.on_call is not None:
            self.on_call(args)
        out = ""
        if args[0] == "run":
            name = args[args.index("--name") + 1]
            self.containers.add(name)
            out = "cid"
        elif args[:2] == ("rm", "--force"):
            if not self.stubborn:
                self.containers.discard(args[-1])
        elif args[:3] == ("ps", "--all", "--quiet"):
            task = args[-1].rpartition("=")[2]
            out = "\n".join(sorted(name for name in self.containers if name.endswith(task)))
        elif args[:3] == ("network", "ls", "--quiet"):
            task = args[-1].rpartition("=")[2]
            out = "\n".join(sorted(net for net in self.networks if net.endswith(task)))
        elif args[:2] == ("network", "rm"):
            self.networks.discard(args[-1])
        return subprocess.CompletedProcess(args, 0, out, "")

    def inventory(self) -> tuple[set[str], set[str]]:
        return set(self.containers), set(self.networks)


def _model_the_engine(monkeypatch: pytest.MonkeyPatch, engine: FakeEngine, *, ready_error: str | None = None) -> None:
    """Run the real DockerSubstrate over ``engine``; only admission's image and readiness checks are stubbed."""

    def wait_ready(self, handle):
        if ready_error is not None:
            raise SandboxError(ready_error)

    monkeypatch.setattr(DockerSubstrate, "_docker", lambda self, *a, **k: engine(*a, **k))
    monkeypatch.setattr(DockerSubstrate, "_admission", lambda self, identity, spec: "sha256:" + "0" * 64)
    monkeypatch.setattr(DockerSubstrate, "_reap_once", lambda self: None)
    monkeypatch.setattr(DockerSubstrate, "_wait_ready", wait_ready)
    monkeypatch.setattr(
        DockerSubstrate, "_probe", lambda self, handle: (PROBE_OK, 1, {"pids.current": {"current": 1}})
    )
    monkeypatch.setattr(
        DockerSubstrate,
        "run",
        lambda self, handle: RunResult(handle.task_id, "docker", handle.ref, OUTCOME_COMPLETED, 0, (), 0.0, "", ""),
    )


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_signal_in_the_substrates_own_admission_cleanup_does_not_cut_it_short(monkeypatch):
    """A non-signal admission failure, then the first SIGTERM as its cleanup removes the sandbox.

    DockerSubstrate.admit cleans up through teardown before any handle exists, so
    nothing could retry it: it has to run to the end.
    """
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)

    def land(args):  # the first SIGTERM arrives as the cleanup's first command starts
        if args[:2] == ("rm", "--force") and term.signum is None:
            term.handle(signal.SIGTERM, None)

    engine = FakeEngine(on_call=land)
    _model_the_engine(monkeypatch, engine, ready_error="sandbox fa-sbx-x did not become ready")
    sandboxes = demo_mod._DemoDockerSubstrate(image="img", network="none")
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        sandboxes.admit(TaskSpec(command=("true",), limits=demo_mod.DEMO_LIMITS))
    assert any(call[0] == "run" for call in engine.calls)  # a sandbox was created ...
    assert engine.inventory() == (set(), set())  # ... and is gone
    assert not sandboxes._live
    assert [str(e) for e in term.replaced] == ["sandbox fa-sbx-x did not become ready"]  # not lost


class _QuietGateway(_FakeGateway):
    """Stands in for GatewayContainer inside run_demo (no Docker); records the close."""

    instances: list[_QuietGateway] = []

    def __init__(self, image, gateway_log, **kwargs) -> None:
        super().__init__([], Path(gateway_log).parent / "runner.jsonl")
        self.route = None
        self.closed = False
        self.instances.append(self)

    def start(self) -> None:
        pass

    def close(self, suppress: bool = False) -> None:
        self.closed = True


def _run_demo_over(monkeypatch: pytest.MonkeyPatch, term: demo_mod._Termination, engine: FakeEngine) -> None:
    _QuietGateway.instances = []
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    monkeypatch.setattr(demo_mod, "ensure_images", lambda *a, **k: DemoImages("a", "g", ()))
    monkeypatch.setattr(demo_mod, "sweep_stale", lambda *a, **k: ([], []))
    monkeypatch.setattr(demo_mod, "GatewayContainer", _QuietGateway)
    _model_the_engine(monkeypatch, engine)


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_signal_as_the_teardown_is_entered_still_removes_the_sandbox_and_the_gateway(tmp_path, monkeypatch):
    """The window before the teardown's own shield: nothing but the run's abort path can still clean up."""
    term = _fresh_termination()
    engine = FakeEngine()
    _run_demo_over(monkeypatch, term, engine)

    def teardown_entered(self, handle):
        assert engine.inventory()[0], "the sandbox exists when its teardown is entered"
        term.handle(signal.SIGTERM, None)  # raises here: interruptible, and the shield is not entered yet
        pytest.fail("the SIGTERM must have interrupted the call before it did anything")

    monkeypatch.setattr(GatewayBoundSubstrate, "teardown", teardown_entered)
    with pytest.raises(demo_mod.Terminated):
        run_demo(tmp_path / "ev")
    assert engine.inventory() == (set(), set())
    (gateway,) = _QuietGateway.instances
    assert gateway.closed


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_signal_in_the_sandbox_teardown_of_the_run_leaves_nothing_in_the_inventory(tmp_path, monkeypatch):
    term = _fresh_termination()

    def land(args):
        if args[:3] == ("rm", "--force", "--volumes") and term.signum is None:
            term.handle(signal.SIGTERM, None)

    engine = FakeEngine(on_call=land)
    _run_demo_over(monkeypatch, term, engine)
    with pytest.raises(demo_mod.Terminated):
        run_demo(tmp_path / "ev")
    assert any(call[:3] == ("rm", "--force", "--volumes") for call in engine.calls)
    assert engine.inventory() == (set(), set())
    assert _QuietGateway.instances[0].closed


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_teardown_that_failed_stays_recorded_and_the_abort_path_retries_it(monkeypatch):
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    engine = FakeEngine()
    _model_the_engine(monkeypatch, engine)
    sandboxes = demo_mod._DemoDockerSubstrate(image="img", network="none", teardown_timeout_s=0)
    handle = sandboxes.admit(TaskSpec(command=("true",), limits=demo_mod.DEMO_LIMITS))
    engine.stubborn = True
    with pytest.raises(SandboxError, match="still present after teardown"):
        sandboxes.teardown(handle)
    assert engine.inventory()[0] and sandboxes._live  # still there, and still on record
    failed = [str(e) for e in sandboxes.teardown_leftovers()]
    assert len(failed) == 1 and "still present after teardown" in failed[0]
    engine.stubborn = False
    assert sandboxes.teardown_leftovers() == []
    assert engine.inventory() == (set(), set()) and not sandboxes._live


def test_wi42_a_failure_of_the_abort_cleanup_is_noted_and_does_not_skip_the_gateway():
    closed: list[str] = []

    def close():
        closed.append("gateway")
        raise DemoError("gateway container fa-gw-x still present after close")

    sandboxes = SimpleNamespace(teardown_leftovers=lambda: [SandboxError("sandbox fa-sbx-y still present")])
    gateway = SimpleNamespace(close=close)
    error = RuntimeError("the run's own error")
    demo_mod._abort_cleanup(error, sandboxes, gateway)  # type: ignore[arg-type]
    assert closed == ["gateway"]
    assert error.__notes__ == [
        "removing the sandbox also failed: sandbox fa-sbx-y still present",
        "removing the gateway also failed: gateway container fa-gw-x still present after close",
    ]


class _GatewayAtRest(GatewayContainer):
    """A real GatewayContainer whose Docker calls are modelled: a container and its home network."""

    def __init__(self, tmp_path: Path, on_call=None) -> None:
        super().__init__("img", tmp_path / "gateway.jsonl", catalogue_sha256="0" * 64)
        self.engine_containers = {self.name}
        self.engine_networks = {self.home_network}
        self.calls: list[tuple[str, ...]] = []
        self.on_call = on_call

    def _d(self, *args, check=True):
        self.calls.append(args)
        if self.on_call is not None:
            self.on_call(args)
        out = ""
        if args[:2] == ("rm", "--force"):
            self.engine_containers.discard(args[-1])
        elif args[:2] == ("network", "rm"):
            self.engine_networks.discard(args[-1])
        elif args[:3] == ("ps", "--all", "--quiet"):
            out = self.name if self.name in self.engine_containers else ""
        elif args[:3] == ("network", "ls", "--quiet"):
            out = self.home_network if self.home_network in self.engine_networks else ""
        return subprocess.CompletedProcess(args, 0, out, "")


def test_wi42_a_signal_in_the_gateway_close_that_follows_a_failed_start_does_not_cut_it_short(tmp_path, monkeypatch):
    """start() cleans up through close() inside the interruptible region; close() must still finish."""
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    gateway = _GatewayAtRest(tmp_path, on_call=lambda args: term.signum or term.handle(signal.SIGTERM, None))
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        gateway.close(suppress=True)
    assert [call[:2] for call in gateway.calls] == [
        ("rm", "--force"), ("network", "rm"), ("ps", "--all"), ("network", "ls"),
    ]  # the container, then its network, then the check of both: nothing skipped
    assert gateway.engine_containers == set() and gateway.engine_networks == set()


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_signal_in_the_sandbox_teardown_does_not_cut_it_short(monkeypatch):
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    calls: list[str] = []

    def signal_in_the_first_call(*args: Any, **kwargs: Any) -> Any:
        if not calls:
            term.handle(signal.SIGTERM, None)
        calls.append("gateway stop")

    gateway = SimpleNamespace(stop=signal_in_the_first_call)
    inner = SimpleNamespace(name="inner", teardown=lambda handle: calls.append("sandbox teardown"))
    substrate = GatewayBoundSubstrate(inner, gateway)
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        substrate.teardown(SimpleNamespace(task_id="t1"))
    assert calls == ["gateway stop", "sandbox teardown"]


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
def test_wi42_a_signal_while_a_failed_admission_is_torn_down_does_not_cut_it_short(monkeypatch):
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    calls: list[str] = []
    handle = SimpleNamespace(task_id="t1", substrate="docker", ref="r1", identity=SimpleNamespace(issued_at="now"))

    def teardown(h: Any) -> None:
        if not calls:
            term.handle(signal.SIGTERM, None)
        calls.append("sandbox teardown")

    inner = SimpleNamespace(name="inner", admit=lambda spec: handle, teardown=teardown)

    def no_gateway(task_id: str) -> None:
        raise DemoError("gateway did not start")

    evidence = SimpleNamespace(
        admission=lambda **kw: calls.append("admission recorded"), outcome=lambda **kw: calls.append("outcome recorded")
    )
    substrate = GatewayBoundSubstrate(inner, SimpleNamespace(serve=no_gateway), evidence)
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        substrate.admit(SimpleNamespace())
    assert calls == ["sandbox teardown", "admission recorded", "outcome recorded"]


class _ServingClient:
    """The host-side `docker exec` client of a gateway process; ``hung`` never ends or answers."""

    def __init__(self, hung: bool = False) -> None:
        self.hung, self.killed = hung, False

    def wait(self, timeout=None):
        if self.hung:
            assert timeout is not None, "an unbounded wait on a client that never ends would hang the unwind"
            raise subprocess.TimeoutExpired("docker exec", timeout)
        return 0

    def poll(self):
        return None if not self.killed else -9

    def kill(self):
        self.killed = True


def _serve_in_the_model(gateway: GatewayContainer, task_id: str, client: _ServingClient) -> None:
    gateway._serving[task_id] = demo_mod._Serving(client, "42", SimpleNamespace(join=lambda timeout=None: True))  # type: ignore[arg-type]


def test_wi42_a_hung_exec_client_cannot_hang_the_gateway_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(demo_mod, "GATEWAY_STOP_TIMEOUT_S", 0.01)
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected))
    monkeypatch.setattr(gateway, "kill_all", lambda: None)
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    client = _ServingClient(hung=True)
    _serve_in_the_model(gateway, "t1", client)
    assert gateway.stop("t1") == frozenset()  # returned, although the client never ended
    assert client.killed


class _FindingStub(_StubSubstrate):
    """A substrate that observed a blocked bypass attempt before its run raised."""

    def observed_egress(self, handle):
        return EgressObservation((EgressAttempt("203.0.113.9:443", EGRESS_NO_ROUTE, 2, "stub"),), 7)


def test_wi42_the_outcome_of_a_run_that_raised_keeps_the_inner_substrates_egress_observations(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    substrate = GatewayBoundSubstrate(
        _FindingStub(calls, run_error=True), _FakeGateway(calls, log), EvidenceWriter(log)
    )
    with pytest.raises(SandboxError, match="docker exec failed"):
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    chain = read_records(log)
    assert [(r.event, r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        ("egress_attempt", "203.0.113.9:443", EGRESS_NO_ROUTE)
    ]
    assert chain[-1].detail == {"status": "error", "egress_not_observed": True, "last_probe_seq": 7, "egress_attempts": 1}


def test_wi42_what_the_gateway_stop_found_survives_a_signal_that_lands_in_it(tmp_path, monkeypatch):
    """A SIGTERM anywhere in stop() is raised when its shield ends, discarding its return value."""
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    log = tmp_path / "runner.jsonl"
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected) | {("udp", "0.0.0.0", 5353)})
    monkeypatch.setattr(gateway, "kill_all", lambda: term.handle(signal.SIGTERM, None))  # lands mid-stop
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    calls: list[str] = []
    monkeypatch.setattr(gateway, "serve", lambda task_id: _serve_in_the_model(gateway, task_id, _ServingClient()))
    substrate = GatewayBoundSubstrate(_FindingStub(calls), gateway, EvidenceWriter(log))
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = calls[0].split()[1]
    assert f"teardown {tid}" in calls  # and the sandbox is still torn down
    chain = [r for r in read_records(log) if r.task_id == tid]
    attempts = [(r.target, r.reason) for r in chain if r.event == "egress_attempt"]
    assert ("gateway:udp/0.0.0.0:5353", GATEWAY_EXPOSED_SOCKET) in attempts  # the socket is not dropped
    assert ("203.0.113.9:443", EGRESS_NO_ROUTE) in attempts  # nor the sandbox's own bypass attempt
    assert chain[-1].detail["status"] == "error"
    assert reconcile_file(log, expected_task_ids=[tid]) == []


def test_wi42_a_gateway_stop_failure_survives_a_signal_that_lands_in_it(tmp_path, monkeypatch):
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    log = tmp_path / "runner.jsonl"
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected))

    def kill_all():
        term.handle(signal.SIGTERM, None)
        raise DemoError("processes survived stop: ['42']")

    monkeypatch.setattr(gateway, "kill_all", kill_all)
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    calls: list[str] = []
    monkeypatch.setattr(gateway, "serve", lambda task_id: _serve_in_the_model(gateway, task_id, _ServingClient()))
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), gateway, EvidenceWriter(log))
    with pytest.raises(demo_mod.Terminated), term.interruptible():
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = calls[0].split()[1]
    chain = [r for r in read_records(log) if r.task_id == tid]
    assert [(r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        (f"gateway:{gateway.name}", GATEWAY_STOP_FAILED)
    ]
    assert [str(e) for e in term.replaced] == ["processes survived stop: ['42']"]


def test_wi42_what_the_gateway_stop_found_survives_a_signal_taken_before_the_stop_begins(tmp_path, monkeypatch):
    """The sandbox run is over, the first SIGTERM is taken at the entry of the gateway's stop: nothing was kept yet."""
    term = _fresh_termination()
    monkeypatch.setattr(demo_mod, "_TERMINATION", term)
    log = tmp_path / "runner.jsonl"
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected) | {("tcp", "0.0.0.0", 4444)})
    monkeypatch.setattr(gateway, "kill_all", lambda: None)
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    calls: list[str] = []
    monkeypatch.setattr(gateway, "serve", lambda task_id: _serve_in_the_model(gateway, task_id, _ServingClient()))
    real_stop, entered = gateway.stop, []

    def stop_taken_at_its_entry(task_id):
        if not entered:  # the first call, from run(): the signal is taken before the shield is entered
            entered.append(task_id)
            raise demo_mod.Terminated(128 + signal.SIGTERM)
        return real_stop(task_id)

    monkeypatch.setattr(gateway, "stop", stop_taken_at_its_entry)
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), gateway, EvidenceWriter(log))
    with pytest.raises(demo_mod.Terminated):
        _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    tid = calls[0].split()[1]
    assert entered == [tid] and not gateway._serving  # the gateway is stopped, and the sandbox torn down
    chain = [r for r in read_records(log) if r.task_id == tid]
    assert [(r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        ("gateway:tcp/0.0.0.0:4444", GATEWAY_EXPOSED_SOCKET)
    ]
    assert chain[-1].detail["status"] == "error"
    assert reconcile_file(log, expected_task_ids=[tid]) == []


def test_wi42_main_reports_143_for_a_signal_that_lands_after_the_work(tmp_path, monkeypatch):
    """The late landing point: the work is done, nothing is interruptible, the status is still 143."""

    def run_then_signal(*a, **k):
        os.kill(os.getpid(), signal.SIGTERM)  # the real handler, installed by main()
        raise DemoError("would have exited 2")

    previous = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(demo_mod, "run_demo", run_then_signal)
    assert demo_mod.main(["--evidence-dir", str(tmp_path)]) == 128 + signal.SIGTERM
    assert signal.getsignal(signal.SIGTERM) == previous  # an in-process caller's handler is restored
    term = demo_mod._TERMINATION  # and its state is reset: a later in-process run is not pre-empted
    assert term.signum is None and not term.raised
    with term.interruptible():
        pass


def test_wi42_main_reports_143_for_a_signal_that_aborts_the_run(tmp_path, monkeypatch):
    seen: list[str] = []

    def run_interrupted(*a, **k):
        with demo_mod._TERMINATION.interruptible():
            os.kill(os.getpid(), signal.SIGTERM)
            seen.append("not reached")  # the handler raised before this line

    monkeypatch.setattr(demo_mod, "run_demo", run_interrupted)
    assert demo_mod.main(["--evidence-dir", str(tmp_path)]) == 128 + signal.SIGTERM
    assert seen == []


def test_wi42_main_tells_the_operator_what_the_signal_replaced(tmp_path, monkeypatch, capsys):
    """Exit 143 must not hide a cleanup failure: a sandbox that may remain is the operator's to know."""

    def run_with_a_failing_cleanup(*a, **k):
        with demo_mod._TERMINATION.interruptible(), demo_mod._TERMINATION.shield():
            os.kill(os.getpid(), signal.SIGTERM)
            raise SandboxError("sandbox fa-sbx-x still present after teardown")

    monkeypatch.setattr(demo_mod, "run_demo", run_with_a_failing_cleanup)
    assert demo_mod.main(["--evidence-dir", str(tmp_path)]) == 128 + signal.SIGTERM
    assert capsys.readouterr().err.count("error: sandbox fa-sbx-x still present after teardown") == 1  # once, not twice


def test_wi42_main_tells_the_operator_the_errors_being_handled_where_the_signal_was_taken(tmp_path, monkeypatch, capsys):
    """A signal taken outside any shield replaces nothing a shield could keep: the error rides on __context__."""

    def run_signalled_while_handling_errors(*a, **k):
        with demo_mod._TERMINATION.interruptible():
            try:
                raise DemoError("gateway fa-gw-x is not locked down: root filesystem is writable")
            except DemoError:
                try:
                    raise SandboxError("sandbox network fa-net-x rejected")
                except SandboxError:
                    os.kill(os.getpid(), signal.SIGTERM)  # taken in the handler of both

    monkeypatch.setattr(demo_mod, "run_demo", run_signalled_while_handling_errors)
    assert demo_mod.main(["--evidence-dir", str(tmp_path)]) == 128 + signal.SIGTERM
    err = capsys.readouterr().err
    assert err.count("error: sandbox network fa-net-x rejected") == 1
    assert err.count("error: gateway fa-gw-x is not locked down: root filesystem is writable") == 1


@pytest.mark.parametrize(
    ("setup", "code", "expected"),
    [
        ("", 0, 0),
        ("", 2, 2),
        ("os.kill(os.getpid(), signal.SIGTERM)", 0, 143),  # delivered, blocked, never handled
        ("os.kill(os.getpid(), signal.SIGTERM)", 2, 143),
    ],
)
def test_wi42_exit_status_counts_a_signal_that_is_pending_at_the_end(setup, code, expected):
    """The shutdown window: a SIGTERM that is blocked and unhandled is counted, never lost."""
    script = (
        "import os, signal, sys\n"
        "from poc.agent import demo\n"
        "demo._TERMINATION.install()\n"
        "signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})\n"
        f"{setup}\n"
        f"os._exit(demo._exit_status({code}))\n"
    )
    done = subprocess.run(
        [sys.executable, "-c", script], cwd=REPO_ROOT, capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert done.returncode == expected, done.stderr
    assert done.stderr == ""


# The injector. `sitecustomize` runs in the real demo process (the test puts its
# directory on PYTHONPATH; poc/run-demo.sh keeps it) and lands one SIGTERM at an
# exact point of the run. It reads nothing from poc.agent.demo, so it is the
# same at every revision of that file.
#
#   entry points   the signal arrives as a named function is entered, before the
#                  function's first line has run (sys.monitoring PY_START);
#   command points the signal arrives as a docker command ends, i.e. while the
#                  cleanup that issued it is part-way through (subprocess.run).
#
# "admit-cleanup" first makes the sandbox's task network fail its post-start
# verification (a non-signal admission failure), so that DockerSubstrate.admit's
# own cleanup runs; the signal then lands in it.
_INJECTOR = '''
import json
import os
import signal
import subprocess
import sys

point = os.environ["FAP_POC_INJECT_POINT"]
marker = os.environ["FAP_POC_INJECT_MARKER"]
fired = []

ENTRY = {
    "teardown-entry": [("GatewayBoundSubstrate.teardown", "poc/agent/demo.py")],
    "close-entry": [("GatewayContainer.close", "poc/agent/demo.py")],
    "after-run": [("report", "poc/agent/demo.py")],
    # the last Python step of the process: the fix's final-status step, or, in a
    # revision that has none, the interpreter's thread shutdown
    "shutdown": [("_exit_status", "poc/agent/demo.py"), ("_shutdown", "threading.py")],
}
COMMAND = {
    "gateway-stop": lambda a: a[:1] == ["exec"] and "kill -TERM" in " ".join(a),
    "gateway-close": lambda a: a[:2] == ["rm", "--force"] and a[2].startswith("fa-gw-"),
    "sandbox-teardown": lambda a: a[:3] == ["rm", "--force", "--volumes"],
    "admit-cleanup": lambda a: a[:3] == ["rm", "--force", "--volumes"],
}


def fire(where):
    if not fired:
        fired.append(where)
        with open(marker, "w") as handle:
            handle.write(where)
        os.kill(os.getpid(), signal.SIGTERM)


if point in ENTRY:
    wanted = ENTRY[point]
    tool = sys.monitoring.PROFILER_ID + 1
    sys.monitoring.use_tool_id(tool, "fap-poc-inject")

    def on_start(code, offset):
        path = code.co_filename.replace(os.sep, "/")
        for qualname, suffix in wanted:
            if code.co_qualname == qualname and path.endswith(suffix):
                fire(qualname)
                return None
        return sys.monitoring.DISABLE

    sys.monitoring.register_callback(tool, sys.monitoring.events.PY_START, on_start)
    sys.monitoring.set_events(tool, sys.monitoring.events.PY_START)
else:
    matches = COMMAND[point]
    real_run = subprocess.run

    def run(*args, **kwargs):
        argv = args[0] if args else kwargs.get("args")
        docker_args = None
        if isinstance(argv, (list, tuple)) and argv and os.path.basename(str(argv[0])) == "docker":
            docker_args = [str(a) for a in argv[1:]]
        proc = real_run(*args, **kwargs)
        if docker_args is not None:
            if point == "admit-cleanup" and docker_args[:2] == ["network", "inspect"] and docker_args[2].startswith("fa-net-"):
                info = json.loads(proc.stdout)
                info[0]["Internal"] = False  # the task network now fails its verification
                proc = subprocess.CompletedProcess(proc.args, proc.returncode, json.dumps(info), proc.stderr)
            elif matches(docker_args):
                fire(" ".join(docker_args[:3]))
        return proc

    subprocess.run = run
'''


def _inject_into(env: dict[str, str], tmp_path: Path, point: str) -> Path:
    inject_dir = tmp_path / "inject"
    inject_dir.mkdir()
    (inject_dir / "sitecustomize.py").write_text(_INJECTOR)
    marker = tmp_path / "fired"
    env.update(
        PYTHONPATH=str(inject_dir), FAP_POC_INJECT_POINT=point, FAP_POC_INJECT_MARKER=str(marker)
    )
    return marker


# Where the leftovers would be at the pre-fix revision, for reading the cases:
#   gateway-close      the container is removed, the home network stays
#   sandbox-teardown   the sandbox is removed, the task network stays
#   admit-cleanup      as sandbox-teardown, after a failed admission (no handle to retry with)
#   teardown-entry     the sandbox and its task network stay (the runner's teardown never ran)
#   close-entry        the gateway container and its home network stay
#   shutdown           exit status 0 or -15 instead of 143
#   gateway-stop, after-run   cover the class; the pre-fix handler also copes with these
LANDING_POINTS = [
    "gateway-close", "sandbox-teardown", "admit-cleanup", "teardown-entry", "close-entry", "shutdown",
    "gateway-stop", "after-run",
]


# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
@pytest.mark.parametrize("point", LANDING_POINTS)
def test_wi42_sigterm_at_each_landing_point_exits_143_with_nothing_left(images, tmp_path, point):
    before = demo_resources()
    evidence_dir = tmp_path / "evidence"
    env = {**os.environ, "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    marker = _inject_into(env, tmp_path, point)
    try:
        done = subprocess.run(
            ["bash", str(RUN_DEMO), "--evidence-dir", str(evidence_dir)],
            capture_output=True, text=True, env=env, cwd=REPO_ROOT, timeout=300,
        )
        assert marker.exists(), ("the landing point was never reached", done.returncode, done.stdout, done.stderr)
        assert done.returncode == 128 + signal.SIGTERM, (done.stdout, done.stderr)
        assert "SystemExit" not in done.stderr and "Traceback" not in done.stderr, done.stderr
        assert demo_resources() == before  # no gateway, sandbox, task network or home network left
        runner_log = evidence_dir / "runner.jsonl"
        if runner_log.exists() and runner_log.stat().st_size:  # admitted before the signal: chain closed
            sources = {WRITER_RUNNER: runner_log, WRITER_GATEWAY: evidence_dir / "gateway.jsonl"}
            assert reconcile_sources(sources) == []
        if point == "admit-cleanup":  # the failure the signal superseded is still reported
            assert "rejected" in done.stderr, done.stderr
    finally:
        sweep(before)


def _spinner_count() -> int:
    """The cores this process may use, not the host's (affinity-aware), and never more than 8."""
    process_cpu_count = getattr(os, "process_cpu_count", None)  # Python 3.13+
    sched_getaffinity = getattr(os, "sched_getaffinity", None)  # Linux
    if process_cpu_count is not None:
        cores = process_cpu_count()
    elif sched_getaffinity is not None:
        cores = len(sched_getaffinity(0))
    else:
        cores = os.cpu_count()
    return max(1, min(cores or 2, 8))


@contextlib.contextmanager
def _busy_loops():
    """One spinner per core. They end by themselves after ten minutes, so a killed pytest orphans none for long."""
    spin = "import time\nend = time.monotonic() + 600\nwhile time.monotonic() < end:\n    pass\n"
    spinners: list[subprocess.Popen[bytes]] = []
    try:
        for _ in range(_spinner_count()):
            spinners.append(subprocess.Popen([sys.executable, "-c", spin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        yield spinners
    finally:
        for busy in spinners:
            busy.kill()
            busy.wait()


def _wait_until_the_sandbox_is_gone(proc: subprocess.Popen[str], before: dict[str, set[str]]) -> None:
    """Block until the sandbox the run created has been removed: the teardown has finished, the close has not."""
    give_up = time.monotonic() + 300
    while docker_ids("ps", "--all", "--quiet", "--filter", f"label={SANDBOX_LABEL}=1") - before["sandboxes"]:
        assert proc.poll() is None, proc.communicate()
        assert time.monotonic() < give_up, "the sandbox was never removed"


# The stress repro. Iterations alternate between two windows: the signal sent a
# varying moment after the sandbox appears (admission, run), and the moment the
# sandbox has been removed (the gateway's close, the report). The suite runs 4
# iterations; for a long soak run, from the repo root:
#   FAP_POC_SIGTERM_STRESS=50 pytest -q tests/test_demo.py::test_wi42_sigterm_exit_status_holds_under_parallel_load
# @verifies REQ-1 R-SANDBOX-EPHEMERAL
@pytest.mark.docker
def test_wi42_sigterm_exit_status_holds_under_parallel_load(images, tmp_path):
    iterations = int(os.environ.get("FAP_POC_SIGTERM_STRESS", "4"))
    assert iterations >= 1
    env = {**os.environ, "PYTHON": sys.executable, "PYTHONDONTWRITEBYTECODE": "1"}
    results: list[tuple[int, str, int, bool]] = []
    with _busy_loops():  # every core busy, as in a full-suite run
        for i in range(iterations):
            window = "sandbox up" if i % 2 == 0 else "sandbox removed"
            before = demo_resources()
            proc = subprocess.Popen(
                ["bash", str(RUN_DEMO), "--evidence-dir", str(tmp_path / f"evidence-{i}")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=REPO_ROOT,
            )
            try:
                wait_for_new_sandbox(proc, before)
                if i % 2 == 0:
                    time.sleep((i * 0.37) % 1.0)  # a different offset into the run each time
                else:
                    _wait_until_the_sandbox_is_gone(proc, before)
                assert proc.poll() is None, "the run ended before the signal could be sent (harness too slow)"
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=180)
                clean = demo_resources() == before
                results.append((i, window, proc.returncode, clean))
                assert (proc.returncode, clean) == (128 + signal.SIGTERM, True), (results, out, err)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate()
                sweep(before)
    assert len(results) == iterations


@pytest.mark.docker
def test_stale_sweep_removes_only_what_a_killed_run_left(images):
    before = demo_resources()
    now = int(time.time())
    sfx = uuid.uuid4().hex[:10]
    dead_task = uuid.uuid4().hex

    def network(name: str, *labels: str) -> str:
        args = [arg for label in labels for arg in ("--label", label)]
        made = docker_cli("network", "create", "--internal", *args, name)
        assert made.returncode == 0, made.stderr
        return made.stdout.strip()

    def gateway(name: str, deadline: int) -> str:
        run = docker_cli(
            "run", "--detach", "--rm", "--name", name, "--network", "none",
            "--label", f"{GATEWAY_LABEL}=1", "--label", f"{GATEWAY_DEADLINE_LABEL}={deadline}",
            images.gateway, "sleep", "120",
        )
        assert run.returncode == 0, run.stderr
        return run.stdout.strip()

    try:
        stale_home = network(f"fa-gwhome-stale-{sfx}", f"{GATEWAY_LABEL}=1", f"{GATEWAY_DEADLINE_LABEL}={now - 5}")
        live_home = network(f"fa-gwhome-live-{sfx}", f"{GATEWAY_LABEL}=1", f"{GATEWAY_DEADLINE_LABEL}={now + 600}")
        orphan = network(network_name(dead_task), f"{NETWORK_LABEL}=1", f"{TASK_ID_LABEL}={dead_task}")
        stale_gw = gateway(f"fa-gw-stale-{sfx}", now - 5)
        live_gw = gateway(f"fa-gw-live-{sfx}", now + 600)

        containers, networks = sweep_stale(say=lambda _: None, min_task_network_age_s=0)

        assert containers == [stale_gw]
        assert set(networks) == {stale_home, orphan}
        remaining = {kind: {ref[:12] for ref in refs} for kind, refs in demo_resources().items()}
        assert live_gw[:12] in remaining["gateway containers"]
        assert stale_gw[:12] not in remaining["gateway containers"]
        assert live_home[:12] in remaining["gateway networks"]
        assert stale_home[:12] not in remaining["gateway networks"]
        assert orphan[:12] not in remaining["task networks"]
    finally:
        sweep(before)


# --------------------------------------------------------------------------- #
# In-container probes cannot be steered or silenced (unit, no Docker)
# --------------------------------------------------------------------------- #

DEMO_SOURCE = (REPO_ROOT / "poc/agent/demo.py").read_text()


def test_every_interpreter_the_host_starts_in_a_container_is_isolated_and_absolute():
    # No bare interpreter or tool name anywhere in an argv the demo builds.
    for bare in ('"python"', '"python3"', '"sh"', '"cat"'):
        assert bare not in DEMO_SOURCE, bare
    agent = demo_mod.agent_command("x", "1.1.1.1:443")
    assert agent[:3] == ("/usr/local/bin/python3", "-I", "-c") and agent[4] == "poc.agent"
    assert demo_mod.isolated_python_module("poc.gateway", "--a")[:3] == ["/usr/local/bin/python3", "-I", "-c"]
    assert demo_mod.isolated_python_code("pass")[:3] == ["/usr/local/bin/python3", "-I", "-c"]


@pytest.mark.parametrize(
    "out",
    ["", "\n", "123\n", "123\n@@end other\n", "123\n@@end n1\nmore\n", "123\nnot-a-pid\n@@end n1\n",
     "@@end\n", "@@end n1 extra\n"],
)
def test_process_listing_without_its_exact_terminator_is_a_failure(out):
    with pytest.raises(ValueError):
        parse_process_listing(out, "n1")


def test_process_listing_with_its_terminator_parses():
    assert parse_process_listing("12\n34\n@@end n1\n", "n1") == ["12", "34"]
    assert parse_process_listing("@@end n1\n", "n1") == []  # nothing alive, and the probe finished


@pytest.mark.parametrize(
    "out", ["", _tables_out("n1", ("tcp", PROC_TCP), end=False), _tables_out("n1", ("tcp", PROC_TCP), end=False) + "@@end n2\n"]
)
def test_socket_tables_without_their_terminator_are_a_failure(out):
    with pytest.raises(ValueError):
        split_tables(out, "n1")


@pytest.mark.parametrize(
    "out",
    ["", "0\n0\n", "0\n0\n@@end other\n", "0\n0\n@@end n1\nmore\n",  # incomplete or garbled
     "@@end n1\n", "0\n@@end n1\n", "0\n1\n@@end n1\n", "garbage\n@@end n1\n", "0\n0\n0\n@@end n1\n",
     "0 0\n@@end n1\n"],
)
def test_forwarding_readback_that_is_not_exactly_two_zeros_and_its_terminator_is_a_failure(out):
    with pytest.raises(ValueError):
        parse_forwarding(out, "n1")


def test_forwarding_readback_of_two_zeros_and_its_terminator_parses():
    assert parse_forwarding("0\n0\n@@end n1\n", "n1") == {"ipv4": "0", "ipv6": "0"}


def test_terminator_must_close_the_output():
    assert require_terminator("a\nb\n@@end n1", "n1", "x") == ["a", "b"]
    with pytest.raises(ValueError, match="no terminator"):
        require_terminator("a\n@@end n1\nb", "n1", "x")


def _hex_arg(args) -> str:
    return next(a for a in args if re.fullmatch(r"[0-9a-f]{32}", a))


@pytest.mark.parametrize("silenced", ["", "garbage\n", "12\n"])
@pytest.mark.parametrize("probe", ["alive_processes", "kill_all", "exposed", "check_forwarding_off", "wipe_tmp"])
def test_each_gateway_probe_fails_closed_on_empty_or_unterminated_output(tmp_path, monkeypatch, probe, silenced):
    """What a planted .pth that exits early (or any truncation) looks like to the host."""
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl")
    monkeypatch.setattr(
        gateway, "_d", lambda *a, **k: subprocess.CompletedProcess(list(a), 0, silenced, "")
    )
    with pytest.raises(DemoError):
        getattr(gateway, probe)()


@pytest.mark.parametrize("probe", ["alive_processes", "kill_all", "exposed", "wipe_tmp"])
def test_each_gateway_probe_accepts_complete_output(tmp_path, monkeypatch, probe):
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl")
    sections = (("tcp", PROC_TCP), ("udp", PROC_UDP)) if probe == "exposed" else ()

    def fake(*args, **kwargs):
        return subprocess.CompletedProcess(list(args), 0, _tables_out(_hex_arg(args), *sections), "")

    monkeypatch.setattr(gateway, "_d", fake)
    getattr(gateway, probe)()  # does not raise


@pytest.mark.parametrize(
    ("uid", "gid"),
    [(501, 20), (GATEWAY_FALLBACK_UID, GATEWAY_FALLBACK_UID), (demo_mod.GATEWAY_PROBE_UID, 20),
     (501, demo_mod.GATEWAY_PROBE_UID), (demo_mod.GATEWAY_PROBE_UID, demo_mod.GATEWAY_PROBE_UID + 1)],
)
def test_the_probe_user_is_neither_the_gateway_s_uid_nor_its_gid_nor_root(uid, gid):
    probe_uid, probe_gid = demo_mod.probe_user(uid, gid)
    assert probe_uid not in (0, uid, gid) and probe_gid not in (0, uid, gid)


def _modelled_probes(gateway: GatewayContainer, alive_by_kill: str = "", alive_by_probe: str = ""):
    """Model every exec a gateway check makes; return the list the calls are recorded in."""
    calls: list[tuple[str, ...]] = []

    def fake(*args, check=True):
        calls.append(args)
        nonce = _hex_arg(args)
        if "/proc/sys/net/ipv4/ip_forward" in args:
            return subprocess.CompletedProcess(list(args), 0, f"0\n0\n@@end {nonce}\n", "")
        if "read-tables" in args:
            return subprocess.CompletedProcess(list(args), 0, _tables_out(nonce, ("tcp", PROC_TCP), ("udp", PROC_UDP)), "")
        pids = alive_by_kill if args[-1] == "kill" else alive_by_probe if "wipe" not in args else ""
        return subprocess.CompletedProcess(list(args), 0, f"{pids}@@end {nonce}\n", "")

    gateway._d = fake  # type: ignore[method-assign]
    return calls


def test_read_only_probes_run_as_the_probe_user_and_only_killing_and_wiping_as_the_gateway(tmp_path):
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl")
    calls = _modelled_probes(gateway)
    probe = ("exec", "--user", gateway.probe_user, gateway.name)
    assert gateway.probe_user.split(":")[0] not in gateway.user.split(":")
    gateway.check_forwarding_off()
    gateway.exposed()
    gateway.alive_processes()
    gateway.kill_all()
    gateway.wipe_tmp()
    assert [call[:4] == probe for call in calls] == [True, True, True, False, True, True, False]
    kill, probe_kill, wipe = calls[3], calls[4], calls[6]
    assert kill[:2] == ("exec", gateway.name) and kill[-1] == "kill"  # as the gateway's uid: it signals its processes
    assert probe_kill[-1] == "kill"  # as the probe uid: it reaches a probe left running
    assert wipe[:2] == ("exec", gateway.name) and "wipe" in wipe  # as the gateway's uid: it removes its files


@pytest.mark.parametrize(
    ("alive_by_kill", "alive_by_probe", "survivors"),
    [("", "42\n", ["42"]), ("42\n", "", None), ("garbage\n", "", None)],
)
def test_kill_all_reads_what_survived_from_a_probe_not_from_the_kill_exec(
    tmp_path, alive_by_kill, alive_by_probe, survivors
):
    """The kill exec runs as the gateway's uid, so a gateway process could reach its output: it decides nothing,
    and garbled output from it does not fail the stop (it is not parsed)."""
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl")
    _modelled_probes(gateway, alive_by_kill=alive_by_kill, alive_by_probe=alive_by_probe)
    if survivors is None:
        gateway.kill_all(timeout_s=0.2)  # the kill exec's own listing of 42 does not keep it alive
    else:
        with pytest.raises(DemoError, match=re.escape(f"processes survived stop: {survivors}")):
            gateway.kill_all(timeout_s=0.2)  # an empty kill-exec listing does not pass for nothing alive


def test_kill_all_kills_a_probe_left_running_instead_of_failing_every_stop(tmp_path):
    """A probe whose docker exec timed out keeps running as the probe uid, out of the gateway-uid kill's reach."""
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl")
    stuck = {"77"}
    kills: list[bool] = []

    def fake(*args, check=True):
        nonce = _hex_arg(args)
        as_probe = args[:4] == ("exec", "--user", gateway.probe_user, gateway.name)
        if args[-1] == "kill":
            kills.append(as_probe)
            if as_probe:  # kill(-1) reaches only the caller's uid
                stuck.clear()
        return subprocess.CompletedProcess(list(args), 0, "".join(f"{p}\n" for p in stuck) + f"@@end {nonce}\n", "")

    gateway._d = fake  # type: ignore[method-assign]
    gateway.kill_all(timeout_s=0.2)  # does not raise: the probe-uid kill reached it
    assert kills == [False, True]  # the gateway's processes, then the probes'
    assert stuck == set()


def _proc_tree(tmp_path: Path, tree: dict[str, str]) -> Path:
    proc = tmp_path / "proc"
    for rel, text in tree.items():
        (proc / rel).parent.mkdir(parents=True, exist_ok=True)
        (proc / rel).write_text(text)
    return proc


def _listing(proc: Path, gateway_uid: str = "10002") -> subprocess.CompletedProcess[str]:
    """Run the real survivor listing (``_PROCESSES_PY`` list mode, never kill mode) over a stand-in /proc."""
    script = demo_mod._PROCESSES_PY
    assert script.count('proc = "/proc"\n') == 1 and script.count("os.kill(-1, signal.SIGKILL)") == 1
    script = script.replace('proc = "/proc"\n', f"proc = {str(proc)!r}\n").replace(
        "os.kill(-1, signal.SIGKILL)", "raise AssertionError('kill mode in a unit test')"
    )
    return subprocess.run(
        [sys.executable, "-I", "-c", script, "n1", "list", gateway_uid], capture_output=True, text=True, timeout=60
    )


def _stat(pid: str, state: str, name: str = "python3") -> str:
    return f"{pid} ({name}) {state} 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"


PID1 = {"1/status": "Name:\tsleep\nUid:\t10002\t10002\t10002\t10002\nGid:\t10002\t10002\t10002\t10002\n",
        "1/task/1/stat": _stat("1", "S", "sleep")}


def test_the_survivor_listing_counts_a_zombie_leader_with_a_live_thread_and_skips_what_is_gone(tmp_path):
    out = _listing(_proc_tree(tmp_path, {
        **PID1,
        "20/task/20/stat": _stat("20", "Z"), "20/task/21/stat": _stat("21", "S"),  # a zombie leader, a live thread
        "30/task/30/stat": _stat("30", "Z"),  # a zombie: every thread is one
        "40/task/40/stat": _stat("40", "S", "a) Z b"),  # named like a zombie
        "50/cmdline": "",  # gone: no task directory any more
    }))
    assert out.returncode == 0, out.stderr
    assert sorted(parse_process_listing(out.stdout, "n1")) == ["20", "40"]


@pytest.mark.parametrize(
    "pid1",
    [{}, {"1/status": "Name:\tsleep\n"}, {**PID1, "1/status": PID1["1/status"].replace("10002", "10003", 1)}],
    ids=["pid-1-invisible", "no-uid-line", "another-uid"],
)
def test_the_survivor_listing_fails_unless_it_sees_pid_1_as_the_gateway_s_uid(tmp_path, pid1):
    """What a /proc mounted with hidepid (or a probe of a uid that cannot see the gateway) looks like."""
    out = _listing(_proc_tree(tmp_path, {**pid1, "20/task/20/stat": _stat("20", "S")}))
    assert out.returncode != 0
    with pytest.raises(ValueError, match="no terminator"):
        parse_process_listing(out.stdout, "n1")


@pytest.mark.parametrize("unreadable", ["20/task", "20/task/20/stat"])
def test_the_survivor_listing_fails_on_a_process_it_cannot_read(tmp_path, unreadable):
    """hidepid=noaccess: a listed pid whose files are unreadable is a failure, never a process gone."""
    proc = _proc_tree(tmp_path, {**PID1, "20/task/20/stat": _stat("20", "S")})
    (proc / unreadable).chmod(0)
    try:
        out = _listing(proc)
    finally:
        (proc / unreadable).chmod(0o755)
    assert out.returncode != 0 and "PermissionError" in out.stderr, (out.returncode, out.stderr)
    with pytest.raises(ValueError, match="no terminator"):
        parse_process_listing(out.stdout, "n1")


class _Abort(BaseException):
    """Not an ``Exception``: what a KeyboardInterrupt looks like to an ``except Exception``."""


@pytest.mark.parametrize("failure", [DemoError("processes survived stop: ['42']"), _Abort()], ids=["failed", "cut-short"])
def test_a_failed_or_incomplete_stop_retires_the_gateway_container(tmp_path, monkeypatch, failure):
    """A process may have outlived such a stop: the container serves no further task."""
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected))
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)

    def kill_all():
        raise failure

    monkeypatch.setattr(gateway, "kill_all", kill_all)
    _serve_in_the_model(gateway, "t1", _ServingClient())
    with pytest.raises(type(failure)):
        gateway.stop("t1")
    monkeypatch.setattr(gateway, "check_forwarding_off", lambda: pytest.fail("a retired gateway got past serve's check"))
    with pytest.raises(DemoError, match="retired: a stop failed or did not complete; it serves no further task"):
        gateway.serve("t2")
    assert gateway.retired


def test_a_completed_stop_does_not_retire_the_gateway_container(tmp_path, monkeypatch):
    gateway = _GatewayAtRest(tmp_path)
    monkeypatch.setattr(gateway, "exposed", lambda: set(gateway.expected))
    monkeypatch.setattr(gateway, "kill_all", lambda: None)
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    _serve_in_the_model(gateway, "t1", _ServingClient())
    assert gateway.stop("t1") == frozenset()
    assert not gateway.retired

    def reached(self=None):
        raise _Abort("serve went past the retired check")

    monkeypatch.setattr(gateway, "check_forwarding_off", reached)
    with pytest.raises(_Abort, match="past the retired check"):
        gateway.serve("t2")


# --------------------------------------------------------------------------- #
# Acceptance: hostile files in the gateway container steer nothing (Docker)
# --------------------------------------------------------------------------- #

HOSTILE = "import os; os._exit(0)\n"
USER_SITE = "/tmp/.local/lib/python3.12/site-packages"


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_planted_python_startup_files_cannot_blind_the_gateway_checks(live_gateway):
    # Contained code plants startup hooks where a non-isolated python would load them.
    plant = (
        f'mkdir -p {USER_SITE} && printf "%s" "$1" > {USER_SITE}/zz-hostile.pth && '
        f'printf "%s" "$1" > {USER_SITE}/sitecustomize.py && printf "%s" "$1" > {USER_SITE}/usercustomize.py && '
        'printf "%s" "$1" > /tmp/sitecustomize.py'
    )
    assert docker_cli("exec", live_gateway.name, "/bin/sh", "-c", plant, "plant", HOSTILE).returncode == 0
    # Precondition: the plant is live -- a plain interpreter is silenced by it.
    steered = docker_cli("exec", live_gateway.name, "python", "-c", "print('still here')")
    assert (steered.returncode, steered.stdout) == (0, "")
    # A planted process and a planted listener (isolated, so the plant does not stop them).
    assert docker_cli("exec", "--detach", live_gateway.name, "/bin/sleep", "600").returncode == 0
    listener = start_listener(live_gateway, "tcp")  # the exposed-socket probe sees it
    planted = alive(live_gateway)
    assert len(planted) >= 2
    assert set(planted) <= set(live_gateway.alive_processes())  # the probe is not silenced
    live_gateway.kill_all()  # and actually kills
    assert alive(live_gateway) == []
    assert listener not in live_gateway.exposed()
    # The gateway itself starts isolated, so the plant cannot stop or subvert it either.
    live_gateway.serve("task-hostile")
    assert live_gateway.exposed() == {("tcp", "0.0.0.0", GATEWAY_PORT)}
    assert live_gateway.stop("task-hostile") == frozenset()
    # And nothing planted survives into the next task.
    left = docker_cli("exec", live_gateway.name, "/bin/ls", "-A", "/tmp")
    assert (left.returncode, left.stdout) == (0, "")


# A process of the gateway's uid looks for a running exec by a token in its argv,
# then tries what a process of the probe's own uid could do to it: list its open
# files, write into its stdout, signal it. It records the result in /tmp.
_REACH_PY = """
import os, signal, sys, time
token, report = sys.argv[1], sys.argv[2]
result, give_up = "never saw the target", time.monotonic() + 30
while result == "never saw the target" and time.monotonic() < give_up:
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                if token.encode() not in fh.read():
                    continue
        except OSError:
            continue
        def write():
            fd = os.open(f"/proc/{pid}/fd/1", os.O_WRONLY)
            try:
                os.write(fd, b"injected@@\\n")
            finally:
                os.close(fd)

        done = []
        for name, attempt in (
            ("fd", lambda: os.listdir(f"/proc/{pid}/fd")),
            ("write", write),
            ("signal", lambda: os.kill(int(pid), signal.SIGCONT)),
        ):
            try:
                attempt()
                done.append(f"{name}:ok")
            except OSError as exc:
                done.append(f"{name}:{type(exc).__name__}")
        result = " ".join(done)
        break
    time.sleep(0.01)
with open(report, "w") as fh:
    fh.write(result)
"""


def _reach(gateway: GatewayContainer, run_target) -> tuple[str, str]:
    """(what a gateway-uid process could do to the target exec, the target's stdout)."""
    token = f"reach-{uuid.uuid4().hex[:12]}"
    report = f"/tmp/{token}"
    started = docker_cli("exec", "--detach", gateway.name, "/usr/local/bin/python3", "-I", "-c", _REACH_PY, token, report)
    assert started.returncode == 0, started.stderr
    out = run_target(*TARGET_ARGS, *token.split("-", 1))  # sleeps, so the reaching process finds it while it runs
    for _ in range(100):
        read = docker_cli("exec", gateway.name, "/bin/cat", report)
        if read.returncode == 0:
            return read.stdout, out
        time.sleep(0.1)
    pytest.fail(f"the reaching process wrote no report: {read.stderr}")


# The target: an inner shell, the only process whose argv holds the token (the
# outer one gets it in two halves), writing into a pipe its outer shell created.
# That pipe belongs to the uid the target runs as, so the control can positively
# show the write. The stdout of a `docker exec` is a pipe of the container
# runtime's, which a container process may not be able to open at all, so a
# denied write into it would prove nothing about the uid.
TARGET_ARGS = (demo_mod.CONTAINER_SH, "-c", '/bin/sh -c "sleep 3; echo done" "$1-$2" | /bin/cat', "target")


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.docker
def test_req3_a_gateway_process_cannot_reach_a_probe_s_output(live_gateway):
    """The probes run as a uid no gateway process has: their output is out of the gateway's reach."""
    # Control: the same process against the target run as the gateway's own uid finds it and acts on it,
    # writing into its output.
    same_uid, out = _reach(live_gateway, lambda *argv: docker_cli("exec", live_gateway.name, *argv).stdout)
    assert same_uid == "fd:ok write:ok signal:ok", same_uid
    assert out == "injected@@\ndone\n", out
    # The same target run as a probe, exactly as the gateway checks run theirs: only the uid differs,
    # nothing reaches it, and its output is its own.
    probe_uid, out = _reach(live_gateway, lambda *argv: live_gateway.probe(*argv).stdout)
    assert probe_uid == "fd:PermissionError write:PermissionError signal:PermissionError", probe_uid
    assert out == "done\n"
    # And the checks still work as that uid.
    assert live_gateway.exposed() == set()
    live_gateway.check_forwarding_off()


# --------------------------------------------------------------------------- #
# Unit: the gateway is pinned to the committed catalogue (WI#26, N8; no Docker)
# --------------------------------------------------------------------------- #


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", "-c", "user.name=t",
         "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True, timeout=60,
    )


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_the_runner_pins_the_catalogue_committed_at_head_not_the_working_tree(tmp_path):
    committed = b'{"catalogue_version": "1"}\n'
    (tmp_path / "catalogue").mkdir()
    (tmp_path / "catalogue/mcp-catalogue.json").write_bytes(committed)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "catalogue/mcp-catalogue.json")
    _git(tmp_path, "commit", "-q", "-m", "catalogue")
    (tmp_path / "catalogue/mcp-catalogue.json").write_bytes(b'{"catalogue_version": "edited, not committed (HEAD)"}\n')

    assert approved_catalogue_sha256(tmp_path) == hashlib.sha256(committed).hexdigest()


@pytest.mark.parametrize("git_bin", ["git", "/nonexistent/git"])
def test_no_committed_catalogue_means_no_gateway(tmp_path, git_bin):
    with pytest.raises(DemoError, match="committed catalogue"):
        approved_catalogue_sha256(tmp_path, git_bin=git_bin)  # not a repository / no git at all


# @verifies REQ-4 R-MCP-ALLOWLIST
def test_req4_the_gateway_process_is_started_with_the_pin(tmp_path, monkeypatch):
    gateway = GatewayContainer("img", tmp_path / "gateway.jsonl", catalogue_sha256="ab" * 32)
    assert GatewayContainer("img", tmp_path / "g2.jsonl").catalogue_sha256 == approved_catalogue_sha256()
    started: list[list[str]] = []

    def popen(argv, **kwargs):
        started.append(argv)
        raise OSError("stop here")

    monkeypatch.setattr(gateway, "check_forwarding_off", lambda: None)
    monkeypatch.setattr(demo_mod.subprocess, "Popen", popen)
    with pytest.raises(OSError, match="stop here"):
        gateway.serve("task-pin")
    [argv] = started
    assert argv[argv.index("--catalogue-sha256") + 1] == "ab" * 32


# --------------------------------------------------------------------------- #
# WI#31: the socket tables cannot be forged; a demo task that errors keeps its
# egress observation; a failure after the task ran is reported as itself (no Docker)
# --------------------------------------------------------------------------- #


def _header_without_the_nonce(nonce: str) -> tuple[str, str, str]:
    """A header line without the nonce written before the UDP listener's row."""
    forged = "@@table tcp6"
    return _tables_out(nonce, ("tcp", PROC_TCP), ("udp", PROC_UDP + forged + "\n" + UDP_LISTENER_ROW)), "udp", forged


def _bytes_glued_onto_the_udp6_header(nonce: str) -> tuple[str, str, str]:
    """Bytes without a newline written just before the shell echoes the real udp6 header (a udp6 listener's)."""
    honest = _listener_out(nonce, upto="udp6")
    header = f"@@table {nonce} udp6"
    return honest.replace(f"\n{header}\n", f"x{header}\n"), "tcp6", f"x{header}"


# @verifies REQ-3 R-EGRESS-GATEWAY
@pytest.mark.parametrize("forgery", [_header_without_the_nonce, _bytes_glued_onto_the_udp6_header])
def test_req3_a_forged_socket_table_header_fails_the_stop_check_and_the_task(tmp_path, monkeypatch, forgery):
    """A process that writes to the reader's stdout hides a UDP listener behind a forged or a swallowed header."""
    log = tmp_path / "runner.jsonl"
    gateway = _GatewayAtRest(tmp_path)
    found: list[tuple[str, str]] = []

    def read_tables(args):
        if "read-tables" in args:
            out, section, forged = forgery(args[args.index("read-tables") + 1])
            found.append((section, forged))
            return subprocess.CompletedProcess(args, 0, out, "")
        return None

    modelled = gateway._d
    monkeypatch.setattr(gateway, "_d", lambda *args, check=True: read_tables(args) or modelled(*args, check=check))
    monkeypatch.setattr(gateway, "kill_all", lambda: None)
    monkeypatch.setattr(gateway, "wipe_tmp", lambda: None)
    calls: list[str] = []
    monkeypatch.setattr(gateway, "serve", lambda task_id: _serve_in_the_model(gateway, task_id, _ServingClient()))
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls), gateway, EvidenceWriter(log))
    result = _runner(substrate, log).run_task(TaskSpec(command=("true",)))
    # Fails closed: the check names the forged section, and the task fails with a recorded reason.
    [stop_error] = substrate.stop_errors
    [(section, forged)] = found[-1:]
    assert f"forged section header in section {section!r}" in str(stop_error) and f"{forged}'" in str(stop_error)
    assert result.outcome == OUTCOME_FAILED
    chain = [r for r in read_records(log) if r.task_id == result.task_id]
    assert [(r.event, r.decision, r.target, r.reason) for r in chain if r.event == "egress_attempt"] == [
        ("egress_attempt", "deny", f"gateway:{gateway.name}", GATEWAY_STOP_FAILED)
    ]
    assert chain[-1].detail["status"] == OUTCOME_FAILED
    assert reconcile_file(log, expected_task_ids=[result.task_id]) == []


class _DemoStub(_FindingStub):
    """A ``_FindingStub`` that ``run_demo`` can stand on: its abort path asks the sandboxes for leftovers."""

    def teardown_leftovers(self) -> list[Exception]:
        return []


def _run_demo_on(monkeypatch: pytest.MonkeyPatch, sandboxes: SandboxSubstrate) -> None:
    _QuietGateway.instances = []
    monkeypatch.setattr(demo_mod, "ensure_images", lambda *a, **k: DemoImages("a", "g", ()))
    monkeypatch.setattr(demo_mod, "sweep_stale", lambda *a, **k: ([], []))
    monkeypatch.setattr(demo_mod, "GatewayContainer", _QuietGateway)
    monkeypatch.setattr(demo_mod, "_DemoDockerSubstrate", lambda **kw: sandboxes)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req5_a_demo_task_that_errors_keeps_its_egress_observation(tmp_path, monkeypatch):
    """The run raises after the sandbox observed a blocked bypass attempt (probe 7 was the last complete one)."""
    calls: list[str] = []
    _run_demo_on(monkeypatch, _DemoStub(calls, run_error=True))
    with pytest.raises(SandboxError, match="docker exec failed"):
        run_demo(tmp_path / "ev")
    tid = calls[0].split()[1]
    assert f"teardown {tid}" in calls and _QuietGateway.instances[0].closed
    log = tmp_path / "ev" / "runner.jsonl"
    chain = read_records(log)
    assert [(r.event, r.decision, r.target, r.reason) for r in chain] == [
        ("admission", "allow", "sandbox:stub", None),
        ("egress_attempt", "deny", "203.0.113.9:443", EGRESS_NO_ROUTE),
        ("outcome", None, None, None),
    ]
    assert chain[-1].detail == {"status": "error", "egress_not_observed": True, "last_probe_seq": 7, "egress_attempts": 1}
    assert {(r.task_id, r.actor, r.agent) for r in chain} == {(tid, DEFAULT_ACTOR, DEMO_AGENT)}
    assert reconcile_file(log, expected_task_ids=[tid]) == []


def _fail_outcome_writes(monkeypatch: pytest.MonkeyPatch, *, after_the_write: bool = False) -> None:
    """The outcome record's append raises: before anything is written, or once the record is in the file."""
    real_append = EvidenceWriter.append

    def append(self, record):
        if record.event != "outcome":
            return real_append(self, record)
        if after_the_write:
            real_append(self, record)
            raise OSError("fsync failed")
        raise OSError("disk full")

    monkeypatch.setattr(EvidenceWriter, "append", append)


class _GatewayFailingItsTeardownStop(_QuietGateway):
    """Stops the task after its run as usual; the stop the sandbox teardown makes (normally a no-op) raises."""

    def stop(self, task_id: str):
        if task_id not in self.serving:
            raise DemoError("processes survived stop: ['42']")
        return super().stop(task_id)


OUTCOME_NOT_IN_LOG = "recording the task outcome failed: disk full (the runner's log has no outcome record for the task)"
OUTCOME_IN_LOG = "recording the task outcome failed: fsync failed (the runner's log holds the outcome record)"
STOP_FAILED = "sandbox teardown: stopping the gateway failed: processes survived stop: ['42']"
REMOVAL_FAILED = "sandbox teardown: removing the sandbox failed: sandbox still present after teardown"


@pytest.mark.parametrize(
    ("outcome", "stop_fails", "removal_fails", "expected"),
    [
        ("not written", False, False, [OUTCOME_NOT_IN_LOG]),
        ("written, then the append raised", False, False, [OUTCOME_IN_LOG]),
        ("recorded", False, True, [REMOVAL_FAILED]),
        ("recorded", True, False, [STOP_FAILED]),
        ("recorded", True, True, [STOP_FAILED, REMOVAL_FAILED]),
        ("not written", False, True, [OUTCOME_NOT_IN_LOG, REMOVAL_FAILED]),
        ("not written", True, True, [OUTCOME_NOT_IN_LOG, STOP_FAILED, REMOVAL_FAILED]),
    ],
)
def test_a_failure_after_the_task_ran_is_reported_as_the_step_that_failed(
    tmp_path, monkeypatch, capsys, outcome, stop_fails, removal_fails, expected
):
    """Each message carries one step's own error; a teardown's failed gateway stop is never lost."""
    _run_demo_on(monkeypatch, _StubSubstrate([], teardown_error=removal_fails))
    if stop_fails:
        monkeypatch.setattr(demo_mod, "GatewayContainer", _GatewayFailingItsTeardownStop)
    if outcome != "recorded":
        _fail_outcome_writes(monkeypatch, after_the_write=outcome != "not written")
    reads: list[Path] = []
    real_has_outcome_record = demo_mod.has_outcome_record
    monkeypatch.setattr(
        demo_mod, "has_outcome_record", lambda log, task_id: reads.append(log) or real_has_outcome_record(log, task_id)
    )
    run = run_demo(tmp_path / "ev")
    assert run.result.outcome == OUTCOME_COMPLETED  # the task's result is kept
    assert list(run.cleanup_errors) == expected
    assert len(reads) == (0 if outcome == "recorded" else 1)  # the log is read only for the outcome step's failure
    in_log = outcome != "not written"
    assert [item.record.event for item in run.chain] == (["admission", "outcome"] if in_log else ["admission"])
    monkeypatch.setattr(demo_mod, "run_demo", lambda *a, **k: run)
    assert demo_mod.main(["--evidence-dir", str(tmp_path / "unused")]) == 2
    err = capsys.readouterr().err
    assert all(f"error: {line}" in err for line in expected)


def test_post_run_errors_never_swallow_a_failure_neither_step_accounts_for():
    exc = demo_mod.PostRunError("sandbox teardown failed after the task ran: gateway stop failed", None)
    assert demo_mod.post_run_errors(exc, [], outcome_in_log=lambda: pytest.fail("the log was read")) == [
        "a step after the task ran failed: sandbox teardown failed after the task ran: gateway stop failed"
    ]


def test_the_sandbox_is_torn_down_and_both_teardown_errors_kept_when_the_gateway_stop_raises(tmp_path):
    calls: list[str] = []
    log = tmp_path / "runner.jsonl"
    gateway = _FakeGateway(calls, log)
    gateway.stop = lambda task_id: (calls.append(f"stop {task_id}"), (_ for _ in ()).throw(DemoError("stop failed")))
    substrate = GatewayBoundSubstrate(_StubSubstrate(calls, teardown_error=True), gateway)
    handle = SimpleNamespace(task_id="t1")
    with pytest.raises(SandboxError, match="sandbox still present") as raised:
        substrate.teardown(handle)
    assert calls == ["stop t1", "teardown t1"]
    assert [(step, str(error)) for step, error in substrate.teardown_failures["t1"]] == [
        ("stopping the gateway", "stop failed"), ("removing the sandbox", "sandbox still present after teardown"),
    ]
    assert raised.value is substrate.teardown_failures["t1"][-1][1]
    assert raised.value.__notes__ == ["stopping the gateway also failed: stop failed"]


def test_a_failed_gateway_stop_is_kept_when_the_sandbox_removal_raises_a_base_exception(tmp_path):
    calls: list[str] = []
    gateway = _FakeGateway(calls, tmp_path / "runner.jsonl")
    gateway.stop = lambda task_id: (calls.append(f"stop {task_id}"), (_ for _ in ()).throw(DemoError("stop failed")))

    def teardown(handle):
        calls.append(f"teardown {handle.task_id}")
        raise _Abort("interrupted")

    substrate = GatewayBoundSubstrate(SimpleNamespace(name="inner", teardown=teardown), gateway)
    with pytest.raises(_Abort):
        substrate.teardown(SimpleNamespace(task_id="t1"))
    assert calls == ["stop t1", "teardown t1"]
    assert [(step, str(error)) for step, error in substrate.teardown_failures["t1"]] == [
        ("stopping the gateway", "stop failed")
    ]


def test_only_a_post_run_error_is_read_as_a_failure_after_the_task_ran(tmp_path, monkeypatch):
    """Any other error after the task ran propagates: the demo never relabels it a teardown failure."""

    class _RunnerLosingTheEngine:
        def __init__(self, substrate, evidence, **kwargs) -> None:
            self.substrate, self.evidence = substrate, evidence

        def run_task(self, spec):
            ids = {"task_id": "t1", "actor": DEFAULT_ACTOR, "agent": DEMO_AGENT}
            self.evidence.admission(**ids, target="sandbox:stub")
            self.evidence.outcome(**ids, detail={"status": OUTCOME_COMPLETED})
            raise SandboxError("engine lost")

    _run_demo_on(monkeypatch, _DemoStub([]))
    monkeypatch.setattr(demo_mod, "SandboxRunner", _RunnerLosingTheEngine)
    with pytest.raises(SandboxError, match="engine lost"):
        run_demo(tmp_path / "ev")
    assert _QuietGateway.instances[0].closed

