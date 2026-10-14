"""Evidence log and reconciliation check — R-EVIDENCE-CHAIN (#5)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import pytest  # noqa: E402

from poc.evidence import (  # noqa: E402
    EvidenceError,
    EvidenceRecord,
    EvidenceWriter,
    read_chain,
    read_records,
    reconcile_file,
)
from poc.evidence.__main__ import main as cli_main  # noqa: E402
from poc.evidence.reconcile import (  # noqa: E402
    DUPLICATE_ADMISSION,
    DUPLICATE_OUTCOME,
    EVIDENCE_GAP,
    MALFORMED_RECORD,
    MISSING_ADMISSION,
    MISSING_OUTCOME,
    OUT_OF_ORDER,
    UNKNOWN_TASK_ID,
)
from poc.evidence.schema import FIELDS  # noqa: E402

ACTOR = "user:auditor-demo"
AGENT = "agent-stub"


@pytest.fixture
def log_path(tmp_path: Path) -> Path:
    return tmp_path / "evidence" / "evidence.jsonl"


@pytest.fixture
def writer(log_path: Path) -> EvidenceWriter:
    return EvidenceWriter(log_path)


def run_task(writer: EvidenceWriter, task_id: str) -> None:
    """A complete task: admission, an allowed call, a denied call, a denied egress, outcome."""
    ids = dict(task_id=task_id, actor=ACTOR, agent=AGENT)
    writer.admission(**ids, target="sandbox:docker")
    writer.tool_call(**ids, decision="allow", target="echo-server/echo", detail={"server_version": "1.0.0"})
    writer.tool_call(**ids, decision="deny", target="rogue-server/exfil", reason="SERVER_NOT_IN_CATALOGUE")
    writer.egress_attempt(**ids, decision="deny", target="example.com:443", reason="EGRESS_BLOCKED")
    writer.outcome(**ids, detail={"status": "completed", "exit_code": 0})


def codes(findings) -> list[str]:
    return [f.code for f in findings]


def write_raw(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        for rec in records:
            fh.write((rec if isinstance(rec, str) else json.dumps(rec)) + "\n")


def raw(task_id: str, event: str, **kw) -> dict:
    rec = dict.fromkeys(FIELDS)
    rec.update(ts="2026-10-01T12:00:00Z", task_id=task_id, actor=ACTOR, agent=AGENT, event=event)
    rec.update(kw)
    return rec


# --- Scenario: A completed task is reconstructable -------------------------------


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_completed_task_chain_is_reconstructable_by_task_id(writer, log_path):
    run_task(writer, "task-1")
    run_task(writer, "task-2")  # interleaved noise from another task must not leak in

    chain = read_chain(log_path, "task-1")

    assert [r.event for r in chain] == ["admission", "tool_call", "tool_call", "egress_attempt", "outcome"]
    assert chain[0].event == "admission"
    assert chain[-1].event == "outcome"
    assert [r.decision for r in chain[1:4]] == ["allow", "deny", "deny"]
    for rec in chain:
        assert rec.task_id == "task-1"
        assert rec.actor == ACTOR
        assert rec.agent == AGENT
    for rec in chain[1:4]:  # each tool-call decision names its target and decision
        assert rec.target and rec.decision in ("allow", "deny")


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_every_line_has_exactly_the_schema_fields(writer, log_path):
    run_task(writer, "task-1")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    for line in lines:
        data = json.loads(line)
        assert list(data) == list(FIELDS)
        assert data["ts"].endswith("Z")


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_writer_is_append_only(writer, log_path):
    run_task(writer, "task-1")
    before = log_path.read_bytes()

    second = EvidenceWriter(log_path)  # a fresh writer must not truncate the log
    run_task(second, "task-2")

    after = log_path.read_bytes()
    assert after.startswith(before)
    assert len(read_records(log_path)) == 10


# --- Scenario: Denials carry reasons ---------------------------------------------


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_denial_record_carries_reason_code_and_denied_target(writer, log_path):
    run_task(writer, "task-1")

    denials = [r for r in read_records(log_path) if r.decision == "deny"]

    assert {(r.target, r.reason) for r in denials} == {
        ("rogue-server/exfil", "SERVER_NOT_IN_CATALOGUE"),
        ("example.com:443", "EGRESS_BLOCKED"),
    }


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    "missing, kwargs",
    [
        ("reason", dict(target="rogue-server/exfil")),
        ("target", dict(reason="SERVER_NOT_IN_CATALOGUE")),
    ],
)
def test_writer_rejects_denial_without_reason_or_target(writer, log_path, missing, kwargs):
    with pytest.raises(EvidenceError, match=missing):
        writer.record(task_id="task-1", actor=ACTOR, agent=AGENT, event="tool_call", decision="deny", **kwargs)
    assert not log_path.exists()  # nothing reached the log


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    "overrides",
    [
        dict(event="something_else"),
        dict(decision="maybe"),
        dict(actor=""),
        dict(ts="2026-10-01T12:00:00"),  # naive timestamp
        dict(ts="2026-10-01T12:00:00+02:00"),  # not UTC
        dict(event="tool_call", decision=None, target="echo-server/echo"),  # tool call without decision
        dict(event="egress_attempt", decision="allow", target=None),  # egress without target
    ],
)
def test_schema_rejects_nonconformant_records(overrides):
    base = raw("task-1", "admission")
    base.update(overrides)
    with pytest.raises(EvidenceError):
        EvidenceRecord.from_dict(base)


def test_schema_rejects_extra_and_missing_fields():
    with pytest.raises(EvidenceError, match="unknown fields"):
        EvidenceRecord.from_dict({**raw("task-1", "admission"), "server": "x"})
    incomplete = raw("task-1", "admission")
    del incomplete["detail"]
    with pytest.raises(EvidenceError, match="missing fields"):
        EvidenceRecord.from_dict(incomplete)


# --- Scenario: The chain reconciles ----------------------------------------------


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_happy_path_reconciles_clean(writer, log_path):
    for n in range(3):
        run_task(writer, f"task-{n}")
    # a task with no intermediate events is still a complete chain
    writer.admission(task_id="task-empty", actor=ACTOR, agent=AGENT)
    writer.outcome(task_id="task-empty", actor=ACTOR, agent=AGENT, detail={"status": "completed"})

    assert reconcile_file(log_path) == []
    assert reconcile_file(log_path, expected_task_ids=["task-0", "task-1", "task-2", "task-empty"]) == []


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_catches_missing_admission(log_path):
    write_raw(
        log_path,
        [
            raw("task-1", "tool_call", decision="allow", target="echo-server/echo"),
            raw("task-1", "outcome"),
        ],
    )

    findings = reconcile_file(log_path)

    assert MISSING_ADMISSION in codes(findings)
    assert all(f.task_id == "task-1" for f in findings)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_catches_missing_outcome(writer, log_path):
    run_task(writer, "task-done")
    writer.admission(task_id="task-hung", actor=ACTOR, agent=AGENT)
    writer.tool_call(task_id="task-hung", actor=ACTOR, agent=AGENT, decision="allow", target="echo-server/echo")

    findings = reconcile_file(log_path)

    assert codes(findings) == [MISSING_OUTCOME]
    assert findings[0].task_id == "task-hung"


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_catches_unknown_task_id(writer, log_path):
    run_task(writer, "task-1")
    writer.tool_call(task_id="task-ghost", actor=ACTOR, agent=AGENT, decision="allow", target="echo-server/echo")

    findings = reconcile_file(log_path)

    unknown = [f for f in findings if f.code == UNKNOWN_TASK_ID]
    assert len(unknown) == 1
    assert unknown[0].task_id == "task-ghost"
    assert unknown[0].line == 6
    assert all(f.task_id == "task-ghost" for f in findings)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_against_expected_task_ids(writer, log_path):
    run_task(writer, "task-1")
    run_task(writer, "task-rogue")

    findings = reconcile_file(log_path, expected_task_ids=["task-1", "task-missing"])

    by_task = {(f.code, f.task_id) for f in findings}
    assert (MISSING_ADMISSION, "task-missing") in by_task
    assert (MISSING_OUTCOME, "task-missing") in by_task
    assert (UNKNOWN_TASK_ID, "task-rogue") in by_task
    assert not any(f.task_id == "task-1" for f in findings)


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_enforces_exactly_one_admission_and_outcome_in_order(log_path):
    write_raw(
        log_path,
        [
            raw("task-1", "tool_call", decision="allow", target="echo-server/echo"),  # before admission
            raw("task-1", "admission"),
            raw("task-1", "admission"),  # duplicate
            raw("task-1", "outcome"),
            raw("task-1", "egress_attempt", decision="deny", target="example.com:443", reason="EGRESS_BLOCKED"),
            raw("task-1", "outcome"),  # duplicate
        ],
    )

    findings = reconcile_file(log_path)

    assert sorted((f.code, f.line) for f in findings) == sorted(
        [
            (OUT_OF_ORDER, 1),
            (DUPLICATE_ADMISSION, 3),
            (OUT_OF_ORDER, 5),
            (DUPLICATE_OUTCOME, 6),
        ]
    )


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_reconciliation_flags_malformed_lines_including_reasonless_denial(writer, log_path):
    """A log not written by EvidenceWriter can still contain a bad denial; reconciliation flags it."""
    run_task(writer, "task-1")
    write_raw(
        log_path,
        [
            "{not json",
            raw("task-1", "tool_call", decision="deny", target="rogue-server/exfil"),  # no reason
        ],
    )

    findings = reconcile_file(log_path)

    assert codes(findings) == [MALFORMED_RECORD, MALFORMED_RECORD]
    assert [f.line for f in findings] == [6, 7]
    assert "reason" in findings[1].message


# --- CLI ---------------------------------------------------------------------------


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_cli_exit_codes(writer, log_path, tmp_path, capsys):
    run_task(writer, "task-1")
    assert cli_main([str(log_path)]) == 0
    assert "reconciled" in capsys.readouterr().out

    writer.admission(task_id="task-hung", actor=ACTOR, agent=AGENT)
    assert cli_main([str(log_path)]) == 1
    assert "missing_outcome" in capsys.readouterr().out

    assert cli_main([str(tmp_path / "absent.jsonl")]) == 2


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_cli_runs_as_module(writer, log_path):
    run_task(writer, "task-1")
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}

    ok = subprocess.run(
        [sys.executable, "-m", "poc.evidence", str(log_path), "--expect", "task-1"],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )
    assert ok.returncode == 0, ok.stderr

    bad = subprocess.run(
        [sys.executable, "-m", "poc.evidence", str(log_path), "--expect", "task-2"],
        capture_output=True,
        text=True,
        env=env,
        cwd=REPO_ROOT,
    )
    assert bad.returncode == 1
    assert "task=task-2" in bad.stdout


# --- Several writers: runner log + gateway log (WI#11) ----------------------------------

from poc.evidence import (  # noqa: E402
    WRITER_GATEWAY,
    WRITER_RUNNER,
    WRONG_WRITER,
    read_merged_chain,
    reconcile_sources,
)


def ts(second: int) -> str:
    return f"2026-10-01T12:00:{second:02d}.000000Z"


@pytest.fixture
def two_logs(tmp_path: Path) -> dict[str, Path]:
    return {WRITER_RUNNER: tmp_path / "runner.jsonl", WRITER_GATEWAY: tmp_path / "gateway.jsonl"}


def run_split_task(logs: dict[str, Path], task_id: str, *, outcome: bool = True) -> None:
    """A task whose chain is split by writer, as the demo writes it."""
    runner, gateway = EvidenceWriter(logs[WRITER_RUNNER]), EvidenceWriter(logs[WRITER_GATEWAY])
    ids = dict(task_id=task_id, actor=ACTOR, agent=AGENT)
    runner.admission(**ids, target="sandbox:docker", ts=ts(1))
    gateway.tool_call(**ids, decision="allow", target="mcp:demo-echo__echo", ts=ts(2))
    gateway.tool_call(**ids, decision="deny", target="mcp:rogue-echo__echo", reason="MCP_SERVER_NOT_CATALOGUED", ts=ts(3))
    runner.egress_attempt(**ids, decision="deny", target="off-network", reason="EGRESS_NO_ROUTE", ts=ts(5))
    if outcome:
        runner.outcome(**ids, detail={"status": "completed"}, ts=ts(6))


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_split_chain_merges_by_writer_and_reconciles(two_logs):
    run_split_task(two_logs, "task-1")
    assert reconcile_sources(two_logs, expected_task_ids=["task-1"]) == []
    chain = read_merged_chain(two_logs, "task-1")
    assert [(r.source, r.record.event) for r in chain] == [
        (WRITER_RUNNER, "admission"),
        (WRITER_GATEWAY, "tool_call"),
        (WRITER_GATEWAY, "tool_call"),
        (WRITER_RUNNER, "egress_attempt"),
        (WRITER_RUNNER, "outcome"),
    ]


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize("event", ["admission", "egress_attempt", "outcome"])
def test_runner_records_forged_in_the_gateway_log_are_findings(two_logs, event):
    run_split_task(two_logs, "task-1", outcome=False)
    forged = raw("task-1", event, ts=ts(7), decision="deny" if event == "egress_attempt" else None)
    if event == "egress_attempt":
        forged.update(target="1.1.1.1", reason="EGRESS_NO_ROUTE")
    write_raw(two_logs[WRITER_GATEWAY], [forged])

    findings = reconcile_sources(two_logs, expected_task_ids=["task-1"])
    wrong = [f for f in findings if f.code == WRONG_WRITER]
    assert [(f.source, f.line, f.task_id) for f in wrong] == [(WRITER_GATEWAY, 3, "task-1")]
    # The forged record is not part of the chain: it cannot close the task.
    assert MISSING_OUTCOME in codes(findings)
    assert [r.record.event for r in read_merged_chain(two_logs, "task-1")].count(event) == (
        0 if event == "outcome" else 1
    )


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_a_forged_outcome_cannot_close_a_task_the_runner_left_open(two_logs):
    run_split_task(two_logs, "task-1", outcome=False)
    write_raw(two_logs[WRITER_GATEWAY], [raw("task-1", "outcome", ts=ts(7), detail={"status": "completed"})])
    assert sorted(codes(reconcile_sources(two_logs))) == [MISSING_OUTCOME, WRONG_WRITER]


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_tool_call_in_the_runner_log_is_a_finding(two_logs):
    run_split_task(two_logs, "task-1", outcome=False)
    write_raw(
        two_logs[WRITER_RUNNER],
        [raw("task-1", "tool_call", ts=ts(4), decision="allow", target="mcp:demo-echo__echo")],
    )
    EvidenceWriter(two_logs[WRITER_RUNNER]).outcome(task_id="task-1", actor=ACTOR, agent=AGENT, ts=ts(6))
    findings = reconcile_sources(two_logs)
    assert [(f.code, f.source, f.line) for f in findings] == [(WRONG_WRITER, WRITER_RUNNER, 3)]
    assert "wrong_writer [runner line 3 task=task-1]" in str(findings[0])


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_a_deleted_runner_record_is_a_finding(two_logs):
    run_split_task(two_logs, "task-1")
    lines = two_logs[WRITER_RUNNER].read_text().splitlines()
    two_logs[WRITER_RUNNER].write_text("\n".join(lines[:-1]) + "\n")  # drop the outcome
    assert codes(reconcile_sources(two_logs)) == [MISSING_OUTCOME]
    two_logs[WRITER_RUNNER].write_text("\n".join(lines[1:]) + "\n")  # drop the admission
    assert set(codes(reconcile_sources(two_logs))) == {UNKNOWN_TASK_ID, MISSING_ADMISSION}


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(("second", "where"), [(0, "precedes"), (9, "follows")])
def test_gateway_records_outside_the_task_window_are_out_of_order(two_logs, second, where):
    run_split_task(two_logs, "task-1")
    EvidenceWriter(two_logs[WRITER_GATEWAY]).tool_call(
        task_id="task-1", actor=ACTOR, agent=AGENT, decision="allow", target="mcp:demo-echo__echo", ts=ts(second)
    )
    findings = reconcile_sources(two_logs)
    if where == "precedes":  # also a timestamp regression inside the gateway's own log
        assert [(f.code, f.source, f.line) for f in findings] == [
            (OUT_OF_ORDER, WRITER_GATEWAY, 3),
            (OUT_OF_ORDER, WRITER_GATEWAY, 3),
        ]
        assert "earlier than the previous record" in findings[0].message
    else:
        assert [(f.code, f.source) for f in findings] == [(OUT_OF_ORDER, WRITER_GATEWAY)]
    assert where in findings[-1].message


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_gateway_records_for_an_unadmitted_task_and_bad_lines_are_findings(two_logs):
    run_split_task(two_logs, "task-1")
    EvidenceWriter(two_logs[WRITER_GATEWAY]).tool_call(
        task_id="task-ghost", actor=ACTOR, agent=AGENT, decision="allow", target="mcp:demo-echo__echo", ts=ts(4)
    )
    write_raw(two_logs[WRITER_GATEWAY], ["{not json"])
    findings = reconcile_sources(two_logs)
    assert sorted((f.code, f.source) for f in findings) == sorted(
        [
            (MALFORMED_RECORD, WRITER_GATEWAY),
            (UNKNOWN_TASK_ID, WRITER_GATEWAY),
            (MISSING_ADMISSION, None),
            (MISSING_OUTCOME, None),
        ]
    )


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_cli_reconciles_runner_and_gateway_logs(two_logs, tmp_path, capsys):
    run_split_task(two_logs, "task-1")
    args = [str(two_logs[WRITER_RUNNER]), "--gateway-log", str(two_logs[WRITER_GATEWAY]), "--expect", "task-1"]
    assert cli_main(args) == 0
    assert capsys.readouterr().out.strip() == "reconciled"

    write_raw(two_logs[WRITER_GATEWAY], [raw("task-1", "admission", ts=ts(8))])
    assert cli_main(args) == 1
    assert "wrong_writer [gateway line 3 task=task-1]" in capsys.readouterr().out

    assert cli_main([str(two_logs[WRITER_RUNNER]), "--gateway-log", str(tmp_path / "absent.jsonl")]) == 2
    # Single-log mode keeps its old behaviour: a tool_call in the one log is fine there.
    assert cli_main([str(two_logs[WRITER_GATEWAY])]) == 1  # (no admission in it, so unknown/missing)


# --- Unreadable lines are findings, never crashes (any source) -------------------------

UNREADABLE_LINES = {
    "invalid-utf8": b'{"ts": "2026-10-01T12:00:00Z", "task_id": "\xff\xfe"}',
    "truncated-utf8": b'{"actor": "\xc3"}',
    "deep-nesting": b"[" * 100_000 + b"]" * 100_000,
    "huge-integer": b'{"n": ' + b"9" * 10_000 + b"}",
    "unpaired-surrogate": json.dumps(raw("task-1", "tool_call", ts=ts(4), decision="allow",
                                         target="mcp:x", actor="\ud800")).encode(),
    "not-json": b"{not json",
}


@pytest.mark.parametrize("kind", sorted(UNREADABLE_LINES))
@pytest.mark.parametrize("writer", [WRITER_RUNNER, WRITER_GATEWAY])
def test_unreadable_lines_in_either_log_are_malformed_record_findings(two_logs, capsys, kind, writer):
    run_split_task(two_logs, "task-1")
    with open(two_logs[writer], "ab") as fh:
        fh.write(UNREADABLE_LINES[kind] + b"\n")
    findings = reconcile_sources(two_logs, expected_task_ids=["task-1"])
    assert [(f.code, f.source) for f in findings] == [(MALFORMED_RECORD, writer)]
    args = [str(two_logs[WRITER_RUNNER]), "--gateway-log", str(two_logs[WRITER_GATEWAY]), "--expect", "task-1"]
    assert cli_main(args) == 1  # a finding, not a traceback
    assert "malformed_record" in capsys.readouterr().out
    # The merged chain still reads (the bad line is simply not part of it).
    assert [r.record.event for r in read_merged_chain(two_logs, "task-1")][0] == "admission"


@pytest.mark.parametrize("kind", sorted(UNREADABLE_LINES))
def test_unreadable_lines_in_a_single_log_are_findings_and_read_errors(writer, log_path, kind):
    run_task(writer, "task-1")
    with open(log_path, "ab") as fh:
        fh.write(UNREADABLE_LINES[kind] + b"\n")
    assert codes(reconcile_file(log_path)) == [MALFORMED_RECORD]
    with pytest.raises(EvidenceError, match=":6:"):
        read_records(log_path)


@pytest.mark.parametrize("error", [RecursionError("maximum recursion depth exceeded"), ValueError("digits")])
def test_parser_errors_json_may_raise_become_malformed_records(two_logs, monkeypatch, error):
    """Python 3.12's json raises RecursionError on deep nesting (3.14 no longer
    does at these depths), and ValueError on over-long integers: both must be
    findings, whichever interpreter reads the log."""
    import poc.evidence.log as log_module

    run_split_task(two_logs, "task-1")
    write_raw(two_logs[WRITER_GATEWAY], ['{"suspect": true}'])
    real_loads = log_module.json.loads

    def loads(text, *a, **k):
        if "suspect" in text:
            raise error
        return real_loads(text, *a, **k)

    monkeypatch.setattr(log_module.json, "loads", loads)
    findings = reconcile_sources(two_logs, expected_task_ids=["task-1"])
    assert [(f.code, f.source, f.line) for f in findings] == [(MALFORMED_RECORD, WRITER_GATEWAY, 3)]


# --- Every write failure is an EvidenceError, raised before the file is touched (WI#26) ---


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"target": "mcp:demo-echo__echo\ud800"}, id="unpaired-surrogate"),
        pytest.param({"target": "t", "detail": {"note": "\udfff"}}, id="surrogate-in-detail"),
        pytest.param({"target": "t", "detail": {"n": float("nan")}}, id="nan-in-detail"),
        pytest.param({"target": "t", "detail": {"bad": object()}}, id="not-serialisable"),
    ],
)
def test_a_record_that_cannot_be_encoded_is_an_evidence_error_and_writes_nothing(writer, log_path, kwargs):
    with pytest.raises(EvidenceError):
        writer.tool_call(task_id="task-1", actor=ACTOR, agent=AGENT, decision="deny", reason="R", **kwargs)
    assert not log_path.exists() or log_path.read_bytes() == b""


def test_a_record_nested_too_deeply_to_serialise_is_an_evidence_error(writer, log_path):
    detail: dict = {}
    node = detail
    for _ in range(100_000):
        node["x"] = {}
        node = node["x"]
    with pytest.raises(EvidenceError):
        writer.outcome(task_id="task-1", actor=ACTOR, agent=AGENT, detail=detail)
    assert not log_path.exists() or log_path.read_bytes() == b""


# --- Numbered records: a lost write leaves a hole that reconciles as evidence_gap (WI#26) ---


def numbered_task(log_path: Path, task_id: str, numbers: list, session: object = "s-1") -> None:
    """A complete task whose tool_call records carry the given detail.seq values."""
    records = [raw(task_id, "admission", target="sandbox:docker", ts=ts(0))]
    for i, seq in enumerate(numbers, start=1):
        records.append(
            raw(task_id, "tool_call", decision="allow", target="mcp:demo-echo__echo", ts=ts(i),
                detail={"server": "demo-echo", "session": session, "seq": seq})
        )
    records.append(raw(task_id, "outcome", detail={"status": "completed"}, ts=ts(len(numbers) + 1)))
    write_raw(log_path, records)


# @verifies REQ-5 R-EVIDENCE-CHAIN
@pytest.mark.parametrize(
    ("numbers", "expected"),
    [
        pytest.param([1, 2, 3], [], id="complete"),
        pytest.param([3, 1, 2], [], id="complete-in-any-order"),
        pytest.param([1, 3], ["1 record(s) were never written (seq 2)"], id="hole"),
        pytest.param([2, 3], ["(seq 1)"], id="first-record-lost"),
        pytest.param([1, 2, 2], ["repeated"], id="repeat"),
    ],
)
def test_req5_reconcile_reports_a_lost_numbered_record(log_path, numbers, expected):
    numbered_task(log_path, "task-1", numbers)
    findings = reconcile_file(log_path, expected_task_ids=["task-1"])
    assert codes(findings) == [EVIDENCE_GAP] * len(expected)
    for finding, text in zip(findings, expected):
        assert text in finding.message and finding.task_id == "task-1"


@pytest.mark.parametrize(
    ("seq", "session"),
    [(True, "s-1"), (0, "s-1"), (-1, "s-1"), ("1", "s-1"), (1.0, "s-1"), (None, "s-1"), (1, ""), (1, None), (1, 7)],
)
def test_a_malformed_record_number_is_an_evidence_gap(log_path, seq, session):
    numbered_task(log_path, "task-1", [seq], session=session)
    assert codes(reconcile_file(log_path, expected_task_ids=["task-1"])) == [EVIDENCE_GAP]


def test_a_forged_huge_record_number_is_reported_without_enumerating_it(log_path):
    numbered_task(log_path, "task-1", [1, 10**18])
    [finding] = reconcile_file(log_path, expected_task_ids=["task-1"])
    assert finding.code == EVIDENCE_GAP
    assert f"{10**18 - 2} record(s)" in finding.message and "seq 2, 3, 4, 5, 6, ..." in finding.message


def test_sessions_and_tasks_are_numbered_independently_and_unnumbered_records_are_skipped(log_path):
    numbered_task(log_path, "task-1", [1, 2])
    numbered_task(log_path, "task-2", [1])
    write_raw(log_path, [raw("task-3", "admission", target="sandbox:docker", ts=ts(0)),
                         raw("task-3", "tool_call", decision="allow", target="mcp:x", ts=ts(1), detail={"server": "x"}),
                         raw("task-3", "outcome", ts=ts(2))])
    assert reconcile_file(log_path) == []
    numbered_task(log_path.with_name("other.jsonl"), "task-1", [1], session="s-1")
    numbered_task(log_path.with_name("other.jsonl"), "task-1", [1], session="s-2")
    # Two gateway sessions for one task each start at 1: chain findings, but no gap and no repeat.
    assert EVIDENCE_GAP not in codes(reconcile_file(log_path.with_name("other.jsonl")))


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req5_a_hole_in_the_gateway_log_is_found_in_a_split_chain(two_logs):
    runner = EvidenceWriter(two_logs[WRITER_RUNNER])
    gateway = EvidenceWriter(two_logs[WRITER_GATEWAY])
    ids = dict(task_id="task-1", actor=ACTOR, agent=AGENT)
    runner.admission(**ids, target="sandbox:docker", ts=ts(1))
    gateway.tool_call(**ids, decision="deny", target="mcp:x", reason="R", detail={"session": "g", "seq": 2}, ts=ts(2))
    runner.outcome(**ids, detail={"status": "completed"}, ts=ts(3))
    findings = reconcile_sources(two_logs, expected_task_ids=["task-1"])
    assert codes(findings) == [EVIDENCE_GAP]


# @verifies REQ-5 R-EVIDENCE-CHAIN
def test_req5_concurrent_writers_never_write_a_timestamp_out_of_file_order(two_logs):
    """The timestamp is taken under the writer's lock with the append: threads racing on
    one writer cannot leave a later line with an earlier timestamp (a false out_of_order)."""
    import threading

    runner, gateway = EvidenceWriter(two_logs[WRITER_RUNNER]), EvidenceWriter(two_logs[WRITER_GATEWAY])
    ids = dict(task_id="task-1", actor=ACTOR, agent=AGENT)
    runner.admission(**ids, target="sandbox:docker")
    start = threading.Barrier(8)

    def burst():
        start.wait()
        for _ in range(40):
            gateway.tool_call(**ids, decision="deny", target="mcp:x", reason="R")

    threads = [threading.Thread(target=burst) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    runner.outcome(**ids, detail={"status": "completed"})
    stamps = [r.ts for r in read_records(two_logs[WRITER_GATEWAY])]
    assert len(stamps) == 320 and stamps == sorted(stamps)
    assert reconcile_sources(two_logs, expected_task_ids=["task-1"]) == []

