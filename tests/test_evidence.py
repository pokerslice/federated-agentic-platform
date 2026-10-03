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


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
def test_every_line_has_exactly_the_schema_fields(writer, log_path):
    run_task(writer, "task-1")

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 5
    for line in lines:
        data = json.loads(line)
        assert list(data) == list(FIELDS)
        assert data["ts"].endswith("Z")


# @verifies R-EVIDENCE-CHAIN
def test_writer_is_append_only(writer, log_path):
    run_task(writer, "task-1")
    before = log_path.read_bytes()

    second = EvidenceWriter(log_path)  # a fresh writer must not truncate the log
    run_task(second, "task-2")

    after = log_path.read_bytes()
    assert after.startswith(before)
    assert len(read_records(log_path)) == 10


# --- Scenario: Denials carry reasons ---------------------------------------------


# @verifies R-EVIDENCE-CHAIN
def test_denial_record_carries_reason_code_and_denied_target(writer, log_path):
    run_task(writer, "task-1")

    denials = [r for r in read_records(log_path) if r.decision == "deny"]

    assert {(r.target, r.reason) for r in denials} == {
        ("rogue-server/exfil", "SERVER_NOT_IN_CATALOGUE"),
        ("example.com:443", "EGRESS_BLOCKED"),
    }


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
def test_happy_path_reconciles_clean(writer, log_path):
    for n in range(3):
        run_task(writer, f"task-{n}")
    # a task with no intermediate events is still a complete chain
    writer.admission(task_id="task-empty", actor=ACTOR, agent=AGENT)
    writer.outcome(task_id="task-empty", actor=ACTOR, agent=AGENT, detail={"status": "completed"})

    assert reconcile_file(log_path) == []
    assert reconcile_file(log_path, expected_task_ids=["task-0", "task-1", "task-2", "task-empty"]) == []


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
def test_reconciliation_catches_missing_outcome(writer, log_path):
    run_task(writer, "task-done")
    writer.admission(task_id="task-hung", actor=ACTOR, agent=AGENT)
    writer.tool_call(task_id="task-hung", actor=ACTOR, agent=AGENT, decision="allow", target="echo-server/echo")

    findings = reconcile_file(log_path)

    assert codes(findings) == [MISSING_OUTCOME]
    assert findings[0].task_id == "task-hung"


# @verifies R-EVIDENCE-CHAIN
def test_reconciliation_catches_unknown_task_id(writer, log_path):
    run_task(writer, "task-1")
    writer.tool_call(task_id="task-ghost", actor=ACTOR, agent=AGENT, decision="allow", target="echo-server/echo")

    findings = reconcile_file(log_path)

    unknown = [f for f in findings if f.code == UNKNOWN_TASK_ID]
    assert len(unknown) == 1
    assert unknown[0].task_id == "task-ghost"
    assert unknown[0].line == 6
    assert all(f.task_id == "task-ghost" for f in findings)


# @verifies R-EVIDENCE-CHAIN
def test_reconciliation_against_expected_task_ids(writer, log_path):
    run_task(writer, "task-1")
    run_task(writer, "task-rogue")

    findings = reconcile_file(log_path, expected_task_ids=["task-1", "task-missing"])

    by_task = {(f.code, f.task_id) for f in findings}
    assert (MISSING_ADMISSION, "task-missing") in by_task
    assert (MISSING_OUTCOME, "task-missing") in by_task
    assert (UNKNOWN_TASK_ID, "task-rogue") in by_task
    assert not any(f.task_id == "task-1" for f in findings)


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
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


# @verifies R-EVIDENCE-CHAIN
def test_cli_exit_codes(writer, log_path, tmp_path, capsys):
    run_task(writer, "task-1")
    assert cli_main([str(log_path)]) == 0
    assert "reconciled" in capsys.readouterr().out

    writer.admission(task_id="task-hung", actor=ACTOR, agent=AGENT)
    assert cli_main([str(log_path)]) == 1
    assert "missing_outcome" in capsys.readouterr().out

    assert cli_main([str(tmp_path / "absent.jsonl")]) == 2


# @verifies R-EVIDENCE-CHAIN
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
