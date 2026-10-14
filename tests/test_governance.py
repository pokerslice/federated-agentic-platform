"""Pins the repo's declared governance posture in ``.claude/gate.json`` (WI#22).

Governance configuration, not a product requirement, so nothing here carries a
requirement annotation. The harness resolver (``governance-profile.sh``) treats a
missing ``governance`` key as the most-governed rung plus a warning; this test makes
the declaration explicit and stops it, or any protected path, from being dropped
silently. Protected: the files that decide how work is traced (the requirements
manifest), claimed (``board.env``, mock board state), landed (``forge.env``, mock
forge state) and graded (test-runner config, the test suite itself, root-level
modules that could shadow an import under ``pythonpath = ["."]``), what git tracks
(``.gitignore``), plus the harness configuration that steers the agent.
"""

# DEFERRED: AB#29 — marker case/Unicode-fold check, */__init__.*, symlink check for root-glob matches, **/.gitattributes + **/.gitignore, dependency pin files, docs/** (WI#22 review, operator sign-off 2026-10-10).

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / ".claude" / "gate.json"

# The infrastructure entry is pinned by test_infra.py::test_gate_protects_infra.
REQUIRED_PROTECTED = {
    "poc/**",
    "catalogue/**",
    ".github/**",
    ".claude/gate.json",
    ".claude/requirements.json",
    "board.env",
    "forge.env",
    # test-runner config and the suite (how work is graded)
    "pyproject.toml",
    "requirements-lock.txt",  # the exact dependency set the suite runs on (WI#26)
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "setup.cfg",
    "**/conftest.py",
    "tests/**",
    # harness config
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/CLAUDE.md",
    ".claude/hooks/**",
    ".claude/agents/**",
    ".claude/skills/**",
    ".claude/commands/**",
    ".mcp.json",
    # mock platform state (git-ignored, machine-local)
    ".claude/mock-board.json",
    ".claude/mock-forge.json",
    # what git tracks vs ignores
    ".gitignore",
    # root-level modules only (the hook's '*' does not cross '/'): pytest puts the
    # repo root on sys.path, so a root jsonschema.py, jsonschema/ package, sourceless
    # jsonschema.pyc or compiled extension would shadow the library
    "*.py",
    "*/__init__.py",
    "*.pyc",
    "*.so",
    "*.pyd",
}

# Protected files that exist in the tree today. The other literal entries are
# protected-if-created.
EXISTING_PROTECTED_FILES = (
    ".claude/gate.json",
    ".claude/requirements.json",
    "board.env",
    "forge.env",
    "pyproject.toml",
    "requirements-lock.txt",
    ".claude/CLAUDE.md",
    ".gitignore",
)

# Machine-local harness state that must never be committed.
MUST_BE_IGNORED = (
    ".claude/wi-context.json",
    ".claude/mock-board.json",
    ".claude/mock-forge.json",
)


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # JSON parsers keep the LAST duplicate key while a reader sees the first, so a
    # second "governance" key could downgrade the posture and still review clean.
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    assert not dupes, f"duplicate keys in gate.json: {dupes}"
    return dict(pairs)


def _gate() -> dict[str, object]:
    return json.loads(GATE.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    # No skip when git is missing: an unverifiable ignore rule is a failure.
    git = shutil.which("git")
    assert git, "git is required to verify the ignore rules"
    return subprocess.run([git, *args], cwd=REPO_ROOT, capture_output=True, text=True, check=False)


def _literal_prefix(entry: str) -> str:
    """The part of a protected glob before its first wildcard, trimmed to whole components."""
    cut = min((entry.index(c) for c in "*?[" if c in entry), default=len(entry))
    head = entry[:cut]
    return head if cut == len(entry) else head.rpartition("/")[0]


def test_governance_profile_is_declared_regulated() -> None:
    assert _gate().get("governance") == "regulated"


def test_no_dial_overrides() -> None:
    # A "dials" override can lower individual dials while "governance" still reads
    # "regulated"; the resolver reports that as a deviation but does not block it.
    assert "dials" not in _gate(), "gate.json must not override governance dials"


def test_protected_paths_cover_governance_files() -> None:
    protected = _gate().get("protected")
    assert isinstance(protected, list)
    missing = REQUIRED_PROTECTED - set(protected)
    assert not missing, f"protected paths missing from gate.json: {sorted(missing)}"


def test_existing_protected_files_are_regular_files() -> None:
    for rel in EXISTING_PROTECTED_FILES:
        assert (REPO_ROOT / rel).is_file(), f"protected file does not exist: {rel}"


def test_no_symlink_on_any_protected_path() -> None:
    # The gate judges the path an edit RESOLVES to. A symlink at a protected name, or
    # at any directory on the way to one, lets the content change through an
    # unprotected target. Checked for every entry in gate.json, so each protected
    # root directory (tests, poc, .claude, ...) is covered by its literal prefix.
    protected = _gate().get("protected")
    assert isinstance(protected, list)
    for entry in sorted(set(protected) | REQUIRED_PROTECTED):
        prefix = _literal_prefix(entry)
        parts = Path(prefix).parts if prefix else ()
        for depth in range(1, len(parts) + 1):
            path = REPO_ROOT.joinpath(*parts[:depth])
            assert not path.is_symlink(), f"symlink on protected path {entry!r}: {path}"


def test_harness_state_is_ignored_and_untracked() -> None:
    for rel in MUST_BE_IGNORED:
        res = _git("check-ignore", "-q", "--", rel)
        assert res.returncode == 0, f"{rel} is not git-ignored (rc={res.returncode}): {res.stderr.strip()}"
    tracked = _git("ls-files", "--", ".claude/wi-context.json")
    assert tracked.returncode == 0, tracked.stderr
    assert tracked.stdout == "", "the work-item marker must never be tracked"
