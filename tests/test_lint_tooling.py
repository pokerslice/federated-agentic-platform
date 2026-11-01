"""Pins the controls on the lint step: its config and its binary (WI#37).

Developer tooling, not a product requirement, so nothing here carries a requirement
annotation. ``ruff check poc tests`` is part of the verification bar, so what decides
its verdict sits under the same controls as pytest's: the edit gate protects every file
ruff reads its configuration or its file list from, ruff is told to lint every file
whatever an ignore file says, and the tool itself installs only from sha256 hashes
(``requirements-lint.txt``; tests/test_gateway.py holds it to the pyproject ``lint``
group).
"""

from __future__ import annotations

import fnmatch
import json
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / ".claude" / "gate.json"
LINT_LOCKFILE = REPO_ROOT / "requirements-lint.txt"

# gate.json entries the lint step relies on. A required subset, like the one in
# tests/test_governance.py: an entry missing from gate.json fails, an extra one does not.
LINT_PROTECTED = {
    # [tool.ruff] lives here
    "pyproject.toml",
    # ruff reads the config nearest each linted file, and a ruff.toml or .ruff.toml
    # beats pyproject.toml in the same directory, so these protect at any depth
    "**/ruff.toml",
    "**/.ruff.toml",
    # a .ignore naming a file, or '*.py', hid files from ruff before
    # respect-gitignore = false; kept, at any depth, for the other tools that honour it
    ".ignore",
    "**/.ignore",
    # the hash-pinned lint install, requirements-lint.txt
    "**/requirements*.txt",
}


def _protected() -> list[str]:
    protected = json.loads(GATE.read_text(encoding="utf-8")).get("protected")
    assert isinstance(protected, list)
    return protected


def test_gate_protects_the_lint_config_and_the_lint_lockfile() -> None:
    missing = LINT_PROTECTED - set(_protected())
    assert not missing, f"lint controls missing from gate.json: {sorted(missing)}"
    # The gate hook matches lowercased paths; '**/' also matches the root.
    name = LINT_LOCKFILE.name.lower()
    assert any(fnmatch.fnmatchcase(name, glob.removeprefix("**/")) for glob in _protected() if glob.startswith("**/")), (
        f"no gate.json entry protects {LINT_LOCKFILE.name}")


def test_the_lint_lockfile_is_a_regular_file() -> None:
    # The gate judges the path an edit resolves to: a symlink here would move the pins
    # to an unprotected target.
    assert LINT_LOCKFILE.is_file() and not LINT_LOCKFILE.is_symlink(), f"{LINT_LOCKFILE.name} must be a regular file"


def test_ruff_lints_files_an_ignore_file_names() -> None:
    # ruff's default skips files a .ignore, a .gitignore, .git/info/exclude or the global
    # git excludes name, including ignore files in directories above the repo root (a
    # .claude/worktrees/.ignore above a drain worktree), which the edit gate cannot
    # protect; a run that skips every file passes. With respect-gitignore = false the
    # pinned ruff 0.16.10 reported a seeded F401 that a parent-directory .ignore, an
    # in-tree .ignore, a parent-directory .gitignore and .git/info/exclude had each
    # hidden under the default (checked by hand when this was written, WI#37).
    ruff = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["tool"]["ruff"]
    assert ruff.get("respect-gitignore") is False, "pyproject.toml [tool.ruff] must set respect-gitignore = false"
