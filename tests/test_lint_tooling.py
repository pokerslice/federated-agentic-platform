"""Pins the controls on the lint step: its config and its binary (WI#37).

Developer tooling, not a product requirement, so nothing here carries a requirement
annotation. ``ruff check poc tests`` is part of the verification bar, so what decides
its verdict sits under the same controls as pytest's: the edit gate protects every file
ruff reads its configuration from, the root ``[tool.ruff]`` table is pinned whole and no
other ruff config may exist, ruff is told to lint every file under the given paths
whatever an ignore file or its built-in excludes say, and the tool itself installs only
from sha256 hashes (``requirements-lint.txt``; tests/test_gateway.py holds it to the
pyproject ``lint`` group).
"""

from __future__ import annotations

import json
import subprocess
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / ".claude" / "gate.json"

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
    # respect-gitignore = false; ripgrep-based search (code search during review) still
    # honours a .ignore, and a .rgignore, at any depth. '**/' also matches the root.
    "**/.ignore",
    "**/.rgignore",
    # the hash-pinned lint install, requirements-lint.txt
    "**/requirements*.txt",
}

# The whole root [tool.ruff] table. Anything that narrows what ruff checks (a shorter
# select, an ignore or per-file-ignores, an exclude or extend-exclude, an `extend` that
# pulls in another config file, respect-gitignore back on) changes this dict.
EXPECTED_RUFF_TABLE = {
    "line-length": 120,
    "respect-gitignore": False,
    "exclude": [],
    "lint": {
        "select": ["E4", "E7", "E9", "F", "I", "PGH004"],
        "isort": {"combine-as-imports": True},
    },
}


def _protected() -> list[str]:
    protected = json.loads(GATE.read_text(encoding="utf-8")).get("protected")
    assert isinstance(protected, list)
    return protected


def _ruff_table(path: Path) -> object:
    return tomllib.loads(path.read_text(encoding="utf-8")).get("tool", {}).get("ruff")


def _git_listed(pathspec: str) -> list[str]:
    """Tracked and untracked-but-not-ignored paths matching ``pathspec``. ``git ls-files``,
    not a directory listing: the template-access guard in test_infra.py flags listing calls."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", pathspec],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True, timeout=60)
    return sorted(name for name in proc.stdout.split("\0") if name)


def test_gate_protects_the_lint_config_and_the_lint_lockfile() -> None:
    missing = LINT_PROTECTED - set(_protected())
    assert not missing, f"lint controls missing from gate.json: {sorted(missing)}"


def test_ruff_config_turns_off_ignore_files_and_built_in_excludes() -> None:
    """A config check; the behaviour behind it was checked by hand with the pinned ruff
    0.16.10 when this was written (WI#37), on a scratch tree holding a seeded F401:

    - a ``*.py`` .ignore in the directory above the project root, and one inside poc/,
      each left ruff with no files ("All checks passed!") under the default config, and
      neither did with ``respect-gitignore = false``;
    - a .rgignore inside poc/ never hid anything (ruff does not read one);
    - ``poc/x/dist/f.py`` was skipped under the default excludes and reported with
      ``exclude = []``;
    - a ruff.toml, a .ruff.toml, a Ruff.toml (macOS, case-insensitive) or a pyproject.toml
      with ``[tool.ruff]`` beside the seeded file each replaced the root config and hid the
      F401 (test_no_other_ruff_config_in_the_repo); a pyproject.toml without one did not.

    ``.gitignore`` and git's exclude files sit behind the same ``respect-gitignore``
    switch but were not part of this check (the scratch tree was not a git repository).
    """
    ruff = _ruff_table(REPO_ROOT / "pyproject.toml")
    assert isinstance(ruff, dict), "pyproject.toml has no [tool.ruff] table"
    assert ruff.get("respect-gitignore") is False, "pyproject.toml [tool.ruff] must set respect-gitignore = false"
    assert ruff.get("exclude") == [], "pyproject.toml [tool.ruff] must set exclude = []"


def test_the_root_ruff_table_is_pinned_whole() -> None:
    assert _ruff_table(REPO_ROOT / "pyproject.toml") == EXPECTED_RUFF_TABLE, (
        "pyproject.toml [tool.ruff] changed: update EXPECTED_RUFF_TABLE only with a reviewed reason")


def test_no_other_ruff_config_in_the_repo() -> None:
    # ruff takes the config nearest each linted file, and that config replaces the root
    # one rather than merging with it. icase: on a case-insensitive filesystem a Ruff.toml
    # is found as ruff.toml.
    shadows = _git_listed(":(glob,icase)**/ruff.toml") + _git_listed(":(glob,icase)**/.ruff.toml")
    assert not shadows, f"a ruff config other than the root [tool.ruff] would replace it: {shadows}"
    nested = [p for p in _git_listed(":(glob,icase)**/pyproject.toml") if p != "pyproject.toml"]
    with_ruff = [p for p in nested if _ruff_table(REPO_ROOT / p) is not None]
    assert not with_ruff, f"a nested pyproject.toml with [tool.ruff] would replace the root config: {with_ruff}"
