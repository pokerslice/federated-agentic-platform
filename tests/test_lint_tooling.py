"""Pins the controls on the lint step: its config and its binary (WI#37).

Developer tooling, not a product requirement, so nothing here carries a requirement
annotation. ``ruff check poc tests`` is part of the verification bar, so what decides
its verdict sits under the same controls as pytest's: the edit gate protects every file
ruff reads its configuration from; the root ``[tool.ruff]`` table is pinned whole, and
it tells ruff to lint every file under the given paths whatever an ignore file or its
built-in excludes say; no other ruff config file, tracked, untracked or git-ignored, may
sit at the repo root or under poc/ or tests/; no file ruff lints there names PGH004 in a
noqa directive; and the tool itself installs only from sha256 hashes
(``requirements-lint.txt``; tests/test_gateway.py holds it to the pyproject ``lint``
group).
"""

from __future__ import annotations

import json
import os
import re
import shutil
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
#
# What respect-gitignore = false and exclude = [] do was checked by hand with the pinned
# ruff 0.16.10 when they were set (WI#37), on a scratch tree holding a seeded F401:
# - a '*.py' .ignore in the directory above the project root, and one inside poc/, each
#   left ruff with no files ("All checks passed!") under the default config, and neither
#   did with respect-gitignore = false; a .rgignore inside poc/ never hid anything (ruff
#   does not read one);
# - poc/x/dist/f.py was skipped under the default excludes and reported with exclude = [];
# - a ruff.toml, a .ruff.toml, a Ruff.toml (macOS, case-insensitive) or a pyproject.toml
#   with [tool.ruff] beside the seeded file each replaced the root config and hid the F401
#   (test_no_other_ruff_config_at_the_root_or_under_the_linted_paths); a pyproject.toml
#   without one did not.
# The WI#37 round-2 reviewer verified in a real git repository that, with this config, no
# .gitignore, .git/info/exclude, outer or inner .ignore, .rgignore, .ruffignore or .fdignore
# hides a file from ruff (reviewer-verified; not re-run by this suite).
EXPECTED_RUFF_TABLE = {
    "line-length": 120,
    "respect-gitignore": False,
    "exclude": [],
    "lint": {
        "select": ["E4", "E7", "E9", "F", "I", "PGH004"],
        "isort": {"combine-as-imports": True},
    },
}

# Where `ruff check poc tests`, run from the repo root, reads configuration: the root
# directory and every directory under the two linted paths. Case-insensitive, because on a
# case-insensitive filesystem a Ruff.toml is found as ruff.toml.
_RUFF_CONFIG_NAMES = ("ruff.toml", ".ruff.toml", "pyproject.toml")
_RUFF_CONFIG_SPECS = tuple(
    spec for name in _RUFF_CONFIG_NAMES
    for spec in (f":(icase){name}", f":(glob,icase)poc/**/{name}", f":(glob,icase)tests/**/{name}"))
# The files ruff lints under those paths by default (its `include`: *.py, *.pyi, *.ipynb).
_LINTED_SPECS = tuple(f":(glob){top}/**/*.{ext}" for top in ("poc", "tests") for ext in ("py", "pyi", "ipynb"))


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # As in tests/test_governance.py: JSON parsers keep the LAST duplicate key while a
    # reader sees the first, so a second "protected" key could drop entries unseen.
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    assert not dupes, f"duplicate keys in gate.json: {dupes}"
    return dict(pairs)


def _protected() -> list[str]:
    gate = json.loads(GATE.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    protected = gate.get("protected")
    assert isinstance(protected, list)
    return protected


def _ruff_table(path: Path) -> object:
    return tomllib.loads(path.read_text(encoding="utf-8")).get("tool", {}).get("ruff")


def _git_listed(*pathspecs: str) -> list[str]:
    """Every path matching ``pathspecs`` that is tracked, untracked or git-ignored, in one
    ``git ls-files`` call. No exclude option is passed, so ``--others`` applies no ignore
    rule (no .gitignore, .git/info/exclude or core.excludesFile), just as ruff with
    respect-gitignore = false applies none. GIT_* variables are dropped so this repository
    is the one read, as in tests/test_governance.py's _git. ``git ls-files``, not a
    directory listing: the template-access guard in test_infra.py flags listing calls."""
    git = shutil.which("git")
    assert git, "git is required to list the files ruff reads"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(
        [git, "ls-files", "-z", "--cached", "--others", "--", *pathspecs],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=True, timeout=60)
    return sorted({name for name in proc.stdout.split("\0") if name})


def test_gate_protects_the_lint_config_and_the_lint_lockfile() -> None:
    missing = LINT_PROTECTED - set(_protected())
    assert not missing, f"lint controls missing from gate.json: {sorted(missing)}"


def test_the_root_ruff_table_is_pinned_whole() -> None:
    """The pinned table holds respect-gitignore = false and exclude = [], so no ignore file
    and no built-in exclude drops a file under poc/ or tests/ from the lint (the evidence
    is in the comment above EXPECTED_RUFF_TABLE)."""
    assert _ruff_table(REPO_ROOT / "pyproject.toml") == EXPECTED_RUFF_TABLE, (
        "pyproject.toml [tool.ruff] changed: update EXPECTED_RUFF_TABLE only with a reviewed reason")


def test_no_other_ruff_config_at_the_root_or_under_the_linted_paths() -> None:
    # ruff takes the config nearest each linted file, and that config replaces the root
    # one rather than merging with it. Ignored files count: ruff reads a config file
    # whatever git ignores.
    listed = _git_listed(*_RUFF_CONFIG_SPECS)
    shadows = [p for p in listed if p.rpartition("/")[2].lower() != "pyproject.toml"]
    assert not shadows, f"a ruff config other than the root [tool.ruff] would replace it: {shadows}"
    nested = [p for p in listed if p.rpartition("/")[2].lower() == "pyproject.toml" and p != "pyproject.toml"]
    with_ruff = [p for p in nested if _ruff_table(REPO_ROOT / p) is not None]
    assert not with_ruff, f"a nested pyproject.toml with [tool.ruff] would replace the root config: {with_ruff}"


def test_no_noqa_directive_names_pgh004() -> None:
    # A file-level noqa naming PGH004 (the ruff or the flake8 form) turns the blanket-noqa
    # check off for that file, after which a bare noqa silences every rule again. The code
    # is assembled at run time so this file never names it in a directive itself.
    code = "PGH" + "004"
    directive = re.compile(r"#\s*(?:(?:ruff|flake8)\s*:\s*)?noqa\s*:[^#\n]*\b" + code + r"\b", re.IGNORECASE)
    hits = [p for p in _git_listed(*_LINTED_SPECS)
            if directive.search((REPO_ROOT / p).read_text(encoding="utf-8", errors="replace"))]
    assert not hits, f"a noqa directive names {code}, which re-enables blanket noqa: {hits}"
