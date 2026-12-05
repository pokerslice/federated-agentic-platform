"""Pins the controls on the lint step: its config and its binary (WI#37).

Developer tooling, not a product requirement, so nothing here carries a requirement
annotation. ``ruff check poc tests`` (``ruff check --no-cache poc tests`` locally) is part
of the verification bar, so what decides its verdict sits under the same controls as
pytest's: the edit gate protects every file ruff reads its configuration from; the root
``[tool.ruff]`` table is pinned whole, and it tells ruff to lint every file under the
given paths whatever an ignore file or its built-in excludes say; no other ruff config
file, tracked, untracked or git-ignored, may sit at the repo root or under poc/ or
tests/; no file ruff lints there holds the blanket-noqa rule's code at all, and no
notebook sits there; and the tool itself installs only from sha256 hashes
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

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / ".claude" / "gate.json"

# The code of ruff's blanket-noqa rule, assembled at run time: the scan below fails on any
# linted file that holds it, this one included.
_BLANKET_NOQA = "PGH" + "004"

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
    # respect-gitignore = false; ripgrep- and fd-based search (code search during review)
    # still honours a .ignore at any depth, ripgrep a .rgignore and fd an .fdignore.
    # '**/' also matches the root.
    "**/.ignore",
    "**/.rgignore",
    "**/.fdignore",
    # the hash-pinned lint install, requirements-lint.txt
    "**/requirements*.txt",
}

# The whole root [tool.ruff] table. Any config that narrows what ruff checks (a shorter
# select, an ignore or per-file-ignores, an exclude or extend-exclude, an `extend` that
# pulls in another config file, respect-gitignore back on, a later target-version) changes
# this dict: target-version is set here because ruff otherwise takes it from
# [project].requires-python, outside the table. What still decides the verdict from
# outside it: the command line (verify_allowlist in gate.json, the workflow's Lint step),
# the ruff binary on PATH (requirements-lint.txt pins what to install), another ruff
# config file (the test below), and in-file suppression and isort action comments (the
# residual named in pyproject.toml).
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
# The WI#37 review re-ran the ignore cases by hand in a real git repository with ruff
# 0.16.10 and this config: no .gitignore, .git/info/exclude, outer or inner .ignore,
# .rgignore, .ruffignore or .fdignore hid a file from ruff.
EXPECTED_RUFF_TABLE = {
    "line-length": 120,
    "target-version": "py312",
    "respect-gitignore": False,
    "exclude": [],
    "lint": {
        "select": ["E4", "E7", "E9", "F", "I", _BLANKET_NOQA],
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
# The files ruff lints under those paths by default (its `include`: *.py, *.pyi, *.ipynb),
# matched case-insensitively, which only widens the scan. Notebooks are refused outright
# rather than scanned: ruff reads the JSON-decoded cell source, so an escaped code in the
# raw file would slip past a text scan.
_LINTED_SPECS = tuple(f":(glob,icase){top}/**/*.{ext}" for top in ("poc", "tests") for ext in ("py", "pyi"))
_NOTEBOOK_SPECS = tuple(f":(glob,icase){top}/**/*.ipynb" for top in ("poc", "tests"))


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    # As in tests/test_governance.py: JSON parsers keep the LAST duplicate key while a
    # reader sees the first, so a second "protected" key could drop entries unseen.
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    assert not dupes, f"duplicate keys in gate.json: {dupes}"
    return dict(pairs)


def _parse_gate(text: str) -> object:
    return json.loads(text, object_pairs_hook=_no_duplicate_keys)


def _protected() -> list[str]:
    gate = _parse_gate(GATE.read_text(encoding="utf-8"))
    assert isinstance(gate, dict)
    protected = gate.get("protected")
    assert isinstance(protected, list)
    return protected


def _ruff_table(path: Path) -> object:
    return tomllib.loads(path.read_text(encoding="utf-8")).get("tool", {}).get("ruff")


def _git_listed(*pathspecs: str) -> list[str]:
    """Every regular file matching ``pathspecs`` that is tracked, untracked or git-ignored,
    from one ``git ls-files`` call. No exclude option is passed, so ``--others`` applies no
    ignore rule (no .gitignore, .git/info/exclude or core.excludesFile), just as ruff with
    respect-gitignore = false applies none. A tracked path deleted from the worktree is
    dropped: ruff cannot read it either. GIT_* variables are dropped so this repository is
    the one read, as in tests/test_governance.py's _git. ``git ls-files``, not a directory
    listing: the template-access guard in test_infra.py flags listing calls."""
    git = shutil.which("git")
    assert git, "git is required to list the files ruff reads"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    proc = subprocess.run(
        [git, "ls-files", "-z", "--cached", "--others", "--", *pathspecs],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=True, timeout=60)
    return sorted({name for name in proc.stdout.split("\0") if name and (REPO_ROOT / name).is_file()})


def _names_blanket_noqa_code(text: str) -> bool:
    # Any occurrence, in any case, not just inside a well-formed directive: ruff 0.16.10
    # honours a code joined to its neighbour (`noqa: E501<code>`, `noqa: <code>F401`,
    # in the ruff and the flake8 form) with only a "joined rule code(s)" warning.
    return re.search(re.escape(_BLANKET_NOQA), text, re.IGNORECASE) is not None


def test_gate_protects_the_lint_config_and_the_lint_lockfile() -> None:
    missing = LINT_PROTECTED - set(_protected())
    assert not missing, f"lint controls missing from gate.json: {sorted(missing)}"


def test_the_gate_reader_refuses_a_duplicate_key() -> None:
    # The duplicate-key guard is a copy of tests/test_governance.py's; this pins the copy.
    with pytest.raises(AssertionError, match=r"duplicate keys in gate.json: \['protected'\]"):
        _parse_gate('{"protected": ["pyproject.toml"], "protected": []}')
    assert _parse_gate('{"protected": ["pyproject.toml"]}') == {"protected": ["pyproject.toml"]}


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


def test_no_linted_file_names_the_blanket_noqa_code() -> None:
    # A file-level noqa naming the blanket-noqa rule (the ruff or the flake8 form, the code
    # alone or joined to another) turns that check off for the file, after which a
    # bare noqa silences every rule again.
    hits = [p for p in _git_listed(*_LINTED_SPECS)
            if _names_blanket_noqa_code((REPO_ROOT / p).read_text(encoding="utf-8", errors="replace"))]
    assert not hits, f"{_BLANKET_NOQA} appears in a linted file, where a noqa naming it re-enables blanket noqa: {hits}"


@pytest.mark.parametrize("comment", [
    "# ruff: noqa: {code}",
    "# flake8: noqa: {code}",
    "import os  # noqa: {code}",
    # joined codes: ruff warns and still honours each of these
    "# ruff: noqa: E501{code}",
    "# ruff: noqa: {code}F401",
    "# ruff: noqa: F401{code}",
    "# flake8: noqa: E501{code}",
    "# ruff: noqa: {lower}",
])
def test_the_blanket_noqa_scan_catches_every_spelling(comment: str) -> None:
    text = "import os\n" + comment.format(code=_BLANKET_NOQA, lower=_BLANKET_NOQA.lower()) + "\n"
    assert _names_blanket_noqa_code(text)
    assert not _names_blanket_noqa_code("# ruff: noqa: E501\nimport os  # noqa: F401\n")


def test_no_notebook_under_the_linted_paths() -> None:
    notebooks = _git_listed(*_NOTEBOOK_SPECS)
    assert not notebooks, f"ruff lints notebooks, which the noqa scan cannot read reliably: {notebooks}"
