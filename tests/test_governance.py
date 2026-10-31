"""Pins the repo's declared governance posture in ``.claude/gate.json`` (WI#22, WI#29).

Governance configuration, not a product requirement, so nothing here carries a
requirement annotation. The harness resolver (``governance-profile.sh``) treats a
missing ``governance`` key as the most-governed rung plus a warning; this test makes
the declaration explicit and stops it, or any protected path, from being dropped
silently. Protected: the files that decide how work is traced (the requirements
manifest), claimed (``board.env``, mock board state), landed (``forge.env``, mock
forge state) and graded (test-runner config, dependency pin files, the test suite
itself, root-level modules and packages that could shadow an import under
``pythonpath = ["."]``), what git tracks and how it shows a diff (every
``.gitignore`` and ``.gitattributes``), the design record and SAD that reviewers
cite (``docs/**``), plus the harness configuration that steers the agent.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unicodedata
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
    # dependency pin files, protected if created (WI#29): each can change what the
    # suite installs or which interpreter it runs on
    "**/requirements*.txt",
    "**/constraints*.txt",
    "**/uv.lock",
    "**/.python-version",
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
    # what git tracks vs ignores, at any depth, and how it renders a diff: a
    # '-diff' or 'binary' attribute hides a file's content from review (WI#29)
    "**/.gitignore",
    "**/.gitattributes",
    # operator decisions and accepted risks (poc-design.md) and the requirement ids
    # (the SAD) that reviewers cite: a forged "operator accepted" entry misleads a
    # review (WI#29)
    "docs/**",
    # root-level modules only (the hook's '*' does not cross '/'): pytest puts the
    # repo root on sys.path, so a root jsonschema.py, a jsonschema/ package (its
    # __init__ as source, .pyc or a compiled extension), a sourceless jsonschema.pyc
    # or a compiled extension would shadow the library
    "*.py",
    "*/__init__.*",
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
    "docs/poc-design.md",
    "docs/security-architecture.md",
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


def _protected_globs() -> list[str]:
    protected = _gate().get("protected")
    assert isinstance(protected, list)
    return sorted(set(protected) | REQUIRED_PROTECTED)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    # No skip when git is missing: an unverifiable ignore rule is a failure.
    git = shutil.which("git")
    assert git, "git is required to verify the ignore rules"
    return subprocess.run([git, *args], cwd=REPO_ROOT, capture_output=True, text=True, check=False)


def _git_paths(*args: str) -> list[str]:
    res = _git(*args)
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr.strip()}"
    return [p for p in res.stdout.split("\0") if p]


def _literal_prefix(entry: str) -> str:
    """The part of a protected glob before its first wildcard, trimmed to whole components."""
    cut = min((entry.index(c) for c in "*?[" if c in entry), default=len(entry))
    head = entry[:cut]
    return head if cut == len(entry) else head.rpartition("/")[0]


def _glob_regex(glob: str) -> re.Pattern[str]:
    """The gate hook's glob semantics (lib.sh hook_glob_to_regex), matched case-insensitively
    as the hook does: '**/' is zero or more whole components, any other '**' crosses '/',
    '*' and '?' stay inside one component, everything else is literal."""
    out: list[str] = []
    i = 0
    while i < len(glob):
        ch = glob[i]
        if ch == "*" and glob[i + 1 : i + 2] == "*":
            i += 1
            if glob[i + 1 : i + 2] == "/":
                i += 1
                out.append("(.*/)?")
            else:
                out.append(".*")
        elif ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def _may_hold_protected(parts: list[str], glob: str) -> bool:
    """Could a path strictly below the directory ``parts`` match ``glob``?"""
    gparts = glob.split("/")
    for depth, comp in enumerate(parts):
        if depth >= len(gparts):
            return False
        if "**" in gparts[depth]:
            return True
        if not _glob_regex(gparts[depth]).fullmatch(comp):
            return False
    return len(gparts) > len(parts)


def _fold(path: str) -> str:
    # The spelling a case- and normalization-insensitive filesystem (APFS) treats as
    # the same name: NFKC folds compatibility forms (U+017F long s -> s), casefold
    # folds letter case.
    return unicodedata.normalize("NFKC", path).casefold()


def _work_tree_entries() -> set[str]:
    """Every path the working tree holds that a protected glob could match.

    Tracked, untracked and ignored files, each listed on its own (without --directory
    git descends into ignored directories), and every directory on the way to any of
    them. git lists a symlink as an entry and never descends through one, so a symlinked
    directory appears here as itself; a nested repository appears as its directory."""
    names = {
        p.rstrip("/")
        for args in (("--cached", "--others"), ("--others", "--ignored"))
        for p in _git_paths("ls-files", "-z", *args, "--exclude-standard")
    }
    for rel in list(names):
        parts = rel.split("/")
        names.update("/".join(parts[:depth]) for depth in range(1, len(parts)))
    return names


def _ignored_dirs() -> set[str]:
    """The directories git ignores whole: nothing beneath one is tracked, and git reads
    no .gitignore or .gitattributes there."""
    listed = _git_paths("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory")
    return {p.rstrip("/") for p in listed if p.endswith("/")}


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
    for entry in _protected_globs():
        prefix = _literal_prefix(entry)
        parts = Path(prefix).parts if prefix else ()
        for depth in range(1, len(parts) + 1):
            path = REPO_ROOT.joinpath(*parts[:depth])
            assert not path.is_symlink(), f"symlink on protected path {entry!r}: {path}"


def test_no_symlink_matches_a_protected_glob() -> None:
    # The prefix walk above cannot see what a wildcard entry matches ('*.py',
    # '*/__init__.*', '**/conftest.py', '**/.gitignore', ...): their literal prefix
    # is empty. So every path in the working tree, ignored ones included, is matched
    # against every entry, and a symlink that matches one fails. A symlink that is not
    # a link to a regular file (a symlinked directory) also fails when a protected path
    # could lie below it, unless it sits inside a wholly ignored directory. There only a
    # '**/' entry can reach it (any 'dir/**' entry matches it directly), and nothing
    # reads those names from such a place: git reads no ignore or attribute file there,
    # tests/conftest.py refuses any other conftest, and the pin files are read at the
    # root. So a venv's lib64 -> lib does not fail the suite.
    globs = _protected_globs()
    regexes = [(g, _glob_regex(g)) for g in globs]
    ignored = _ignored_dirs()
    bad: list[str] = []
    for rel in sorted(_work_tree_entries()):
        path = REPO_ROOT / rel
        if not path.is_symlink():
            continue
        hits = [g for g, rx in regexes if rx.fullmatch(rel)]
        if not hits and not path.is_file() and not any(rel.startswith(d + "/") for d in ignored):
            hits = [g for g in globs if _may_hold_protected(rel.split("/"), g)]
        if hits:
            bad.append(f"{rel} (via {hits[0]!r})")
    assert not bad, f"symlinks at or above a protected path: {bad}"


def test_harness_state_is_ignored_and_untracked() -> None:
    for rel in MUST_BE_IGNORED:
        res = _git("check-ignore", "-q", "--", rel)
        assert res.returncode == 0, f"{rel} is not git-ignored (rc={res.returncode}): {res.stderr.strip()}"
        # The rule must come from the root .gitignore (protected, committed), not a
        # machine-local source (.git/info/exclude, core.excludesFile) that CI and a
        # second clone do not have.
        src = _git("check-ignore", "-v", "--no-index", "--", rel)
        assert src.returncode == 0, src.stderr
        assert src.stdout.startswith(".gitignore:"), f"{rel} is ignored by {src.stdout.strip()!r}, not the root .gitignore"
    # Matched under the folding a case- and normalization-insensitive filesystem
    # applies, so a tracked .claude/Wi-Context.json or .claude/wi-context.jſon,
    # which macOS opens as the marker itself, is caught too.
    folded = {_fold(rel): rel for rel in MUST_BE_IGNORED}
    tracked = _git_paths("ls-files", "-z")
    hits = sorted(p for p in tracked if _fold(p) in folded)
    assert not hits, f"harness state must never be tracked, under any spelling: {hits}"
