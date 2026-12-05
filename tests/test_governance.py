"""Pins the repo's declared governance posture in ``.claude/gate.json`` (WI#22, WI#29).

Governance configuration, not a product requirement, so nothing here carries a
requirement annotation. The harness resolver (``governance-profile.sh``) treats a
missing ``governance`` key as the most-governed rung plus a warning; this test makes
the declaration explicit and stops it, or any protected path, from being dropped
silently. Protected: the files that decide how work is traced (the requirements
manifest), claimed (``board.env``, mock board state), landed (``forge.env``, mock
forge state) and graded (test-runner and lint config, dependency pin files, the test
suite itself, Python modules at any depth that could shadow an import under
``pythonpath = ["."]``), what git tracks and how it shows a diff (every
``.gitignore``, ``.gitattributes`` and ``.gitmodules``, and any ``.git`` or ``HEAD``
below the root), the design record and SAD that reviewers cite (``docs/**``), plus the
harness configuration that steers the agent.

The environment the suite runs in (the interpreter, its site-packages and the ``.pth``
files there, its ``bin/``) is assumed to lie outside the repo or in its git-ignored root
``.venv``, and so outside what the gate protects either way;
test_interpreter_runs_outside_the_repo_or_in_its_venv checks that assumption.
"""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE = REPO_ROOT / ".claude" / "gate.json"

# A required subset of gate.json, not the whole of it: an entry missing from gate.json
# fails, an extra gate.json entry does not. The infrastructure entry is pinned by
# test_infra.py::test_gate_protects_infra, the lint entries by test_lint_tooling.py.
REQUIRED_PROTECTED = {
    "poc/**",
    "catalogue/**",
    ".github/**",
    ".claude/gate.json",
    ".claude/requirements.json",
    "board.env",
    "forge.env",
    # test-runner and lint config and the suite (how work is graded)
    "pyproject.toml",
    "requirements-lock.txt",  # the exact dependency set the suite runs on (WI#26)
    "pytest.ini",
    ".pytest.ini",
    "tox.ini",
    "setup.cfg",
    # pytest reads its ini file from the invocation directory upward, so like its
    # siblings these are root-only; ruff reads the config nearest each linted file,
    # so a ruff.toml protects at any depth (WI#29)
    "pytest.toml",
    ".pytest.toml",
    # a .ignore file naming a file, or '*.py', silenced the Lint step until ruff was set
    # to respect-gitignore = false (WI#37); ripgrep-based search still honours one, at
    # any depth. The gate hook's '**/' also matches the root, so this one entry covers
    # the root .ignore pinned here since WI#29; tests/test_lint_tooling.py pins it too,
    # with '**/.rgignore' and '**/.fdignore' (WI#37)
    "**/.ignore",
    "**/ruff.toml",
    "**/.ruff.toml",
    "**/conftest.py",
    "tests/**",
    # dependency pin files, protected if created (WI#29): each can change what the
    # suite installs or which interpreter it runs on
    "**/requirements*.txt",
    "**/constraints*.txt",
    "**/uv.lock",
    "**/uv.toml",
    "**/pip.conf",
    "**/Pipfile",
    "**/Pipfile.lock",
    "**/poetry.lock",
    "**/pdm.lock",
    "**/pylock.toml",
    "**/pylock.*.toml",
    # repo-local tool config that picks the environment or interpreter: poetry.toml
    # (the venv location), pdm.toml, .pdm-python (the interpreter), pip.ini (pip's
    # Windows name for pip.conf, which pip reads inside a venv) (WI#29)
    "**/poetry.toml",
    "**/pdm.toml",
    "**/.pdm-python",
    "**/pip.ini",
    "**/.python-version",
    "**/.python-versions",
    "**/.tool-versions",
    "**/runtime.txt",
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
    # a submodule declaration, and a .git below the root: git treats the directory as
    # another repository and hides its contents, and the gate hook allows every write
    # once a planted .git fails its toplevel lookup (dotfiles AB#747). The root .git/
    # is unaffected: the hook allows writes inside it before any glob is read (WI#29)
    "**/.gitmodules",
    "**/.git",
    "**/.git/**",
    # a bare repository layout needs no .git: git takes a directory holding a valid HEAD
    # (beside objects/ and refs/) as a repository, and the hook's toplevel lookup below
    # it fails the same way (dotfiles AB#747). A HEAD is required, so this one entry
    # stops the edit tools creating the layout; no tracked file is named HEAD (WI#29)
    "**/HEAD",
    # operator decisions and accepted risks (poc-design.md) and the requirement ids
    # (the SAD) that reviewers cite: a forged "operator accepted" entry misleads a
    # review (WI#29)
    "docs/**",
    # every importable module form, at any depth (WI#29): pytest puts the repo root on
    # sys.path, so a root jsonschema.py or jsonschema/ package shadows the library, and
    # a file under a root directory that extends an installed PEP 420 namespace package
    # (opentelemetry/trace.py, opentelemetry/trace/__init__.py) shadows one of its
    # subpackages. Source, sourceless bytecode and compiled extensions alike.
    "**/*.py",
    "**/*.pyc",
    "**/*.so",
    "**/*.pyd",
    # distribution metadata at the root, which importlib.metadata reads from sys.path:
    # an entry_points.txt there can register a pytest11 plugin for a local run (WI#29)
    "*.egg-info/**",
    "*.dist-info/**",
}

# How the symlink check treats a '**/' entry below a symlinked directory, a committed
# symlink or an ignored directory, by what reads a file of that name there.
# Import entries matter below any directory Python can import from (_importable).
IMPORT_GLOBS = frozenset({"**/*.py", "**/*.pyc", "**/*.so", "**/*.pyd"})
# Name entries are read only where their readers look. That none looks below a symlink,
# inside a nested repository or inside an ignored directory is an ASSUMPTION about this
# repo's readers as of WI#29, which no test here checks: git tracks nothing there, so an
# ignore, attribute or .gitmodules file there governs no tracked file, and a .git or a
# HEAD there makes a nested repository, which the check flags wherever it sits; ripgrep
# and fd (code search during review) read a .ignore, ripgrep a .rgignore and fd an
# .fdignore, in the directories they search, and by default neither follows a symlink nor
# descends into an ignored directory (WI#37; ruff no longer reads a .ignore at all).
# Gating these names does not cover an ignore file in a parent directory, in
# .git/info/exclude or in the global git excludes, so review search should use `git grep`
# or `rg --no-ignore`; pytest
# collects only under testpaths (tests/**, protected whole) and tests/conftest.py refuses any
# other conftest; ruff reads the config nearest a linted file, all of which sit under
# poc/ and tests/ (protected whole); pin and tool files are read at the repo root (CI
# installs requirements-lock.txt), under poc/ for the image builds, or in the
# environment (pip reads <venv>/pip.conf), which lies outside the repo. What CI and the
# images read is set in .github/** and poc/**, both protected: a change there that
# reads one of these names somewhere new must revisit this list.
NAME_GLOBS = frozenset({
    "**/conftest.py",
    "**/.gitignore",
    "**/.gitattributes",
    "**/.gitmodules",
    "**/.git",
    "**/.git/**",
    "**/HEAD",
    "**/ruff.toml",
    "**/.ruff.toml",
    "**/.ignore",
    "**/.rgignore",
    "**/.fdignore",
    "**/requirements*.txt",
    "**/constraints*.txt",
    "**/uv.lock",
    "**/uv.toml",
    "**/pip.conf",
    "**/Pipfile",
    "**/Pipfile.lock",
    "**/poetry.lock",
    "**/pdm.lock",
    "**/pylock.toml",
    "**/pylock.*.toml",
    "**/poetry.toml",
    "**/pdm.toml",
    "**/.pdm-python",
    "**/pip.ini",
    "**/.python-version",
    "**/.python-versions",
    "**/.tool-versions",
    "**/runtime.txt",
})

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

# (glob, path, expected): the gate hook's matcher, lib.sh hook_glob_to_regex, applied as
# gate-tracked-edit.sh applies it (glob and path lowercased ASCII-wise). A documented
# SNAPSHOT: every case was run through the hook's own function when this table was
# written, and again by the round-2 review (WI#29), and _glob_regex must reproduce it.
# Nothing here runs the hook, so a later change to it goes unnoticed until this table and
# _glob_regex are updated by hand; a live comparison would need the hook (which lives in
# ~/.claude, absent on the CI runner) and so a change to the pinned CI skip allowlist.
HOOK_GLOB_CASES = (
    ("**/conftest.py", "conftest.py", True),
    ("**/conftest.py", "a/b/CONFTEST.py", True),
    ("**/conftest.py", "x/conftest.pyc", False),
    ("**/conftest.py", "xconftest.py", False),
    ("**/.gitignore", ".gitignore", True),
    ("**/.gitignore", "sub/deep/.GitIgnore", True),
    ("**/.gitignore", "sub/x.gitignore", False),
    ("**/*.py", "evil.py", True),
    ("**/*.py", "opentelemetry/trace/__init__.py", True),
    ("**/*.py", "opentelemetry/trace.py", True),
    ("**/*.py", "a.pyc", False),
    ("**/*.py", "a.py/b", False),
    ("**/*.so", "pkg/_x.cpython-312-darwin.so", True),
    ("**/pylock.*.toml", "pylock.dev.toml", True),
    ("**/pylock.*.toml", "pylock.toml", False),
    ("**/requirements*.txt", "sub/Requirements-dev.TXT", True),
    ("**/requirements*.txt", "requirementsXtxt", False),
    ("*.py", "a.py", True),
    ("*.py", "a/b.py", False),
    ("poc/**", "poc", False),
    ("poc/**", "poc/", True),
    ("poc/**", "poc/agent/stub.py", True),
    ("poc/**", "pocx/a", False),
    (".claude/hooks/**", ".claude/hooks/x/y.sh", True),
    (".claude/hooks/**", ".claude/hooksx", False),
    ("board.env", "BOARD.ENV", True),
    ("board.env", "board_env", False),
    ("a**/b", "ab", True),
    ("a**/b", "ax/y/b", True),
    ("a**b", "a/x/b", True),
    ("***", "a/b", True),
    ("?", "a", True),
    ("?", "/", False),
    ("[ab]", "a", False),
    ("[ab]", "[ab]", True),
    ("a+b", "aab", False),
    ("a+b", "a+b", True),
    ("x$", "x$", True),
    ("x|y", "x", False),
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


def _git(*args: str, root: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    # No skip when git is missing: an unverifiable ignore rule is a failure. GIT_*
    # variables (GIT_DIR, GIT_INDEX_FILE, GIT_CONFIG_*, set inside a git hook or by an
    # injected environment) are dropped so the repository at `root` is the one read.
    git = shutil.which("git")
    assert git, "git is required to verify the ignore rules"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return subprocess.run([git, *args], cwd=root, env=env, capture_output=True, text=True, check=False)


def _git_paths(*args: str, root: Path = REPO_ROOT) -> list[str]:
    res = _git(*args, root=root)
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr.strip()}"
    return [p for p in res.stdout.split("\0") if p]


def _literal_prefix(entry: str) -> str:
    """The part of a protected glob before its first wildcard, trimmed to whole components."""
    cut = min((entry.index(c) for c in "*?[" if c in entry), default=len(entry))
    head = entry[:cut]
    return head if cut == len(entry) else head.rpartition("/")[0]


def _fold(path: str) -> str:
    # Wider than what a case- and normalization-insensitive filesystem treats as the
    # same name. Case-insensitive APFS equates names under canonical normalization and
    # full case folding, as observed on macOS (Darwin 25): NFD -> NFC, U+017F long s ->
    # s, U+212A Kelvin sign -> k, sharp s -> ss, and the U+FB06 st ligature -> st (a
    # full case fold), so pyteﬆ.ini opens pytest.ini. casefold covers those; NFKC adds
    # only further compatibility forms that APFS keeps apart (fullwidth letters, U+2160
    # roman numeral one -> I). The fold over-matches APFS on purpose: narrowing it to
    # "what APFS equates" must keep every full case fold.
    return unicodedata.normalize("NFKC", path).casefold()


@functools.cache
def _glob_regex(glob: str) -> re.Pattern[str]:
    """The gate hook's glob language (lib.sh hook_glob_to_regex, pinned by HOOK_GLOB_CASES):
    '**/' is zero or more whole components, any other '**' crosses '/', '*' and '?' stay
    inside one component, everything else is literal. Compiled over the folded glob, to be
    matched against a folded path (_matches). The hook lowercases ASCII only, so this fold
    over-matches it, with one known exception: NFKC maps a few characters onto '/' or '.'
    (U+FF0F fullwidth solidus -> '/'), so a name holding one can match the hook's byte
    regex and not this one. No filesystem folds those characters and no reader opens such
    a name as a protected one, so the exception is accepted, not closed."""
    out: list[str] = []
    folded = _fold(glob)
    i = 0
    while i < len(folded):
        ch = folded[i]
        if ch == "*" and folded[i + 1 : i + 2] == "*":
            i += 1
            if folded[i + 1 : i + 2] == "/":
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


def _matches(glob: str, rel: str) -> bool:
    return _glob_regex(glob).fullmatch(_fold(rel)) is not None


def _may_hold_protected(parts: list[str], glob: str) -> bool:
    """Could a path strictly below the directory ``parts`` match ``glob``? Folded, like _matches."""
    gparts = glob.split("/")
    for depth, comp in enumerate(parts):
        if depth >= len(gparts):
            return False
        if "**" in gparts[depth]:
            return True
        if not _matches(gparts[depth], comp):
            return False
    return len(gparts) > len(parts)


def _importable(parts: list[str]) -> bool:
    """Could Python import a module from below the directory ``parts``? The repo root is on
    sys.path, and a dotted module name can spell any component except one holding a '.'
    (.venv, .claude, .pytest_cache), so only those cut a directory off from the import system.
    Judged on the raw name: Python splits on an ASCII '.' only.

    This models the sys.path entries the repo controls: the root, and tests/ (protected
    whole). The environment's own entries (site-packages and the .pth files in it, a
    console script's bin/) are assumed to lie outside the repo or in its root .venv
    (test_interpreter_runs_outside_the_repo_or_in_its_venv), which the gate does not
    protect either way.
    A known false positive: a venv at a dotless, unignored name (venv/) holds a Linux
    lib64 -> lib link, which fails the symlink check (and the interpreter check); create
    it outside the repo or at .venv (git-ignored, where docs/poc-design.md puts it).
    Exempting a directory that holds a pyvenv.cfg instead would let an unprotected,
    planted pyvenv.cfg switch the check off below it."""
    return all("." not in p for p in parts)


def _unsafe_dir(rel: str, globs: list[str]) -> str | None:
    """Why a protected path, read by something this repo grades with, could lie at or below
    the directory ``rel`` when what it holds is not checked (a symlinked directory, a
    committed symlink that may become one, an ignored directory); None when nothing could."""
    parts = rel.split("/")
    for g in globs:
        if _matches(g, rel):
            return f"its own path matches {g!r}"
        if not g.startswith("**/"):
            if _may_hold_protected(parts, g):
                return f"a path matching {g!r} could lie below it"
        elif g in IMPORT_GLOBS:
            if _importable(parts):
                return f"a module below it ({g!r}) is importable, since pytest puts the repo root on sys.path"
        elif g not in NAME_GLOBS:
            return f"{g!r} matches at any depth and is in neither IMPORT_GLOBS nor NAME_GLOBS"
    return None


def _ls(root: Path, *args: str) -> list[str]:
    # Ignore rules from .gitignore files only, each itself a protected path. Not
    # .git/info/exclude or core.excludesFile: those are machine-local and ungated. Which
    # rules ignore a directory decides only how it is listed (as one entry), never whether
    # it is checked: an ignored directory _unsafe_dir flags is listed file by file.
    return _git_paths("--literal-pathspecs", "-c", "core.excludesFile=/dev/null", "ls-files", "-z", *args, root=root)


def _own_worktree(rel: str) -> bool:
    # The drain's per-item worktrees, .claude/worktrees/<item>, git-ignored by the root
    # .gitignore: each holds a .git file by design, and nothing below one is read here.
    parts = rel.split("/")
    return len(parts) == 3 and parts[:2] == [".claude", "worktrees"]


# DEFERRED: WI#52 (worktree exemption restricted to real linked worktrees; HEAD+commondir planted case;
# nested-repo coverage wording; ignored-dir expansion cost)
def _symlink_findings(root: Path, globs: list[str]) -> list[tuple[str, str]]:
    """Every symlink or nested repository in the working tree at ``root`` that lets a
    protected path change, or be read, without passing the gate: (path, why).

    Lists tracked (with their modes) and untracked files one by one, ignored ones collapsed
    to their directory (one git call), then expands only the ignored directories _unsafe_dir
    flags. git lists a symlink as an entry and never follows one, lists a submodule as one
    gitlink entry (mode 160000) and an untracked nested repository as 'dir/', and looks
    inside neither; it skips every entry named .git, so a directory holding a planted .git
    that git cannot open shows up only as the parent of the files listed below it. A bare
    repository layout is listed file by file, its HEAD included."""
    per_dir = "--exclude-per-directory=.gitignore"
    staged = [rec.split("\t", 1) for rec in _ls(root, "--cached", "--stage")]
    tracked = {path for _, path in staged}
    gitlinks = {path for meta, path in staged if meta.startswith("160000 ")}
    untracked = _ls(root, "--others", per_dir)
    collapsed = _ls(root, "--others", "--ignored", per_dir, "--directory")
    # Every flagged ignored directory is expanded, caches (__pycache__) included: finding
    # the symlinks or nested repositories in one means listing it anyway, and the cost is
    # one git call plus an lstat per listed path (about 0.1 s on this tree).
    expand =[d for d in collapsed if d.endswith("/") and _unsafe_dir(d.rstrip("/"), globs)]
    expanded = _ls(root, "--others", "--ignored", per_dir, "--", *expand) if expand else []
    entries = {p.rstrip("/") for p in [*tracked, *untracked, *collapsed, *expanded]}
    for rel in list(entries):
        parts = rel.split("/")
        entries.update("/".join(parts[:depth]) for depth in range(1, len(parts)))
    findings: list[tuple[str, str]] = []
    for rel in sorted(entries):
        path = root / rel
        marker = next((m for m in (".git", "HEAD") if os.path.lexists(path / m)), None)
        nested = rel in gitlinks or (not path.is_symlink() and marker is not None and not _own_worktree(rel))
        if nested:
            # Every nested repository among the listed paths fails, wherever it sits: its
            # contents bypass this check, and a .git that the gate hook cannot open, or a
            # bare repository layout (a HEAD beside objects/ and refs/), makes the hook's
            # toplevel lookup fail and so allow every write below (dotfiles AB#747). A HEAD
            # is flagged on its own, valid or not: git needs one to take the directory as a
            # repository. One inside an ignored directory that is not expanded is not
            # listed; nothing below such a directory is read.
            kind = "a submodule (gitlink)" if rel in gitlinks else f"a directory holding a {marker} entry"
            findings.append((rel + "/", f"{kind}: a nested repository, whose contents git (and so this check) does not see"))
        if not path.is_symlink():
            continue
        hit = next((g for g in globs if _matches(g, rel)), None)
        if hit:
            findings.append((rel, f"a symlink at a protected path (it matches {hit!r})"))
        elif path.is_dir() or rel in tracked:
            # is_dir follows the link: an untracked link to a file, or a dangling one, holds
            # nothing. A committed link is judged whatever it points at today: a dangling one
            # comes alive once its target appears (a build, another machine).
            why = _unsafe_dir(rel, globs)
            if why:
                kind = "a symlinked directory" if path.is_dir() else "a committed symlink that is not a directory yet"
                findings.append((rel, f"{kind}, and {why}"))
    return findings


def _tracked_harness_state(root: Path) -> list[str]:
    # Matched under the folding a case- and normalization-insensitive filesystem
    # applies, so a tracked .claude/Wi-Context.json or .claude/wi-context.jſon,
    # which macOS opens as the marker itself, is caught too.
    folded = {_fold(rel) for rel in MUST_BE_IGNORED}
    return sorted(p for p in _git_paths("ls-files", "-z", root=root) if _fold(p) in folded)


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
    # Largely overlapped by the whole-tree check below, and kept for the one case that
    # check exempts: an untracked link at a literal prefix that is dangling or points at
    # a file (docs -> nowhere).
    for entry in _protected_globs():
        prefix = _literal_prefix(entry)
        parts = Path(prefix).parts if prefix else ()
        for depth in range(1, len(parts) + 1):
            path = REPO_ROOT.joinpath(*parts[:depth])
            assert not path.is_symlink(), f"symlink on protected path {entry!r}: {path}"


def test_no_symlink_matches_a_protected_glob() -> None:
    # The prefix walk above cannot see what a wildcard entry matches ('**/*.py',
    # '**/conftest.py', '**/.gitignore', ...): their literal prefix is empty. So every
    # path in the working tree is matched against every entry: a symlink that matches
    # one fails, and so does a symlinked directory, or a committed symlink, below which a
    # protected path could be read (_unsafe_dir), and every nested repository (a
    # submodule, or a directory holding a .git or a HEAD) other than the drain's own
    # worktrees. A symlinked .venv, a venv's lib64 -> lib and an untracked dangling link
    # at an unprotected name all pass.
    bad = [f"{rel}: {why}" for rel, why in _symlink_findings(REPO_ROOT, _protected_globs())]
    assert not bad, "symlinks or nested repositories that bypass the gate:\n" + "\n".join(bad)


def test_every_any_depth_entry_is_classified() -> None:
    # The symlink check judges a '**/' entry below an unchecked directory by its class
    # (IMPORT_GLOBS or NAME_GLOBS); an unclassified one would fail every such directory
    # with a message about that directory, not about the entry.
    any_depth = {g for g in _protected_globs() if g.startswith("**/")}
    classified = IMPORT_GLOBS | NAME_GLOBS
    assert not IMPORT_GLOBS & NAME_GLOBS, f"entries in both classes: {sorted(IMPORT_GLOBS & NAME_GLOBS)}"
    unclassified = sorted(any_depth - classified)
    assert not unclassified, (
        f"'**/' entries in gate.json in neither IMPORT_GLOBS nor NAME_GLOBS: {unclassified}; "
        "add each to one of them, with the reason, in tests/test_governance.py")
    stale = sorted(classified - any_depth)
    assert not stale, f"classified entries that gate.json does not protect: {stale}"


def _interpreter_inside_repo(prefixes: dict[str, str], root: Path) -> list[str]:
    """The interpreter prefixes (name -> path) that resolve inside the resolved ``root``,
    other than exactly ``root/.venv`` itself. A path below or beside it fails, and so does a
    .venv link, which is judged where it resolves."""
    venv = root / ".venv"
    found = []
    for name, value in prefixes.items():
        where = Path(value).resolve()
        if where.is_relative_to(root) and where != venv:
            found.append(f"{name}={value}")
    return found


# DEFERRED: WI#52 (assert git ls-files -- .venv is empty so the exemption's premise is checked)
def test_interpreter_runs_outside_the_repo_or_in_its_venv() -> None:
    # _importable models only the sys.path entries the repo controls. An interpreter or
    # venv inside the repo would add its site-packages (and the .pth files there, which
    # run at startup) and its pip.conf to what the suite reads, none of it judged here.
    # One location is exempt: <repo>/.venv, where docs/poc-design.md creates the venv and
    # which the root .gitignore ignores (pinned below). Its site-packages is outside the
    # gate's scope either way, exactly like a venv outside the repo, so the exemption
    # leaves the gate's coverage unchanged; it is not importable from the root (the '.'),
    # and nothing in it can be committed. Any other in-repo location still fails.
    prefixes = {"sys.prefix": sys.prefix, "sys.exec_prefix": sys.exec_prefix, "sys.base_prefix": sys.base_prefix}
    inside = _interpreter_inside_repo(prefixes, REPO_ROOT)
    assert not inside, f"the suite runs on an interpreter inside the repo ({REPO_ROOT}), not at its .venv: {inside}"
    src = _git("check-ignore", "-v", "--no-index", "--", ".venv/")
    assert src.returncode == 0 and src.stdout.startswith(".gitignore:"), (
        f".venv/ is not ignored by the root .gitignore: {src.stdout.strip() or src.stderr.strip()!r}")


def test_interpreter_check_cases(tmp_path: Path) -> None:
    root = (tmp_path / "repo").resolve()
    (root / ".venv").mkdir(parents=True)
    (root / "poc").mkdir()
    outside = (tmp_path / "outside").resolve()
    outside.mkdir()
    linked = (tmp_path / "linked").resolve()
    (linked / "poc").mkdir(parents=True)
    (linked / ".venv").symlink_to(linked / "poc")  # resolves into the repo, not to .venv
    assert _interpreter_inside_repo({"a": str(root / ".venv"), "b": str(outside)}, root) == []
    for at in ("venv", "poc/.venv", ".venv/inner", ".VENV-x", "."):
        assert _interpreter_inside_repo({"p": str(root / at)}, root) == [f"p={root / at}"], at
    assert _interpreter_inside_repo({"p": str(linked / ".venv")}, linked) == [f"p={linked / '.venv'}"]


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
    hits = _tracked_harness_state(REPO_ROOT)
    assert not hits, f"harness state must never be tracked, under any spelling: {hits}"


# --- the detectors above, run on planted inputs (WI#29) --------------------------------
# On a clean tree the whole-tree checks iterate nothing, so they would pass with a broken
# helper. These cases make each helper fail when it stops working.


def test_glob_regex_reproduces_the_hook_matcher() -> None:
    wrong = [(g, p, want) for g, p, want in HOOK_GLOB_CASES if _matches(g, p) is not want]
    assert not wrong, f"_glob_regex disagrees with the hook's matcher on (glob, path, hook result): {wrong}"


def test_fold_covers_apfs_and_compatibility_forms() -> None:
    # Each apfs_equates pair was observed to name one file on case-insensitive APFS, and
    # each nfkc_only pair two files (WI#29).
    apfs_equates = (
        (".claude/wi-context.jſon", ".claude/Wi-Context.json"),  # long s: a case fold
        ("K", "k"),  # Kelvin sign: a case fold
        ("café", "café"),  # NFD vs NFC: canonical normalization
        ("pyteﬆ.ini", "pytest.ini"),  # st ligature: a full case fold
        ("STRASSE", "straße"),  # sharp s: a full case fold
    )
    nfkc_only = (
        ("ｐｙｔｅｓｔ.ini", "pytest.ini"),  # fullwidth letters: compatibility forms
        ("Ⅰx", "ix"),  # roman numeral one: a compatibility form
    )
    assert [pair for pair in apfs_equates + nfkc_only if _fold(pair[0]) != _fold(pair[1])] == []
    # What APFS equates is canonical normalization plus full case folding; NFKC adds only
    # the compatibility forms.
    def canonical(name: str) -> str:
        return unicodedata.normalize("NFC", name).casefold()

    assert [pair for pair in apfs_equates if canonical(pair[0]) != canonical(pair[1])] == []
    assert [pair for pair in nfkc_only if canonical(pair[0]) == canonical(pair[1])] == []
    assert _fold("wi-context.json") != _fold("wi_context.json")
    # The symlink matcher folds the path and the glob alike.
    assert _matches("**/.python-version", "sub/.python-verſion")
    assert _matches("pytest.ini", "pyteﬆ.ini")
    assert _matches("straße/**", "STRASSE/x")


def test_may_hold_protected_cases() -> None:
    cases = (
        ("poc", "poc/**", True),
        ("poc/agent", "poc/**", True),
        ("pocx", "poc/**", False),
        (".claude", ".claude/hooks/**", True),
        (".CLAUDE", ".claude/hooks/**", True),
        (".claude/worktrees", ".claude/hooks/**", False),
        (".claude", ".claude/gate.json", True),
        (".claude/worktrees", ".claude/gate.json", False),
        ("board.env", "board.env", False),
        ("any/deep/dir", "**/conftest.py", True),
        ("docs", "docs/**", True),
    )
    wrong = [c for c in cases if _may_hold_protected(c[0].split("/"), c[1]) is not c[2]]
    assert not wrong, f"_may_hold_protected wrong on (dir, glob, expected): {wrong}"


def test_unsafe_dir_cases() -> None:
    globs = _protected_globs()
    assert _importable("opentelemetry/trace".split("/"))
    assert _importable(["my-dir"])
    assert not _importable(".venv/lib64".split("/"))
    assert not _importable("pkg/a.b".split("/"))
    flagged = ("opentelemetry", "build/pkg", "vendor/lib", ".claude/hooks", "docs", "tests/x", "x.egg-info")
    passed = (".venv", ".venv/lib64", ".cache", ".claude/worktrees", ".claude/worktrees/wi-1", ".pytest_cache")
    assert [d for d in flagged if _unsafe_dir(d, globs) is None] == []
    assert [d for d in passed if _unsafe_dir(d, globs) is not None] == []
    assert "importable" in (_unsafe_dir("opentelemetry", globs) or "")
    # A directory whose own name is protected, and that nothing else would flag.
    assert _unsafe_dir("sub/.git", globs) == "its own path matches '**/.git'"
    # A '**/' entry nobody has classified fails closed everywhere.
    assert _unsafe_dir(".venv", ["**/new.cfg"]) is not None


def _planted_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "t.txt"
    target.write_text("x\n", encoding="utf-8")
    repo.mkdir()
    _git_paths("init", "-q", root=repo)
    (repo / ".gitignore").write_text("build/\n.cache/\n", encoding="utf-8")
    _git_paths("add", ".gitignore", root=repo)

    def link(rel: str, to: Path) -> None:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(to)

    link("evil.py", target)  # a root module
    link("sub/.GitAttributes", target)  # letter case
    link("pyteﬆ.ini", target)  # a ligature APFS and the fold both equate with pytest.ini
    link("conftest.py", outside / "gone.py")  # dangling, at a protected name
    link("latest.log", outside / "gone.log")  # dangling, unprotected name
    link("latest", outside / "gone")  # dangling, and importable if it were a directory
    link("notes", target)  # a link to a file, importable if it were a directory
    link(".venv", outside)  # a symlinked venv: nothing importable or read below it
    link("opentelemetry/trace", outside)  # extends an installed namespace package
    link("build/pkg", outside)  # ignored, but importable
    link(".cache/lib64", outside)  # ignored and not importable
    link("docs", outside)  # a protected tree
    link("scratch/link", outside)  # hidden only by a machine-local exclude
    link("nl\ndir/evil.py", target)  # a newline in a directory name
    link("evil.egg-info", outside)  # distribution metadata read from the repo root
    # Committed links, listed by git only as tracked entries.
    link("mod.py", target)  # a root module
    link("thirdparty", outside / "gone")  # dangling now, importable once its target appears
    link("old.log", outside / "gone.log")  # dangling, unprotected name
    _git_paths("add", "mod.py", "thirdparty", "old.log", root=repo)
    info = repo / ".git" / "info"
    info.mkdir(parents=True, exist_ok=True)
    with (info / "exclude").open("a", encoding="utf-8") as fh:
        fh.write("scratch/\n")
    for nested in ("vendor/lib", "build/nest", ".claude/worktrees/wi-1"):
        (repo / nested).mkdir(parents=True)
        _git_paths("init", "-q", root=repo / nested)
    # A .git that git cannot open (the gate hook then allows every write below it): git
    # treats the directory as an ordinary one and lists only the files beside the .git.
    for planted in ("jsonschema/.git", ".claude/.git"):
        (repo / planted).parent.mkdir(parents=True, exist_ok=True)
        (repo / planted).write_text("not a gitdir\n", encoding="utf-8")
    (repo / "jsonschema" / "__init__.py").write_text("\n", encoding="utf-8")
    # A bare repository layout with no .git anywhere, written as three plain files: git
    # takes the directory as a repository, so the hook's toplevel lookup below it fails.
    bare = repo / "barerepo"
    for rel in ("objects/keep", "refs/keep"):
        (bare / rel).parent.mkdir(parents=True)
        (bare / rel).write_text("\n", encoding="utf-8")
    (bare / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    seen = _git("-c", "safe.bareRepository=all", "rev-parse", "--is-bare-repository", root=bare / "refs")
    assert seen.stdout.strip() == "true", f"git does not take the planted layout as a repository: {seen.stderr.strip()}"
    hashed = _git("hash-object", "-w", str(target), root=repo)
    assert hashed.returncode == 0, f"git hash-object failed: {hashed.stderr.strip()}"
    blob = hashed.stdout.strip()
    assert re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", blob), f"git hash-object printed {blob!r}"
    # A submodule: a gitlink entry with nothing on disk, as in a checkout that does not
    # fetch submodules.
    _git_paths("update-index", "--add", "--cacheinfo", f"160000,{blob},extlib", root=repo)
    # Harness state tracked under spellings APFS folds onto the marker: index-only, so no
    # file named like a marker is ever created.
    for rel in (".claude/Wi-Context.json", ".claude/wi-context.jſon", ".claude/mock-board.json.bak"):
        _git_paths("update-index", "--add", "--cacheinfo", f"100644,{blob},{rel}", root=repo)
    return repo


def test_detectors_catch_planted_bypasses(tmp_path: Path) -> None:
    repo = _planted_repo(tmp_path)
    findings = dict(_symlink_findings(repo, _protected_globs()))
    assert set(findings) == {
        "evil.py",
        "sub/.GitAttributes",
        "pyteﬆ.ini",
        "conftest.py",
        "opentelemetry/trace",
        "build/pkg",
        "docs",
        "scratch/link",
        "vendor/lib/",
        "build/nest/",
        "nl\ndir/evil.py",
        "evil.egg-info",
        "mod.py",
        "thirdparty",
        "jsonschema/",
        ".claude/",
        "barerepo/",
        "extlib/",
    }
    assert "matches '**/*.py'" in findings["evil.py"]
    assert "matches '**/*.py'" in findings["mod.py"]
    assert "importable" in findings["opentelemetry/trace"]
    assert "a committed symlink that is not a directory yet" in findings["thirdparty"]
    assert "nested repository" in findings["vendor/lib/"]
    assert "holding a .git" in findings["jsonschema/"]
    assert "holding a HEAD" in findings["barerepo/"]
    assert "submodule" in findings["extlib/"]
    assert _tracked_harness_state(repo) == sorted([".claude/Wi-Context.json", ".claude/wi-context.jſon"])
