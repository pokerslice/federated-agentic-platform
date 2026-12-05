"""Bar discipline for the whole suite (WI#38): a session that ran less than the whole bar fails.

The checks hold locally and in CI alike. The session fails, at configure time with a usage error or
at the end with exit status 1, on any of these:

- a skipped test, or a module or class skipped at collection, whose node id is not listed in
  ``ci_skip_allowlist.json``; the comparison is by exact node id, never by prefix;
- any xfail outcome: an imperative ``pytest.xfail()``, ``xfail(run=False)``, a non-strict xfail and an
  expected failure under a strict marker all leave a body that did not hold the bar (an XPASS of a
  non-strict marker fails too; a strict XPASS already fails on its own);
- a deselection reported through ``pytest_deselected`` (``-m``, ``-k``, ``--deselect``, ``--lf`` and
  any plugin that reports what it drops);
- a non-empty ``-m``, ``-k``, ``--deselect``, ``--ignore`` or ``--ignore-glob`` option, from the
  command line, ``addopts`` or ``PYTEST_ADDOPTS``;
- this gate not registered (``-p no:fap-skip-gate``) or unregistered before the session ends;
- a session that would otherwise pass but reported fewer test outcomes than it collected items, the
  truncation a ``pytest.exit()`` inside a test leaves behind;
- any ``conftest.py`` other than this one registered during the session (``collect_ignore``, a silent
  ``items[:] = ...`` and the like live in one);
- on a whole session (no path arguments, so ``testpaths`` decides), a ``test_*.py`` under ``tests/``
  in the checkout that contributed no collected item (``__test__ = False``, ``collect_ignore``, an
  ini ``python_files`` or ``norecursedirs`` that leaves it out).

CI mode, ``FAP_POC_APPLY_CI_SKIPS=1`` (set only by the quality workflow), skips the listed tests with
their recorded reason, and every listed test must be collected, so a stale entry fails the run too. It
refuses to run (a usage error) unless the invocation matches the workflow's: ``python -m pytest -q
-rs`` from the repo root, ``pyproject.toml`` as the ini file, rootdir the repo, no ``-o`` beyond what
the pinned ``addopts`` sets, not collect-only, ``PYTEST_ADDOPTS`` and ``PYTEST_PLUGINS`` empty, no
programmatic plugins, exactly the expected entry-point plugins, and a sentinel path in
``FAP_POC_CI_SENTINEL`` that does not exist yet.
At a clean end of the session it writes the sentinel; the workflow's Test step then runs this file as
a script (``python tests/conftest.py --check-sentinel PATH``), which fails unless the sentinel exists
and records every collected test as passed or as an allowlisted skip. A process that leaves early
(``os._exit``, a crash) writes none.

Not detected, by design (the deferred residual in ``.claude/CLAUDE.md``): code running inside the
session, tests and the code they import included, that rewrites reports or this gate in process.
``--noconftest`` stops this file from loading at all; ``test_the_bar_gate_is_live_in_this_session``
in ``test_repo_hosting.py`` fails such a session instead (and CI mode pins the arguments). ``-p no:``
naming this conftest's path is refused by pytest itself. Outside CI mode the listed tests run like any
other.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

HERE = Path(__file__).resolve()
REPO = HERE.parent.parent
PYPROJECT = REPO / "pyproject.toml"
ALLOWLIST = HERE.with_name("ci_skip_allowlist.json")
APPLY_ENV = "FAP_POC_APPLY_CI_SKIPS"
SENTINEL_ENV = "FAP_POC_CI_SENTINEL"
# The quality workflow's exact invocation, `python -m pytest -q -rs` (pinned there by test_repo_hosting.py).
CI_ARGS = ("-q", "-rs")
# What the pinned addopts (`--strict-markers`) put in override_ini under the locked pytest 9: exactly
# this, so any -o, from any source, differs. (The command line and PYTEST_ADDOPTS are refused anyway.)
CI_OVERRIDE_INI = ["strict_markers=true"]
# Distributions whose pytest11 entry point loads in the locked environment (requirements-lock.txt).
CI_ENTRY_POINT_PLUGINS = frozenset({"anyio"})
SKIP_PREFIX = "CI skip allowlist: "
GATE_NAME = "fap-skip-gate"
# Options that narrow the bar, by their pytest dest. An empty string, None or [] is the default.
NARROWING_OPTIONS = {
    "markexpr": "-m",
    "keyword": "-k",
    "deselect": "--deselect",
    "ignore": "--ignore",
    "ignore_glob": "--ignore-glob",
}


def load_allowlist(path: Path = ALLOWLIST) -> dict[str, str]:
    """{nodeid: reason}. Fails closed on a malformed file, an empty reason or a duplicate entry."""
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("skips") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected an object with a 'skips' list")
    allow: dict[str, str] = {}
    for entry in entries:
        nodeid = entry.get("nodeid") if isinstance(entry, dict) else None
        reason = entry.get("reason") if isinstance(entry, dict) else None
        if not isinstance(nodeid, str) or "::" not in nodeid:
            raise ValueError(f"{path}: entry without a test node id: {entry!r}")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"{path}: {nodeid} has no reason")
        if nodeid in allow:
            raise ValueError(f"{path}: {nodeid} is listed twice")
        allow[nodeid] = reason.strip()
    return allow


def unlisted_skips(skipped: set[str], allow: dict[str, str]) -> list[str]:
    """Exact node ids only: a listed ``test_a`` does not cover ``test_a_more`` or ``test_a[1]``."""
    return sorted(skipped - set(allow))


def narrowing_options(config: pytest.Config) -> list[str]:
    return [flag for dest, flag in NARROWING_OPTIONS.items() if getattr(config.option, dest, None)]


# DEFERRED: WI#41 (round-3 residuals: python -P against root-module shadowing, negative tests for
# the plugin and rootpath checks, credential-value scan). WI#40: branch-pushed workflows.
def ci_invocation_problems(config: pytest.Config, env: dict[str, str]) -> list[str]:
    """Every way this session differs from the quality workflow's exact invocation."""
    params = config.invocation_params
    problems = []
    if tuple(params.args) != CI_ARGS:
        problems.append(f"arguments {list(params.args)} are not exactly {list(CI_ARGS)}")
    if params.plugins:
        problems.append("plugins passed programmatically")
    if Path(params.dir).resolve() != REPO:
        problems.append(f"invoked from {params.dir}, not the repo root {REPO}")
    if config.rootpath.resolve() != REPO:
        problems.append(f"rootdir {config.rootpath} is not the repo {REPO}")
    if config.inipath is None or config.inipath.resolve() != PYPROJECT:
        problems.append(f"ini file {config.inipath} is not {PYPROJECT}")
    if list(config.getoption("override_ini") or []) != CI_OVERRIDE_INI:
        problems.append(f"-o overrides {config.getoption('override_ini')} are not exactly {CI_OVERRIDE_INI}")
    if config.getoption("collectonly"):
        problems.append("collect-only")
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        if env.get(name, "").strip():
            problems.append(f"{name} is set")
    dists = {dist.project_name for _, dist in config.pluginmanager.list_plugin_distinfo()}
    if dists != CI_ENTRY_POINT_PLUGINS:
        problems.append(f"entry-point plugins {sorted(dists)} are not exactly {sorted(CI_ENTRY_POINT_PLUGINS)}")
    sentinel = env.get(SENTINEL_ENV, "")
    if not sentinel or not Path(sentinel).is_absolute():
        problems.append(f"{SENTINEL_ENV} is not an absolute path")
    elif Path(sentinel).exists():
        problems.append(f"the sentinel {sentinel} exists before the session (this run must write it)")
    return problems


def checkout_test_files(repo: Path = REPO) -> list[str]:
    """Every test_*.py under tests/, at any depth, in the checkout, tracked or not (an ignored file can
    never be pushed).

    Listed with ``git ls-files``, not a directory listing: the template-access guard in test_infra.py
    (test_no_module_file_assertions_outside_the_tree) refuses directory listings in any tests/ file
    outside its pinned scopes, and this listing names no template."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ":(glob)tests/**/test_*.py"],
        cwd=repo, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"cannot list the test files with git ls-files: {proc.stderr.strip()}")
    return sorted({name for name in proc.stdout.split("\0") if name})


def sentinel_problems(path: Path, allow: dict[str, str]) -> list[str]:
    """What the workflow's Test step checks after the session: the session ended cleanly, and every
    collected test passed or is an allowlisted skip (exactly the allowlist)."""
    if not path.is_file():
        return [f"no sentinel at {path}: the session did not reach a clean end"]
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        collected, passed = record["collected"], record["passed"]
        skipped, exitstatus = record["skipped"], record["exitstatus"]
    except (ValueError, KeyError, TypeError) as exc:
        return [f"malformed sentinel {path}: {exc!r}"]
    problems = []
    if exitstatus != 0:
        problems.append(f"exit status {exitstatus}")
    if not isinstance(collected, int) or collected <= 0:
        problems.append(f"collected {collected!r}")
    elif collected != passed + len(skipped):
        problems.append(f"collected {collected} != passed {passed} + allowlisted skips {len(skipped)}")
    if sorted(skipped) != sorted(allow):
        problems.append(f"skipped {sorted(skipped)} are not exactly the allowlist {sorted(allow)}")
    return problems


class SkipGate:
    def __init__(self, allow: dict[str, str], apply: bool, whole: bool, sentinel: str) -> None:
        self.allow = allow
        self.apply = apply
        self.whole = whole
        self.sentinel = sentinel
        self.skipped: set[str] = set()
        self.xfailed: set[str] = set()
        self.deselected: list[str] = []
        self.collected: set[str] = set()
        self.reported: set[str] = set()
        self.outcome: dict[str, str] = {}
        self.conftests: set[Path] = set()
        self.problems: list[str] = []

    def pytest_plugin_registered(self, plugin: object) -> None:
        # Historic: replayed for every plugin registered before the gate, so none is missed, and a
        # conftest that unregisters itself afterwards stays recorded.
        if isinstance(plugin, types.ModuleType) and Path(getattr(plugin, "__file__", None) or "").name == "conftest.py":
            self.conftests.add(Path(plugin.__file__).resolve())

    def pytest_collection_modifyitems(self, config: pytest.Config, items: list[pytest.Item]) -> None:
        if not self.apply:
            return
        missing = sorted(set(self.allow) - {item.nodeid for item in items})
        if missing:
            raise pytest.UsageError(
                f"{APPLY_ENV}=1 needs the whole suite, and every allowlisted test must exist; "
                f"not collected: {missing}")
        for item in items:
            if item.nodeid in self.allow:
                item.add_marker(pytest.mark.skip(reason=SKIP_PREFIX + self.allow[item.nodeid]))

    def pytest_deselected(self, items: list[pytest.Item]) -> None:
        self.deselected.extend(item.nodeid for item in items)

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.collected = {item.nodeid for item in session.items}

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:  # a module- or class-level skip
            self.skipped.add(report.nodeid)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if hasattr(report, "wasxfail"):
            self.xfailed.add(report.nodeid)
        elif report.skipped:
            self.skipped.add(report.nodeid)
        # An item's outcome is final at its call phase, or at a setup that did not pass.
        if report.when == "call" or (report.when == "setup" and not report.passed):
            self.reported.add(report.nodeid)
        if report.failed:
            self.outcome[report.nodeid] = "failed"
        elif report.skipped and self.outcome.get(report.nodeid) != "failed":
            self.outcome[report.nodeid] = "skipped"
        elif report.when == "call" and report.passed and report.nodeid not in self.outcome:
            self.outcome[report.nodeid] = "passed"

    def findings(self, session: pytest.Session) -> list[str]:
        problems = [f"skipped, not in {ALLOWLIST.name}: {nodeid}"
                    for nodeid in unlisted_skips(self.skipped, self.allow)]
        problems += [f"xfail outcome (a body that did not hold the bar): {nodeid}" for nodeid in sorted(self.xfailed)]
        problems += [f"deselected: {nodeid}" for nodeid in sorted(self.deselected)]
        problems += [f"a conftest.py other than tests/conftest.py was registered: {path}"
                     for path in sorted(self.conftests - {HERE})]
        if self.whole:
            try:
                files = checkout_test_files()
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                problems.append(f"cannot check that every test file was collected: {exc}")
            else:
                prefixes = {nodeid.split("::")[0] for nodeid in self.collected}
                problems += [f"test file contributed no collected item: {name}"
                             for name in files if name not in prefixes]
        unreported = sorted(self.collected - self.reported)
        # Only a session that would otherwise pass can hide a truncation; a failed or interrupted one
        # (a usage error raised during collection included) already fails.
        if unreported and session.exitstatus == pytest.ExitCode.OK and not session.config.option.collectonly:
            problems.append(f"{len(unreported)} of {len(self.collected)} collected test(s) reported no outcome "
                            f"(session truncated), first: {unreported[0]}")
        return problems

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self, session: pytest.Session) -> None:
        self.problems = self.findings(session)
        if self.problems and session.exitstatus in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
            session.exitstatus = pytest.ExitCode.TESTS_FAILED
        if self.apply and not self.problems and session.exitstatus == pytest.ExitCode.OK:
            outcomes = [self.outcome.get(nodeid) for nodeid in self.collected]
            record = {
                "collected": len(self.collected),
                "passed": outcomes.count("passed"),
                "skipped": sorted(n for n in self.collected if self.outcome.get(n) == "skipped"),
                "exitstatus": int(session.exitstatus),
            }
            Path(self.sentinel).write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")

    def pytest_terminal_summary(self, terminalreporter) -> None:
        if not self.problems:
            return
        terminalreporter.section("narrowed bar", red=True, bold=True)
        terminalreporter.line(f"{len(self.problems)} finding(s); the session fails (tests/conftest.py):")
        for problem in self.problems:
            terminalreporter.line(f"  {problem}")


_GATE: SkipGate | None = None


def pytest_configure(config: pytest.Config) -> None:
    global _GATE
    narrowed = narrowing_options(config)
    if narrowed:
        raise pytest.UsageError(f"the suite runs whole; these options narrow it and are refused: {narrowed}")
    apply = os.environ.get(APPLY_ENV) == "1"
    whole = config.args_source == pytest.Config.ArgsSource.TESTPATHS
    gate = SkipGate(load_allowlist(), apply=apply, whole=whole, sentinel=os.environ.get(SENTINEL_ENV, ""))
    if config.pluginmanager.register(gate, GATE_NAME) is None:
        raise pytest.UsageError(f"the bar gate {GATE_NAME!r} is blocked (-p no:{GATE_NAME}); it may not be disabled")
    _GATE = gate
    if apply:
        problems = ci_invocation_problems(config, dict(os.environ))
        if problems:
            raise pytest.UsageError(f"{APPLY_ENV}=1 runs only as the quality workflow does; refused: {problems}")


@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: pytest.Session) -> None:
    # The gate's own hooks stop running if something unregisters it; this module-level hook does not.
    if _GATE is not None and session.config.pluginmanager.get_plugin(GATE_NAME) is not _GATE:
        sys.stderr.write(f"the bar gate {GATE_NAME!r} was unregistered during the session; the session fails\n")
        if session.exitstatus in (pytest.ExitCode.OK, pytest.ExitCode.NO_TESTS_COLLECTED):
            session.exitstatus = pytest.ExitCode.TESTS_FAILED


if __name__ == "__main__":
    # The workflow's Test step, after the session: python tests/conftest.py --check-sentinel PATH
    if len(sys.argv) != 3 or sys.argv[1] != "--check-sentinel":
        sys.exit("usage: python tests/conftest.py --check-sentinel PATH")
    found = sentinel_problems(Path(sys.argv[2]), load_allowlist())
    for problem in found:
        print(f"sentinel check: {problem}", file=sys.stderr)
    sys.exit(1 if found else 0)
