"""Pins the repo's GitHub landing route (WI#38): the ``quality`` workflow, the protect-main ruleset
and the github forge coordinates.

Repo hosting and CI tooling, not a product requirement, so nothing here carries a requirement
annotation. What these tests prove is the shape of the files. That GitHub enforces them (a direct
push to main rejected, a red ``quality`` check blocking the merge, the job really booting Docker and
running every suite) is proven only on GitHub, by the proving PR's run and the applied ruleset.

Every workflow is read with a small loader for a strict YAML subset (block mappings and sequences,
``|`` block scalars, one-line flow sequences, plain and quoted scalars, comments on their own line or
after a quoted scalar or a flow sequence). It refuses what real YAML refuses in that subset, and
refuses outright what lies outside it (flow mappings, anchors, aliases, tags, escapes, quoted keys),
so a construct it cannot read fails the tests instead of being misread. It is not the authority on
validity: the workflow's first step runs a pinned actionlint, a real YAML parser and workflow
checker, over every workflow. On what it loads, every workflow is held to an allow-listed shape, and
quality.yml to exactly the reviewed document. The bar discipline in ``tests/conftest.py`` is
exercised end to end in scratch projects.
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
WORKFLOW = WORKFLOWS_DIR / "quality.yml"
RULESET = REPO_ROOT / ".github" / "rulesets" / "protect-main.json"
FORGE_ENV = REPO_ROOT / "forge.env"
CONFTEST = Path(__file__).with_name("conftest.py")
SKIP_ALLOWLIST = Path(__file__).with_name("ci_skip_allowlist.json")
# quality.yml's steps, exactly. Kept as data, not as literals here: the template-access guard in
# test_infra.py (test_no_module_file_assertions_outside_the_tree) flags any string in a tests/*.py
# file outside its pinned scopes that names the template compiler, and the CLI install step must.
QUALITY_STEPS = Path(__file__).with_name("ci_quality_steps.json")

REQUIRED_CHECK = "quality"
GITHUB_ACTIONS_APP_ID = 15368  # the GitHub Actions app: only a job of a workflow can satisfy the check
APPLY_ENV = "FAP_POC_APPLY_CI_SKIPS"
SENTINEL_ENV = "FAP_POC_CI_SENTINEL"
ACTION_REF = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}")
VERSION_COMMENT = re.compile(r"#\s*v\d+(?:\.\d+){0,2}")
SHA256 = re.compile(r"[0-9a-f]{64}")
FORGE_LOADER = Path.home() / ".claude" / "forge" / "load-config.sh"
# The only tests CI may skip, pinned here as well as listed in the allowlist: growth takes two edits.
CI_SKIPS = frozenset({
    "tests/test_infra.py::test_subscription_what_if_validates_without_creating_anything",
    "tests/test_repo_hosting.py::test_the_harness_loader_resolves_the_github_repo",
})


# --------------------------------------------------------------------------- the YAML subset


_KEY_LINE = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]*)\s*:(?:\s+(.*))?")
# A plain scalar may not start with one of these (YAML 1.2, c-indicator), nor with "-", "?" or ":"
# followed by a space; "|" and ">" start block scalars, of which only "|" and "|-" are read.
_PLAIN_FORBIDDEN_START = set(",[]{}#&*!|>'\"%@`")
_TRAILING_COMMENT = re.compile(r"\s+#.*")


def _plain(raw: str) -> str:
    assert raw, "empty plain scalar"
    assert raw[0] not in _PLAIN_FORBIDDEN_START, f"plain scalar starts with an indicator character: {raw}"
    assert not (raw[0] in "-?:" and raw[1:2] in ("", " ")), f"plain scalar starts with an indicator: {raw}"
    # ": " (or a final ":") inside a plain scalar is a mapping indicator: real YAML rejects the line.
    assert ": " not in raw and ":\t" not in raw and not raw.endswith(":"), f"': ' in a plain scalar: {raw}"
    # " #" would start a comment; a comment after a plain scalar is outside the subset (quote the value).
    assert " #" not in raw and "\t#" not in raw, f"' #' after a plain scalar (quote it): {raw}"
    return raw


def _scalar(raw: str) -> str:
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        quote = raw[0]
        end = raw.find(quote, 1)
        assert end > 0, f"unterminated quoted scalar: {raw}"
        inner, rest = raw[1:end], raw[end + 1:]
        assert not (quote == '"' and "\\" in inner), f"escapes in a double-quoted scalar are outside the subset: {raw}"
        assert rest == "" or _TRAILING_COMMENT.fullmatch(rest), f"text after a quoted scalar: {raw}"
        return inner
    return _plain(raw)


class _Loader:
    def __init__(self, text: str) -> None:
        self.lines = text.splitlines()
        self.i = 0

    def peek(self) -> tuple[int, str] | None:
        while self.i < len(self.lines):
            line = self.lines[self.i]
            assert "\t" not in line[: len(line) - len(line.lstrip())], f"tab indentation on line {self.i + 1}"
            if line.strip() and not line.lstrip().startswith("#"):
                return len(line) - len(line.lstrip(" ")), line.strip()
            self.i += 1
        return None

    def node(self, min_indent: int):
        nxt = self.peek()
        if nxt is None or nxt[0] < min_indent:
            return None
        indent, content = nxt
        return self.sequence(indent) if content == "-" or content.startswith("- ") else self.mapping(indent)

    def mapping(self, indent: int) -> dict:
        out: dict = {}
        while (nxt := self.peek()) and nxt[0] == indent and not nxt[1].startswith("-"):
            m = _KEY_LINE.fullmatch(nxt[1])
            assert m, f"line {self.i + 1} is not a key in the supported YAML subset: {nxt[1]}"
            key, raw = m.group(1), m.group(2)
            assert key not in out, f"duplicate key {key} on line {self.i + 1}"
            self.i += 1
            out[key] = self.value(raw, indent)
        nxt = self.peek()
        assert nxt is None or nxt[0] < indent, f"unexpected indentation on line {self.i + 1}: {nxt[1]}"
        return out

    def sequence(self, indent: int) -> list:
        out: list = []
        while (nxt := self.peek()) and nxt[0] == indent and nxt[1].startswith("- "):
            rest = nxt[1][2:]
            if _KEY_LINE.fullmatch(rest):  # a mapping item: its first key sits at the item's indent
                self.lines[self.i] = " " * (indent + 2) + rest
                out.append(self.mapping(indent + 2))
            else:
                self.i += 1
                out.append(_scalar(rest))
        return out

    def value(self, raw: str | None, indent: int):
        if raw is None or raw.strip() == "" or raw.lstrip().startswith("#"):
            return self.node(indent + 1)
        raw = raw.strip()
        if raw in ("|", "|-"):
            block: list[str] = []
            while self.i < len(self.lines):
                line = self.lines[self.i]
                if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                    break
                block.append(line)
                self.i += 1
            width = min(len(ln) - len(ln.lstrip(" ")) for ln in block if ln.strip())
            return "\n".join(ln[width:] for ln in block).strip("\n") + "\n"
        assert raw[:1] not in ("{", ">", "&", "*", "!"), f"unsupported YAML construct: {raw}"
        if raw.startswith("["):
            flow = re.fullmatch(r"\[([^\[\]{}]*)\](\s+#.*)?", raw)
            assert flow, f"unsupported flow sequence (nested, multi-line or with trailing text): {raw}"
            return [_scalar(item) for item in flow.group(1).split(",") if item.strip()]
        return _scalar(raw)


def _load_yaml(text: str) -> dict:
    loader = _Loader(text)
    doc = loader.node(0)
    assert loader.peek() is None, f"trailing content from line {loader.i + 1}"
    assert isinstance(doc, dict)
    return doc


def test_the_yaml_reader_reads_this_subset():
    doc = _load_yaml('a:\n  b: [x, "y"]  # c\n  d:\n    - e: "1" # c\n      f: |\n        g: h # i\n        j\n'
                     "    - i\n    - 'k l'\nm: https://x.test/p#q\nn:  # c\n  o: -1\np:\n")
    assert doc == {"a": {"b": ["x", "y"], "d": [{"e": "1", "f": "g: h # i\nj\n"}, "i", "k l"]},
                   "m": "https://x.test/p#q", "n": {"o": "-1"}, "p": None}
    with pytest.raises(AssertionError, match="duplicate key"):
        _load_yaml("a: 1\na: 2\n")
    with pytest.raises(AssertionError, match="unsupported YAML construct"):
        _load_yaml("a: {b: 1}\n")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        # Rejected by a real YAML parser (each checked against one): round 1's broken install line first.
        ("run: python -m pip install --require-hashes --only-binary=:all: -r requirements-lock.txt\n", "': '"),
        ("a: b: c\n", "': '"),
        ("a: b:\n", "': '"),
        ("a:\n  - b: c: d\n", "': '"),
        ("a: @b\n", "indicator"),
        ("a: `b`\n", "indicator"),
        ("a: %b\n", "indicator"),
        ("a: - b\n", "indicator"),
        ("a: ? b\n", "indicator"),
        ("a: : b\n", "indicator"),
        ("a: |x\n", "indicator"),
        ("a: > b\n", "unsupported YAML construct"),
        ("a: *b\n", "unsupported YAML construct"),
        ('a: "b"c\n', "text after a quoted scalar"),
        ('a: "b\n', "unterminated"),
        ("a: [b] c\n", "unsupported flow sequence"),
        ("a: [b, c # d]\n", "' #'"),
        # Valid YAML outside the subset, refused rather than risk a misread.
        ("a: b # c\n", "' #'"),
        ("a: [b: c]\n", "': '"),
        ("a: [b, [c]]\n", "unsupported flow sequence"),
        ("a: &b c\n", "unsupported YAML construct"),
        ("a: !b c\n", "unsupported YAML construct"),
        ('a: "b"# c\n', "text after a quoted scalar"),
        # Upper-case key on purpose: a lower-case `x: '...'` string matches the Bicep-source heuristic of the
        # template-access guard in test_infra.py (test_no_module_file_assertions_outside_the_tree).
        ("Q: 'it''s'\n", "text after a quoted scalar"),
        ('a: "b\\"c"\n', "escapes"),
    ],
)
def test_the_yaml_reader_rejects_what_it_cannot_read_faithfully(text, message):
    with pytest.raises(AssertionError, match=message):
        _load_yaml(text)


# --------------------------------------------------------------------------- every workflow, by allow-list


def _workflow_files() -> list[Path]:
    """Every workflow file in the checkout, tracked or not (an ignored file can never be pushed).

    Listed with ``git ls-files``, not a directory listing: the template-access guard in test_infra.py
    (test_no_module_file_assertions_outside_the_tree) refuses directory listings in any tests/ file
    outside its pinned scopes, and this listing names no template."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
         ".github/workflows/*.yml", ".github/workflows/*.yaml"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True, timeout=60)
    return sorted({REPO_ROOT / name for name in proc.stdout.split("\0") if name})


TOP_LEVEL_KEYS = frozenset({"name", "on", "permissions", "defaults", "jobs"})
TRIGGERS = frozenset({"pull_request", "push", "workflow_dispatch"})
JOB_KEYS = frozenset({"name", "runs-on", "timeout-minutes", "steps"})
STEP_KEYS = frozenset({"name", "uses", "with", "env", "run"})
# CI holds no credential beyond the read-only job GITHUB_TOKEN (.claude/CLAUDE.md, Delivery Path).
# Matched case-insensitively (GitHub expression contexts are) in every loaded key and string value,
# block scalars whole, their `#` lines included: GitHub expands ${{ }} there.
CI_FORBIDDEN = ("secrets", "github.token", "github[", "tojson(github", "id-token", "github_token",
                "actions_id_token", "pull_request_target", "workflow_run", "azure/login", "az login")
# The one reviewed write to GITHUB_PATH: quality.yml's template-compiler install step.
GITHUB_PATH_LINE = 'echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"'


def _strings(node, where: str = ""):
    """(where, text, is_key) for every mapping key and every string value in a loaded document."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield f"{where}/{key}", key, True
            yield from _strings(value, f"{where}/{key}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            yield from _strings(item, f"{where}[{i}]")
    elif isinstance(node, str):
        yield where, node, False


def _step_findings(where: str, step) -> list[str]:
    if not isinstance(step, dict):
        return [f"{where} is not a mapping"]
    found = []
    if set(step) - STEP_KEYS:
        found.append(f"{where} keys outside the allow-list: {sorted(set(step) - STEP_KEYS)}")
    if ("uses" in step) == ("run" in step):
        found.append(f"{where} needs exactly one of uses and run")
    if "with" in step and "uses" not in step:
        found.append(f"{where} has with but no uses")
    if "uses" in step and not (isinstance(step["uses"], str) and ACTION_REF.fullmatch(step["uses"])):
        found.append(f"{where} uses is not pinned by a 40-character commit sha: {step['uses']!r}")
    for key in ("with", "env"):
        if key in step and not (isinstance(step[key], dict) and all(isinstance(v, str) for v in step[key].values())):
            found.append(f"{where} {key} is not a mapping of strings")
    return found


def _workflow_findings(name: str, text: str) -> list[str]:
    """Everything outside the allow-listed shape, for one workflow (``name`` relative to
    .github/workflows). A file the strict loader cannot read is a finding, never a pass."""
    try:
        doc = _load_yaml(text)
    except AssertionError as exc:
        return [f"does not load in the strict YAML subset: {exc}"]
    found = []
    if set(doc) - TOP_LEVEL_KEYS:
        found.append(f"top-level keys outside the allow-list: {sorted(set(doc) - TOP_LEVEL_KEYS)}")
    if doc.get("permissions") != {"contents": "read"}:
        found.append(f"permissions are not exactly contents read: {doc.get('permissions')!r}")
    on = doc.get("on")
    if not isinstance(on, dict) or not on:
        found.append(f"triggers are not a mapping: {on!r}")
    else:
        if set(on) - TRIGGERS:
            found.append(f"triggers outside the allow-list: {sorted(set(on) - TRIGGERS)}")
        if "push" in on and on["push"] != {"branches": ["main"]}:
            found.append(f"push is not restricted to main: {on['push']!r}")
    if "defaults" in doc and doc["defaults"] != {"run": {"shell": "bash"}}:
        found.append(f"defaults are not exactly run.shell bash: {doc['defaults']!r}")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        found.append("no jobs mapping")
        jobs = {}
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            found.append(f"job {job_id} is not a mapping")
            continue
        if "permissions" in job:
            found.append(f"job {job_id} has job-level permissions")
        if set(job) - JOB_KEYS:
            found.append(f"job {job_id} keys outside the allow-list: {sorted(set(job) - JOB_KEYS)}")
        if REQUIRED_CHECK in {job_id.lower(), str(job.get("name", "")).lower()} and name != WORKFLOW.name:
            found.append(f"job {job_id} is named {REQUIRED_CHECK} outside {WORKFLOW.name}: it would report "
                         "the required check")
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            found.append(f"job {job_id} has no steps list")
            continue
        for i, step in enumerate(steps):
            found += _step_findings(f"job {job_id} step {i}", step)
    for where, value, is_key in _strings(doc):
        lowered = value.lower()
        if is_key and lowered == "secrets":
            found.append(f"a secrets key at {where}")
        if "${{" in value:
            found.append(f"a GitHub expression at {where}")
        found += [f"names {token!r} at {where}" for token in CI_FORBIDDEN if token in lowered]
        if "github_env" in lowered:
            found.append(f"writes GITHUB_ENV at {where}")
        for line in value.splitlines():
            if "github_path" in line.lower() and not (name == WORKFLOW.name and line.strip() == GITHUB_PATH_LINE):
                found.append(f"GITHUB_PATH outside the one reviewed line at {where}: {line.strip()}")
    return found


def test_every_workflow_loads_and_has_the_allow_listed_shape():
    files = _workflow_files()
    assert WORKFLOW in files
    for path in files:
        found = _workflow_findings(path.relative_to(WORKFLOWS_DIR).as_posix(), path.read_text(encoding="utf-8"))
        assert not found, f"{path.relative_to(REPO_ROOT)}: {found}"


_OTHER = ("on:\n  pull_request:\npermissions:\n  contents: read\njobs:\n  check:\n    runs-on: ubuntu-24.04\n"
          "    steps:\n      - name: Say\n        run: |\n          echo ok\n")
_RUN = "          echo ok\n"
_STEP_KEY = "        run: |\n"


def _other(old: str, new: str) -> str:
    assert old in _OTHER, old
    return _OTHER.replace(old, new, 1)


# Each a second workflow that must be refused, with the finding it must produce.
_WORKFLOW_ESCAPES = {
    "whole-line # in a run block": (_other(_RUN, "          # ${{ secrets.X }}\n" + _RUN), "names 'secrets'"),
    "github['token']": (_other(_RUN, "          echo \"${{ github['token'] }}\"\n"), "names 'github['"),
    "SECRETS.X": (_other(_RUN, '          echo "${{ SECRETS.X }}"\n'), "names 'secrets'"),
    "toJSON(github)": (_other(_RUN, '          echo "${{ toJSON(github) }}"\n'), "names 'tojson(github'"),
    "GitHub.Token": (_other(_RUN, '          echo "${{ GitHub.Token }}"\n'), "names 'github.token'"),
    "any expression": (_other(_RUN, '          echo "${{ runner.temp }}"\n'), "a GitHub expression"),
    "flow-style permissions": (_other("  contents: read\n", "  {contents: write}\n"), "does not load"),
    "flow map value": (_other("permissions:\n  contents: read\n", "permissions: {contents: write}\n"),
                       "does not load"),
    "quoted key": (_other("  contents: read\n", '  "contents": write\n'), "does not load"),
    "escape": (_other("- name: Say", '- name: "S\\x61y"'), "does not load"),
    "anchor": (_other("  contents: read\n", "  contents: &r read\n"), "does not load"),
    "alias": (_other("  contents: read\n", "  contents: *r\n"), "does not load"),
    "tag": (_other("  contents: read\n", "  contents: !!str write\n"), "does not load"),
    "no permissions": (_other("permissions:\n  contents: read\n", ""), "permissions are not exactly"),
    "write permission": (_other("  contents: read\n", "  contents: write\n"), "permissions are not exactly"),
    "job-level permissions": (_other("    runs-on:", "    permissions:\n      contents: read\n    runs-on:"),
                              "has job-level permissions"),
    "a quality job": (_other("  check:\n", "  quality:\n"), "is named quality outside quality.yml"),
    "a job named Quality": (_other("    runs-on:", "    name: Quality\n    runs-on:"),
                            "is named quality outside quality.yml"),
    "step continue-on-error": (_other(_STEP_KEY, '        continue-on-error: "true"\n' + _STEP_KEY),
                               "keys outside the allow-list: ['continue-on-error']"),
    "step if": (_other(_STEP_KEY, "        if: github.event_name == 'never'\n" + _STEP_KEY),
                "keys outside the allow-list: ['if']"),
    "step shell": (_other(_STEP_KEY, "        shell: sh\n" + _STEP_KEY), "keys outside the allow-list: ['shell']"),
    "step working-directory": (_other(_STEP_KEY, "        working-directory: poc\n" + _STEP_KEY),
                               "keys outside the allow-list: ['working-directory']"),
    "step timeout-minutes": (_other(_STEP_KEY, "        timeout-minutes: 1\n" + _STEP_KEY),
                             "keys outside the allow-list: ['timeout-minutes']"),
    "job if": (_other("    runs-on:", "    if: github.event_name == 'never'\n    runs-on:"),
               "job check keys outside the allow-list: ['if']"),
    "job continue-on-error": (_other("    runs-on:", '    continue-on-error: "true"\n    runs-on:'),
                              "job check keys outside the allow-list: ['continue-on-error']"),
    "job env": (_other("    runs-on:", "    env:\n      PYTEST_ADDOPTS: --co\n    runs-on:"),
                "job check keys outside the allow-list: ['env']"),
    "top-level env": (_other("jobs:\n", "env:\n  PYTEST_ADDOPTS: --co\njobs:\n"), "top-level keys outside"),
    "GITHUB_ENV": (_other(_RUN, '          echo "PYTEST_ADDOPTS=--co" >> "$GITHUB_ENV"\n'), "writes GITHUB_ENV"),
    "GITHUB_PATH elsewhere": (_other(_RUN, '          echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"\n'),
                              "GITHUB_PATH outside the one reviewed line"),
    "defaults shell": (_other("jobs:\n", "defaults:\n  run:\n    shell: \"true {0}\"\njobs:\n"),
                       "defaults are not exactly"),
    "pull_request_target": (_other("  pull_request:\n", "  pull_request_target:\n"), "triggers outside"),
    "workflow_run": (_other("  pull_request:\n", "  workflow_run:\n"), "triggers outside"),
    "push to any branch": (_other("  pull_request:\n", "  push:\n"), "push is not restricted to main"),
    "triggers as a string": (_other("on:\n  pull_request:\n", "on: push\n"), "triggers are not a mapping"),
    "unpinned action": (_other("        run: |\n          echo ok\n", "        uses: actions/checkout@v7\n"),
                        "not pinned by a 40-character commit sha"),
    "local action": (_other("        run: |\n          echo ok\n", "        uses: ./.github/actions/x\n"),
                     "not pinned by a 40-character commit sha"),
    "reusable workflow, secrets inherit": (
        _other("    runs-on: ubuntu-24.04\n    steps:\n      - name: Say\n        run: |\n          echo ok\n",
               "    uses: o/r/.github/workflows/x.yml@" + "0" * 40 + "\n    secrets: inherit\n"),
        "a secrets key at /jobs/check/secrets"),
    "azure login": (_other(_RUN, "          az login --identity\n"), "names 'az login'"),
}


def test_the_minimal_second_workflow_is_accepted():
    assert _workflow_findings("other.yml", _OTHER) == []


@pytest.mark.parametrize("escape", list(_WORKFLOW_ESCAPES))
def test_each_workflow_escape_is_refused(escape):
    text, finding = _WORKFLOW_ESCAPES[escape]
    found = _workflow_findings("other.yml", text)
    assert any(finding in f for f in found), found


# --------------------------------------------------------------------------- the quality workflow, exactly


@pytest.fixture(scope="module")
def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def workflow(workflow_text) -> dict:
    return _load_yaml(workflow_text)


def _steps(workflow: dict) -> list[dict]:
    return workflow["jobs"][REQUIRED_CHECK]["steps"]


def _runs(workflow: dict) -> list[str]:
    return [step["run"] for step in _steps(workflow) if "run" in step]


def _expected_quality() -> dict:
    """The reviewed document. Steps come from ci_quality_steps.json; a ``run`` given there as a list
    is a ``|`` block scalar, one string per line."""
    steps = []
    for step in json.loads(QUALITY_STEPS.read_text(encoding="utf-8")):
        if isinstance(step.get("run"), list):
            step = {**step, "run": "\n".join(step["run"]) + "\n"}
        steps.append(step)
    return {
        "name": REQUIRED_CHECK,
        "on": {"pull_request": None, "push": {"branches": ["main"]}, "workflow_dispatch": None},
        "permissions": {"contents": "read"},
        "defaults": {"run": {"shell": "bash"}},
        "jobs": {REQUIRED_CHECK: {"name": REQUIRED_CHECK, "runs-on": "ubuntu-24.04", "timeout-minutes": "90",
                                  "steps": steps}},
    }


def _quality_findings(text: str) -> list[str]:
    found = _workflow_findings(WORKFLOW.name, text)
    if not found:
        doc, expected = _load_yaml(text), _expected_quality()
        for key in sorted(set(doc) | set(expected)):
            if key != "jobs" and doc.get(key) != expected.get(key):
                found.append(f"{key} is {doc.get(key)!r}, not {expected.get(key)!r}")
        job = doc["jobs"].get(REQUIRED_CHECK, {})
        want = expected["jobs"][REQUIRED_CHECK]
        if set(doc["jobs"]) != {REQUIRED_CHECK}:
            found.append(f"jobs are {sorted(doc['jobs'])}, not [{REQUIRED_CHECK!r}]")
        for key in sorted(set(job) - {"steps"} | set(want) - {"steps"}):
            if job.get(key) != want.get(key):
                found.append(f"job {key} is {job.get(key)!r}, not {want.get(key)!r}")
        got_steps, want_steps = job.get("steps", []), want["steps"]
        for i in range(max(len(got_steps), len(want_steps))):
            got = got_steps[i] if i < len(got_steps) else None
            exp = want_steps[i] if i < len(want_steps) else None
            if got != exp:
                found.append(f"step {i} is {got!r}, not {exp!r}")
    return found


def test_the_quality_workflow_is_exactly_the_reviewed_document(workflow_text):
    """Every key at every level: triggers, permissions, ``defaults``, the job and each step dict whole
    (no ``continue-on-error``, ``if``, ``shell``, ``working-directory``, extra ``env`` or edited script)."""
    assert _quality_findings(workflow_text) == []
    assert _load_yaml(workflow_text) == _expected_quality()


def _quality_variant(workflow_text: str, old: str, new: str) -> str:
    assert workflow_text.count(old) == 1, old
    return workflow_text.replace(old, new)


_TEST_STEP = "      - name: Test\n"
_DOCKER_RUN = "          docker info --format 'Docker {{.ServerVersion}} on {{.OperatingSystem}}'\n"
# Each an edit to quality.yml that would let the required check go green without the whole bar.
_QUALITY_ESCAPES = {
    "continue-on-error on Test": (_TEST_STEP, _TEST_STEP + '        continue-on-error: "true"\n',
                                  "keys outside the allow-list: ['continue-on-error']"),
    "if never on Test": (_TEST_STEP, _TEST_STEP + "        if: github.event_name == 'never'\n",
                         "keys outside the allow-list: ['if']"),
    "GITHUB_ENV injection": (_DOCKER_RUN, _DOCKER_RUN + '          echo "PYTEST_ADDOPTS=--co" >> "$GITHUB_ENV"\n',
                             "writes GITHUB_ENV"),
    "defaults.run.shell": ("    shell: bash\n", '    shell: "true {0}"\n', "defaults are not exactly"),
    "job timeout": ("    timeout-minutes: 90\n", "    timeout-minutes: 1\n", "job timeout-minutes is '1'"),
    "an edited Test script": ("          python -m pytest -q -rs\n", "          python -m pytest -q -rs || true\n",
                              "step 8 is"),
    "an extra Test env": ('          FAP_POC_APPLY_CI_SKIPS: "1"\n',
                          '          FAP_POC_APPLY_CI_SKIPS: "1"\n          PYTEST_ADDOPTS: "--co"\n', "step 8 is"),
    "a dropped sentinel check": ('          python tests/conftest.py --check-sentinel "$FAP_POC_CI_SENTINEL"\n', "",
                                 "step 8 is"),
    "a whole-line # secret in a run block": (_DOCKER_RUN, "          # ${{ secrets.GITHUB_TOKEN }}\n" + _DOCKER_RUN,
                                             "names 'secrets'"),
    "a second job": ("jobs:\n", "jobs:\n  other:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n"
                                "          echo hi\n", "jobs are ['other', 'quality']"),
}


@pytest.mark.parametrize("escape", list(_QUALITY_ESCAPES))
def test_each_quality_workflow_escape_is_refused(workflow_text, escape):
    old, new, finding = _QUALITY_ESCAPES[escape]
    found = _quality_findings(_quality_variant(workflow_text, old, new))
    assert any(finding in f for f in found), found


def test_the_one_job_is_named_quality(workflow):
    assert list(workflow["jobs"]) == [REQUIRED_CHECK]
    job = workflow["jobs"][REQUIRED_CHECK]
    assert job["name"] == REQUIRED_CHECK
    assert job["runs-on"] == "ubuntu-24.04"


def test_it_runs_on_pull_requests_and_on_pushes_to_main(workflow):
    on = workflow["on"]
    assert set(on) == {"pull_request", "push", "workflow_dispatch"}
    assert on["pull_request"] is None  # every pull request, no path or branch filter narrowing it
    assert on["push"] == {"branches": ["main"]}


def test_every_action_is_pinned_by_a_commit_sha(workflow, workflow_text):
    uses = [step["uses"] for step in _steps(workflow) if "uses" in step]
    assert len(uses) >= 2
    for ref in uses:
        assert ACTION_REF.fullmatch(ref), f"not pinned by a 40-character commit sha: {ref}"
    # Every `uses` in the text is one the loader saw (none hiding in a form it does not read),
    # and each carries its version as a trailing comment.
    lines = [ln for ln in workflow_text.splitlines() if re.search(r"\buses\s*:", ln.split("#")[0])]
    assert len(lines) == len(uses)
    for line in lines:
        comment = line.partition(" #")[2].strip()
        assert VERSION_COMMENT.fullmatch("#" + comment), f"no version comment: {line.strip()}"


def test_permissions_are_contents_read_only(workflow, workflow_text):
    assert workflow["permissions"] == {"contents": "read"}
    assert all("permissions" not in job for job in workflow["jobs"].values())
    assert len(re.findall(r"(?m)^\s*permissions\s*:", workflow_text)) == 1


def test_the_checkout_does_not_keep_the_token(workflow):
    [checkout] = [s for s in _steps(workflow) if s.get("uses", "").startswith("actions/checkout@")]
    assert checkout["with"]["persist-credentials"] == "false"


def test_every_download_is_checked_against_a_sha256(workflow):
    for run in _runs(workflow):
        if re.search(r"\b(curl|wget)\b", run):
            assert "sha256sum --check --strict" in run, run


def test_every_workflow_is_checked_by_the_pinned_actionlint_first(workflow):
    """A real YAML parser and the workflow schema, over every workflow, before anything else runs."""
    steps = _steps(workflow)
    assert steps[0]["uses"].startswith("actions/checkout@")
    lint = steps[1]
    assert re.fullmatch(r"\d+\.\d+\.\d+", lint["env"]["ACTIONLINT_VERSION"])
    assert SHA256.fullmatch(lint["env"]["ACTIONLINT_SHA256"])
    script = lint["run"].splitlines()
    assert ('  "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/'
            'actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz"') in script
    assert 'echo "${ACTIONLINT_SHA256}  $RUNNER_TEMP/actionlint.tar.gz" | sha256sum --check --strict' in script
    # No path argument: actionlint checks every workflow file in .github/workflows.
    assert script[-1] == '"$RUNNER_TEMP/actionlint/actionlint" -shellcheck= -pyflakes='


def test_dependencies_install_from_the_hash_pinned_lock(workflow):
    runs = [run.strip() for run in _runs(workflow)]
    lock = [r for r in runs if "requirements-lock.txt" in r]
    assert lock == ["python -m pip install --require-hashes --only-binary=:all: -r requirements-lock.txt"]
    # Version-pinned and binary-only; the hash pin is WI#37.
    assert "python -m pip install --only-binary=:all: ruff==0.16.10" in runs
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"ruff==0.16.10"' in pyproject, "the workflow's ruff pin drifted from pyproject's lint group"


def test_the_whole_bar_runs_lint_then_every_suite_with_the_ci_invocation(workflow):
    steps = _steps(workflow)
    [lint] = [i for i, s in enumerate(steps) if s.get("run") == "ruff check poc tests"]
    [test] = [i for i, s in enumerate(steps) if "pytest" in s.get("run", "")]
    assert lint < test == len(steps) - 1
    # The exact invocation tests/conftest.py accepts in CI mode (CI_ARGS), between clearing the
    # sentinel and checking it. No path, marker, keyword, deselect or ignore filter.
    gate = _skip_conftest()
    assert steps[test]["run"].splitlines() == [
        f'rm -f "${SENTINEL_ENV}"',
        "python -m pytest " + " ".join(gate.CI_ARGS),
        f'python tests/conftest.py --check-sentinel "${SENTINEL_ENV}"',
    ]
    assert steps[test]["env"] == {APPLY_ENV: "1", SENTINEL_ENV: "/tmp/fap-poc-ci-sentinel.json"}
    assert (gate.APPLY_ENV, gate.SENTINEL_ENV) == (APPLY_ENV, SENTINEL_ENV)
    # No workflow- or job-level env (a PYTEST_ADDOPTS there would narrow the run).
    assert "env" not in workflow
    assert "env" not in workflow["jobs"][REQUIRED_CHECK]


# --------------------------------------------------------------------------- the pytest configuration


# [tool.pytest.ini_options], exactly: testpaths, python_files, norecursedirs, addopts and every other
# key that decides what is collected or how it is judged. A new key takes an edit here.
PYTEST_INI = {
    "testpaths": ["tests"],
    "pythonpath": ["."],
    "addopts": "--strict-markers -ra",
    "xfail_strict": True,
    "markers": [
        "docker: needs a running Docker daemon; runs by default and fails (does not skip) without one",
        "azure: needs an active `az login` session (read-only calls only); runs by default and fails "
        "(does not skip) without one",
    ],
}


def test_the_pytest_config_is_exactly_the_reviewed_table():
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["pytest"] == {"ini_options": PYTEST_INI}
    # No other pytest config file that would take precedence over pyproject.toml.
    for name in ("pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini"):
        assert not (REPO_ROOT / name).exists(), name
    for name in ("tox.ini", "setup.cfg"):
        path = REPO_ROOT / name
        assert not path.exists() or not re.search(r"(?m)^\[(tool:)?pytest\]", path.read_text(encoding="utf-8")), name


def test_tests_conftest_is_the_only_conftest_in_the_repo():
    """poc/** included. ``git ls-files`` for the same reason as ``_workflow_files`` (the guard in
    test_infra.py); at run time the gate also fails a session that registers any other conftest.py."""
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", ":(glob)**/conftest.py"],
        cwd=REPO_ROOT, capture_output=True, text=True, check=True, timeout=60)
    assert sorted(name for name in proc.stdout.split("\0") if name) == ["tests/conftest.py"]


# --------------------------------------------------------------------------- the bar discipline


def _skip_conftest():
    spec = importlib.util.spec_from_file_location("fap_skip_conftest", CONFTEST)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_bar_gate_is_live_in_this_session(pytestconfig):
    """``--noconftest`` stops the gate from loading at all; this test is what fails such a session."""
    gate = pytestconfig.pluginmanager.get_plugin("fap-skip-gate")
    assert gate is not None and type(gate).__name__ == "SkipGate", "the bar gate in tests/conftest.py is not loaded"


def test_the_allowlist_is_exactly_the_two_reviewed_entries():
    assert set(_skip_conftest().load_allowlist(SKIP_ALLOWLIST)) == CI_SKIPS


def test_every_allowlisted_skip_needs_what_ci_never_holds():
    """Each entry names an existing whole test function that needs what the runner never has: an
    azure-marked test (no Azure credential in CI), or one that takes the ``forge_harness`` fixture (the
    operator's harness is not on the runner). Each has a reason."""
    allow = _skip_conftest().load_allowlist(SKIP_ALLOWLIST)
    assert allow, "an empty allowlist needs no file"
    for nodeid, reason in allow.items():
        rel, _, name = nodeid.partition("::")
        assert "::" not in name and "[" not in name, f"list a whole test function: {nodeid}"
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        [func] = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
        azure = "pytest.mark.azure" in {ast.unparse(d) for d in func.decorator_list}
        harness = [a.arg for a in func.args.args] == ["forge_harness"]
        assert azure or harness, nodeid
        assert len(reason) > 20, nodeid


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ({"skips": [{"nodeid": "tests/test_a.py::test_a", "reason": " "}]}, "has no reason"),
        ({"skips": [{"nodeid": "tests/test_a.py", "reason": "x"}]}, "without a test node id"),
        ({"skips": [{"nodeid": "tests/test_a.py::test_a", "reason": "x"}] * 2}, "listed twice"),
        ({"skip": []}, "expected an object"),
    ],
)
def test_a_malformed_allowlist_fails_closed(tmp_path, content, message):
    path = tmp_path / "allow.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        _skip_conftest().load_allowlist(path)


_SCRATCH_TESTS = "import pytest\n\n\ndef test_runs():\n    pass\n\n\ndef test_skips():\n    pytest.skip('narrowed')\n"
_PASSING_TESTS = "def test_one():\n    pass\n\n\ndef test_two():\n    pass\n"


def _scratch_root(tmp_path: Path, apply: bool) -> Path:
    return tmp_path / ("ci" if apply else "local")


def _scratch_sentinel(tmp_path: Path) -> Path:
    return tmp_path / "ci.sentinel.json"


def _scratch_ini(overrides: dict | None) -> str:
    """The repo's own [tool.pytest.ini_options] (addopts included), with ``overrides`` merged in."""
    table = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["pytest"]["ini_options"]
    table = {**table, **(overrides or {})}
    # Strings and lists of strings as JSON are valid TOML basic strings and arrays.
    lines = [f"{key} = {('true' if value else 'false') if isinstance(value, bool) else json.dumps(value)}"
             for key, value in table.items()]
    return "[tool.pytest.ini_options]\n" + "\n".join(lines) + "\n"


def _scratch_pytest(tmp_path: Path, listed: list[str], *, apply: bool, tests: str = _SCRATCH_TESTS,
                    args: tuple[str, ...] = (), ini: dict | None = None, root_conftest: str | None = None,
                    files: dict[str, str] | None = None, env_extra: dict[str, str] | None = None,
                    cwd: str = "") -> subprocess.CompletedProcess[str]:
    """Runs pytest in a scratch git checkout that carries the real tests/conftest.py, as the workflow
    does: ``python -m pytest -q -rs`` from the root with no path (``testpaths`` decides), the repo's
    own pytest table in a pyproject.toml, and in CI mode a sentinel path outside the checkout."""
    root = _scratch_root(tmp_path, apply)
    tests_dir = root / "tests"
    tests_dir.mkdir(parents=True)
    shutil.copyfile(CONFTEST, tests_dir / "conftest.py")
    (tests_dir / "test_scratch.py").write_text(tests, encoding="utf-8")
    for rel, text in (files or {}).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    allow = {"skips": [{"nodeid": n, "reason": "scratch reason"} for n in listed]}
    (tests_dir / "ci_skip_allowlist.json").write_text(json.dumps(allow), encoding="utf-8")
    (root / "pyproject.toml").write_text(_scratch_ini(ini), encoding="utf-8")
    if root_conftest is not None:
        (root / "conftest.py").write_text(root_conftest, encoding="utf-8")
    # No GIT_* variable from the caller (a hook's GIT_DIR would point git init at the real repo).
    env = {k: v for k, v in os.environ.items()
           if k not in (APPLY_ENV, SENTINEL_ENV) and not k.startswith(("PYTEST_", "GIT_"))}
    subprocess.run(["git", "init", "-q"], cwd=root, env=env, check=True, capture_output=True, timeout=60)
    if apply:
        env[APPLY_ENV] = "1"
        env[SENTINEL_ENV] = str(_scratch_sentinel(tmp_path))
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rs", *args],
        cwd=root / cwd, env=env, capture_output=True, text=True, timeout=120,
    )


def _check_sentinel(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    """The workflow's check after the session, run the same way."""
    return subprocess.run(
        [sys.executable, "tests/conftest.py", "--check-sentinel", str(_scratch_sentinel(tmp_path))],
        cwd=_scratch_root(tmp_path, True), capture_output=True, text=True, timeout=60)


def test_an_unlisted_skip_fails_the_session(tmp_path):
    proc = _scratch_pytest(tmp_path, [], apply=True)
    assert proc.returncode == pytest.ExitCode.TESTS_FAILED, proc.stdout + proc.stderr
    assert "narrowed bar" in proc.stdout
    assert "tests/test_scratch.py::test_skips" in proc.stdout
    assert not _scratch_sentinel(tmp_path).exists()


def test_a_listed_skip_passes(tmp_path):
    proc = _scratch_pytest(tmp_path, ["tests/test_scratch.py::test_skips"], apply=False)
    assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
    assert "1 passed, 1 skipped" in proc.stdout


def test_ci_applies_the_listed_skips_with_their_reason(tmp_path):
    proc = _scratch_pytest(tmp_path, ["tests/test_scratch.py::test_runs", "tests/test_scratch.py::test_skips"],
                           apply=True)
    assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
    assert "2 skipped" in proc.stdout
    assert "CI skip allowlist: scratch reason" in proc.stdout
    assert _check_sentinel(tmp_path).returncode == 0


def test_a_stale_allowlist_entry_fails_in_ci(tmp_path):
    proc = _scratch_pytest(tmp_path, ["tests/test_scratch.py::test_skips", "tests/test_scratch.py::test_gone"],
                           apply=True)
    assert proc.returncode != pytest.ExitCode.OK, proc.stdout + proc.stderr
    assert "tests/test_scratch.py::test_gone" in proc.stdout + proc.stderr


def test_a_whole_unnarrowed_session_passes_in_both_modes(tmp_path):
    for apply in (False, True):
        proc = _scratch_pytest(tmp_path, [], apply=apply, tests=_PASSING_TESTS)
        assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
        assert "2 passed" in proc.stdout
    # Collect-only is a local convenience; CI mode refuses it.
    proc = _scratch_pytest(tmp_path / "co", [], apply=False, tests=_PASSING_TESTS, args=("--collect-only",))
    assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
    proc = _scratch_pytest(tmp_path / "co", [], apply=True, tests=_PASSING_TESTS, args=("--collect-only",))
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr


# Each escape that narrows the bar without a plain unlisted skip, and the finding it must produce.
# The gate fails the session at its end (exit 1) for these.
_OTHER_FILE = {"tests/test_other.py": _PASSING_TESTS}
_LATE_ESCAPES = {
    "module-level skip": (
        {"tests": "import pytest\n\npytest.skip('whole module', allow_module_level=True)\n\n\ndef test_a():\n    pass\n"},
        "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py"),
    "importorskip": (
        {"tests": "import pytest\n\npytest.importorskip('no_such_module_fap')\n\n\ndef test_a():\n    pass\n"},
        "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py"),
    "fixture skip": (
        {"tests": "import pytest\n\n\n@pytest.fixture\ndef dep():\n    pytest.skip('no dep')\n\n\n"
                  "def test_a(dep):\n    pass\n"},
        "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py::test_a"),
    "skipif": (
        {"tests": "import pytest\n\n\n@pytest.mark.skipif(True, reason='narrowed')\ndef test_a():\n    pass\n"},
        "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py::test_a"),
    "prefix of a listed id": (
        {"tests": _SCRATCH_TESTS + "\n\ndef test_skips_more():\n    pytest.skip('narrowed')\n",
         "listed": ["tests/test_scratch.py::test_skips"]},
        "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py::test_skips_more"),
    "xfail run=False": (
        {"tests": "import pytest\n\n\n@pytest.mark.xfail(run=False, reason='x')\ndef test_a():\n    assert False\n"},
        "xfail outcome (a body that did not hold the bar): tests/test_scratch.py::test_a"),
    "imperative xfail": (
        {"tests": "import pytest\n\n\ndef test_a():\n    pytest.xfail('no docker')\n"},
        "xfail outcome (a body that did not hold the bar): tests/test_scratch.py::test_a"),
    "non-strict xfail": (
        {"tests": "import pytest\n\n\n@pytest.mark.xfail(strict=False, reason='x')\ndef test_a():\n    assert False\n"},
        "xfail outcome (a body that did not hold the bar): tests/test_scratch.py::test_a"),
    "non-strict xpass": (
        {"tests": "import pytest\n\n\n@pytest.mark.xfail(strict=False, reason='x')\ndef test_a():\n    pass\n"},
        "xfail outcome (a body that did not hold the bar): tests/test_scratch.py::test_a"),
    "strict xfail": (
        {"tests": "import pytest\n\n\n@pytest.mark.xfail(strict=True, reason='x')\ndef test_a():\n    assert False\n"},
        "xfail outcome (a body that did not hold the bar): tests/test_scratch.py::test_a"),
    "deselection by a plugin": (
        {"tests": _PASSING_TESTS,
         "root_conftest": "def pytest_collection_modifyitems(config, items):\n"
                          "    gone = [i for i in items if i.name == 'test_two']\n"
                          "    items[:] = [i for i in items if i not in gone]\n"
                          "    config.hook.pytest_deselected(items=gone)\n"},
        "deselected: tests/test_scratch.py::test_two"),
    "pytest.exit truncation": (
        {"tests": "import pytest\n\n\ndef test_one():\n    pytest.exit('stop', returncode=0)\n\n\n"
                  "def test_two():\n    pass\n"},
        "2 of 2 collected test(s) reported no outcome (session truncated)"),
    # An extra conftest.py, anywhere it is loaded, and what it can do without reporting it.
    "a root conftest with collect_ignore": (
        {"root_conftest": "collect_ignore = ['tests/test_other.py']\n", "files": _OTHER_FILE},
        "a conftest.py other than tests/conftest.py was registered"),
    "a nested conftest with collect_ignore_glob": (
        {"files": {"tests/sub/conftest.py": "collect_ignore_glob = ['test_*.py']\n",
                   "tests/sub/test_deep.py": _PASSING_TESTS}},
        "a conftest.py other than tests/conftest.py was registered"),
    "a silent items[:] trim": (
        {"root_conftest": "def pytest_collection_modifyitems(items):\n    items[:] = items[:1]\n"},
        "a conftest.py other than tests/conftest.py was registered"),
    "a conftest that trims and unregisters itself": (
        {"root_conftest": "def pytest_collection_modifyitems(config, items):\n    items[:] = items[:1]\n"
                          "    [me] = [p for p in config.pluginmanager.get_plugins()\n"
                          "            if getattr(p, '__file__', None) == __file__]\n"
                          "    config.pluginmanager.unregister(me)\n"},
        "a conftest.py other than tests/conftest.py was registered"),
    "a conftest that rewrites failures": (
        {"tests": "def test_a():\n    assert False\n",
         "root_conftest": "import pytest\n\n\n@pytest.hookimpl(hookwrapper=True)\n"
                          "def pytest_runtest_makereport(item, call):\n    outcome = yield\n"
                          "    outcome.get_result().outcome = 'passed'\n"},
        "a conftest.py other than tests/conftest.py was registered"),
    # A test file in the checkout that contributes nothing to the session.
    "collect_ignore drops a file": (
        {"root_conftest": "collect_ignore = ['tests/test_other.py']\n", "files": _OTHER_FILE},
        "test file contributed no collected item: tests/test_other.py"),
    "a nested file dropped": (
        {"files": {"tests/sub/conftest.py": "collect_ignore_glob = ['test_*.py']\n",
                   "tests/sub/test_deep.py": _PASSING_TESTS}},
        "test file contributed no collected item: tests/sub/test_deep.py"),
    "__test__ = False": (
        {"files": {"tests/test_other.py": "__test__ = False\n\n\n" + _PASSING_TESTS}},
        "test file contributed no collected item: tests/test_other.py"),
    "ini python_files": (
        {"ini": {"python_files": ["test_s*.py"]}, "files": _OTHER_FILE},
        "test file contributed no collected item: tests/test_other.py"),
    "ini norecursedirs": (
        {"ini": {"norecursedirs": ["sub"]}, "files": {"tests/sub/test_deep.py": _PASSING_TESTS}},
        "test file contributed no collected item: tests/sub/test_deep.py"),
}


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
@pytest.mark.parametrize("escape", list(_LATE_ESCAPES))
def test_each_late_escape_fails_the_session(tmp_path, escape, apply):
    spec, finding = _LATE_ESCAPES[escape]
    proc = _scratch_pytest(tmp_path, spec.get("listed", []), apply=apply, tests=spec.get("tests", _PASSING_TESTS),
                           root_conftest=spec.get("root_conftest"), files=spec.get("files"), ini=spec.get("ini"))
    assert proc.returncode == pytest.ExitCode.TESTS_FAILED, proc.stdout + proc.stderr
    assert "narrowed bar" in proc.stdout, proc.stdout
    assert finding in proc.stdout, proc.stdout
    assert not _scratch_sentinel(tmp_path).exists()


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
def test_a_listed_function_does_not_cover_its_parametrized_ids(tmp_path, apply):
    tests = "import pytest\n\n\n@pytest.mark.parametrize('n', [1])\ndef test_more(n):\n    pytest.skip('narrowed')\n"
    proc = _scratch_pytest(tmp_path, ["tests/test_scratch.py::test_more"], apply=apply, tests=tests)
    # Locally the skip is unlisted; in CI the listed id names no collected item, a stale entry.
    assert proc.returncode != pytest.ExitCode.OK, proc.stdout + proc.stderr
    if not apply:
        assert "skipped, not in ci_skip_allowlist.json: tests/test_scratch.py::test_more[1]" in proc.stdout


# Options that narrow the run are refused when the session configures (exit 4, a usage error).
_REFUSED_OPTIONS = {
    "-m": {"args": ("-m", "not docker")},
    "-k": {"args": ("-k", "one")},
    "--deselect": {"args": ("--deselect", "tests/test_scratch.py::test_two")},
    "--ignore": {"args": ("--ignore", "tests/test_other.py")},
    "--ignore-glob": {"args": ("--ignore-glob", "*_other.py")},
    "addopts -k": {"ini": {"addopts": "--strict-markers -ra -k one"}},
    "PYTEST_ADDOPTS -m": {"env_extra": {"PYTEST_ADDOPTS": "-m 'not docker'"}},
}


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
@pytest.mark.parametrize("option", list(_REFUSED_OPTIONS))
def test_each_narrowing_option_is_refused(tmp_path, option, apply):
    proc = _scratch_pytest(tmp_path, [], apply=apply, tests=_PASSING_TESTS, **_REFUSED_OPTIONS[option])
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "these options narrow it and are refused" in proc.stderr, proc.stderr


# CI mode runs only as the workflow's Test step does; anything else is refused at configure time.
_CI_REFUSALS = {
    "an extra argument": ({"args": ("-x",)}, "arguments ['-q', '-rs', '-x'] are not exactly ['-q', '-rs']"),
    "-o python_files": ({"args": ("-o", "python_files=nothing_*.py")},
                        "-o overrides ['strict_markers=true', 'python_files=nothing_*.py'] are not exactly"),
    "-c another ini": ({"args": ("-c", "other.ini"), "files": {"other.ini": "[pytest]\ntestpaths = tests\n"}},
                       "other.ini is not"),
    "PYTEST_PLUGINS": ({"env_extra": {"PYTEST_PLUGINS": "scratch_plugin"}, "files": {"scratch_plugin.py": ""}},
                       "PYTEST_PLUGINS is set"),
    "PYTEST_ADDOPTS": ({"env_extra": {"PYTEST_ADDOPTS": "-x"}}, "PYTEST_ADDOPTS is set"),
    "collect-only": ({"args": ("--collect-only",)}, "collect-only"),
    "invoked below the root": ({"cwd": "tests"}, "not the repo root"),
    "no sentinel path": ({"env_extra": {SENTINEL_ENV: ""}}, f"{SENTINEL_ENV} is not an absolute path"),
    "a relative sentinel path": ({"env_extra": {SENTINEL_ENV: "sentinel.json"}},
                                 f"{SENTINEL_ENV} is not an absolute path"),
}


@pytest.mark.parametrize("refusal", list(_CI_REFUSALS))
def test_ci_mode_refuses_any_other_invocation(tmp_path, refusal):
    spec, message = _CI_REFUSALS[refusal]
    proc = _scratch_pytest(tmp_path, [], apply=True, tests=_PASSING_TESTS, **spec)
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "runs only as the quality workflow does" in proc.stderr, proc.stderr
    assert message in proc.stderr, proc.stderr
    assert not _scratch_sentinel(tmp_path).exists()


def test_ci_mode_refuses_a_sentinel_that_already_exists(tmp_path):
    _scratch_sentinel(tmp_path).write_text("{}", encoding="utf-8")
    proc = _scratch_pytest(tmp_path, [], apply=True, tests=_PASSING_TESTS)
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "exists before the session" in proc.stderr, proc.stderr


def test_ci_mode_refuses_an_ini_without_testpaths(tmp_path):
    """The conftest then loads only during collection; the refusal is still a usage error."""
    proc = _scratch_pytest(tmp_path, [], apply=True, tests=_PASSING_TESTS, args=("-c", "other.ini"),
                           files={"other.ini": "[pytest]\n"})
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "runs only as the quality workflow does" in proc.stdout + proc.stderr
    assert not _scratch_sentinel(tmp_path).exists()


def test_a_clean_ci_session_writes_the_sentinel_the_check_accepts(tmp_path):
    proc = _scratch_pytest(tmp_path, ["tests/test_scratch.py::test_skips"], apply=True)
    assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
    record = json.loads(_scratch_sentinel(tmp_path).read_text(encoding="utf-8"))
    assert record == {"collected": 2, "passed": 1, "skipped": ["tests/test_scratch.py::test_skips"], "exitstatus": 0}
    check = _check_sentinel(tmp_path)
    assert check.returncode == 0, check.stderr


@pytest.mark.parametrize("tests", [
    # os._exit: the process itself reports success, which is what the sentinel closes.
    "import os\n\n\ndef test_one():\n    os._exit(0)\n\n\ndef test_two():\n    assert False\n",
    "def test_one():\n    pass\n\n\ndef test_two():\n    assert False\n",
], ids=["os._exit", "a failure"])
def test_a_session_without_a_clean_end_leaves_no_sentinel_and_the_check_fails(tmp_path, tests):
    proc = _scratch_pytest(tmp_path, [], apply=True, tests=tests)
    if "os._exit" in tests:
        assert proc.returncode == 0, proc.stdout + proc.stderr
    else:
        assert proc.returncode == pytest.ExitCode.TESTS_FAILED, proc.stdout + proc.stderr
    assert not _scratch_sentinel(tmp_path).exists()
    check = _check_sentinel(tmp_path)
    assert check.returncode == 1
    assert "no sentinel at" in check.stderr, check.stderr


@pytest.mark.parametrize(("record", "message"), [
    ({"collected": 3, "passed": 1, "skipped": ["t::a"], "exitstatus": 0}, "collected 3 != passed 1 + allowlisted skips 1"),
    ({"collected": 1, "passed": 1, "skipped": [], "exitstatus": 0}, "are not exactly the allowlist"),
    ({"collected": 2, "passed": 1, "skipped": ["t::a"], "exitstatus": 1}, "exit status 1"),
    ({"collected": 0, "passed": 0, "skipped": ["t::a"], "exitstatus": 0}, "collected 0"),
    ({"collected": 2, "passed": 1}, "malformed sentinel"),
])
def test_the_sentinel_check_fails_on_anything_but_a_whole_clean_session(tmp_path, record, message):
    path = tmp_path / "sentinel.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    found = _skip_conftest().sentinel_problems(path, {"t::a": "reason"})
    assert any(message in f for f in found), found


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
def test_disabling_the_gate_plugin_is_refused(tmp_path, apply):
    proc = _scratch_pytest(tmp_path, [], apply=apply, tests=_PASSING_TESTS, args=("-p", "no:fap-skip-gate"))
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "the bar gate 'fap-skip-gate' is blocked" in proc.stderr, proc.stderr


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
def test_unregistering_the_gate_fails_the_session(tmp_path, apply):
    proc = _scratch_pytest(tmp_path, [], apply=apply, tests=_SCRATCH_TESTS, root_conftest=(
        "def pytest_sessionstart(session):\n    session.config.pluginmanager.unregister(name='fap-skip-gate')\n"))
    assert proc.returncode == pytest.ExitCode.TESTS_FAILED, proc.stdout + proc.stderr
    assert "was unregistered during the session" in proc.stderr, proc.stderr
    assert not _scratch_sentinel(tmp_path).exists()


@pytest.mark.parametrize("apply", [False, True], ids=["local", "ci"])
def test_a_session_without_the_conftest_fails_the_liveness_test(tmp_path, apply):
    """The gate cannot see ``--noconftest``; the liveness test above (run here verbatim) is what fails
    that session. Blocking the conftest module by path with ``-p no:`` is refused by pytest itself."""
    liveness = "import pytest\n\n\n" + inspect.getsource(test_the_bar_gate_is_live_in_this_session)
    proc = _scratch_pytest(tmp_path / "live", [], apply=apply, tests=liveness)
    assert proc.returncode == pytest.ExitCode.OK, proc.stdout + proc.stderr
    proc = _scratch_pytest(tmp_path / "noconftest", [], apply=apply, tests=liveness, args=("--noconftest",))
    assert proc.returncode == pytest.ExitCode.TESTS_FAILED, proc.stdout + proc.stderr
    assert "the bar gate in tests/conftest.py is not loaded" in proc.stdout
    blocked = _scratch_root(tmp_path / "blocked", apply) / "tests" / "conftest.py"
    # Blocking the conftest module by its path is refused by pytest itself.
    proc = _scratch_pytest(tmp_path / "blocked", [], apply=apply, tests=liveness, args=("-p", f"no:{blocked}"))
    assert proc.returncode == pytest.ExitCode.USAGE_ERROR, proc.stdout + proc.stderr
    assert "Blocking conftest files using -p is not supported" in proc.stderr


# --------------------------------------------------------------------------- the protect-main ruleset


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    keys = [k for k, _ in pairs]
    dupes = sorted({k for k in keys if keys.count(k) > 1})
    assert not dupes, f"duplicate keys in the ruleset: {dupes}"
    return dict(pairs)


@pytest.fixture(scope="module")
def ruleset() -> dict:
    return json.loads(RULESET.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)


def test_the_ruleset_targets_the_default_branch_with_no_bypass(ruleset):
    assert ruleset["target"] == "branch"
    assert ruleset["enforcement"] == "active"
    assert ruleset["bypass_actors"] == []
    assert ruleset["conditions"] == {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}}


def test_the_ruleset_requires_a_pr_the_strict_quality_check_and_no_rewrite(ruleset, workflow):
    rules = {rule["type"]: rule for rule in ruleset["rules"]}
    assert len(rules) == len(ruleset["rules"]), "a rule type listed twice"
    assert set(rules) == {"pull_request", "required_status_checks", "non_fast_forward", "deletion"}
    checks = rules["required_status_checks"]["parameters"]
    assert checks["strict_required_status_checks_policy"] is True
    assert checks["do_not_enforce_on_create"] is False
    assert checks["required_status_checks"] == [{"context": REQUIRED_CHECK, "integration_id": GITHUB_ACTIONS_APP_ID}]
    # The required context is the job's name, the check the workflow actually reports.
    assert workflow["jobs"][REQUIRED_CHECK]["name"] == checks["required_status_checks"][0]["context"]
    assert rules["pull_request"]["parameters"]["dismiss_stale_reviews_on_push"] is True


# --------------------------------------------------------------------------- forge.env


GITHUB_COORDINATES = {
    "FORGE_PLATFORM": "github",
    "FORGE_GITHUB_OWNER": "pokerslice",
    "FORGE_GITHUB_REPO": "federated-agentic-platform",
}
CREDENTIAL_KEY = re.compile(r"TOKEN|(?:^|_)PAT(?:_|$)|SECRET|PASSW|CREDENTIAL|KEY|AUTH", re.I)
CREDENTIAL_VALUE = re.compile(r"gh[pousr]_|github_pat_|-----BEGIN")


def _forge_env() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in FORGE_ENV.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        assert re.fullmatch(r"[A-Z][A-Z0-9_]*=[A-Za-z0-9_.-]*", line), f"forge.env is plain KEY=value data: {line}"
        key, _, value = line.partition("=")
        assert key not in out, f"{key} set twice"
        out[key] = value
    return out


def test_forge_env_holds_the_github_coordinates():
    """CI-safe: the file's own content, read the way the loader reads it (plain KEY=value, no quoting)."""
    assert _forge_env() == GITHUB_COORDINATES


def test_forge_env_holds_no_credential():
    text = FORGE_ENV.read_text(encoding="utf-8")
    for key in _forge_env():
        assert not CREDENTIAL_KEY.search(key), f"credential-shaped key in forge.env: {key}"
    assert not CREDENTIAL_VALUE.search(text), "credential-shaped value in forge.env"


@pytest.fixture
def forge_harness() -> Path:
    """The operator's harness forge loader. Absent is a failure, never a skip. The GitHub runner has no
    harness, so the one test that takes this fixture is on the CI skip allowlist instead."""
    if not FORGE_LOADER.is_file():
        pytest.fail(f"the harness forge loader is not installed at {FORGE_LOADER}; this test needs the "
                    "operator's harness (CI skips it by allowlist, nothing else may)")
    return FORGE_LOADER


def test_the_harness_loader_resolves_the_github_repo(forge_harness):
    """Local only: the harness's own loader and port resolve forge.env to the github adapter and this repo."""
    # No FORGE_* variable from the caller: the loader lets an explicit variable win over the file.
    env = {k: v for k, v in os.environ.items() if not k.startswith("FORGE_")}
    env["FORGE_CONFIG"] = str(FORGE_ENV)
    script = ('set -euo pipefail; source "$1"; '
              'printf "%s %s/%s\\n" "$FORGE_PLATFORM" "$FORGE_GITHUB_OWNER" "$FORGE_GITHUB_REPO"')
    proc = subprocess.run(["bash", "-c", script, "load", str(forge_harness)], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "github pokerslice/federated-agentic-platform\n"
    port = forge_harness.with_name("port.sh")
    proc = subprocess.run(["bash", str(port), "get_required_authority"], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines()[0].startswith("contents:write"), proc.stdout
