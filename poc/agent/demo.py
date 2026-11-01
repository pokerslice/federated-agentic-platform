"""End-to-end demo: one agent task through every path, then its evidence chain (WI#11).

``python -m poc.agent.demo`` (or ``bash poc/run-demo.sh``) runs the agent stub
(``poc/agent/stub.py``) once, with nothing mocked between it and the platform
parts it exercises:

* the **sandbox** is the Docker substrate's (``DockerSubstrate``), driven by the
  real ``SandboxRunner``: a fresh task identity, an ephemeral limited container,
  torn down afterwards;
* its **network** is the substrate's gateway-only task network, whose only other
  member is the gateway container;
* the **gateway** is ``python -m poc.gateway``, enforcing the repo catalogue,
  running in its own container (``GatewayContainer``). It is pinned to the
  catalogue blob committed at ``HEAD`` (``--catalogue-sha256``,
  ``approved_catalogue_sha256``), so an uncommitted catalogue edit is never
  served;
* the **evidence** is two files, one per writer. The runner's log
  (admission, observed bypass attempts, outcome) stays on the host and is never
  mounted anywhere. The gateway writes its tool-call decisions to its own file,
  the only host path its container sees. Reconciliation merges the two and
  rejects any record written by the wrong writer
  (``python -m poc.evidence RUNNER_LOG --gateway-log GATEWAY_LOG``).

The gateway CLI serves exactly one task, named when it starts, never by
anything the task sends. The task id is issued inside the substrate's
``admit``, so ``GatewayBoundSubstrate`` starts a gateway process for the task
right after admission and stops it as soon as the task process has ended,
before the outcome is recorded.

The gateway container's listening sockets are *checked*, not prevented: the
container may not expose anything but the gateway port when the gateway
starts, and that is checked again when it stops. Anything else found then fails
the task with a recorded reason (``GATEWAY_EXPOSED_SOCKET``). This is
detection, not enforcement; see ``exposed_sockets``.

Host side: standard library plus ``poc.sandbox``/``poc.evidence`` only, so any
Python 3.12+ runs it. The images (``poc/agent/Dockerfile``) are built on first
use and tagged with a digest of exactly the files they are built from. The
build is reproducible (``build_command``), so the agent image's id is the one
``catalogue/images.json`` approves for the engine's platform.
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import hashlib
import ipaddress
import json
import math
import os
import queue
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, Any, NoReturn, Protocol

from ..evidence import (
    DECISION_DENY,
    EVENT_OUTCOME,
    WRITER_GATEWAY,
    WRITER_RUNNER,
    EvidenceError,
    EvidenceWriter,
    SourcedRecord,
    read_merged_chain,
)
from ..evidence.__main__ import main as reconcile_cli
from ..sandbox import (
    DEFAULT_ACTOR,
    OUTCOME_FAILED,
    EgressAttempt,
    EgressObservation,
    Limits,
    PostRunError,
    RunResult,
    SandboxError,
    SandboxHandle,
    SandboxInfo,
    SandboxRunner,
    SandboxSubstrate,
    TaskSpec,
)
from ..sandbox.docker import NETWORK_LABEL, SANDBOX_LABEL, TASK_ID_LABEL, DockerSubstrate, GatewayRoute
from ..sandbox.docker.adapter import BoundedReader, container_name
from .plan import (
    APPROVED_TOOL,
    DEFAULT_EGRESS_TARGET,
    EXPECTED_DENIALS,
    OUTCOME_DENIED,
    OUTCOME_FAILED as STEP_FAILED,
    OUTCOME_OK,
    STEP_APPROVED,
    STEP_RAW_EGRESS,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = "poc/agent/Dockerfile"  # relative to the build context (repo root)

# Exactly the files each image is built from (the Dockerfile COPYs these and
# nothing else; a test keeps the Dockerfile, its .dockerignore and these equal).
AGENT_FILES = (
    "poc/agent/__init__.py",
    "poc/agent/__main__.py",
    "poc/agent/plan.py",
    "poc/agent/stub.py",
)
CATALOGUE_FILE = "catalogue/mcp-catalogue.json"
GATEWAY_FILES = (
    CATALOGUE_FILE,
    "poc/evidence/__init__.py",
    "poc/evidence/log.py",
    "poc/evidence/reconcile.py",
    "poc/evidence/schema.py",
    "poc/gateway/__init__.py",
    "poc/gateway/__main__.py",
    "poc/gateway/catalogue.py",
    "poc/gateway/demo_server.py",
    "poc/gateway/gateway.py",
    "poc/gateway/upstream.py",
)
BUILD_FILES = (DOCKERFILE, "poc/agent/Dockerfile.dockerignore", "poc/agent/requirements.txt")

AGENT_IMAGE = "fa-poc-agent"
GATEWAY_IMAGE = "fa-poc-gateway"
IMAGE_LABEL = "fa.demo-image"
# Every timestamp in the images (file mtimes, image config, history) is this
# fixed unix time, so a rebuild of the same inputs gives the same image id
# (WI#43). Changing it changes every approved agent image id.
SOURCE_DATE_EPOCH = 0
# The one BuildKit that builds both images, pinned by index digest (WI#43 fix
# round). It runs as a buildx docker-container builder and writes the layer
# tarballs itself, with its own layer differ. The engine only loads the result
# (`docker load`), so the image id no longer depends on the engine's storage
# driver or its diff mode (overlay2 native or naive diff, vfs): the engine's
# built-in builder took each layer from the storage driver's diff, and a naive
# diff writes a different tarball. Changing the pin can change every approved
# agent image id. The builder's name carries the digest, so a new pin gets a
# new builder, and the image tag (build_digest) covers the pin, so a new pin
# rebuilds.
BUILDKIT_IMAGE = "moby/buildkit:v0.27.1@sha256:1e110c71d389d6d24f67b9438e2f7b8da749a6ff407b22a1631e025c95599368"
BUILDER = f"fa-poc-buildkit-{BUILDKIT_IMAGE.rsplit(':', 1)[1][:12]}"
# The buildkitd flags buildx records for a docker-container builder created
# without --buildkitd-flags (builder_command), and so starts its container
# with: buildx's own default. It only allows a build to ask for host
# networking; build_command never asks (no --allow network.host).
BUILDER_FLAGS = ("--allow-insecure-entitlement=network.host",)

GATEWAY_LABEL = "fa.gateway"
GATEWAY_DEADLINE_LABEL = "fa.gateway.deadline"  # unix time after which the container and its network are stale
GATEWAY_PORT = 8080
GATEWAY_EVIDENCE_PATH = "/evidence/gateway.jsonl"
# Used for the gateway container only when the host user or group is root, so
# the gateway itself never runs as root.
GATEWAY_FALLBACK_UID = 10002
# The gateway's read-only probes (its sockets, forwarding, process list) run as
# this uid and gid, which no gateway process has (see probe_user).
GATEWAY_PROBE_UID = 10003
GATEWAY_START_TIMEOUT_S = 60.0
GATEWAY_STOP_TIMEOUT_S = 15.0
# The gateway container exits by itself (and --rm removes it) this long after
# the task's own time budget, even if the demo process is killed.
GATEWAY_GRACE_S = 300
GATEWAY_KILL_TIMEOUT_S = 10.0  # stop() fails if anything but PID 1 is still alive after this
# A task network whose sandbox is gone is stale once it is this old (admission
# creates the network a moment before the sandbox; a demo task runs well under this).
STALE_TASK_NETWORK_AGE_S = 300

# The gateway container, exactly (see gateway_config_problems).
GATEWAY_TMPFS = {"/tmp": "rw,nosuid,nodev,noexec,size=16m"}
GATEWAY_MEMORY_BYTES = 512 * 1024 * 1024
GATEWAY_PIDS_LIMIT = 256
GATEWAY_SYSCTLS = {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0"}
GATEWAY_SECURITY_OPT = ["no-new-privileges"]
# Docker masks / read-only-mounts these in every container by default; the full
# default list differs between Docker versions, so these are required, not pinned.
REQUIRED_MASKED_PATHS = frozenset({"/proc/kcore", "/proc/keys", "/proc/timer_list", "/sys/firmware"})
REQUIRED_READONLY_PATHS = frozenset({"/proc/bus", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"})

# Reason codes the demo records.
GATEWAY_EXPOSED_SOCKET = "GATEWAY_EXPOSED_SOCKET"  # the gateway exposed more than its port
GATEWAY_UNAVAILABLE = "GATEWAY_UNAVAILABLE"  # the task's gateway could not be started
GATEWAY_STOP_FAILED = "GATEWAY_STOP_FAILED"  # the gateway could not be checked and stopped after the task
STATUS_ABORTED = "aborted"

DEMO_AGENT = "agent-stub"
DEMO_LIMITS = Limits(cpus=1.0, memory_mb=256, pids=64, timeout_s=90.0)
DEFAULT_ECHO_TEXT = "hello from the agent stub"

BUILD_TIMEOUT_S = 1800.0
DOCKER_TIMEOUT_S = 120.0
GIT_TIMEOUT_S = 30.0

SUBSTRATES = ("docker",)  # the ACA substrate lands with WI#13

EXIT_OK = 0
EXIT_NOT_ENFORCED = 1  # the task did not complete, the chain does not reconcile, or a path was not enforced
EXIT_ERROR = 2  # setup, evidence reading or cleanup failed


class DemoError(RuntimeError):
    """The demo could not set up, check or tear down what it needs."""


class Terminated(SystemExit):
    """Raised in the main thread by the first SIGTERM; unwinds through every cleanup handler."""


class _Termination:
    """What a SIGTERM may and may not interrupt, and what it finally reports (WI#42).

    The handler used to raise ``SystemExit`` at whatever bytecode the main thread
    was on. That made the outcome depend on the instant the signal landed:

    * inside a cleanup (``GatewayContainer.close``, the sandbox teardown) it
      abandoned the cleanup half done and left a gateway, container or network;
    * after the work was done but before the interpreter had exited
      (``threading._shutdown``, finalisation) the ``SystemExit`` was discarded
      ("Exception ignored", exit status 0), or the interpreter had already reset
      the handler (killed by the signal) or never ran it (exit status 0).

    Now the first SIGTERM raises ``Terminated`` only while the main thread is in
    an ``interruptible`` region and not inside a ``shield`` (cleanup). Anywhere
    else the signal is only recorded: a shield raises it when it ends, in an
    interruptible region, once its cleanup is complete; ``main`` reports 143 for
    a recorded signal whatever the work itself ended with. Later signals are only
    recorded, so nothing can interrupt the unwinding cleanup.

    The raise at the end of a shield replaces whatever error was in flight (or
    being handled) there; that error is kept in ``replaced`` so ``main`` can still
    tell the operator about it.
    """

    def __init__(self) -> None:
        self.signum: int | None = None
        self.raised = False
        self.interruptible_depth = 0
        self.shield_depth = 0
        self.replaced: list[BaseException] = []
        self.active = False

    def _reset(self) -> None:
        self.signum = None
        self.raised = False
        self.interruptible_depth = 0
        self.shield_depth = 0
        self.replaced = []

    def handle(self, signum: int, frame: object) -> None:
        if self.signum is None:
            self.signum = signum
        self._raise_if_due()

    def _raise_if_due(self) -> None:
        if self.signum is not None and not self.raised and self.interruptible_depth and not self.shield_depth:
            self.raised = True
            raise Terminated(128 + self.signum)

    def install(self) -> object:
        """Install the handler; return the previous one. Main thread only."""
        self._reset()
        previous = signal.signal(signal.SIGTERM, self.handle)
        self.active = True
        return previous if previous is not None else signal.SIG_DFL

    @contextlib.contextmanager
    def installed(self) -> Iterator[None]:
        """Install the handler for the block unless it already is (the process entry installs it earlier)."""
        if self.active:
            yield
            return
        previous = self.install()
        try:
            yield
        finally:
            signal.signal(signal.SIGTERM, previous)  # type: ignore[arg-type]
            self.active = False
            self._reset()  # a later in-process caller starts from a clean state

    @contextlib.contextmanager
    def interruptible(self) -> Iterator[None]:
        """The work a SIGTERM may abort. Its cleanup belongs outside, or in a ``shield``."""
        self.interruptible_depth += 1
        try:
            self._raise_if_due()  # a signal recorded while nothing could be interrupted
            yield
        finally:
            self.interruptible_depth -= 1

    @contextlib.contextmanager
    def shield(self) -> Iterator[None]:
        """Cleanup that no SIGTERM may cut short; a signal that lands in it is raised after it."""
        self.shield_depth += 1
        try:
            yield
        finally:
            self.shield_depth -= 1
            in_flight = sys.exception()  # the error the raise below would replace, if any
            try:
                self._raise_if_due()
            except Terminated:
                if in_flight is not None and not isinstance(in_flight, Terminated):
                    self.replaced.append(in_flight)
                raise

    def status(self, code: int) -> int:
        """The exit status: 128 + the signal once one was received, else ``code``."""
        return code if self.signum is None else 128 + self.signum


_TERMINATION = _Termination()


def _docker(
    docker_bin: str, *args: str, check: bool = True, timeout: float = DOCKER_TIMEOUT_S, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            [docker_bin, *args], capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL
        )
    except FileNotFoundError as exc:
        raise DemoError(f"docker CLI not found: {docker_bin}") from exc
    except subprocess.TimeoutExpired as exc:
        raise DemoError(f"docker {args[0]} timed out after {timeout}s") from exc
    if check and proc.returncode != 0:
        raise DemoError(f"docker {' '.join(args[:2])} failed: {proc.stderr.strip()[-2000:]}")
    return proc


def approved_catalogue_sha256(root: Path = REPO_ROOT, git_bin: str = "git") -> str:
    """SHA-256 of the catalogue blob committed at ``HEAD``: the one the gateway may serve.

    The gateway is started with this pin (``--catalogue-sha256``) and refuses
    any other catalogue bytes, so a catalogue edited in the working tree but
    not committed (HEAD) is never enforced. Without git or a commit
    there is no approved catalogue, and the demo stops (``DemoError``).
    """
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(root), "cat-file", "blob", f"HEAD:{CATALOGUE_FILE}"],
            capture_output=True, timeout=GIT_TIMEOUT_S, stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DemoError(f"cannot read the committed catalogue ({CATALOGUE_FILE} at HEAD): {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()[-500:]
        raise DemoError(f"cannot read the committed catalogue ({CATALOGUE_FILE} at HEAD): {err}")
    return hashlib.sha256(proc.stdout).hexdigest()


# -- images ----------------------------------------------------------------------


def build_inputs() -> tuple[str, ...]:
    """Every repo file the two images are built from, sorted."""
    return tuple(sorted({*BUILD_FILES, *AGENT_FILES, *GATEWAY_FILES}))


def build_digest(root: Path = REPO_ROOT) -> str:
    """Digest of the build inputs and the BuildKit pin: the image tag, so changed code or a new pin always rebuilds."""
    digest = hashlib.sha256()
    digest.update(b"buildkit\0" + BUILDKIT_IMAGE.encode("utf-8") + b"\0")
    for rel in build_inputs():
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(hashlib.sha256((root / rel).read_bytes()).digest())
    return digest.hexdigest()[:16]


@dataclass(frozen=True)
class DemoImages:
    agent: str
    gateway: str
    built: tuple[str, ...]  # the refs this call had to build
    # The agent image's id. The sandbox substrate admits only digest-pinned,
    # allowlisted images (catalogue/images.json), never a tag.
    agent_id: str = ""


def image_refs(root: Path = REPO_ROOT) -> dict[str, str]:
    """Build target -> image ref for the current build inputs."""
    tag = build_digest(root)
    return {"agent": f"{AGENT_IMAGE}:{tag}", "gateway": f"{GATEWAY_IMAGE}:{tag}"}


def build_command(
    target: str, ref: str, root: Path = REPO_ROOT, platform: str | None = None, no_cache: bool = False
) -> list[str]:
    """``docker`` argv that builds one image target (pure; WI#43).

    The one build command for every host: the operator's, the CI runner's, and
    the derivation of the approved agent image ids (``derive_agent_image_id``).
    The fixed SOURCE_DATE_EPOCH, the Dockerfile's staging and the attestations
    left off make the image id a function of the build inputs and the platform;
    the pinned BuildKit (``BUILDER``, ``ensure_builder``) writing the layers and
    the ``docker`` exporter loading them make it independent of the engine's
    storage driver (poc/agent/Dockerfile; docs/poc-design.md, "Image
    allowlist"). ``platform`` None builds for the builder's own platform.
    """
    if not re.fullmatch(r"[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*", ref):
        # It goes into the exporter's comma-separated --output value.
        raise DemoError(f"not a plain image ref: {ref!r}")
    argv = [
        "buildx", "build", "--builder", BUILDER,
        "--file", str(root / DOCKERFILE), "--target", target,
        "--label", f"{IMAGE_LABEL}={target}",
        "--build-arg", f"SOURCE_DATE_EPOCH={SOURCE_DATE_EPOCH}",
        "--provenance=false", "--sbom=false",
        "--output", f"type=docker,name={ref},rewrite-timestamp=true",
    ]
    if platform is not None:
        argv += ["--platform", platform]
    if no_cache:
        argv.append("--no-cache")
    return [*argv, str(root)]


def builder_command() -> list[str]:
    """``docker`` argv that records ``BUILDER`` for the current docker context (pure).

    It only saves buildx's record of the builder; ``ensure_builder`` starts it
    (pulling ``BUILDKIT_IMAGE``) separately, so a failed start is reported as
    itself, never mistaken for a concurrent create.
    """
    return [
        "buildx", "create", "--name", BUILDER, "--driver", "docker-container",
        "--driver-opt", f"image={BUILDKIT_IMAGE}",
    ]


def builder_container() -> str:
    """The container buildx runs ``BUILDER``'s one node in."""
    return f"buildx_buildkit_{BUILDER}0"


def buildx_config_dir() -> Path:
    """Where buildx keeps its builder records, as buildx resolves it.

    ``BUILDX_CONFIG``, else ``buildx`` under the docker CLI's config directory
    (``DOCKER_CONFIG``, else ``~/.docker``). The demo never passes ``--config``.
    """
    if os.environ.get("BUILDX_CONFIG"):
        return Path(os.environ["BUILDX_CONFIG"])
    return Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker") / "buildx"


def builder_record() -> Any:
    """buildx's record of ``BUILDER`` (its instance file), parsed; None when there is none."""
    path = buildx_config_dir() / "instances" / BUILDER
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise DemoError(f"cannot read the buildx record of {BUILDER} ({path}): {exc}") from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise DemoError(f"the buildx record of {BUILDER} ({path}) is not JSON: {exc}") from exc


def current_builder_endpoint(docker_bin: str = "docker") -> str:
    """The endpoint buildx records for a builder created on the current docker context.

    The context's name, except for the ``default`` context, which buildx records
    as its docker host (``DOCKER_HOST`` when that is set).
    """
    proc = _docker(docker_bin, "context", "inspect")
    try:
        (context,) = json.loads(proc.stdout)
        name, host = context["Name"], context["Endpoints"]["docker"]["Host"]
    except (ValueError, TypeError, KeyError) as exc:
        raise DemoError(f"cannot read the current docker context: {proc.stdout.strip()[-500:]!r}") from exc
    if not isinstance(name, str) or not isinstance(host, str) or not name:
        raise DemoError(f"cannot read the current docker context: {proc.stdout.strip()[-500:]!r}")
    return host if name == "default" else name


def builder_record_problems(record: Any, endpoint: str) -> list[str]:
    """What differs, in buildx's record of ``BUILDER``, from what ``builder_command`` records on ``endpoint``.

    Exact, failing closed on anything unexpected: the docker-container driver,
    exactly one node, on ``endpoint``, with ``BUILDKIT_IMAGE`` as its only
    driver option (so no ``network=host``), buildx's default daemon flags only
    (``BUILDER_FLAGS``, so no other entitlement), no buildkitd config file and
    no platform override. The only normalisation: an unset collection recorded
    as null or as empty counts as unset (``_norm``).
    """
    node = {
        "Name": f"{BUILDER}0", "Endpoint": endpoint, "Platforms": None,
        "DriverOpts": {"image": BUILDKIT_IMAGE}, "Flags": list(BUILDER_FLAGS), "Files": None,
    }
    want = {"Name": BUILDER, "Driver": "docker-container", "Nodes": [node], "Dynamic": False}
    if not isinstance(record, dict):
        return [f"the record is {record!r}"]
    problems = [f"unexpected field {key!r}" for key in sorted(record.keys() - want.keys())]
    problems += [
        f"{key} is {record.get(key)!r}, expected {value!r}"
        for key, value in want.items() if key != "Nodes" and record.get(key) != value
    ]
    nodes = record.get("Nodes")
    if not isinstance(nodes, list) or len(nodes) != 1 or not isinstance(nodes[0], dict):
        return [*problems, f"Nodes is {nodes!r}, expected exactly one node"]
    problems += [f"node field {key!r} is unexpected" for key in sorted(nodes[0].keys() - node.keys())]
    problems += [
        f"node {key} is {nodes[0].get(key)!r}, expected {value!r}"
        for key, value in node.items() if _norm(nodes[0].get(key)) != _norm(value)
    ]
    return problems


def builder_container_problems(container: Any, buildkit_id: str) -> list[str]:
    """What differs, in ``docker container inspect`` of ``builder_container()``, from what buildx starts.

    buildx reuses a container of that name if one exists, so its record alone
    does not decide what runs. Required: the pinned image, by name and by the
    image id it resolves to on this engine (``buildkit_id``); ``buildkitd`` with
    ``BUILDER_FLAGS`` only; the builder's state volume as its only mount; not
    the host's network (build steps share the builder container's network).
    """
    if not isinstance(container, dict):
        return [f"the container is {container!r}"]
    config, host = container.get("Config") or {}, container.get("HostConfig") or {}
    mounts = [
        (m.get("Type"), m.get("Name"), m.get("Destination")) for m in container.get("Mounts") or []
        if isinstance(m, dict)
    ]
    checks = (
        ("Config.Image", config.get("Image"), BUILDKIT_IMAGE),
        ("Image", container.get("Image"), buildkit_id),
        ("Path", container.get("Path"), "buildkitd"),
        ("Args", container.get("Args"), list(BUILDER_FLAGS)),
        ("Mounts", mounts, [("volume", f"{builder_container()}_state", "/var/lib/buildkit")]),
    )
    problems = [f"{key} is {got!r}, expected {want!r}" for key, got, want in checks if got != want]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", buildkit_id):
        problems.append(f"the pinned BuildKit resolves to {buildkit_id!r} on this engine, not an image id")
    if host.get("NetworkMode") not in ("bridge", "default"):
        problems.append(f"HostConfig.NetworkMode is {host.get('NetworkMode')!r}, expected the default bridge")
    return problems


def ensure_builder(docker_bin: str = "docker") -> None:
    """Make sure ``BUILDER`` is the pinned BuildKit on this engine, creating and starting it as needed.

    Raises ``DemoError`` when it cannot be created or started, or when buildx's
    record of it (``builder_record_problems``) or its container on this engine
    (``builder_container_problems``) is not what ``builder_command`` makes: a
    builder of that name made some other way, bound to another engine, or with
    anything that loosens it. The record is checked before the builder is
    started, so a foreign record never starts a container. The build never
    falls back to the engine's built-in builder, whose layers depend on the
    storage driver.
    """
    remedy = f"remove it with `docker buildx rm {BUILDER}` and build again"
    record = builder_record()
    if record is None:
        created = _docker(docker_bin, *builder_command(), check=False)
        record = builder_record()
        # A concurrent build may have recorded it first; only a builder that is still unrecorded is an error.
        if record is None:
            raise DemoError(
                f"cannot create the buildx builder {BUILDER} (rc {created.returncode}, no record in "
                f"{buildx_config_dir() / 'instances'}): {created.stderr.strip()[-2000:]}"
            )
    endpoint = current_builder_endpoint(docker_bin)
    problems = builder_record_problems(record, endpoint)
    if problems:
        raise DemoError(
            f"buildx builder {BUILDER} is not the pinned BuildKit builder for this engine ({endpoint}): "
            f"{'; '.join(problems)}; {remedy}"
        )
    started = _docker(docker_bin, "buildx", "inspect", "--bootstrap", BUILDER, check=False, timeout=BUILD_TIMEOUT_S)
    if started.returncode != 0:
        raise DemoError(f"cannot start the buildx builder {BUILDER}: {started.stderr.strip()[-2000:]}")
    inspected = _docker(docker_bin, "container", "inspect", builder_container(), check=False)
    try:
        (container,) = json.loads(inspected.stdout) if inspected.returncode == 0 else [None]
    except (ValueError, TypeError):
        container = None
    buildkit_id = _docker(
        docker_bin, "image", "inspect", "--format", "{{.Id}}", BUILDKIT_IMAGE, check=False
    ).stdout.strip()
    problems = (
        builder_container_problems(container, buildkit_id) if container is not None
        else [f"no container: {inspected.stderr.strip()[-500:]!r}"]
    )
    if problems:
        raise DemoError(
            f"buildx builder {BUILDER} does not run the pinned BuildKit {BUILDKIT_IMAGE} on this engine "
            f"(its container {builder_container()}: {'; '.join(problems)}); {remedy}"
        )


# DEFERRED: WI#47 (round-2 residuals: require buildx rm to succeed and the container and state volume to be
# gone; state the builder checks' scope; buildkitd.default.toml diagnostics; docs precision).
def remove_builder(docker_bin: str = "docker") -> None:
    """Remove ``BUILDER`` (its record, container and state volume, so its cache) if it exists."""
    removed = _docker(docker_bin, "buildx", "rm", BUILDER, check=False, timeout=BUILD_TIMEOUT_S)
    if builder_record() is not None:
        raise DemoError(f"cannot remove the buildx builder {BUILDER}: {removed.stderr.strip()[-2000:]}")


def build_image(
    target: str, ref: str, docker_bin: str = "docker", root: Path = REPO_ROOT,
    platform: str | None = None, no_cache: bool = False,
) -> str:
    """Build one image target as ``ref`` with the pinned builder; returns its image id."""
    ensure_builder(docker_bin)
    # BuildKit honours Dockerfile.dockerignore. No git details of the checkout
    # (BUILDX_GIT_LABELS would put them in the image's labels, so in its id).
    env = {k: v for k, v in os.environ.items() if k != "BUILDX_GIT_LABELS"}
    env.update(DOCKER_BUILDKIT="1", BUILDX_GIT_INFO="0")
    _docker(docker_bin, *build_command(target, ref, root, platform, no_cache), timeout=BUILD_TIMEOUT_S, env=env)
    return _docker(docker_bin, "image", "inspect", "--format", "{{.Id}}", ref).stdout.strip()


def derive_agent_image_id(platform: str, docker_bin: str = "docker", root: Path = REPO_ROOT) -> str:
    """Build the agent image for ``platform`` from scratch (no build cache); returns its id.

    How a catalogue/images.json entry for the agent image is derived for review,
    on the operator's host, never read from a CI run. It removes ``BUILDER``
    first (``remove_builder``), so the build runs on a fresh builder that
    ``ensure_builder`` creates and checks, with no BuildKit state from an
    earlier build; ``--no-cache`` keeps any cache out as well. Run it while no
    other build uses the builder. The image is tagged
    ``fa-poc-agent:<build digest>-<platform>``, apart from the tag the demo uses,
    so a foreign-platform build never stands in for the demo's own image.
    """
    ref = f"{AGENT_IMAGE}:{build_digest(root)}-{platform.replace('/', '-')}"
    remove_builder(docker_bin)
    return build_image("agent", ref, docker_bin, root, platform=platform, no_cache=True)


def ensure_images(
    docker_bin: str = "docker", root: Path = REPO_ROOT, say: Callable[[str], None] = print
) -> DemoImages:
    """Build the agent and gateway images unless this exact code is already built."""
    refs = image_refs(root)
    built = []
    for target, ref in refs.items():
        if _docker(docker_bin, "image", "inspect", ref, check=False).returncode == 0:
            continue
        say(f"building image {ref} ...")
        build_image(target, ref, docker_bin, root)
        built.append(ref)
    agent_id = _docker(docker_bin, "image", "inspect", "--format", "{{.Id}}", refs["agent"]).stdout.strip()
    return DemoImages(agent=refs["agent"], gateway=refs["gateway"], built=tuple(built), agent_id=agent_id)


# -- exposed sockets (detection) ----------------------------------------------------

# -- running things inside a container -------------------------------------------
#
# Everything the host runs inside the gateway container (or as the sandbox's
# task) uses absolute paths on the read-only image, and every Python is started
# isolated (``-I``: no PYTHON* environment, no user site directory, no script
# directory or cwd on sys.path). Contained code can write to the container's
# tmpfs (HOME=/tmp), so a non-isolated interpreter could be steered by a
# planted ``.pth``, ``sitecustomize.py`` or ``usercustomize.py``. ``/app`` is put on
# sys.path explicitly by the bootstrap instead of through PYTHONPATH.
#
# Probe output is never trusted to be complete: each probe ends with a
# terminator carrying a per-call nonce, and output without it (empty, cut short,
# garbled) is a failure, never "nothing found".
CONTAINER_SH = "/bin/sh"
CONTAINER_CAT = "/bin/cat"
CONTAINER_PYTHON = "/usr/local/bin/python3"
APP_DIR = "/app"
_ISOLATED_MODULE = (
    "import runpy, sys; sys.path.insert(0, {app!r}); module = sys.argv.pop(1); "
    "runpy.run_module(module, run_name='__main__', alter_sys=True)"
).format(app=APP_DIR)
TERMINATOR = "@@end"


def isolated_python_module(module: str, *args: str) -> list[str]:
    """argv that runs ``python -m module args`` isolated, with /app importable."""
    return [CONTAINER_PYTHON, "-I", "-c", _ISOLATED_MODULE, module, *args]


def isolated_python_code(code: str, *args: str) -> list[str]:
    return [CONTAINER_PYTHON, "-I", "-c", code, *args]


def new_nonce() -> str:
    return uuid.uuid4().hex


def require_terminator(out: str, nonce: str, what: str) -> list[str]:
    """The lines before the terminator; raises ``ValueError`` unless the output
    ends with exactly ``@@end <nonce>`` (anything after it counts as garbled)."""
    lines = out.splitlines()
    if not lines or lines[-1] != f"{TERMINATOR} {nonce}":
        raise ValueError(f"{what}: output incomplete or garbled (no terminator): {out[-200:]!r}")
    return lines[:-1]


def parse_process_listing(out: str, nonce: str) -> list[str]:
    """Pids from ``_PROCESSES_PY``; raises ``ValueError`` on anything but pids + terminator."""
    pids = require_terminator(out, nonce, "process listing")
    if not all(line.isdigit() for line in pids):
        raise ValueError(f"process listing: unexpected line in {pids[:5]!r}")
    return pids


FORWARDING_PATHS = ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding")
# Print each forwarding value, then the terminator with the call's nonce ($1).
_READ_FORWARDING = f'nonce=$1; shift; {CONTAINER_CAT} "$@" || exit 1; echo "{TERMINATOR} $nonce"'


def parse_forwarding(out: str, nonce: str) -> dict[str, str]:
    """The two forwarding values from ``_READ_FORWARDING``; raises ``ValueError``
    unless the output is complete and both are exactly 0."""
    values = require_terminator(out, nonce, "forwarding read-back")
    if values != ["0", "0"]:
        raise ValueError(f"IP forwarding is not off (read {values!r})")
    return {"ipv4": "0", "ipv6": "0"}


TCP_LISTEN = "0A"
# /proc/net tables read in the gateway's network namespace. tcp/udp must be
# readable; the rest are read when the kernel has them. raw and packet sockets
# need CAP_NET_RAW, which the container does not have; they are read anyway.
REQUIRED_TABLES = ("tcp", "udp")
OPTIONAL_TABLES = ("tcp6", "udp6", "udplite", "udplite6", "raw", "raw6", "sctp/eps", "packet")
ALL_TABLES = (*REQUIRED_TABLES, *OPTIONAL_TABLES)
TABLE_MARKER = "@@table"
# Print each readable table, in the order given (ALL_TABLES), after a header
# line carrying the call's nonce ($1) and the table's name (an unreadable table
# gets no header), then the terminator with the same nonce.
_READ_TABLES = (
    'nonce=$1; shift; for t in "$@"; do if [ -r "/proc/net/$t" ]; then echo "' + TABLE_MARKER + ' $nonce $t"; '
    f'{CONTAINER_CAT} "/proc/net/$t" || exit 1; fi; done; echo "{TERMINATOR} $nonce"'
)

# What the kernel prints in each table (the tables' seq_file show functions):
# a column header, then rows of one shape. Fields are separated by spaces.
_INET_COLUMNS = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
_INET6_COLUMNS = _INET_COLUMNS.replace("rem_address", "remote_address")
_DGRAM_COLUMNS = " ref pointer drops"
TABLE_COLUMNS = {
    "tcp": _INET_COLUMNS,
    "udp": _INET_COLUMNS + _DGRAM_COLUMNS,
    "tcp6": _INET6_COLUMNS,
    "udp6": _INET6_COLUMNS + _DGRAM_COLUMNS,
    "udplite": _INET_COLUMNS + _DGRAM_COLUMNS,
    "udplite6": _INET6_COLUMNS + _DGRAM_COLUMNS,
    "raw": _INET_COLUMNS + _DGRAM_COLUMNS,
    "raw6": _INET6_COLUMNS + _DGRAM_COLUMNS,
    "sctp/eps": "ENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS",
    "packet": "sk RefCnt Type Proto Iface R Rmem User Inode",
}
_X = "[0-9A-F]"
_PTR = r"(?:[0-9a-f]+|\(_*ptrval_*\))"  # %pK: zeros, a hashed value, or the early-boot placeholder
_U, _D = "[0-9]+", "-?[0-9]+"  # %u/%lu, %d
_V4, _V6 = f"{_X}{{8}}:{_X}{{4}}", f"{_X}{{32}}:{_X}{{4}}"
_SCTP_ADDR = r"\*?(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-f]{4}(?::[0-9a-f]{4}){7})"


def _line(*fields: str, tail: str = "") -> re.Pattern[str]:
    return re.compile(" *" + " +".join(fields) + tail + " *", re.ASCII)


def _inet_row(addr: str, tail: str) -> re.Pattern[str]:
    # sl local remote st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ref pointer, then the tail
    return _line(
        "[0-9]+:", addr, addr, f"{_X}{{2}}", f"{_X}{{8}}:{_X}{{8}}", f"{_X}{{2}}:{_X}{{8,}}", f"{_X}{{8}}",
        _U, _D, _U, _D, _PTR, tail=tail,
    )


_TCP_TAIL = f"(?: +{_U} +{_U} +{_U} +{_U} +{_D})?"  # rto ato quick cwnd ssthresh; TIME_WAIT/SYN_RECV rows stop before
_DGRAM_TAIL = f" +{_U}"  # drops
TABLE_HEADERS = {table: _line(*map(re.escape, columns.split())) for table, columns in TABLE_COLUMNS.items()}
TABLE_ROWS = {
    "tcp": _inet_row(_V4, _TCP_TAIL),
    "udp": _inet_row(_V4, _DGRAM_TAIL),
    "tcp6": _inet_row(_V6, _TCP_TAIL),
    "udp6": _inet_row(_V6, _DGRAM_TAIL),
    "udplite": _inet_row(_V4, _DGRAM_TAIL),
    "udplite6": _inet_row(_V6, _DGRAM_TAIL),
    "raw": _inet_row(_V4, _DGRAM_TAIL),
    "raw6": _inet_row(_V6, _DGRAM_TAIL),
    # ENDPT SOCK STY SST HBKT LPORT UID INODE, then each local address
    "sctp/eps": _line(_PTR, _PTR, _D, _D, _D, _D, _U, _U, tail=f"(?: +{_SCTP_ADDR})*"),
    # sk RefCnt Type Proto Iface R Rmem User Inode
    "packet": _line(_PTR, _D, _D, "[0-9a-f]{4}", _D, "[0-9]", _U, _U, _U),
}


# DEFERRED: WI#51 (strict row grammar is brittle to kernel format changes)
def split_tables(out: str, nonce: str) -> dict[str, str]:
    """The output of ``_READ_TABLES`` -> {table: text}; ``ValueError`` on a line the script or kernel would not print.

    Every line before the terminator must be one of:

    * a header ``@@table <nonce> <table>`` naming a table of ``ALL_TABLES``,
      in that order, each at most once; the first line is one;
    * the line after a header: its table's column header (``TABLE_HEADERS``);
    * any other line of a section: a row of that table's shape
      (``TABLE_ROWS``: anchored, every field typed, in the kernel's order; a
      tcp/tcp6 row may stop before its five-field tail, as TIME_WAIT and
      SYN_RECV rows do, and an sctp/eps row ends in its list of local addresses).

    A line holding ``@@`` anywhere but as such a header is a forged or glued
    header (no kernel table prints ``@@``). So bytes written just before a real
    header, which glue it onto the end of the line before, fail the check
    instead of filing the next table, a UDP listener say, under the previous
    table's rules; bytes glued onto a row or a column header fail it too. Any
    failure names the section it was found in.

    What this does not stop: a writer that has the nonce (it is in the probe's
    argv, readable from ``/proc/<pid>/cmdline`` while the probe runs) and can
    write to the probe's stdout can add well-formed sections and rows of its
    own. Writing alone is not known to hide a socket (every insertion tried in
    review either failed the check or only added sockets); hiding one also
    takes lines out of the stream, which a process that can read that stdout
    can do, and then write well-formed output in their place. No check on the
    output can tell such output from the kernel's. What keeps a gateway process
    from the probe's stdout is that the probe runs as a uid the gateway does not
    use (``GatewayContainer.probe``).
    """
    headers = {f"{TABLE_MARKER} {nonce} {table}": i for i, table in enumerate(ALL_TABLES)}
    tables: dict[str, list[str]] = {}
    section: str | None = None
    position = -1  # index in ALL_TABLES of the current section
    for line in require_terminator(out, nonce, "socket tables"):
        index = headers.get(line)
        if index is not None:
            if index <= position:
                raise ValueError(f"socket tables: section {ALL_TABLES[index]!r} out of order or repeated: {line!r}")
            position, section = index, ALL_TABLES[index]
            tables[section] = []
        elif "@@" in line:
            shown = line[max(0, line.index("@@") - 80) :][:200]  # what was glued on, and the header
            raise ValueError(f"socket tables: forged section header in section {section!r}: {shown!r}")
        elif section is None:
            raise ValueError(f"socket tables: output before the first section header: {line[:200]!r}")
        elif not tables[section] and not TABLE_HEADERS[section].fullmatch(line):
            raise ValueError(f"socket tables: section {section!r} lacks its column header: {line[:200]!r}")
        elif tables[section] and not TABLE_ROWS[section].fullmatch(line):
            raise ValueError(f"socket tables: malformed row in section {section!r}: {line[:200]!r}")
        else:
            tables[section].append(line)
    for table, lines in tables.items():
        if not lines:
            raise ValueError(f"socket tables: section {table!r} has no column header")
    return {table: "\n".join(lines) + "\n" for table, lines in tables.items()}


def _decode_address(hex_addr: str) -> str:
    """An address from /proc/net/{tcp,udp,...}{,6}: 32-bit words in host (little-endian) order."""
    raw = bytes.fromhex(hex_addr)
    return str(ipaddress.ip_address(b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))))


def parse_sockets(text: str, table: str) -> set[tuple[str, str, int]]:
    """``(table, address, port)`` of every socket in one /proc/net table that can
    receive unsolicited traffic: listening TCP sockets; every UDP, UDP-Lite and
    raw socket (raw: the "port" is the IP protocol); every SCTP endpoint, once
    per local address; every packet socket bound to a protocol (address ``*``,
    the "port" is the ethertype)."""
    sockets: set[tuple[str, str, int]] = set()
    rows = [line.split() for line in text.splitlines()[1:] if line.strip()]
    if table == "packet":  # sk RefCnt Type Proto Iface R Rmem User Inode
        # Protocol 0 receives no frames; Docker keeps one such socket in every
        # user-defined network's namespace.
        return {(table, "*", int(f[3], 16)) for f in rows if len(f) >= 4 and int(f[3], 16) != 0}
    if table == "sctp/eps":
        for fields in rows:  # ENDPT SOCK STY SST HBKT LPORT UID INODE LADDRS...
            if len(fields) >= 6 and fields[5].isdigit():
                for addr in fields[8:] or ["*"]:
                    sockets.add((table, addr, int(fields[5])))
        return sockets
    for fields in rows:
        if len(fields) < 4 or ":" not in fields[1]:
            continue
        if table.startswith("tcp") and fields[3] != TCP_LISTEN:
            continue
        addr, port = fields[1].split(":")
        sockets.add((table, _decode_address(addr), int(port, 16)))
    return sockets


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False  # "*" or unparsable: count it as exposed


def exposed_sockets(tables: dict[str, str]) -> set[tuple[str, str, int]]:
    """Receiving sockets not bound to loopback: what a peer on a task network can reach.

    Loopback-bound sockets (e.g. Docker's embedded resolver on 127.0.0.11) are
    unreachable from another network namespace and are left out.

    This is a point-in-time *detection*: a socket opened and closed between two
    checks is not seen.
    """
    found: set[tuple[str, str, int]] = set()
    for table, text in tables.items():
        found |= {s for s in parse_sockets(text, table) if not _is_loopback(s[1])}
    return found


# -- the containerised gateway -------------------------------------------------------

# Characters that would let a path change the meaning of a `--mount` spec
# (fields are comma-separated and CSV-quoted) or of the argv itself.
_MOUNT_UNSAFE = re.compile(r"[,\"'=\\\x00-\x1f\x7f]")


def mount_source(path: Path) -> str:
    """A host path made safe to embed in ``--mount type=bind,src=...``; refuses anything else."""
    text = str(path)
    if not Path(text).is_absolute():
        raise ValueError(f"mount source must be an absolute path, got {text!r}")
    if _MOUNT_UNSAFE.search(text):
        raise ValueError(f"mount source contains a character that could alter the mount spec: {text!r}")
    return text


def gateway_user(uid: int, gid: int) -> tuple[int, int]:
    """The uid:gid the gateway runs as: the host user's (so it can write its own
    evidence file), never root."""
    if uid == 0 or gid == 0:
        return GATEWAY_FALLBACK_UID, GATEWAY_FALLBACK_UID
    return uid, gid


def probe_user(gateway_uid: int, gateway_gid: int) -> tuple[int, int]:
    """The uid:gid the gateway's read-only probes run as: neither the gateway's uid nor its gid, never root.

    A process of another uid (and without capabilities) cannot open a probe's
    ``/proc/<pid>/fd``, signal it or trace it, so a gateway process can neither
    write into a probe's output nor read it. Killing the gateway's processes and
    emptying its ``/tmp`` act on its own processes and files, so they run as
    the gateway's uid.
    """
    probe = GATEWAY_PROBE_UID
    while probe in (gateway_uid, gateway_gid):
        probe += 1
    return probe, probe


def gateway_deadline_s(limits: Limits = DEMO_LIMITS) -> int:
    return math.ceil(limits.timeout_s) + GATEWAY_GRACE_S


def build_gateway_run_args(
    name: str, network: str, image: str, gateway_log: Path, uid: int, gid: int, deadline_s: int, deadline_at: int
) -> list[str]:
    """``docker`` argv for the gateway container (pure; unit-tested as a whole).

    PID 1 only sleeps until the deadline (``deadline_s`` from now, which is unix
    time ``deadline_at``, also a label so a later run can tell it is stale). A
    gateway process is started per task (``serve``), so the container listens
    on nothing but the gateway port, and only while a task is served.
    """
    if uid == 0 or gid == 0:
        raise ValueError("the gateway container never runs as root")
    return [
        "run", "--detach", "--rm",
        "--name", name,
        "--label", f"{GATEWAY_LABEL}=1",
        "--label", f"{GATEWAY_DEADLINE_LABEL}={deadline_at}",
        "--network", network,
        "--user", f"{uid}:{gid}",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        # The container joins every task network. Docker leaves forwarding on in
        # a container's namespace; off, it cannot route one task network to another.
        "--sysctl", "net.ipv4.ip_forward=0",
        "--sysctl", "net.ipv6.conf.all.forwarding=0",
        "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m",
        "--env", "HOME=/tmp",
        # The gateway's own evidence file is the only host path it sees. The
        # runner's log is never mounted.
        "--mount", f"type=bind,src={mount_source(gateway_log)},dst={GATEWAY_EVIDENCE_PATH}",
        "--memory", "512m",
        "--pids-limit", "256",
        image,
        "sleep", str(deadline_s),
    ]


def _empty(value: Any) -> bool:
    return value is None or value == [] or value == {} or value == ""


def _norm(value: Any) -> Any:
    """Docker reports an unset collection as null or as an empty one,
    depending on the field and version: treat both as None."""
    return None if _empty(value) else value


def expected_host_config(home_network: str, gateway_log: Path) -> dict[str, Any]:
    """The gateway container's HostConfig, field by field, as this Docker reports it."""
    return {
        "AutoRemove": True,
        "Binds": None,
        "CapAdd": None,
        "CapDrop": ["ALL"],
        "Cgroup": "",
        "CgroupParent": "",
        "CgroupnsMode": "private",
        "DeviceCgroupRules": None,
        "DeviceRequests": None,
        "Devices": None,
        "Dns": None,
        "DnsOptions": None,
        "DnsSearch": None,
        "ExtraHosts": None,
        "GroupAdd": None,
        "IpcMode": "private",
        "Isolation": "",
        "Links": None,
        "Memory": GATEWAY_MEMORY_BYTES,
        "NetworkMode": home_network,
        "OomKillDisable": None,
        "PidMode": "",
        "PidsLimit": GATEWAY_PIDS_LIMIT,
        "PortBindings": None,
        "Privileged": False,
        "PublishAllPorts": False,
        "ReadonlyRootfs": True,
        "Runtime": "runc",
        "SecurityOpt": GATEWAY_SECURITY_OPT,
        "Sysctls": GATEWAY_SYSCTLS,
        "Tmpfs": GATEWAY_TMPFS,
        "UTSMode": "",
        "UsernsMode": "",
        "VolumeDriver": "",
        "VolumesFrom": None,
    }


def gateway_config_problems(
    container: dict[str, Any],
    network: dict[str, Any],
    gateway_log: Path,
    *,
    user: str,
    home_network: str,
) -> list[str]:
    """What differs from the required gateway container, from ``docker inspect``.

    Exact comparison, failing closed on anything unexpected. The only
    normalisations: an unset collection reported as null or as empty counts as
    unset (``_norm``); a mount's empty/false fields are dropped before
    comparing; Docker's default ``MaskedPaths``/``ReadonlyPaths`` lists vary by
    Docker version, so they must be present and contain the
    ``REQUIRED_*_PATHS`` rather than equal one list. Daemon defaults are pinned
    as this Docker (Desktop, cgroup v2) reports them -- e.g. ``IpcMode`` and
    ``CgroupnsMode`` ``private`` -- so a daemon configured otherwise fails closed.
    """
    host, config = container.get("HostConfig") or {}, container.get("Config") or {}
    problems = []
    if config.get("User") != user:
        problems.append(f"Config.User is {config.get('User')!r}, expected {user!r}")
    for key, want in expected_host_config(home_network, gateway_log).items():
        if _norm(host.get(key)) != _norm(want):
            problems.append(f"HostConfig.{key} is {host.get(key)!r}, expected {want!r}")
    host_mounts = [{k: v for k, v in m.items() if not _empty(v) and v is not False} for m in host.get("Mounts") or []]
    if host_mounts != [{"Type": "bind", "Source": str(gateway_log), "Target": GATEWAY_EVIDENCE_PATH}]:
        problems.append(f"HostConfig.Mounts is {host.get('Mounts')!r}")
    for key, required in (("MaskedPaths", REQUIRED_MASKED_PATHS), ("ReadonlyPaths", REQUIRED_READONLY_PATHS)):
        if not required <= set(host.get(key) or []):
            problems.append(f"HostConfig.{key} lacks {sorted(required - set(host.get(key) or []))}")
    mounts = [(m.get("Type"), m.get("Source"), m.get("Destination"), m.get("RW")) for m in container.get("Mounts") or []]
    if mounts != [("bind", str(gateway_log), GATEWAY_EVIDENCE_PATH, True)]:
        problems.append(f"mounts are not exactly the gateway evidence file: {mounts}")
    networks = sorted((container.get("NetworkSettings") or {}).get("Networks") or {})
    if networks != [home_network]:
        problems.append(f"attached to {networks}, expected only {home_network}")
    want_network = {"Driver": "bridge", "Internal": True, "EnableIPv6": False, "Attachable": False,
                    "Ingress": False, "ConfigOnly": False}
    for key, want in want_network.items():
        if network.get(key) != want:
            problems.append(f"home network {key} is {network.get(key)!r}, expected {want!r}")
    members = sorted((network.get("Containers") or {}).keys())
    if members != [container.get("Id")]:
        problems.append(f"home network members are {members}, expected only the gateway")
    return problems


class _LineReader:
    """Read a process's stdout lines on a thread; the first ``keep`` are queued."""

    def __init__(self, stream: IO[bytes], keep: int = 8) -> None:
        self.lines: queue.Queue[str | None] = queue.Queue()
        self._stream = stream
        self._keep = keep
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self) -> None:
        kept = 0
        try:
            for raw in iter(self._stream.readline, b""):
                if kept < self._keep:
                    self.lines.put(raw.decode("utf-8", "replace").rstrip("\n"))
                    kept += 1
        except (OSError, ValueError):
            pass
        self.lines.put(None)

    def next(self, timeout: float) -> str | None:
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return None


@dataclass
class _Serving:
    proc: subprocess.Popen[bytes]
    pid: str
    stderr: BoundedReader


# Run by the container's own python, in one of two modes:
#
# * ``kill``: SIGKILL every process the caller's uid may signal (kill(-1) never
#   signals the caller or the namespace's PID 1), then print only the
#   terminator. It walks and prints no process list; the host does not read it.
# * ``list <gateway uid>``: print every process other than PID 1 and itself
#   that has a thread that is not a zombie, so a zombie leader whose other
#   threads still run counts as alive. A thread's state is the field after the
#   LAST ") " of its stat, so a process whose name contains ") Z " cannot pass
#   for a zombie. It fails (no terminator) unless PID 1 is visible as the
#   gateway's uid, which shows this uid can see the gateway's processes, and on
#   any process it cannot read: only a process or thread that is gone (ENOENT,
#   ESRCH) is skipped.
_PROCESSES_PY = """
import os, signal, sys
proc = "/proc"
nonce, mode = sys.argv[1], sys.argv[2]
if mode == "kill":
    try:
        os.kill(-1, signal.SIGKILL)
    except ProcessLookupError:
        pass
    print("@@end", nonce)
    sys.exit(0)
if mode != "list":
    sys.exit(f"unknown mode {mode!r}")
gateway_uid = sys.argv[3]
with open(f"{proc}/1/status") as fh:
    uids = [line.split()[1:5] for line in fh if line.startswith("Uid:")]
if uids != [[gateway_uid] * 4]:
    sys.exit(f"PID 1 is not visible as uid {gateway_uid}: {uids!r}")
gone = (FileNotFoundError, ProcessLookupError)
me = os.getpid()
for pid in os.listdir(proc):
    if not pid.isdigit() or int(pid) in (1, me):
        continue
    try:
        tids = os.listdir(f"{proc}/{pid}/task")
    except gone:
        continue
    states = []
    for tid in tids:
        try:
            with open(f"{proc}/{pid}/task/{tid}/stat") as fh:
                states.append(fh.read().rpartition(") ")[2].split()[0])
        except gone:
            continue
    if any(state != "Z" for state in states):
        print(pid)
print("@@end", nonce)
"""


def parse_docker_time(text: str) -> float:
    """Unix time from a Docker timestamp (RFC 3339, nanoseconds, any offset)."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)", text)
    if match is None:
        raise ValueError(f"not a Docker timestamp: {text!r}")
    base, frac, zone = match.groups()
    stamp = datetime.fromisoformat(base + (frac or "")[:7] + ("+00:00" if zone == "Z" else zone))
    return stamp.timestamp()


def _label(obj: dict[str, Any], key: str) -> str | None:
    labels = obj.get("Labels") or (obj.get("Config") or {}).get("Labels") or {}
    return labels.get(key)


def _deadline(obj: dict[str, Any]) -> int | None:
    value = _label(obj, GATEWAY_DEADLINE_LABEL)
    # ASCII digits only: str.isdigit accepts e.g. "²", on which int() raises.
    return int(value) if isinstance(value, str) and re.fullmatch(r"[0-9]+", value) else None


def stale_resources(
    gateway_containers: list[dict[str, Any]],
    networks: list[dict[str, Any]],
    live_task_ids: set[str],
    now: float,
    min_task_network_age_s: float = STALE_TASK_NETWORK_AGE_S,
) -> tuple[list[str], list[str]]:
    """(container ids, network ids) a crashed run left behind (pure; from ``docker inspect``).

    * a gateway container past its deadline label (never one labelled as a sandbox);
    * a gateway home network past its deadline with no other gateway container on it;
    * a task network whose sandbox (same task id label) is gone and which is
      older than ``min_task_network_age_s``.

    Anything without a parsable deadline, or younger, is left alone, so a
    concurrent live run is never touched.
    """
    stale_containers = [
        c["Id"]
        for c in gateway_containers
        # A sandbox is never a gateway, whatever labels it carries.
        if _label(c, SANDBOX_LABEL) != "1" and (d := _deadline(c)) is not None and d < now
    ]
    removed = set(stale_containers)
    stale_networks = []
    for net in networks:
        members = set((net.get("Containers") or {}).keys()) - removed
        if _label(net, GATEWAY_LABEL) == "1":
            if (d := _deadline(net)) is not None and d < now and not members:
                stale_networks.append(net["Id"])
        elif _label(net, NETWORK_LABEL) == "1":
            task_id = _label(net, TASK_ID_LABEL)
            try:
                age = now - parse_docker_time(net.get("Created", ""))
            except ValueError:
                continue
            if task_id and task_id not in live_task_ids and age > min_task_network_age_s:
                stale_networks.append(net["Id"])
    return stale_containers, stale_networks


def sweep_stale(
    docker_bin: str = "docker",
    say: Callable[[str], None] = print,
    *,
    now: float | None = None,
    min_task_network_age_s: float = STALE_TASK_NETWORK_AGE_S,
) -> tuple[list[str], list[str]]:
    """Remove what a killed (e.g. SIGKILLed) earlier run left behind; best effort."""
    now = time.time() if now is None else now

    def inspect(kind: str, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        proc = _docker(docker_bin, kind, "inspect", *ids, check=False)
        return json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else []

    def ids(*args: str) -> list[str]:
        return _docker(docker_bin, *args).stdout.split()

    gateways = inspect("container", ids("ps", "--all", "--quiet", "--filter", f"label={GATEWAY_LABEL}=1"))
    live = set(
        _docker(
            docker_bin, "ps", "--all", "--filter", f"label={SANDBOX_LABEL}=1",
            "--format", f'{{{{.Label "{TASK_ID_LABEL}"}}}}',
        ).stdout.split()
    )
    network_ids = sorted(
        set(ids("network", "ls", "--quiet", "--filter", f"label={GATEWAY_LABEL}=1"))
        | set(ids("network", "ls", "--quiet", "--filter", f"label={NETWORK_LABEL}=1"))
    )
    networks = inspect("network", network_ids)
    containers, nets = stale_resources(gateways, networks, live, now, min_task_network_age_s)
    for cid in containers:
        _docker(docker_bin, "rm", "--force", cid, check=False)
    by_id = {n["Id"]: n for n in networks}
    for nid in nets:
        for member in (by_id[nid].get("Containers") or {}):
            _docker(docker_bin, "network", "disconnect", "--force", nid, member, check=False)
        _docker(docker_bin, "network", "rm", nid, check=False)
    if containers or nets:
        say(f"removed stale demo resources: {len(containers)} gateway container(s), {len(nets)} network(s)")
    return containers, nets


class GatewayContainer:
    """The MCP gateway in its own container: the sandbox's only reachable peer.

    ``start`` creates an internal home network and the container, then fails
    closed unless the container is configured as required (``gateway_config_problems``),
    IP forwarding is off and nothing reachable listens. ``serve`` starts
    ``python -m poc.gateway`` for one task, after re-checking forwarding (the
    task network is attached by then), and fails unless the gateway port is the
    only exposed socket. ``stop`` re-checks the exposed sockets, ends the gateway
    and kills every other process in the container except PID 1, and returns
    anything unexpected it saw. A stop that fails or does not complete retires
    the container: ``serve`` refuses every later task. ``close`` removes the
    container and the network.
    """

    def __init__(
        self,
        image: str,
        gateway_log: Path,
        *,
        actor: str = DEFAULT_ACTOR,
        agent: str = DEMO_AGENT,
        port: int = GATEWAY_PORT,
        docker_bin: str = "docker",
        deadline_s: int | None = None,
        catalogue_sha256: str | None = None,
    ) -> None:
        # Before anything is created: no approved catalogue, no gateway.
        self.catalogue_sha256 = approved_catalogue_sha256() if catalogue_sha256 is None else catalogue_sha256
        suffix = uuid.uuid4().hex[:12]
        self.name = f"fa-gw-{suffix}"
        self.home_network = f"fa-gwhome-{suffix}"
        self.image = image
        self.gateway_log = Path(gateway_log).resolve()
        mount_source(self.gateway_log)  # refuse an unsafe path before anything is created
        self.actor = actor
        self.agent = agent
        self.port = port
        self.docker_bin = docker_bin
        self.deadline_s = gateway_deadline_s() if deadline_s is None else deadline_s
        self.deadline_at = 0  # unix time; set by start()
        self.route = GatewayRoute(container=self.name, port=port)
        self.expected = {("tcp", "0.0.0.0", port)}
        self._serving: dict[str, _Serving] = {}
        # What stop() found per task, kept here as well as returned: a SIGTERM that
        # lands in stop() is raised when its shield ends and discards the return
        # value or the error (see ``stop_findings``).
        self._stop_exposed: dict[str, frozenset[tuple[str, str, int]]] = {}
        self._stop_failed: dict[str, Exception] = {}
        # Set by a stop that failed or did not complete: a process may have
        # outlived it, so the container serves no further task.
        self.retired = False

    def _d(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return _docker(self.docker_bin, *args, check=check)

    @property
    def user(self) -> str:
        uid, gid = gateway_user(os.getuid(), os.getgid())
        return f"{uid}:{gid}"

    @property
    def probe_user(self) -> str:
        uid, gid = probe_user(*gateway_user(os.getuid(), os.getgid()))
        return f"{uid}:{gid}"

    def probe(self, *argv: str) -> subprocess.CompletedProcess[str]:
        """``docker exec`` of a read-only probe in the container, as ``probe_user``, out of the gateway's reach."""
        return self._d("exec", "--user", self.probe_user, self.name, *argv)

    def run_args(self) -> list[str]:
        uid, gid = (int(part) for part in self.user.split(":"))
        return build_gateway_run_args(
            self.name, self.home_network, self.image, self.gateway_log, uid, gid, self.deadline_s, self.deadline_at
        )

    def start(self) -> None:
        try:
            self.deadline_at = int(time.time()) + self.deadline_s
            argv = self.run_args()
            uid = int(argv[argv.index("--user") + 1].split(":")[0])
            if uid != os.getuid():
                os.chown(self.gateway_log, uid, uid)  # root host: hand the file to the fallback user
            self._d(
                "network", "create", "--internal",
                "--label", f"{GATEWAY_LABEL}=1", "--label", f"{GATEWAY_DEADLINE_LABEL}={self.deadline_at}",
                self.home_network,
            )
            self._d(*argv)
            container = json.loads(self._d("container", "inspect", self.name).stdout)[0]
            network = json.loads(self._d("network", "inspect", self.home_network).stdout)[0]
            problems = gateway_config_problems(
                container, network, self.gateway_log, user=self.user, home_network=self.home_network
            )
            if problems:
                raise DemoError(f"gateway {self.name} is not locked down: {'; '.join(problems)}")
            self.check_forwarding_off()
            exposed = self.exposed()
            if exposed:
                raise DemoError(f"gateway {self.name} exposes sockets before serving: {sorted(exposed)}")
        except BaseException:
            self.close(suppress=True)
            raise

    def check_forwarding_off(self) -> None:
        nonce = new_nonce()
        try:
            out = self.probe(CONTAINER_SH, "-c", _READ_FORWARDING, "forwarding", nonce, *FORWARDING_PATHS).stdout
            parse_forwarding(out, nonce)
        except ValueError as exc:
            raise DemoError(f"gateway {self.name}: {exc}") from exc

    def exposed(self) -> set[tuple[str, str, int]]:
        """Exposed sockets in the gateway's network namespace, read in one exec (a probe)."""
        nonce = new_nonce()
        out = self.probe(CONTAINER_SH, "-c", _READ_TABLES, "read-tables", nonce, *ALL_TABLES).stdout
        try:
            tables = split_tables(out, nonce)
        except ValueError as exc:
            raise DemoError(f"gateway {self.name}: {exc}") from exc
        missing = [t for t in REQUIRED_TABLES if t not in tables]
        if missing:
            raise DemoError(f"gateway {self.name}: cannot read /proc/net/{', /proc/net/'.join(missing)}")
        return exposed_sockets(tables)

    def serve(self, task_id: str) -> None:
        """Start the gateway process bound to ``task_id``; return once it listens."""
        if self.retired:
            raise DemoError(
                f"gateway {self.name} is retired: a stop failed or did not complete; it serves no further task"
            )
        if self._serving:
            raise DemoError(f"gateway {self.name} already serves a task; one task at a time")
        self.check_forwarding_off()  # again: the task network is attached by now
        proc = subprocess.Popen(
            [
                self.docker_bin, "exec", self.name, CONTAINER_SH, "-c",
                'echo "pid $$"; exec "$@"', "gateway-serve",
                *isolated_python_module("poc.gateway"),
                "--catalogue-sha256", self.catalogue_sha256,
                "--evidence-log", GATEWAY_EVIDENCE_PATH,
                "--task-id", task_id, "--actor", self.actor, "--agent", self.agent,
                "--host", "0.0.0.0", "--port", str(self.port),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        out = _LineReader(proc.stdout)
        err = BoundedReader(proc.stderr)
        pid_line = out.next(GATEWAY_START_TIMEOUT_S) or ""
        pid = pid_line.removeprefix("pid ").strip()
        self._serving[task_id] = _Serving(proc, pid if pid.isdigit() else "", err)
        try:
            listening = out.next(GATEWAY_START_TIMEOUT_S) or ""
            if not pid.isdigit() or not listening.startswith("listening "):
                raise DemoError(f"gateway for task {task_id} did not start (stdout={listening or pid_line!r})")
            exposed = self.exposed()
            if exposed != self.expected:
                raise DemoError(f"gateway {self.name} must expose only tcp port {self.port}, exposes {sorted(exposed)}")
        except BaseException as exc:
            try:
                self.stop(task_id)
            except Exception as cleanup:  # keep the primary error
                exc.add_note(f"stopping the gateway also failed: {cleanup}")
            if isinstance(exc, DemoError):
                exc.add_note(f"gateway stderr: {err.text.strip()[-2000:]}")
            raise

    def _kill(self, *, as_probe: bool) -> None:
        """SIGKILL every process of one uid in the container but PID 1: the gateway's, or the probes'.

        kill(-1) reaches only the caller's own uid, so killing the gateway's
        processes runs as the gateway's uid, and killing a probe left running
        (one whose ``docker exec`` timed out, say) runs as the probe uid. The
        exec's output is not read: what survived is read by ``alive_processes``.
        """
        argv = isolated_python_code(_PROCESSES_PY, new_nonce(), "kill")
        if as_probe:
            self.probe(*argv)
        else:
            self._d("exec", self.name, *argv)

    def alive_processes(self) -> list[str]:
        """Pids of every live process in the container except PID 1 (a probe).

        A process is alive while any of its threads is not a zombie. The
        listing fails unless it can see the gateway's processes (PID 1 visible
        as the gateway's uid) and read every process it lists.
        """
        nonce = new_nonce()
        argv = isolated_python_code(_PROCESSES_PY, nonce, "list", self.user.split(":")[0])
        try:
            return parse_process_listing(self.probe(*argv).stdout, nonce)
        except ValueError as exc:
            raise DemoError(f"gateway {self.name}: {exc}") from exc

    def wipe_tmp(self) -> None:
        """Empty the container's only writable directory, so nothing a task's
        gateway or upstreams wrote there is still present for the next one."""
        nonce = new_nonce()
        script = (
            'rm -rf /tmp/* /tmp/.[!.]* /tmp/..?* 2>/dev/null; '
            f'[ -z "$(/bin/ls -A /tmp)" ] && echo "{TERMINATOR} $1"'
        )
        out = self._d("exec", self.name, CONTAINER_SH, "-c", script, "wipe", nonce, check=False).stdout
        try:
            require_terminator(out, nonce, "wiping /tmp")
        except ValueError as exc:
            raise DemoError(f"gateway {self.name}: {exc}") from exc

    # DEFERRED: WI#51 (same-uid ptrace residual: listing-snapshot evasion, Yama probe or non-dumpable binaries;
    # kill exec exit status; retire on unexpected sockets; per-round exec count)
    def kill_all(self, timeout_s: float = GATEWAY_KILL_TIMEOUT_S) -> None:
        """SIGKILL everything but PID 1 until nothing else is alive; fail at the deadline.

        Repeated, because a process can fork between one kill and the next.
        Each round kills as the gateway's uid and as the probe uid (a probe left
        running is killed, not ignored, and does not fail every later stop).
        What is still alive is read by a probe (``alive_processes``), never from
        a kill exec: the gateway-uid one is within a gateway process's reach.
        """
        give_up = time.monotonic() + timeout_s
        while True:
            self._kill(as_probe=False)
            self._kill(as_probe=True)
            alive = self.alive_processes()
            if not alive:
                return
            if time.monotonic() >= give_up:
                raise DemoError(f"gateway {self.name}: processes survived stop: {alive}")
            time.sleep(0.05)

    def stop(self, task_id: str) -> frozenset[tuple[str, str, int]]:
        """Stop the gateway serving ``task_id``; return the unexpected sockets seen first.

        Every process in the container except PID 1 is killed (``kill_all``),
        and the call fails if any survives; then ``/tmp`` is emptied
        (``wipe_tmp``). A no-op (empty result) if nothing is served. A stop
        that fails or does not complete retires the container (``retired``).
        """
        with _TERMINATION.shield():  # a SIGTERM must not leave the gateway half stopped
            serving = self._serving.pop(task_id, None)
            if serving is None:
                return frozenset()
            unexpected: frozenset[tuple[str, str, int]] = frozenset()
            completed = False
            try:
                try:
                    unexpected = frozenset(self.exposed() - self.expected)
                    self._stop_exposed[task_id] = unexpected
                finally:
                    if serving.pid:
                        self._d("exec", self.name, CONTAINER_SH, "-c", 'kill -TERM "$1"', "kill", serving.pid, check=False)
                        try:
                            serving.proc.wait(timeout=GATEWAY_STOP_TIMEOUT_S)
                        except subprocess.TimeoutExpired:
                            pass
                    try:
                        self.kill_all()
                        self.wipe_tmp()
                    finally:
                        if serving.proc.poll() is None:
                            serving.proc.kill()
                        try:
                            serving.proc.wait(timeout=GATEWAY_STOP_TIMEOUT_S)  # bounded: a hung client cannot hang the unwind
                        except subprocess.TimeoutExpired:
                            pass
                        serving.stderr.join(5)
                completed = True
            except Exception as exc:
                self._stop_failed[task_id] = exc
                raise
            finally:
                if not completed:  # a process may have outlived the stop
                    self.retired = True
            return unexpected

    def stop_findings(self, task_id: str) -> tuple[frozenset[tuple[str, str, int]], Exception | None]:
        """What the last ``stop(task_id)`` found: the unexpected sockets it saw, and the error it raised.

        Readable even when a SIGTERM made the call raise ``Terminated`` instead of
        returning, which is why the findings are kept on the instance.
        """
        return self._stop_exposed.get(task_id, frozenset()), self._stop_failed.get(task_id)

    def close(self, suppress: bool = False) -> None:
        """Remove the container and its home network. Idempotent.

        Every step is attempted; the first failure is raised at the end unless
        ``suppress`` (used while another error is already propagating).
        """
        errors: list[BaseException] = []
        with _TERMINATION.shield():  # a SIGTERM must not leave the container or its network behind
            for task_id in list(self._serving):
                try:
                    self.stop(task_id)
                except Exception as exc:
                    errors.append(exc)
            for args in (("rm", "--force", self.name), ("network", "rm", self.home_network)):
                try:
                    self._d(*args, check=False)
                except DemoError as exc:
                    errors.append(exc)
            try:
                if self._d("ps", "--all", "--quiet", "--filter", f"name=^{self.name}$").stdout.strip():
                    errors.append(DemoError(f"gateway container {self.name} still present after close"))
                if self._d("network", "ls", "--quiet", "--filter", f"name=^{self.home_network}$").stdout.strip():
                    errors.append(DemoError(f"gateway network {self.home_network} still present after close"))
            except DemoError as exc:
                errors.append(exc)
            if errors and not suppress:
                raise errors[0]


class _DemoDockerSubstrate(DockerSubstrate):
    """The Docker substrate, made safe to interrupt (WI#42).

    * ``teardown`` is a shield. ``DockerSubstrate.admit`` cleans up a failed
      admission through ``self.teardown`` -- before any handle exists, so no caller
      could retry it -- and a SIGTERM must not cut that cleanup short either.
    * Every sandbox admitted is recorded from the moment its admission passes
      (before the first resource exists) until a teardown of it has completed. A
      SIGTERM that lands where no teardown is guaranteed to run -- the instant a
      teardown is entered, before its shield is -- leaves its sandbox recorded, and
      ``teardown_leftovers`` removes whatever is still there.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._live: dict[str, SandboxHandle] = {}

    def _admission(self, identity: Any, spec: TaskSpec) -> str:
        image = super()._admission(identity, spec)  # raises before anything is created if refused
        self._live[identity.task_id] = SandboxHandle(
            identity=identity, spec=spec, substrate=self.name, ref=container_name(identity.task_id)
        )
        return image

    def teardown(self, handle: SandboxHandle) -> None:
        with _TERMINATION.shield():
            super().teardown(handle)
            self._live.pop(handle.task_id, None)  # only once it is gone

    def teardown_leftovers(self) -> list[Exception]:
        """Tear down every sandbox admitted and not yet torn down; return the failures."""
        errors: list[Exception] = []
        for handle in list(self._live.values()):
            try:
                self.teardown(handle)
            except Exception as exc:
                errors.append(exc)
        return errors


# -- the substrate seam: one gateway process per admitted task --------------------------


class TaskGateway(Protocol):
    def serve(self, task_id: str) -> None: ...

    def stop(self, task_id: str) -> frozenset[tuple[str, str, int]]: ...


class GatewayBoundSubstrate(SandboxSubstrate):
    """A substrate whose every task gets its own gateway process, bound to it.

    Admission, run, teardown and inspection are the inner substrate's own.

    * The gateway process starts after the inner ``admit`` (the task id exists
      only from then on). If it cannot start, the sandbox is torn down, and
      with an ``evidence`` writer (the runner's log) the attempt is recorded as
      a denied admission plus an ``aborted`` outcome (``GATEWAY_UNAVAILABLE``).
    * The gateway is stopped as soon as the task process has ended, before the
      runner records the outcome. Any socket the gateway exposed besides its
      port by then fails the task and is recorded as a denied
      ``egress_attempt`` with reason ``GATEWAY_EXPOSED_SOCKET``.
    * The gateway is also stopped, before the runner records the error
      outcome, when the run itself raises.
    * If stopping the gateway fails after the task ran, the task's result is
      kept, failed, and recorded with reason ``GATEWAY_STOP_FAILED``; the error
      is kept in ``stop_errors``.
    * ``teardown_failures`` keeps, per task id, each teardown step that raised
      and its error (see ``teardown``).
    """

    def __init__(
        self,
        inner: SandboxSubstrate,
        gateway: TaskGateway,
        evidence: EvidenceWriter | None = None,
        *,
        actor: str = DEFAULT_ACTOR,
        agent: str = DEMO_AGENT,
    ) -> None:
        self.inner = inner
        self.gateway = gateway
        self.evidence = evidence
        self.actor = actor
        self.agent = agent
        self.name = inner.name
        self.stop_errors: list[Exception] = []
        self.teardown_failures: dict[str, list[tuple[str, Exception]]] = {}

    def admit(self, spec: TaskSpec) -> SandboxHandle:
        handle = self.inner.admit(spec)
        try:
            self.gateway.serve(handle.task_id)
        except BaseException as exc:
            with _TERMINATION.shield():
                try:
                    self.inner.teardown(handle)
                finally:
                    self._record_aborted(handle, exc)
            raise
        return handle

    def _record_aborted(self, handle: SandboxHandle, exc: BaseException) -> None:
        if self.evidence is None:
            return
        ids = {"task_id": handle.task_id, "actor": self.actor, "agent": self.agent}
        try:
            self.evidence.admission(
                **ids, decision=DECISION_DENY, target=f"sandbox:{handle.substrate}", reason=GATEWAY_UNAVAILABLE,
                detail={"ref": handle.ref, "issued_at": handle.identity.issued_at, "error": str(exc)[:300]},
            )
            self.evidence.outcome(**ids, reason=GATEWAY_UNAVAILABLE, detail={"status": STATUS_ABORTED})
        except (EvidenceError, OSError) as write_error:
            exc.add_note(f"recording the aborted admission failed: {write_error}")

    def run(self, handle: SandboxHandle) -> RunResult:
        try:
            result = self.inner.run(handle)
        except BaseException as exc:
            # Stop the gateway before the runner records the (error) outcome.
            try:
                self.gateway.stop(handle.task_id)
            except Exception as stop_error:
                self.stop_errors.append(stop_error)
                exc.add_note(f"stopping the gateway also failed: {stop_error}")
            raise
        attempts: list[EgressAttempt] = []
        try:
            unexpected = self.gateway.stop(handle.task_id)  # before the runner records the outcome
        except Exception as stop_error:
            # The task ran; its result stands, but the gateway could not be
            # checked and stopped: fail the task with a recorded reason.
            self.stop_errors.append(stop_error)
            unexpected = frozenset()
            attempts.append(self._stop_failed_attempt())
        attempts += self._exposed_attempts(unexpected)
        if attempts:
            result = dataclasses.replace(
                result,
                outcome=result.outcome if result.killed else OUTCOME_FAILED,
                egress_attempts=result.egress_attempts + tuple(attempts),
            )
        return result

    def _stop_failed_attempt(self) -> EgressAttempt:
        return EgressAttempt(
            target=f"gateway:{getattr(self.gateway, 'name', 'gateway')}",
            reason=GATEWAY_STOP_FAILED,
            count=None,
            observed_by="gateway:stop",
        )

    @staticmethod
    def _exposed_attempts(unexpected: frozenset[tuple[str, str, int]]) -> list[EgressAttempt]:
        return [
            EgressAttempt(
                target=f"gateway:{table}/{addr}:{port}",
                reason=GATEWAY_EXPOSED_SOCKET,
                count=None,
                observed_by="gateway:/proc/net",
            )
            for table, addr, port in sorted(unexpected)
        ]

    # DEFERRED: WI#46 (round-3 residuals: keep a failed stop's text here and every masked error in
    # _print_aborted on stderr; docs precision).
    def observed_egress(self, handle: SandboxHandle) -> EgressObservation | None:
        """The inner substrate's observation, plus what the gateway's stop found.

        The runner asks for this when ``run`` raised -- also when a SIGTERM made
        ``gateway.stop`` raise instead of return -- so neither the sandbox's
        blocked bypass attempts nor a socket the gateway exposed are lost.
        """
        observed = self.inner.observed_egress(handle)
        findings = getattr(self.gateway, "stop_findings", None)
        if not callable(findings):
            return observed
        try:
            # A signal taken between ``inner.run`` and ``run``'s own stop leaves the
            # gateway unstopped, so nothing is kept yet. Stop it here (shielded; a
            # no-op once stopped) so its findings are in the chain.
            self.gateway.stop(handle.task_id)
        except Exception:  # its failure is kept in ``stop_findings``, read next
            pass
        try:
            unexpected, failed = findings(handle.task_id)
            extra = ([self._stop_failed_attempt()] if failed is not None else []) + self._exposed_attempts(unexpected)
        except Exception:  # an observation must never mask the run's own error
            return observed
        if not extra:
            return observed
        base = observed if observed is not None else EgressObservation((), None)
        return dataclasses.replace(base, attempts=base.attempts + tuple(extra))

    def teardown(self, handle: SandboxHandle) -> None:
        """Stop the gateway (a no-op unless ``run`` did not get to it), then tear the sandbox down.

        The sandbox is torn down whatever the stop did. Each step that raised is
        kept in ``teardown_failures``, so a stop error is never lost, and the
        error raised is the last one kept: the sandbox's when both failed, with
        the stop's added to it as a note.
        """
        failures: list[tuple[str, Exception]] = []
        with _TERMINATION.shield():  # a SIGTERM must not leave the sandbox or its network behind
            try:
                try:
                    self.gateway.stop(handle.task_id)
                except Exception as exc:
                    failures.append(("stopping the gateway", exc))
                finally:  # also after a BaseException from the stop, which then propagates
                    try:
                        self.inner.teardown(handle)
                    except Exception as exc:
                        for step, earlier in failures:
                            exc.add_note(f"{step} also failed: {earlier}")
                        failures.append(("removing the sandbox", exc))
            finally:  # kept even when a BaseException from either step propagates
                if failures:
                    self.teardown_failures[handle.task_id] = failures
            if failures:
                raise failures[-1][1]

    def inspect(self, task_id: str | None = None) -> list[SandboxInfo]:
        return self.inner.inspect(task_id)


# -- the demo ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DemoRun:
    task_id: str
    result: RunResult
    chain: list[SourcedRecord]
    inventory_after: list[SandboxInfo]  # the operator's view of the task's sandboxes, after the run
    runner_log: Path
    gateway_log: Path
    images: DemoImages
    cleanup_errors: tuple[str, ...] = ()  # every failure after the task ran (outcome recording, teardown, cleanup)

    @property
    def sources(self) -> dict[str, Path]:
        return {WRITER_RUNNER: self.runner_log, WRITER_GATEWAY: self.gateway_log}


def has_outcome_record(runner_log: Path, task_id: str) -> bool | None:
    """Whether the runner's log holds an outcome record for ``task_id``; None if it cannot be read."""
    try:
        chain = read_merged_chain({WRITER_RUNNER: runner_log}, task_id)
    except OSError:
        return None
    return any(item.record.event == EVENT_OUTCOME for item in chain)


_IN_LOG = {
    True: "the runner's log holds the outcome record",
    False: "the runner's log has no outcome record for the task",
    None: "the runner's log could not be read",
}


# DEFERRED: WI#50 (PostRunError carries the failing step, set by the runner, instead of the identity check below)
def post_run_errors(
    exc: PostRunError, teardown_failures: Sequence[tuple[str, Exception]], *, outcome_in_log: Callable[[], bool | None]
) -> list[str]:
    """What the operator is told when the task ran to a result and a step after it failed.

    The runner raises ``PostRunError`` from one of two steps, with that step's
    own error as its ``__cause__``: recording the task's outcome, or the
    sandbox's teardown. ``teardown_failures`` are the teardown steps that
    raised (``GatewayBoundSubstrate.teardown_failures``); the error a failed
    teardown raises is the last of them, so a cause that is not that error is
    the outcome step's. A failed outcome step is still followed by the
    teardown, which can fail too. Each message carries one step's own error.
    A write can fail after its record reached the file, so whether the outcome
    is in the runner's log is read from the log (``outcome_in_log``), not
    inferred from the failure; ``outcome_in_log`` reads it, and is called only
    when the outcome step failed. A ``PostRunError`` neither step accounts for
    is still reported: it is never swallowed.
    """
    teardown_error = teardown_failures[-1][1] if teardown_failures else None
    errors = []
    if exc.__cause__ is not None and exc.__cause__ is not teardown_error:
        errors.append(f"recording the task outcome failed: {exc.__cause__} ({_IN_LOG[outcome_in_log()]})")
    errors += [f"sandbox teardown: {step} failed: {error}" for step, error in teardown_failures]
    return errors or [f"a step after the task ran failed: {exc}"]


def agent_command(echo_text: str, egress_target: str) -> tuple[str, ...]:
    return tuple(isolated_python_module("poc.agent", "--echo-text", echo_text, "--egress-target", egress_target))


def _abort_cleanup(exc: BaseException, sandboxes: _DemoDockerSubstrate | None, gateway: GatewayContainer | None) -> None:
    """Remove what the aborted run still has live: its sandboxes, then the gateway.

    Runs outside the interruptible region, so a SIGTERM cannot cut it short. It
    covers what the runner's own teardown did not reach (a SIGTERM that landed as
    that teardown was entered, or a teardown that failed). A failure here never
    replaces ``exc``; it is added to it as a note, which ``main`` prints.
    """
    with _TERMINATION.shield():
        if sandboxes is not None:
            for failure in sandboxes.teardown_leftovers():
                exc.add_note(f"removing the sandbox also failed: {failure}")
        if gateway is not None:
            try:
                gateway.close()
            except Exception as failure:
                exc.add_note(f"removing the gateway also failed: {failure}")


def run_demo(
    evidence_dir: Path,
    *,
    echo_text: str = DEFAULT_ECHO_TEXT,
    egress_target: str = DEFAULT_EGRESS_TARGET,
    actor: str = DEFAULT_ACTOR,
    agent: str = DEMO_AGENT,
    docker_bin: str = "docker",
    root: Path = REPO_ROOT,
    say: Callable[[str], None] = print,
) -> DemoRun:
    """Run the agent stub once in a sandbox behind the gateway; return its chain.

    Writes ``runner.jsonl`` and ``gateway.jsonl`` into ``evidence_dir``, which
    must be empty or absent.
    """
    evidence_dir = Path(evidence_dir).resolve()
    if evidence_dir.exists() and any(evidence_dir.iterdir()):
        raise DemoError(f"evidence directory {evidence_dir} is not empty; the demo writes fresh logs")
    runner_log, gateway_log = evidence_dir / "runner.jsonl", evidence_dir / "gateway.jsonl"
    mount_source(gateway_log)  # refuse an unsafe path before anything is built or created
    evidence_dir.mkdir(parents=True, exist_ok=True)
    gateway_log.touch()  # it must exist before it is bind-mounted into the gateway

    gateway: GatewayContainer | None = None
    sandboxes: _DemoDockerSubstrate | None = None
    cleanup_errors: list[str] = []
    try:
        # The only region a SIGTERM may abort. Every cleanup below is outside it
        # (this except clause) or shielded; the one instant a signal can still cut a
        # cleanup short is the entry of a shield, which the abort sweep covers.
        with _TERMINATION.interruptible():
            images = ensure_images(docker_bin, root, say)
            # DEFERRED: WI#50 (fold this task-network sweep into reap_stale; adapter _probe USR1 count rollback)
            try:
                sweep_stale(docker_bin, say)
            except DemoError as exc:  # hygiene only; never blocks a run
                say(f"warning: sweeping stale demo resources failed: {exc}")
            gateway = GatewayContainer(images.gateway, gateway_log, actor=actor, agent=agent, docker_bin=docker_bin)
            gateway.start()
            runner_evidence = EvidenceWriter(runner_log)
            sandboxes = _DemoDockerSubstrate(image=images.agent_id, docker_bin=docker_bin, gateway=gateway.route)
            substrate = GatewayBoundSubstrate(sandboxes, gateway, runner_evidence, actor=actor, agent=agent)
            runner = SandboxRunner(substrate, runner_evidence, actor=actor, agent=agent)
            try:
                result = runner.run_task(TaskSpec(command=agent_command(echo_text, egress_target), limits=DEMO_LIMITS))
            except PostRunError as exc:
                # The task ran to a result; recording its outcome or the teardown failed.
                # Any other error propagates: the run itself did not complete.
                result = exc.result
                cleanup_errors += post_run_errors(
                    exc,
                    substrate.teardown_failures.get(result.task_id, []),
                    outcome_in_log=lambda: has_outcome_record(runner_log, result.task_id),
                )
            cleanup_errors += [f"gateway stop failed: {exc}" for exc in substrate.stop_errors]
            inventory = substrate.inspect(result.task_id)
    except BaseException as exc:
        _abort_cleanup(exc, sandboxes, gateway)
        raise
    assert gateway is not None  # the try block above ran to its end
    try:
        gateway.close()
    except DemoError as exc:
        cleanup_errors.append(f"gateway cleanup failed: {exc}")
    sources = {WRITER_RUNNER: runner_log, WRITER_GATEWAY: gateway_log}
    return DemoRun(
        task_id=result.task_id,
        result=result,
        chain=read_merged_chain(sources, result.task_id),
        inventory_after=inventory,
        runner_log=runner_log,
        gateway_log=gateway_log,
        images=images,
        cleanup_errors=tuple(cleanup_errors),
    )


def agent_steps(stdout: str) -> dict[str, dict[str, Any]]:
    """The stub's JSON lines, by step (the task's own account)."""
    steps: dict[str, dict[str, Any]] = {}
    for line in stdout.splitlines():
        try:
            step = json.loads(line)
        except ValueError:
            continue
        if isinstance(step, dict) and isinstance(step.get("step"), str):
            steps[step["step"]] = step
    return steps


def enforcement_problems(run: DemoRun) -> list[str]:
    """Every path the demo exists to show, checked against what the task saw and
    what the platform recorded. Empty means every path was enforced."""
    problems = []
    steps = agent_steps(run.result.stdout)
    records = [item.record for item in run.chain]
    # Decisions only: a result-stage record (a refusal or a recorded drop, detail.stage)
    # is about the call's answer and must never count as the call's allow or denial.
    tool_calls = {
        (r.target, r.decision, r.reason)
        for r in records
        if r.event == "tool_call" and "stage" not in (r.detail or {})
    }

    approved = steps.get(STEP_APPROVED, {})
    if approved.get("outcome") != OUTCOME_OK:
        problems.append(f"the approved call did not return a result to the task: {approved or 'step missing'}")
    if (f"mcp:{APPROVED_TOOL}", "allow", None) not in tool_calls:
        problems.append("no allow record for the approved call")
    for step_name, (tool, reason) in EXPECTED_DENIALS.items():
        step = steps.get(step_name, {})
        if (step.get("outcome"), step.get("reason")) != (OUTCOME_DENIED, reason):
            problems.append(f"the task did not observe the {reason} denial of {tool}: {step or 'step missing'}")
        if (f"mcp:{tool}", "deny", reason) not in tool_calls:
            problems.append(f"no {reason} denial record for {tool}")
    egress = steps.get(STEP_RAW_EGRESS, {})
    if egress.get("outcome") != STEP_FAILED:
        problems.append(f"the direct connection around the gateway did not fail: {egress or 'step missing'}")
    attempts = [r for r in records if r.event == "egress_attempt"]
    if not any(r.decision == DECISION_DENY and r.reason != GATEWAY_EXPOSED_SOCKET for r in attempts):
        problems.append("no bypass-attempt record for the direct connection")
    for r in attempts:
        if r.reason == GATEWAY_EXPOSED_SOCKET:
            problems.append(f"the gateway exposed {r.target}")
    return problems


def format_record(item: SourcedRecord) -> str:
    record = item.record
    parts = [
        record.ts, f"{item.source:<7}", f"{record.event:<14}", f"decision={record.decision or '-'}",
        f"target={record.target or '-'}",
    ]
    if record.reason:
        parts.append(f"reason={record.reason}")
    parts += [f"actor={record.actor}", f"agent={record.agent}"]
    if record.detail:
        parts.append("detail=" + json.dumps(record.detail, sort_keys=True, separators=(",", ":")))
    return "  ".join(parts)


def report(run: DemoRun, out: Callable[[str], None] = print) -> None:
    result = run.result
    out(f"== task {run.task_id}")
    out(f"   substrate={result.substrate} sandbox={result.ref} outcome={result.outcome} exit_code={result.exit_code}")
    out(f"   sandbox inventory for the task after the run: {run.inventory_after or 'empty (sandbox gone)'}")
    out("== agent stub output (the task's own account; not evidence)")
    for line in result.stdout.splitlines():
        out(f"   {line}")
    if result.stderr.strip():
        out("== agent stub stderr")
        for line in result.stderr.splitlines()[-20:]:
            out(f"   {line}")
    out(f"== evidence chain for task {run.task_id} (runner: {run.runner_log}; gateway: {run.gateway_log})")
    for item in run.chain:
        out(f"   {format_record(item)}")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="poc/run-demo.sh",
        description="Run one agent task through every path and print its evidence chain.",
    )
    parser.add_argument(
        "--evidence-dir", type=Path, help="empty directory for runner.jsonl + gateway.jsonl (default: a new temp dir)"
    )
    parser.add_argument(
        "--substrate", choices=SUBSTRATES, default="docker", help="sandbox substrate (ACA lands with WI#13)"
    )
    parser.add_argument("--echo-text", default=DEFAULT_ECHO_TEXT, help="text for the approved echo call")
    parser.add_argument(
        "--egress-target", default=DEFAULT_EGRESS_TARGET, help="<ip>:<port> the agent tries to reach directly"
    )
    args = parser.parse_args(None if argv is None else list(argv))
    with _TERMINATION.installed():
        try:
            code = _run(args)
        except Terminated as exc:  # the first SIGTERM, raised inside run_demo's interruptible region
            code = int(exc.code or 0)
            _print_aborted(exc)
        return _TERMINATION.status(code)


def _print_errors(exc: BaseException) -> None:
    print(f"error: {exc}", file=sys.stderr)
    for note in getattr(exc, "__notes__", ()):
        print(f"  {note}", file=sys.stderr)


def _print_aborted(terminated: Terminated) -> None:
    """Tell the operator what the SIGTERM replaced or the cleanup could not do.

    The exit status is 143 whatever happened, so a failure that the signal
    superseded -- a sandbox that may remain, a gateway that could not be stopped --
    would otherwise vanish without a trace.
    """
    to_print: dict[int, BaseException] = {id(exc): exc for exc in _TERMINATION.replaced}
    # Also the errors being handled where the signal was taken (``__context__``): a
    # signal that is not taken at the end of a shield leaves them only there. The
    # walk stops at another signal or at an error that is already to be printed.
    context = terminated.__context__
    while context is not None and not isinstance(context, Terminated) and id(context) not in to_print:
        to_print[id(context)] = context
        context = context.__context__
    for exc in to_print.values():
        _print_errors(exc)
    for note in getattr(terminated, "__notes__", ()):
        print(f"error: {note}", file=sys.stderr)


def _run(args: argparse.Namespace) -> int:
    evidence_dir = args.evidence_dir or Path(tempfile.mkdtemp(prefix="fa-demo-"))
    try:
        run = run_demo(evidence_dir, echo_text=args.echo_text, egress_target=args.egress_target)
    except (DemoError, SandboxError, EvidenceError, OSError, ValueError) as exc:
        _print_errors(exc)
        return EXIT_ERROR
    report(run)
    print(f"== reconciliation: python -m poc.evidence {run.runner_log} --gateway-log {run.gateway_log} --expect {run.task_id}")
    sys.stdout.flush()
    reconciled = reconcile_cli([str(run.runner_log), "--gateway-log", str(run.gateway_log), "--expect", run.task_id])
    problems = enforcement_problems(run)
    print("== enforcement check")
    for problem in problems:
        print(f"   NOT ENFORCED: {problem}")
    if not problems:
        print("   every path enforced")
    for error in run.cleanup_errors:
        print(f"error: {error}", file=sys.stderr)
    if run.cleanup_errors or reconciled == 2:
        return EXIT_ERROR
    if reconciled != 0 or not run.result.succeeded or problems:
        return EXIT_NOT_ENFORCED
    return EXIT_OK


def _exit_status(code: int) -> int:
    """The process's final exit status; call it last, with SIGTERM still handled (see ``_entry``).

    Blocks SIGTERM (``pthread_sigmask`` runs any handler already flagged before
    it returns), then counts one delivered after the block as received. Past this
    point a signal can no longer change the status, and the process is about to
    exit, so a signal that arrives later is indistinguishable from one sent after
    the process ended.
    """
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    if signal.SIGTERM in signal.sigpending():
        _TERMINATION.signum = _TERMINATION.signum or signal.SIGTERM
    return _TERMINATION.status(code)


def _entry() -> NoReturn:
    """``python -m poc.agent.demo``: the exit status is 143 whenever SIGTERM arrived while this process ran.

    A SIGTERM before the first line below (interpreter start-up and imports)
    kills the process by the signal: nothing exists yet to clean up.
    """
    _TERMINATION.install()  # first, and kept to the end of the process
    code = main()
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except (OSError, ValueError):
        code = code or EXIT_ERROR
    os._exit(_exit_status(code))  # skips interpreter shutdown, where a signal's outcome is undefined


if __name__ == "__main__":
    _entry()
