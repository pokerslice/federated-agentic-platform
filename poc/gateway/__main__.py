"""Serve the gateway: ``python -m poc.gateway --evidence-log LOG --task-id ID [...]``.

The gateway listens for MCP streamable HTTP on one TCP port (path ``/mcp``),
which is the shape a sandbox ``GatewayRoute(container, port)`` expects. The
session is bound to one task, given on the command line, so every decision is
recorded against that task id. The task cannot assert an identity of its own.

Once it is listening, one line goes to stdout:
``listening <host>:<port> catalogue=<version> sha256=<digest>``.
``--port 0`` picks a free port. Exit status 2 means the catalogue could not be
loaded: the gateway never serves a catalogue it cannot fully validate. With
``--catalogue-sha256 HEX`` it serves only a catalogue file with exactly that
SHA-256 (the demo runner passes the digest of the blob committed at ``HEAD``);
any other bytes, or a malformed pin, also exit 2. On shutdown the number of
evidence records that could not be written, if any, goes to stderr.
"""

from __future__ import annotations

import argparse
import socket
import sys

import uvicorn

from ..evidence import DEFAULT_ACTOR, DEFAULT_AGENT, EvidenceWriter
from .catalogue import DEFAULT_CATALOGUE_PATH, CatalogueError, load_catalogue
from .gateway import McpGateway, TaskContext

EXIT_CATALOGUE = 2
# Seconds uvicorn waits for in-flight requests on shutdown before it cancels them.
# Without a limit, a request whose shielded evidence write hangs (a stuck disk)
# would keep the process alive until SIGKILL. Kept well under the demo runner's
# stop timeout (poc/agent/demo.py GATEWAY_STOP_TIMEOUT_S = 15).
SHUTDOWN_GRACE_S = 5


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.gateway", description="Serve the MCP gateway.")
    parser.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH), help="approved catalogue JSON")
    parser.add_argument(
        "--catalogue-sha256",
        metavar="HEX",
        help="serve the catalogue only if its bytes have exactly this SHA-256 (64 lowercase hex digits)",
    )
    parser.add_argument("--evidence-log", required=True, help="JSONL evidence log to append decisions to")
    parser.add_argument("--task-id", required=True, help="the task this gateway session serves")
    parser.add_argument("--actor", default=DEFAULT_ACTOR)
    parser.add_argument("--agent", default=DEFAULT_AGENT)
    parser.add_argument("--host", default="127.0.0.1", help="listen address (0.0.0.0 inside a gateway container)")
    parser.add_argument("--port", type=int, default=8080, help="TCP port; 0 picks a free one")
    args = parser.parse_args(argv)

    try:
        catalogue = load_catalogue(args.catalogue, expected_sha256=args.catalogue_sha256)
    except CatalogueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CATALOGUE
    task = TaskContext(task_id=args.task_id, actor=args.actor, agent=args.agent)
    gateway = McpGateway(catalogue, EvidenceWriter(args.evidence_log))
    app = gateway.streamable_http_app(task, host=args.host)

    sock = socket.create_server((args.host, args.port))
    host, port = sock.getsockname()[:2]
    print(f"listening {host}:{port} catalogue={catalogue.version} sha256={catalogue.sha256}", flush=True)
    config = uvicorn.Config(app, log_level="warning", timeout_graceful_shutdown=SHUTDOWN_GRACE_S)
    uvicorn.Server(config).run(sockets=[sock])
    if gateway.evidence_write_failures:
        print(f"error: {gateway.evidence_write_failures} evidence record(s) could not be written", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
