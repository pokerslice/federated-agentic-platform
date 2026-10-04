"""Serve the gateway: ``python -m poc.gateway --evidence-log LOG --task-id ID [...]``.

The gateway listens for MCP streamable HTTP on one TCP port (path ``/mcp``),
which is the shape a sandbox ``GatewayRoute(container, port)`` expects. The
session is bound to one task, given on the command line, so every decision is
recorded against that task id. The task cannot assert an identity of its own.

Once it is listening, one line goes to stdout:
``listening <host>:<port> catalogue=<version> sha256=<digest>``.
``--port 0`` picks a free port. Exit status 2 means the catalogue could not be
loaded: the gateway never serves a catalogue it cannot fully validate.
"""

from __future__ import annotations

import argparse
import socket
import sys

import uvicorn

from ..evidence import EvidenceWriter
from ..sandbox.runner import DEFAULT_ACTOR, DEFAULT_AGENT
from .catalogue import DEFAULT_CATALOGUE_PATH, CatalogueError, load_catalogue
from .gateway import McpGateway, TaskContext

EXIT_CATALOGUE = 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.gateway", description="Serve the MCP gateway.")
    parser.add_argument("--catalogue", default=str(DEFAULT_CATALOGUE_PATH), help="approved catalogue JSON")
    parser.add_argument("--evidence-log", required=True, help="JSONL evidence log to append decisions to")
    parser.add_argument("--task-id", required=True, help="the task this gateway session serves")
    parser.add_argument("--actor", default=DEFAULT_ACTOR)
    parser.add_argument("--agent", default=DEFAULT_AGENT)
    parser.add_argument("--host", default="127.0.0.1", help="listen address (0.0.0.0 inside a gateway container)")
    parser.add_argument("--port", type=int, default=8080, help="TCP port; 0 picks a free one")
    args = parser.parse_args(argv)

    try:
        catalogue = load_catalogue(args.catalogue)
    except CatalogueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_CATALOGUE
    task = TaskContext(task_id=args.task_id, actor=args.actor, agent=args.agent)
    gateway = McpGateway(catalogue, EvidenceWriter(args.evidence_log))
    app = gateway.streamable_http_app(task, host=args.host)

    sock = socket.create_server((args.host, args.port))
    host, port = sock.getsockname()[:2]
    print(f"listening {host}:{port} catalogue={catalogue.version} sha256={catalogue.sha256}", flush=True)
    uvicorn.Server(uvicorn.Config(app, log_level="warning")).run(sockets=[sock])
    return 0


if __name__ == "__main__":
    sys.exit(main())
