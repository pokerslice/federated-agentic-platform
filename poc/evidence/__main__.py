"""Reconciliation CLI: ``python -m poc.evidence LOG [--gateway-log GLOG] [--expect TASK_ID ...]``.

With ``--gateway-log``, ``LOG`` is the sandbox runner's log and ``GLOG`` the MCP
gateway's: the chain is merged from both, and each record must come from the
writer that owns its event type (runner: admission, egress_attempt, outcome;
gateway: tool_call), otherwise it is a ``wrong_writer`` finding.

Exit status: 0 the log reconciles; 1 reconciliation findings (printed one per
line on stdout); 2 usage error or a log cannot be read.
"""

from __future__ import annotations

import argparse
import sys

from .reconcile import WRITER_GATEWAY, WRITER_RUNNER, reconcile_file, reconcile_sources

EXIT_RECONCILED = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.evidence", description="Reconcile a JSONL evidence log.")
    parser.add_argument("log", help="path to the JSONL evidence log (the runner's log with --gateway-log)")
    parser.add_argument(
        "--gateway-log",
        metavar="GLOG",
        help="the MCP gateway's own log; enables per-writer reconciliation of LOG + GLOG",
    )
    parser.add_argument(
        "--expect",
        action="append",
        metavar="TASK_ID",
        help="task id that must have a complete chain (repeatable); narrows the known task ids",
    )
    args = parser.parse_args(argv)

    try:
        if args.gateway_log is None:
            findings = reconcile_file(args.log, expected_task_ids=args.expect)
        else:
            sources = {WRITER_RUNNER: args.log, WRITER_GATEWAY: args.gateway_log}
            findings = reconcile_sources(sources, expected_task_ids=args.expect)
    except OSError as exc:
        print(f"error: cannot read evidence log: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if findings:
        for finding in findings:
            print(finding)
        print(f"NOT RECONCILED: {len(findings)} finding(s)", file=sys.stderr)
        return EXIT_FINDINGS
    print("reconciled")
    return EXIT_RECONCILED


if __name__ == "__main__":
    sys.exit(main())
