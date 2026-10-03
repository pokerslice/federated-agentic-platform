"""Reconciliation CLI: ``python -m poc.evidence LOG [--expect TASK_ID ...]``.

Exit status: 0 the log reconciles; 1 reconciliation findings (printed one per
line on stdout); 2 usage error or the log cannot be read.
"""

from __future__ import annotations

import argparse
import sys

from .reconcile import reconcile_file

EXIT_RECONCILED = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m poc.evidence", description="Reconcile a JSONL evidence log.")
    parser.add_argument("log", help="path to the JSONL evidence log")
    parser.add_argument(
        "--expect",
        action="append",
        metavar="TASK_ID",
        help="task id that must have a complete chain (repeatable); narrows the known task ids",
    )
    args = parser.parse_args(argv)

    try:
        findings = reconcile_file(args.log, expected_task_ids=args.expect)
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
