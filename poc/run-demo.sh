#!/usr/bin/env bash
# Run one agent task end to end and print its evidence chain (WI#11).
#
#   bash poc/run-demo.sh [--evidence-dir DIR] [--substrate docker]
#                        [--echo-text TEXT] [--egress-target IP:PORT]
#
# The agent stub runs in a fresh Docker sandbox on a gateway-only network and
# tries an approved MCP call, an uncatalogued server, an unregistered tool and a
# direct connection around the gateway. The script then prints the task's
# evidence chain (merged from the runner's and the gateway's logs), the
# reconciliation result and an enforcement check. Exit status: 0 the task
# completed, its chain reconciles and every path was enforced; 1 any of those
# did not hold; 2 setup, evidence reading or cleanup failed; 143 the wrapper
# received SIGTERM (WI#42): the gateway, sandbox and task network are removed
# first, and the status is 143 for a signal that arrives while the demo process
# runs up to its last check of the pending signals just before it exits. The
# script execs the demo, so the signal goes straight to it. A SIGTERM before the
# interpreter's first line (start-up, imports) kills it by the signal instead,
# when nothing exists yet to clean up; one after that last check cannot be told
# apart from one sent after the process ended.
#
# Needs: Docker running, Python 3.12+ ($PYTHON, default python3; standard
# library only on the host). The first run builds the demo images.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${root}${PYTHONPATH:+:${PYTHONPATH}}"
exec "${PYTHON:-python3}" -m poc.agent.demo "$@"
