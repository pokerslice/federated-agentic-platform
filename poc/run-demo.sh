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
# received SIGTERM (WI#42): whenever it arrives while the demo process runs, the
# status is 143 and the gateway, sandbox and task network are removed first. The
# script execs the demo, so the signal goes straight to it; a SIGTERM before the
# interpreter's first line (start-up, imports) kills it by the signal instead,
# when nothing exists yet to clean up.
#
# Needs: Docker running, Python 3.12+ ($PYTHON, default python3; standard
# library only on the host). The first run builds the demo images.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${root}${PYTHONPATH:+:${PYTHONPATH}}"
exec "${PYTHON:-python3}" -m poc.agent.demo "$@"
