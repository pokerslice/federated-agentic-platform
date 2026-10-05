# Demo images for the end-to-end run (WI#11). Build context: the repo root.
#
#   --target agent    the agent stub, run inside a sandbox by the Docker
#                     substrate: poc/agent's stub files only. No gateway code,
#                     no catalogue, no credentials.
#   --target gateway  the MCP gateway (python -m poc.gateway), the catalogue and
#                     the catalogued demo server it launches over stdio, plus
#                     the evidence writer and the two sandbox modules the
#                     gateway imports. Nothing else from poc/.
#
# Every COPY names its files one by one, so a stray or untracked file next to
# them never enters an image. poc/agent/demo.py lists the same files
# (AGENT_FILES, GATEWAY_FILES), tags the images with a digest of exactly them,
# and tests/test_demo.py keeps this Dockerfile, its .dockerignore and those
# lists equal. No `# syntax=` line: the builder's own Dockerfile frontend is
# used, so no frontend image is pulled at build time.
#
# The sandbox substrate needs a POSIX sh (with trap and read) and sleep in the
# agent image; the Debian base provides both.

FROM python:3.12-slim@sha256:02108f5d322dd89f1c9e552442c25acb0543dfdbc455693a5599624f20d9155d AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app
COPY poc/agent/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt
WORKDIR /app

FROM base AS agent
COPY poc/agent/__init__.py poc/agent/__main__.py poc/agent/plan.py poc/agent/stub.py /app/poc/agent/
# Byte-compile at build time: the sandbox rootfs is read-only.
RUN python -m compileall -q /app/poc
USER 10001:10001

FROM base AS gateway
COPY catalogue/mcp-catalogue.json /app/catalogue/
COPY poc/evidence/__init__.py poc/evidence/log.py poc/evidence/reconcile.py poc/evidence/schema.py /app/poc/evidence/
COPY poc/gateway/__init__.py poc/gateway/__main__.py poc/gateway/catalogue.py poc/gateway/demo_server.py poc/gateway/gateway.py /app/poc/gateway/
COPY poc/sandbox/__init__.py poc/sandbox/runner.py poc/sandbox/substrate.py /app/poc/sandbox/
RUN python -m compileall -q /app/poc
USER 10002:10002
