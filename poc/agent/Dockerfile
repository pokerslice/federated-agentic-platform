# Demo images for the end-to-end run (WI#11). Build context: the repo root.
#
#   --target agent    the agent stub, run inside a sandbox by the Docker
#                     substrate: poc/agent's stub files only. No gateway code,
#                     no catalogue, no credentials.
#   --target gateway  the MCP gateway (python -m poc.gateway), the catalogue and
#                     the catalogued demo server it launches over stdio, plus
#                     the evidence writer. Nothing else from poc/.
#
# Every install names its files one by one, so a stray or untracked file next
# to them never enters an image. poc/agent/demo.py lists the same files
# (AGENT_FILES, GATEWAY_FILES), tags the images with a digest of exactly them,
# and tests/test_demo.py keeps this Dockerfile, its .dockerignore and those
# lists equal. No `# syntax=` line: the pinned BuildKit's own Dockerfile
# frontend is used, so no frontend image is pulled at build time.
#
# Reproducible (WI#43): one set of build inputs gives one image id per platform,
# on every build, on every host with the classic image store (see
# docs/poc-design.md, "Image allowlist"). catalogue/images.json approves the
# agent image by that id. Build only through poc/agent/demo.py (build_command):
# it passes the fixed SOURCE_DATE_EPOCH that the staging stages require, which
# also fixes every timestamp in the image config and history. What makes it
# reproducible here:
#
#   * The pinned BuildKit (demo.BUILDKIT_IMAGE, a buildx docker-container
#     builder) writes every layer tarball itself and the engine only loads the
#     result, so the engine's storage driver and its diff mode (overlay2 native
#     or naive diff, vfs) never shape a layer. The engine's built-in builder
#     took each layer from the storage driver's diff, and a naive diff wrote
#     the same files as a different tarball, so a different id.
#   * The base is pinned by index digest; the builder picks the platform's
#     manifest from it. The wheels are pinned by hash, binary only.
#   * Nothing an image adds comes from a context COPY or a RUN in the final
#     stage. A context COPY keeps each source file's mtime and stamps the
#     directory it writes into with the build time; a RUN can leave copied-up
#     directories behind (the /etc/hosts mount stub, temporary files). Instead
#     the staging stages assemble, under /out, exactly the files an image adds,
#     with fixed modes (umask 0022, install -m), owned by root, and with every
#     mtime set to SOURCE_DATE_EPOCH. The final stage takes /out in one
#     COPY --from, which copies those modes and times, so the image's own layer
#     holds only that tree.
#   * No .pyc is written at build time (pip --no-compile, no compileall):
#     bytecode is not reproducible across builds. The sandbox and gateway
#     rootfs are read-only, so Python compiles in memory at every start.
#   * The context reaches the staging stages as a read-only bind mount
#     (filtered by Dockerfile.dockerignore), never as a layer.
#   * The default build attestations are off (demo.py: --provenance=false
#     --sbom=false); they would carry build times. The exporter also clamps
#     any later mtime in a layer this build writes to SOURCE_DATE_EPOCH
#     (rewrite-timestamp=true); with the staging below that changes nothing
#     today, and it guards a future step that forgets to.
#
# The sandbox substrate needs a POSIX sh (with trap and read) and sleep in the
# agent image; the Debian base provides both.

FROM python:3.12-slim@sha256:02108f5d322dd89f1c9e552442c25acb0543dfdbc455693a5599624f20d9155d AS base

# Staging: the pinned wheels, installed into the tree the images add.
FROM base AS deps
ARG SOURCE_DATE_EPOCH
RUN --mount=type=bind,target=/mnt \
    set -eu; : "${SOURCE_DATE_EPOCH:?build through poc.agent.demo.build_command}"; umask 0022; \
    pip install --no-cache-dir --no-compile --disable-pip-version-check --require-hashes --only-binary=:all: \
        --target /out/usr/local/lib/python3.12/site-packages -r /mnt/poc/agent/requirements.txt; \
    rm -rf /out/usr/local/lib/python3.12/site-packages/bin; \
    find /out -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

# Staging: the agent stub's files.
FROM deps AS agent-files
ARG SOURCE_DATE_EPOCH
RUN --mount=type=bind,target=/mnt \
    set -eu; : "${SOURCE_DATE_EPOCH:?build through poc.agent.demo.build_command}"; umask 0022; \
    install -d -m 0755 /out/app/poc/agent; \
    install -m 0644 /mnt/poc/agent/__init__.py /mnt/poc/agent/__main__.py /mnt/poc/agent/plan.py /mnt/poc/agent/stub.py /out/app/poc/agent/; \
    find /out -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

# Staging: the gateway's files.
FROM deps AS gateway-files
ARG SOURCE_DATE_EPOCH
RUN --mount=type=bind,target=/mnt \
    set -eu; : "${SOURCE_DATE_EPOCH:?build through poc.agent.demo.build_command}"; umask 0022; \
    install -d -m 0755 /out/app/catalogue /out/app/poc/evidence /out/app/poc/gateway; \
    install -m 0644 /mnt/catalogue/mcp-catalogue.json /out/app/catalogue/; \
    install -m 0644 /mnt/poc/evidence/__init__.py /mnt/poc/evidence/log.py /mnt/poc/evidence/reconcile.py /mnt/poc/evidence/schema.py /out/app/poc/evidence/; \
    install -m 0644 /mnt/poc/gateway/__init__.py /mnt/poc/gateway/__main__.py /mnt/poc/gateway/catalogue.py /mnt/poc/gateway/demo_server.py /mnt/poc/gateway/gateway.py /mnt/poc/gateway/upstream.py /out/app/poc/gateway/; \
    find /out -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

FROM base AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

FROM runtime AS agent
COPY --from=agent-files /out/ /
USER 10001:10001

FROM runtime AS gateway
COPY --from=gateway-files /out/ /
USER 10002:10002
