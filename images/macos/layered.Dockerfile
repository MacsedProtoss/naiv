# syntax=nai/dockerfile:1
# Multi-stage declarative macOS rootfs builder producing 4 shared-base targets from a single
# Stock base (`macos:26.5-base`):
#   --target headless         -> L0 preboot + L1 core (CLI / CI / code-agent sandboxes)
#   --target apfs-builder     -> L0 + L1 + L1b apfs-tools (~2-3s boot headless APFS builder)
#   --target gui-base         -> L0 + L1 + L2 pure WindowServer runtime (no Dock/Finder/Terminal)
#   --target desktop-minimal  -> L0 + L1 + L2 interactive minimal desktop (Finder + Dock + Terminal)
#
# Usage (after one-time `nai image init macos:26.5`):
#   nai build -f images/macos/layered.Dockerfile --target headless        --kernel naios -t macos:26.5-headless images/macos
#   nai build -f images/macos/layered.Dockerfile --target apfs-builder    --kernel naios -t macos:26.5-apfs-builder images/macos
#   nai build -f images/macos/layered.Dockerfile --target gui-base        --kernel naios -t macos:26.5-gui-base images/macos
#   nai build -f images/macos/layered.Dockerfile --target desktop-minimal --kernel naios -t macos:26.5-desktop-minimal images/macos
ARG BASE_IMAGE=macos:26.5-base
ARG DISK_SIZE=64G
ARG STRIP_ROSETTA=true

FROM ${BASE_IMAGE} AS builder

# ── Stage 1: Layer 0 — Preboot + Cryptexes/OS + ISC (100% shared across all targets) ──
FROM builder AS l0-preboot
ARG DISK_SIZE
ARG STRIP_ROSETTA
RUN --mount=type=disk,id=preboot,size=${DISK_SIZE} \
    /bin/mkdir -p /out \
 && /usr/bin/nai-mkrootfs stage-preboot \
      --source-live-root \
      --target-disk "$NAI_DISK_PREBOOT" \
      --target-is-block-dev \
      --strip-rosetta="${STRIP_ROSETTA}" \
      --meta-out /out/lineage.json

# ── Stage 2: Layer 1 — Headless Core (CoW-cloned from l0-preboot) ──
FROM builder AS l1-core
ARG STRIP_ROSETTA
COPY profiles/core.toml /tmp/core.toml
RUN --mount=type=disk,id=core,from=l0-preboot:preboot,mode=cow \
    /usr/bin/nai-mkrootfs stage-core \
      --source-live-root \
      --target-disk "$NAI_DISK_CORE" \
      --target-is-block-dev \
      --profile /tmp/core.toml \
      --agent-bin /Library/Application\ Support/nai/nai-agent \
      --strip-rosetta="${STRIP_ROSETTA}"

# ── Stage 2b: Layer 1b — Ultra-fast APFS Headless Builder (~25 MiB delta over core) ──
FROM builder AS l1-apfs-builder
ARG STRIP_ROSETTA
COPY features/apfs-tools /tmp/feat-apfs
RUN --mount=type=disk,id=bldr,from=l1-core:core,mode=cow \
    /usr/bin/nai-mkrootfs stage-addon \
      --source-live-root \
      --target-disk "$NAI_DISK_BLDR" \
      --target-is-block-dev \
      --feature /tmp/feat-apfs \
      --strip-rosetta="${STRIP_ROSETTA}"

# ── Stage 3a: Layer 2 — Pure Graphical Runtime (`gui-base`, no Dock/Finder/Terminal) ──
FROM builder AS l2-gui-base
ARG STRIP_ROSETTA
ARG GUI_USER=nai
ARG GUI_PASSWORD=nai
COPY profiles/gui-base.toml /tmp/gui-base.toml
RUN --mount=type=disk,id=gui,from=l1-core:core,mode=cow \
    /usr/bin/nai-mkrootfs stage-gui \
      --source-live-root \
      --target-disk "$NAI_DISK_GUI" \
      --target-is-block-dev \
      --profile /tmp/gui-base.toml \
      --agent-bin /Library/Application\ Support/nai/nai-agent \
      --user "${GUI_USER}" \
      --password "${GUI_PASSWORD}" \
      --strip-rosetta="${STRIP_ROSETTA}"

# ── Stage 3b: Layer 2 — Minimal Interactive Desktop (`desktop-minimal`, Finder + Dock + Terminal) ──
FROM builder AS l2-desktop-minimal
ARG STRIP_ROSETTA
ARG GUI_USER=nai
ARG GUI_PASSWORD=nai
COPY profiles/desktop-minimal.toml /tmp/desktop-minimal.toml
RUN --mount=type=disk,id=desktop,from=l1-core:core,mode=cow \
    /usr/bin/nai-mkrootfs stage-gui \
      --source-live-root \
      --target-disk "$NAI_DISK_DESKTOP" \
      --target-is-block-dev \
      --profile /tmp/desktop-minimal.toml \
      --agent-bin /Library/Application\ Support/nai/nai-agent \
      --user "${GUI_USER}" \
      --password "${GUI_PASSWORD}" \
      --strip-rosetta="${STRIP_ROSETTA}"

# ── Zero-VM Host-Side OverlayBD Assembly Targets ──
FROM scratch AS headless
IMPORT --from=l0-preboot disk=preboot lineage=/out/lineage.json
IMPORT --from=l1-core    disk=core    diff-base=l0-preboot:preboot
LABEL org.naios.variant="minimal" org.naios.profile="macos-headless"

FROM scratch AS apfs-builder
IMPORT --from=l0-preboot      disk=preboot lineage=/out/lineage.json
IMPORT --from=l1-core         disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l1-apfs-builder disk=bldr    diff-base=l1-core:core
LABEL org.naios.variant="minimal" org.naios.profile="macos-headless"

FROM scratch AS gui-base
IMPORT --from=l0-preboot  disk=preboot lineage=/out/lineage.json
IMPORT --from=l1-core     disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l2-gui-base disk=gui     diff-base=l1-core:core
LABEL org.naios.variant="minimal" org.naios.profile="macos-gui"

FROM scratch AS desktop-minimal
IMPORT --from=l0-preboot         disk=preboot lineage=/out/lineage.json
IMPORT --from=l1-core            disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l2-desktop-minimal disk=desktop diff-base=l1-core:core
LABEL org.naios.variant="minimal" org.naios.profile="macos-gui"
