# syntax=ghcr.io/nai-vm/syntax:1
# Multi-stage declarative macOS rootfs builder producing 4 shared-base targets from a single
# Stock base (`macos:26.5-base`):
#   --target headless         -> L0 preboot + L1 core (CLI / CI / code-agent sandboxes)
#   --target apfs-builder     -> L0 + L1 + L1b apfs-tools (~2-3s boot headless APFS builder)
#   --target gui-base         -> L0 + L1 + L2 pure WindowServer runtime (no Dock/Finder/Terminal)
#   --target desktop-minimal  -> L0 + L1 + L2 interactive minimal desktop (Finder + Dock + Terminal)
#
# Usage (after one-time `naiv image init macos:26.5`):
#   naiv build -f images/macos/layered.Dockerfile --target headless        --kernel naios -t macos:26.5-headless images/macos
#   naiv build -f images/macos/layered.Dockerfile --target apfs-builder    --kernel naios -t macos:26.5-apfs-builder images/macos
#   naiv build -f images/macos/layered.Dockerfile --target gui-base        --kernel naios -t macos:26.5-gui-base images/macos
#   naiv build -f images/macos/layered.Dockerfile --target desktop-minimal --kernel naios -t macos:26.5-desktop-minimal images/macos
ARG BASE_IMAGE=macos:26.5-base
ARG DISK_SIZE=64G
ARG STRIP_ROSETTA=true

# ── Stage 1: Layer 0 — Preboot + Cryptexes/OS + ISC (100% shared across all targets) ──
FROM ${BASE_IMAGE} AS l0-preboot
ARG DISK_SIZE
ARG STRIP_ROSETTA
RUN --mount=type=bind,source=.,target=/tmp/ctx,ro \
    --mount=type=disk,id=preboot,size=${DISK_SIZE} \
    /bin/mkdir -p /tmp/nai-out \
 && /tmp/ctx/nai-mkrootfs stage-preboot \
      --source-live-root \
      --target-disk "$NAI_DISK_PREBOOT" \
      --target-is-block-dev \
      --strip-rosetta \
      --meta-out /tmp/nai-out/lineage.json

# ── Stage 2: Layer 1 — Headless Core (CoW-cloned from l0-preboot) ──
FROM ${BASE_IMAGE} AS l1-core
ARG STRIP_ROSETTA
COPY profiles/core.toml /tmp/core.toml
COPY --chmod=0755 nai-netinit /tmp/nai-netinit
RUN --mount=type=bind,source=.,target=/tmp/ctx,ro \
    --mount=type=disk,id=core,from=l0-preboot:preboot,mode=cow \
    /tmp/ctx/nai-mkrootfs stage-core \
      --source-live-root \
      --target-disk "$NAI_DISK_CORE" \
      --target-is-block-dev \
      --profile /tmp/core.toml \
      --agent-bin "/Library/Application Support/nai/nai-agent" \
      --netinit-bin /tmp/nai-netinit \
      --strip-rosetta

# ── Stage 2b: Layer 1b — Ultra-fast APFS Headless Builder (~3 MiB delta over core) ──
FROM ${BASE_IMAGE} AS l1-apfs-builder
ARG STRIP_ROSETTA
COPY features/apfs-tools /var/db/nai-build/feat-apfs
RUN --mount=type=bind,source=.,target=/tmp/ctx,ro \
    --mount=type=disk,id=bldr,from=l1-core:core,mode=cow \
    /tmp/ctx/nai-mkrootfs stage-addon \
      --source-live-root \
      --target-disk "$NAI_DISK_BLDR" \
      --target-is-block-dev \
      --feature /var/db/nai-build/feat-apfs \
      --strip-rosetta

# ── Stage 3a: Layer 2 — Pure Graphical Runtime (`gui-base`, no Dock/Finder/Terminal) ──
FROM ${BASE_IMAGE} AS l2-gui-base
ARG STRIP_ROSETTA
ARG GUI_USER=nai
ARG GUI_PASSWORD=password
COPY profiles/gui-base.toml /var/db/nai-build/gui-base.toml
COPY features/audio/feature.toml /var/db/nai-build/audio/feature.toml
COPY --chmod=0755 nai-netinit /tmp/nai-netinit
RUN --mount=type=bind,source=.,target=/tmp/ctx,ro \
    --mount=type=disk,id=gui,from=l1-core:core,mode=cow \
    /tmp/ctx/nai-mkrootfs stage-gui \
      --source-live-root \
      --target-disk "$NAI_DISK_GUI" \
      --target-is-block-dev \
      --profile /var/db/nai-build/gui-base.toml \
      --agent-bin "/Library/Application Support/nai/nai-agent" \
      --netinit-bin /tmp/nai-netinit \
      --user "${GUI_USER}" \
      --password "${GUI_PASSWORD}" \
      --strip-rosetta

# ── Stage 3b: Layer 2 — Minimal Interactive Desktop (`desktop-minimal`, Finder + Dock + Terminal) ──
FROM ${BASE_IMAGE} AS l2-desktop-minimal
ARG STRIP_ROSETTA
ARG GUI_USER=nai
ARG GUI_PASSWORD=password
COPY profiles/desktop-minimal.toml /var/db/nai-build/desktop-minimal.toml
COPY --chmod=0755 nai-netinit /tmp/nai-netinit
RUN --mount=type=bind,source=.,target=/tmp/ctx,ro \
    --mount=type=disk,id=desktop,from=l1-core:core,mode=cow \
    /tmp/ctx/nai-mkrootfs stage-gui \
      --source-live-root \
      --target-disk "$NAI_DISK_DESKTOP" \
      --target-is-block-dev \
      --profile /var/db/nai-build/desktop-minimal.toml \
      --agent-bin "/Library/Application Support/nai/nai-agent" \
      --netinit-bin /tmp/nai-netinit \
      --user "${GUI_USER}" \
      --password "${GUI_PASSWORD}" \
      --strip-rosetta

# ── Zero-VM Host-Side OverlayBD Assembly Targets ──
FROM scratch AS headless
IMPORT --from=l0-preboot disk=preboot lineage=/tmp/nai-out/lineage.json
IMPORT --from=l1-core    disk=core    diff-base=l0-preboot:preboot
LABEL org.naios.variant="minimal" \
      org.nai-vm.devices=[] \
      org.naios.boot_args="amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128"

FROM scratch AS apfs-builder
IMPORT --from=l0-preboot      disk=preboot lineage=/tmp/nai-out/lineage.json
IMPORT --from=l1-core         disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l1-apfs-builder disk=bldr    diff-base=l1-core:core
LABEL org.naios.variant="minimal" \
      org.nai-vm.devices=[] \
      org.naios.boot_args="amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128"

FROM scratch AS gui-base
IMPORT --from=l0-preboot  disk=preboot lineage=/tmp/nai-out/lineage.json
IMPORT --from=l1-core     disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l2-gui-base disk=gui     diff-base=l1-core:core
LABEL org.naios.variant="minimal" \
      org.nai-vm.devices='[{"type":"display"},{"type":"gpu"},{"type":"audio"},{"type":"camera"}]' \
      org.naios.boot_args="amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128"

FROM scratch AS desktop-minimal
IMPORT --from=l0-preboot         disk=preboot lineage=/tmp/nai-out/lineage.json
IMPORT --from=l1-core            disk=core    diff-base=l0-preboot:preboot
IMPORT --from=l2-desktop-minimal disk=desktop diff-base=l1-core:core
LABEL org.naios.variant="minimal" \
      org.nai-vm.devices='[{"type":"display"},{"type":"gpu"},{"type":"audio"},{"type":"camera"}]' \
      org.naios.boot_args="amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128"
