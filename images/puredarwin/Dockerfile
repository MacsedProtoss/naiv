# syntax=ghcr.io/nai-vm/syntax:1
# Pure open-source PureDarwin arm64 NaiVirt image builder (zero Apple binaries, zero macOS image required).
#
# Prerequisites (one-time bootstrap via `images/puredarwin/prepare-base.sh`):
#   Build context contains:
#     - puredarwin-base.raw   (ext4 GPT disk with PureDarwin arm64-virt rootfs + nai-agent + nai-netinit)
#     - kernel                (PureDarwin arm64 MH_FILESET Kernel Collection)
#
# Usage:
#   naiv build -f images/puredarwin/Dockerfile --target minimal -t puredarwin:minimal <context-dir>
#   naiv build -f images/puredarwin/Dockerfile --target dev     -t puredarwin:dev     <context-dir>

# ── Stage 0: Zero-VM Host-Side Base Assembly (zero macOS image, zero aux.img/ECID) ──
FROM scratch AS base
IMPORT machine=nai-virt-arm64-v1 fs=ext4 disk=puredarwin-base.raw kernel=kernel
LABEL org.naios.variant="puredarwin-base" \
      org.naios.kernel.type="puredarwin-xnu" \
      org.naios.boot_args="-v debug=0x218 -nogzalloc_mode keepsyms=1 serial=3 no_interrupt_masked_debug=1 slto_us=10000000 tlto_us=10000000"

# ── Stage 1: Minimal Headless PureDarwin NaiVirt (runs inside real PureDarwin DirectKernel VM) ──
FROM base AS minimal
LABEL org.naios.variant="puredarwin-minimal" \
      org.opencontainers.image.title="PureDarwin Minimal (arm64)" \
      org.opencontainers.image.licenses="APSL-2.0 AND MIT AND BSD-2-Clause"
RUN /bin/sh -c ' \
    set -eu; \
    /bin/mkdir -p /etc /workspace /var/log; \
    printf "PureDarwin arm64 on nai-vmm (100%% open-source, DirectKernel + ext4)\n" > /etc/motd; \
    /bin/uname -a > /etc/puredarwin-release; \
    test ! -d /System/Library/CoreServices/Finder.app; \
    test ! -f /System/Volumes/Preboot/boot-policy; \
    /bin/rm -rf /tmp/* /var/tmp/* 2>/dev/null || true \
'
WORKDIR /workspace

# ── Stage 2: Dev / Self-Hosting Verification Layer ──
FROM minimal AS dev
LABEL org.naios.variant="puredarwin-dev"
ENV PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
RUN /bin/sh -c ' \
    set -eu; \
    /bin/mkdir -p /usr/local/share/nai; \
    /bin/cat /etc/puredarwin-release > /usr/local/share/nai/build-verified.txt; \
    /sbin/ifconfig en0 >> /usr/local/share/nai/build-verified.txt \
'
