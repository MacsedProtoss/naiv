# syntax=ghcr.io/nai-vm/syntax:1
# Build/link a custom `naios-xnu` kernel inside an isolated macOS Xcode Builder VM and attach
# it to ANY existing macOS image as a detached ~20 MiB `kernel` OCI layer (0 bytes disk rebuild!).
#
# Usage:
#   naiv build -f images/macos/kernel.Dockerfile \
#     --build-arg BASE_IMAGE=macos:26.5-gui-base \
#     -t macos:26.5-gui-naios .
ARG BASE_IMAGE=macos:26.5-gui-base
ARG XNU_BUILDER=macos:26.5-xnu-builder
ARG STOCK_IMAGE=macos:26.5-base
ARG OS_BUILD=26.5-25F71
ARG XNU_BRANCH=naios-26.5

FROM ${XNU_BUILDER} AS build-kernel
ARG STOCK_IMAGE
ARG OS_BUILD
ARG XNU_BRANCH
RUN --mount=type=bind,from=${STOCK_IMAGE},source=/System/Volumes/Preboot,target=/mnt/preboot,ro \
    /bin/mkdir -p /tmp/nai-out \
 && nai-kernel build "${OS_BUILD}" --prebuilt-objects --branch "${XNU_BRANCH}" \
      --out /tmp/nai-out/kernelcache.im4p

FROM scratch AS custom-kernel-image
IMPORT --from=${BASE_IMAGE}
IMPORT --from=build-kernel kernel=/tmp/nai-out/kernelcache.im4p
LABEL org.naios.kernel.type="naios-xnu" \
      org.naios.boot_args="amfi_get_out_of_my_way=1 naios.unsealed_ssv=1 naios.free_page_report=1 naios.file_cache_max_mb=128 serial=3"
