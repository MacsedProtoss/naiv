# syntax=nai/dockerfile:1
# Build a standalone read-only APFS data disk OCI image (e.g. iOS Simulator Runtime or shared SDK)
# using the ultra-fast `apfs-builder` VM, then mount zero-copy into any VM via:
#   nai run --mount type=image,src=ios-sim:26.5,dst=/Library/Developer/CoreSimulator/Volumes,ro <vm>
ARG BUILDER_IMAGE=macos:26.5-apfs-builder
ARG DISK_SIZE=32G
ARG VOLUME_NAME=Simulators

FROM ${BUILDER_IMAGE} AS builder
ARG DISK_SIZE
ARG VOLUME_NAME
COPY sim-runtime/ /tmp/sim-src/
RUN --mount=type=disk,id=data,size=${DISK_SIZE} \
    /sbin/newfs_apfs -v "${VOLUME_NAME}" "$NAI_DISK_DATA" \
 && /bin/mkdir -p /tmp/sim-mnt \
 && /sbin/mount -t apfs -o nobrowse "$NAI_DISK_DATA" /tmp/sim-mnt \
 && /bin/cp -R /tmp/sim-src/. /tmp/sim-mnt/ \
 && /sbin/umount /tmp/sim-mnt \
 && /sbin/fsck_apfs -n "$NAI_DISK_DATA"

FROM scratch AS data-disk
IMPORT --from=builder disk=data kind=data-disk
