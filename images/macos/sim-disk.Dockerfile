# syntax=ghcr.io/nai-vm/syntax:1
# Build a standalone read-only APFS data disk OCI image (e.g. iOS Simulator Runtime or shared SDK)
# using the ultra-fast `apfs-builder` VM, then mount zero-copy into any VM via:
#   naiv run --mount type=image,src=ios-sim:26.5,dst=/Library/Developer/CoreSimulator/Volumes,ro <vm>
ARG BUILDER_IMAGE=macos:26.5-apfs-builder
ARG DISK_SIZE=32G
ARG VOLUME_NAME=Simulators

FROM ${BUILDER_IMAGE} AS builder
ARG DISK_SIZE
ARG VOLUME_NAME
COPY sim-runtime/ /var/db/nai-build/sim-src/
RUN --mount=type=disk,id=data,size=${DISK_SIZE} \
    set -eu; \
    /sbin/newfs_apfs -v "${VOLUME_NAME}" "$NAI_DISK_DATA"; \
    VOL_DEV=""; \
    for _ in 1 2 3 4 5 6 7 8 9 10; do \
      IN_DEV=0; \
      /usr/sbin/ioreg -r -c AppleVirtIOBlockStorageDevice -l > /tmp/.sim-ioreg.txt; \
      while IFS= read -r line; do \
        case "$line" in *"<class AppleVirtIOBlockStorageDevice"*) IN_DEV=0 ;; esac; \
        case "$line" in *'"BSD Name" = "'"${NAI_DISK_DATA#/dev/}"'"'*) IN_DEV=1 ;; esac; \
        if [ "$IN_DEV" -ne 1 ]; then continue; fi; \
        case "$line" in \
          *"<class AppleAPFSVolume,"*) IN_VOL=1 ;; \
          *"+-o "*) IN_VOL=0 ;; \
          *'"BSD Name" = "disk'*) \
            if [ "${IN_VOL:-0}" -eq 1 ]; then \
              v="${line#*\"BSD Name\" = \"}"; VOL_DEV="/dev/${v%%\"*}"; break; \
            fi ;; \
        esac; \
      done < /tmp/.sim-ioreg.txt; \
      [ -n "$VOL_DEV" ] && break; \
      /bin/sleep 0.3; \
    done; \
    /bin/rm -f /tmp/.sim-ioreg.txt; \
    test -n "$VOL_DEV"; \
    /bin/mkdir -p /tmp/sim-mnt; \
    /sbin/mount -t apfs -o nobrowse "$VOL_DEV" /tmp/sim-mnt; \
    /bin/cp -R /var/db/nai-build/sim-src/. /tmp/sim-mnt/; \
    /sbin/umount /tmp/sim-mnt; \
    /sbin/fsck_apfs -n "$VOL_DEV"

FROM scratch AS data-disk
IMPORT --from=builder disk=data kind=data-disk
