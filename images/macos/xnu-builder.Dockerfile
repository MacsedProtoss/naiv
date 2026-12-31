# Dedicated Isolated macOS XNU / Kernel Builder Image (100% Standard Docker Syntax)
#
# Builds a clean, reproducible macOS VM containing Xcode Command Line Tools (`macos:26.5-dev`)
# and your locally downloaded Apple Kernel Debug Kit (`KDK.dmg`) installed under
# `/Library/Developer/KDKs/`, without installing KDK or changing Xcode versions on your host Mac.
#
# Compliance note:
#   Apple's Kernel Debug Kit (KDK) is licensed under the Apple Developer Agreement and is NOT
#   redistributed by this repository. Download the KDK matching your macOS build directly from
#   https://developer.apple.com/download/more/ using your Apple Account and pass it as input.
#
# Usage:
#   1. Place `KDK_26.5_25F71.dmg` in a local directory (e.g. `~/Downloads/kdk/`).
#   2. Build the reusable `xnu-builder` image once:
#        naiv build -f images/macos/xnu-builder.Dockerfile \
#          --build-arg KDK_DMG=KDK_26.5_25F71.dmg \
#          -t macos:26.5-xnu-builder ~/Downloads/kdk
#   3. Link or compile custom kernels cleanly via `images/macos/kernel.Dockerfile`:
#        naiv build -f images/macos/kernel.Dockerfile \
#          --build-arg BASE_IMAGE=macos:26.5-desktop-minimal \
#          -t macos:26.5-desktop-naios .
ARG BASE_IMAGE=macos:26.5-dev
ARG KDK_DMG=KDK.dmg

FROM ${BASE_IMAGE}
ARG KDK_DMG

# Mount the developer-supplied KDK.dmg read-only via zero-copy `type=bind` so the raw `.dmg`
# is never duplicated into an OverlayBD layer.
RUN --mount=type=bind,source=${KDK_DMG},target=/tmp/KDK.dmg,ro \
    set -eu \
 && /bin/mkdir -p /tmp/kdk-mnt \
 && /usr/bin/hdiutil attach -nobrowse -readonly -mountpoint /tmp/kdk-mnt /tmp/KDK.dmg \
 && /usr/sbin/installer -pkg /tmp/kdk-mnt/KernelDebugKit.pkg -target / \
 && /usr/bin/hdiutil detach /tmp/kdk-mnt \
 && /bin/rmdir /tmp/kdk-mnt \
 && /bin/ls -ld /Library/Developer/KDKs/KDK_*.kdk
