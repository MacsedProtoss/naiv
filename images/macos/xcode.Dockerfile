# Official NAI macOS Xcode top-layer image (kept separate from `dev` so base layers stay compact).
#
# Usage:
#   1. Place your lawfully obtained `Xcode_<ver>.xip` in the build context (or supply via `--build-arg`).
#   2. Build:
#        naiv build -f images/macos/xcode.Dockerfile --build-arg XCODE_XIP=Xcode_26.xip -t macos:26.5-xcode .
#   3. Tip: Keep iOS Simulator Runtimes in a detached read-only OverlayBD volume mounted at runtime
#      via `--mount type=image,src=ios-sim-runtime:26.5,dst=/Library/Developer/CoreSimulator/Volumes,ro`
#      to avoid combinatorial image bloat.
ARG BASE_IMAGE=macos:26.5-dev
FROM ${BASE_IMAGE}

ARG XCODE_XIP=Xcode.xip
COPY ${XCODE_XIP} /tmp/Xcode.xip

RUN cd /Applications \
 && xip -x /tmp/Xcode.xip \
 && rm -f /tmp/Xcode.xip \
 && xcode-select -s /Applications/Xcode.app/Contents/Developer \
 && xcodebuild -license accept \
 && xcodebuild -runFirstLaunch \
 && rm -rf /private/tmp/* /var/folders/*
