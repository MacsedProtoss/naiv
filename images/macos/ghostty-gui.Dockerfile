# Custom macOS GUI Distribution Example (100% Standard Docker Syntax)
#
# Demonstrates building an opinionated macOS GUI desktop on top of the clean, unbiased
# `macos:26.5-gui-base` shared layer stack (preserving 100% deduplication of Layer 0 + 1 + 2):
#   1. Zero-copy read-only bind from local Stock `macos:26.5-base` to pull CJK fonts
#      (powered by `RUN --mount=type=bind,from=<image>,ro` over OverlayBD `virtio-blk`).
#   2. Install Ghostty as the primary terminal emulator + pin it in the initial Dock.
#   3. Trim unnecessary background `launchd` daemons in Layer 3 (~tens of KiB delta, zero L2 churn).
#
# Usage:
#   naiv build -f images/macos/ghostty-gui.Dockerfile -t macos:26.5-ghostty images/macos
ARG BASE_IMAGE=macos:26.5-gui-base
ARG STOCK_IMAGE=macos:26.5-base
ARG GHOSTTY_DMG_URL=https://release.files.ghostty.org/1.1.3/Ghostty.dmg
ARG GUI_USER=nai

FROM ${BASE_IMAGE}
ARG STOCK_IMAGE
ARG GHOSTTY_DMG_URL
ARG GUI_USER

# 1. Pull CJK fonts zero-copy from local Stock base (0 bytes of Stock written to upper!)
RUN --mount=type=bind,from=${STOCK_IMAGE},source=/System/Library/Fonts,target=/mnt/stock-fonts,ro \
    /bin/mkdir -p /System/Library/Fonts \
 && for pat in PingFang Hiragino AppleSDGothicNeo; do \
      cp -R /mnt/stock-fonts/${pat}* /System/Library/Fonts/ 2>/dev/null || true; \
    done

# 2. Install Ghostty.app into /Applications and configure the Dock
RUN /usr/bin/curl -fsSL "${GHOSTTY_DMG_URL}" -o /tmp/Ghostty.dmg \
 && /usr/bin/hdiutil attach -nobrowse -readonly /tmp/Ghostty.dmg -mountpoint /tmp/ghostty-mnt \
 && /bin/cp -R /tmp/ghostty-mnt/Ghostty.app /Applications/Ghostty.app \
 && /usr/bin/hdiutil detach /tmp/ghostty-mnt \
 && /bin/rm -f /tmp/Ghostty.dmg

COPY configs/ghostty-dock.plist /Users/${GUI_USER}/Library/Preferences/com.apple.dock.plist
RUN /usr/sbin/chown 501:20 /Users/${GUI_USER}/Library/Preferences/com.apple.dock.plist \
 && /usr/bin/plutil -convert binary1 /Users/${GUI_USER}/Library/Preferences/com.apple.dock.plist

# 3. Disable unused audio & notification daemons in Layer 3 to save resident memory
RUN MKR="" \
 && if [ -x /usr/local/bin/nai-mkrootfs ]; then MKR=/usr/local/bin/nai-mkrootfs; \
    elif [ -x /usr/bin/nai-mkrootfs ]; then MKR=/usr/bin/nai-mkrootfs; fi \
 && if [ -n "$MKR" ]; then \
      "$MKR" launchd-tune \
        --disable com.apple.audio.coreaudiod \
        --disable com.apple.audiomxd \
        --disable com.apple.usernoted; \
    fi
