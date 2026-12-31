# Official NAI macOS developer toolchain image (Xcode CLT + Apple CAs + Homebrew + core CLI tools).
# Defaults to Minimal headless base (`macos:26.5-headless`); pass `VARIANT=stock` for Stock base,
# or `MINIMAL_BASE_IMAGE=macos:26.5-gui-base` for GUI dev (`macos:26.5-gui-dev`).
#
# Build:
#   naiv build -f images/macos/dev.Dockerfile -t macos:26.5-dev .
#   naiv build -f images/macos/dev.Dockerfile --build-arg MINIMAL_BASE_IMAGE=macos:26.5-gui-base -t macos:26.5-gui-dev .
#   naiv build -f images/macos/dev.Dockerfile --build-arg VARIANT=stock -t macos:26.5-dev-stock .
#   naiv build -f images/macos/dev.Dockerfile --target clt-minimal -t macos:26.5-clt .
ARG BASE_IMAGE=macos:26.5-base
ARG MINIMAL_BASE_IMAGE=macos:26.5-headless
ARG VARIANT=minimal
ARG DEV_USER=nai

# ── CLT on Stock base (uses macOS softwareupdated) ──
FROM ${BASE_IMAGE} AS clt-stock
RUN set -eu \
 && CLT_SENTINEL="/tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress" \
 && trap 'rm -f "$CLT_SENTINEL"' EXIT \
 && /usr/bin/touch "$CLT_SENTINEL" \
 && CLT_LABEL="$(/usr/sbin/softwareupdate -l 2>&1 \
      | /usr/bin/sed -n 's/^ *\* Label: *\(Command Line Tools.*\)$/\1/p' \
      | /usr/bin/sed 's/[[:space:]]*$//' \
      | /usr/bin/grep -vi 'beta' \
      | /usr/bin/sort -V \
      | /usr/bin/tail -n 1)" \
 && test -n "$CLT_LABEL" \
 && /usr/sbin/softwareupdate -i "$CLT_LABEL" --verbose \
 && /usr/bin/xcode-select -s /Library/Developer/CommandLineTools \
 && /usr/bin/clang --version && /usr/bin/git --version \
 && (/bin/rm -rf /Library/Updates/[0-9]* 2>/dev/null || true)

# ── CLT on Minimal base (zero-copy RO bind mount from Stock stage) ──
FROM ${MINIMAL_BASE_IMAGE} AS clt-minimal
RUN --mount=type=bind,from=clt-stock,source=/Library,target=/tmp/clt-lib,ro \
    set -eu \
 && /usr/bin/ditto /tmp/clt-lib/Developer/CommandLineTools /Library/Developer/CommandLineTools \
 && /bin/mkdir -p /Library/Apple/System/Library/Receipts /var/select /var/db \
 && /bin/cp -p /tmp/clt-lib/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.plist \
               /tmp/clt-lib/Apple/System/Library/Receipts/com.apple.pkg.CLTools_Executables.bom \
               /Library/Apple/System/Library/Receipts/ \
 && /usr/bin/xcode-select -s /Library/Developer/CommandLineTools \
 && /usr/bin/clang --version && /usr/bin/git --version && /usr/bin/shasum --version \
 && /bin/sync

# ── Shared dev layer (Apple intermediate CAs + Homebrew + CLI tools) ──
FROM clt-${VARIANT} AS dev
ARG DEV_USER

ENV HOMEBREW_NO_AUTO_UPDATE=1 \
    HOMEBREW_NO_INSTALL_CLEANUP=1 \
    HOMEBREW_NO_ANALYTICS=1 \
    NONINTERACTIVE=1 \
    LANG="en_US.UTF-8" \
    LC_ALL="en_US.UTF-8" \
    PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

RUN set -eu \
 && /bin/mkdir -p /opt/homebrew \
 && /usr/sbin/chown -R "${DEV_USER}:admin" /opt/homebrew \
 && CA_TMP="/tmp/nai-apple-cas" \
 && /bin/rm -rf "$CA_TMP" && /bin/mkdir -p "$CA_TMP" \
 && for ca in DeveloperIDG2CA.cer DeveloperIDCA.cer AppleWWDRCAG3.cer AppleWWDRCAG6.cer; do \
      /usr/bin/curl -fsSL --retry 3 --connect-timeout 30 --max-time 60 \
        "https://www.apple.com/certificateauthority/${ca}" -o "$CA_TMP/${ca}"; \
      /usr/bin/security add-certificates -k /Library/Keychains/System.keychain "$CA_TMP/${ca}"; \
    done \
 && /bin/rm -rf "$CA_TMP"

USER ${DEV_USER}
RUN set -eu \
 && /bin/bash -c "$(/usr/bin/curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" \
 && eval "$(/opt/homebrew/bin/brew shellenv)" \
 && brew install git ripgrep jq curl python node \
 && brew cleanup --prune=all \
 && /bin/rm -rf "/Users/${DEV_USER}/Library/Caches/Homebrew" /private/tmp/homebrew-*

USER root
