# Official NAI macOS developer toolchain image (Homebrew + core CLI tools).
# Build:
#   nai build -f images/macos/dev.Dockerfile -t macos:26.5-dev .
#   nai build -f images/macos/dev.Dockerfile --build-arg BASE_IMAGE=macos:26.5-headless -t macos:26.5-dev-headless .
ARG BASE_IMAGE=macos:26.5-base
FROM ${BASE_IMAGE}

ENV HOMEBREW_NO_AUTO_UPDATE=1 \
    HOMEBREW_NO_INSTALL_CLEANUP=1 \
    HOMEBREW_NO_ANALYTICS=1 \
    NONINTERACTIVE=1 \
    PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

RUN /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" \
 && eval "$(/opt/homebrew/bin/brew shellenv)" \
 && brew install git ripgrep jq curl python node \
 && brew cleanup --prune=all \
 && rm -rf /Users/*/Library/Caches/Homebrew /private/tmp/homebrew-*
