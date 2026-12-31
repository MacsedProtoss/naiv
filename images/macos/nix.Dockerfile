# Official NAI macOS Nix environment image (Determinate Nix, isolated from Homebrew).
# Build:
#   naiv build -f images/macos/nix.Dockerfile -t macos:26.5-nix .
#   naiv build -f images/macos/nix.Dockerfile --build-arg BASE_IMAGE=macos:26.5-headless -t macos:26.5-nix-headless .
ARG BASE_IMAGE=macos:26.5-base
FROM ${BASE_IMAGE}

ENV NIX_INSTALLER_NO_CONFIRM=true \
    PATH="/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

RUN curl --proto '=https' --tlsv1.2 -sSf -L https://install.determinate.systems/nix \
    | sh -s -- install --no-confirm \
 && /nix/var/nix/profiles/default/bin/nix --version
