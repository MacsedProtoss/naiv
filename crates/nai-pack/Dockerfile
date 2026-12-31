# Open-source Debian Bookworm image for `nai-pack`, `nai-unpack`, and `nai-git-delta` (rootless Linux CI).
#
# Build context expects:
#   - ./nai/         (workspace Cargo.toml, Cargo.lock, crates/{nai-protocol,nai-storage,nai-oci,nai-pack})
#   - ./libapfsrw/   (PureDarwin projects/libapfsrw)

FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    libext2fs-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY libapfsrw /src/libapfsrw
COPY nai /src/nai

ENV NAI_LIBAPFSRW_DIR=/src/libapfsrw
WORKDIR /src/nai
RUN cargo build -p nai-pack -p nai-git-delta --release && \
    strip target/release/nai-pack target/release/nai-unpack target/release/nai-git-delta

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    e2fsprogs \
    git \
    git-lfs \
    openssh-client \
    zstd \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /src/nai/target/release/nai-pack /usr/local/bin/nai-pack
COPY --from=builder /src/nai/target/release/nai-unpack /usr/local/bin/nai-unpack
COPY --from=builder /src/nai/target/release/nai-git-delta /usr/local/bin/nai-git-delta

ENTRYPOINT []
CMD ["nai-pack", "--help"]
