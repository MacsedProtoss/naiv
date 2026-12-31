#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Checking nai-build frontend (no-default-features)"
cargo test -p nai-build --no-default-features --lib

echo "==> [2/4] Testing nai-protocol & nai-oci"
cargo test -p nai-protocol --lib
cargo test -p nai-oci --lib

echo "==> [3/4] Testing nai-cli (unit + remote_cli_e2e)"
cargo test -p nai-cli

echo "==> [4/4] Building release naiv binary"
cargo build --release -p nai-cli --bin naiv

BIN="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release/naiv"
"$BIN" --version | grep -E '^naiv '
ls -lh "$BIN"
file "$BIN"
if command -v ldd >/dev/null 2>&1; then
  ldd "$BIN"
fi
echo "==> Linux remote CLI verification PASSED!"
