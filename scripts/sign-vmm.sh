#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-}"
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then
  echo "Usage: $0 <path-to-binary>" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENTITLEMENTS="$SCRIPT_DIR/../entitlements/nai-vmm.entitlements"

codesign --sign - --entitlements "$ENTITLEMENTS" --force "$BIN"
codesign -d --entitlements :- "$BIN" >/dev/null
echo "Signed $BIN with com.apple.security.hypervisor"
