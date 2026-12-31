#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NAI_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC="$NAI_ROOT/tools/nai-ipsw-helper/main.swift"
ENTITLEMENTS="$NAI_ROOT/entitlements/nai-ipsw-helper.entitlements"
OUT="${1:-$NAI_ROOT/target/release/nai-ipsw-helper}"

mkdir -p "$(dirname "$OUT")"
swiftc -O -target arm64-apple-macosx14.0 \
  -framework Foundation \
  -framework Virtualization \
  "$SRC" -o "$OUT"

codesign --sign - --entitlements "$ENTITLEMENTS" --force "$OUT"
codesign -d --entitlements :- "$OUT" >/dev/null
echo "Built and signed $OUT with com.apple.security.virtualization"
