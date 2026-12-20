#!/bin/sh
# Runtime smoke test for the `cjk-fonts` capability pack.
set -eu

FONT_DIR="/System/Library/Fonts"
found=0
for pat in PingFang Hiragino AppleSDGothicNeo; do
  if ls "$FONT_DIR"/${pat}* >/dev/null 2>&1; then
    found=$((found + 1))
  fi
done
if [ "$found" -lt 2 ]; then
  echo "cjk-fonts smoke test FAILED: expected at least 2 CJK font families under $FONT_DIR (found $found)" >&2
  exit 1
fi
echo "cjk-fonts smoke test PASSED ($found CJK font families present)"
