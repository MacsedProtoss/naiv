#!/usr/bin/env bash
# Regression harness for official macOS Feature Packs (`images/macos/features/*`).
#
# Given a registered Stock base image (for `--mount=type=bind,from=<stock>,ro`), a headless base,
# and a gui-base image, builds ephemeral Layer 3 test images applying each feature pack via
# `nai-mkrootfs apply-feature`, boots each VM, executes its `smoke.sh`, and verifies exit 0!
#
# Usage:
#   scripts/verify-features.sh \
#     --nai target/release/naiv \
#     --stock macos:26.5-base \
#     --headless macos:26.5-headless \
#     --gui-base macos:26.5-gui-base \
#     [--data-dir /tmp/nai-feat-test] \
#     [--feature apfs-tools]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAI_BIN="${NAI_BIN:-$REPO_ROOT/target/release/naiv}"
STOCK_IMG="macos:26.5-base"
HEADLESS_IMG="macos:26.5-headless"
GUI_BASE_IMG="macos:26.5-gui-base"
DATA_DIR=""
ONLY_FEATURE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --nai) NAI_BIN="$2"; shift 2 ;;
    --stock) STOCK_IMG="$2"; shift 2 ;;
    --headless) HEADLESS_IMG="$2"; shift 2 ;;
    --gui-base) GUI_BASE_IMG="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --feature) ONLY_FEATURE="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

NAI_ARGS=()
if [ -n "$DATA_DIR" ]; then
  NAI_ARGS+=(--data-dir "$DATA_DIR")
fi

FEATURES_DIR="$REPO_ROOT/images/macos/features"
PASS=0
FAIL=0

for fdir in "$FEATURES_DIR"/*; do
  [ -d "$fdir" ] || continue
  fname="$(basename "$fdir")"
  if [ -n "$ONLY_FEATURE" ] && [ "$fname" != "$ONLY_FEATURE" ]; then
    continue
  fi
  [ -f "$fdir/feature.toml" ] || continue
  [ -f "$fdir/smoke.sh" ] || { echo "[FAIL] $fname: missing smoke.sh" >&2; FAIL=$((FAIL + 1)); continue; }

  base_img="$GUI_BASE_IMG"
  if grep -q 'requires.*=.*\[.*"core"' "$fdir/feature.toml"; then
    base_img="$HEADLESS_IMG"
  fi

  tag="nai-feat-test:${fname}"
  vm_name="feat-smoke-${fname}-$$"
  work_ctx="$(mktemp -d /tmp/nai-feat-ctx.XXXXXX)"
  cp -R "$fdir" "$work_ctx/feat"
  cp "$REPO_ROOT/target/release/nai-mkrootfs" "$work_ctx/nai-mkrootfs"

  cat > "$work_ctx/Dockerfile" <<EOF
FROM ${base_img}
COPY --chmod=0755 nai-mkrootfs /usr/local/bin/nai-mkrootfs
COPY feat /var/db/nai-build/feat
RUN --mount=type=bind,from=${STOCK_IMG},source=/,target=/mnt/stock,ro \
    /usr/local/bin/nai-mkrootfs apply-feature --source-root /mnt/stock --target-sys / --feature /var/db/nai-build/feat
EOF

  echo "=== [verify-features] Testing feature '$fname' on base '$base_img' ==="
  if "$NAI_BIN" "${NAI_ARGS[@]}" build --no-snapshot -f "$work_ctx/Dockerfile" -t "$tag" "$work_ctx"; then
    "$NAI_BIN" "${NAI_ARGS[@]}" run -d --cold --name "$vm_name" "$tag" >/dev/null
    ready=0
    for _ in $(seq 1 60); do
      if "$NAI_BIN" "${NAI_ARGS[@]}" exec "$vm_name" -- /usr/bin/true >/dev/null 2>&1; then
        ready=1
        break
      fi
      sleep 1
    done
    if [ "$ready" -eq 1 ] && "$NAI_BIN" "${NAI_ARGS[@]}" exec "$vm_name" -- /bin/sh /var/db/nai-build/feat/smoke.sh; then
      echo "[PASS] feature '$fname'"
      PASS=$((PASS + 1))
    else
      echo "[FAIL] feature '$fname' smoke.sh failed" >&2
      FAIL=$((FAIL + 1))
    fi
    "$NAI_BIN" "${NAI_ARGS[@]}" rm -f "$vm_name" >/dev/null 2>&1 || true
    "$NAI_BIN" "${NAI_ARGS[@]}" image rm -f "$tag" >/dev/null 2>&1 || true
  else
    echo "[FAIL] feature '$fname' build failed" >&2
    FAIL=$((FAIL + 1))
  fi
  rm -rf "$work_ctx"
done

echo "=== Feature Pack Regression Summary: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
