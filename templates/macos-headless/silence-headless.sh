#!/usr/bin/env bash
# Optional template helper for macos-headless images:
# Disables background daemons that cause heavy idle RAM dirty churn
# (e.g., audiomxd/configd zero-fill loops, WindowServer, Spotlight, Bluetooth)
# when running inside a headless guest.
set -euo pipefail

DISABLE_DOMAINS=(
  "system/com.apple.audio.coreaudiod"
  "system/com.apple.audiomxd"
  "system/com.apple.WindowServer"
  "system/com.apple.bluetoothd"
  "system/com.apple.metadata.mds"
  "system/com.apple.metadata.mds.scan"
  "system/com.apple.corespotlightd"
  "system/com.apple.backupd"
  "system/com.apple.apsd"
  "system/com.apple.cloudd"
  "system/com.apple.Siri.agent"
)

for domain in "${DISABLE_DOMAINS[@]}"; do
  echo "Disabling $domain..."
  launchctl disable "$domain" 2>/dev/null || true
done

echo "Done. Reboot or quiesce and verify idle dirty rate < 25 MiB/s before sealing golden snapshot."
