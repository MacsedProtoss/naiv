//! Embedded shell/C/plist templates for Stock & Minimal macOS guest bootstrap.

pub const NAI_NETINIT_C: &str = r#"#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkStack.h>

int main(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IONetworkStack"));
    if (!svc) {
        fprintf(stderr, "nai-netinit: IONetworkStack not found\n");
        return 1;
    }
    int cmd = kIONetworkStackRegisterInterfaceAll;
    CFNumberRef num = CFNumberCreate(NULL, kCFNumberIntType, &cmd);
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        NULL, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(dict, CFSTR(kIONetworkStackUserCommandKey), num);
    kern_return_t kr = IORegistryEntrySetCFProperties(svc, dict);
    CFRelease(dict);
    CFRelease(num);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "nai-netinit: IORegistryEntrySetCFProperties failed: 0x%x\n", kr);
        return 2;
    }
    return 0;
}
"#;

pub const NAI_NETINIT_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.networking.ionetworkstack.user-client</key>
  <true/>
</dict>
</plist>
"#;

pub const NAI_INIT_SH: &str = r#"#!/bin/sh
exec >/dev/console 2>&1
echo "[naios] nai-init starting (pid=$$)"
/sbin/ifconfig lo0 127.0.0.1 up 2>/dev/null || true
/usr/bin/nai-netinit || true
for i in 1 2 3 4 5 6 7 8 9 10; do
  if /sbin/ifconfig en0 >/dev/null 2>&1; then
    /sbin/ifconfig en0 10.0.2.15 netmask 255.255.255.0 up
    /sbin/route -n add default 10.0.2.2 >/dev/null 2>&1 || true
    printf 'd.init\nd.add LocalHostName nai\nset Setup:/Network/HostNames\nd.init\nd.add ComputerName nai\nd.add ComputerNameEncoding 134217984\nset Setup:/System\nquit\n' | /usr/sbin/scutil >/dev/null 2>&1 || true
    echo "[naios] en0 UP: $(/sbin/ifconfig en0 | grep 'inet ')"
    break
  fi
  /bin/sleep 0.1
done
echo "[naios] mounting host nai-tools at /opt/nai"
/bin/mkdir -p /opt/nai
for i in 1 2 3 4 5 6 7 8 9 10; do
  if [ -x /opt/nai/bin/nai-agent ]; then
    break
  fi
  /sbin/mount_virtiofs -r nai-tools /opt/nai 2>/dev/null || true
  [ -x /opt/nai/bin/nai-agent ] && break
  /bin/sleep 0.1
done
echo "[naios] launching /opt/nai/bin/nai-agent --listen 0.0.0.0:9900"
exec /opt/nai/bin/nai-agent --listen 0.0.0.0:9900
"#;

pub const RC_SERVER_GUI: &str = r#"#!/bin/sh
echo "[naios] /etc/rc.server (gui) invoked (pid=$$)" >/dev/console 2>&1
/sbin/mount -uw / 2>/dev/null || true
if [ ! -f /private/var/db/.naios-chown-done ]; then
  echo "[naios] running one-time first-boot ownership & setuid fixup..." >/dev/console 2>&1
  /usr/sbin/chown -Rh 0:0 \
    /bin /sbin /usr /System /Library /private 2>/dev/null || true
  /usr/sbin/chown -R 501:20 /Users/admin 2>/dev/null || true
  /bin/chmod 1777 /private/tmp /private/var/tmp /Users/Shared 2>/dev/null || true
  /bin/chmod 555 /private/var/empty 2>/dev/null || true
  /bin/chmod 750 /private/var/root 2>/dev/null || true
  /bin/chmod 600 /private/etc/kcpassword /private/etc/master.passwd 2>/dev/null || true
  /bin/chmod 440 /private/etc/sudoers 2>/dev/null || true
  /bin/chmod 700 /private/var/db/dslocal/nodes/Default 2>/dev/null || true
  /bin/chmod 4555 /usr/bin/login /usr/bin/top /usr/bin/newgrp /usr/bin/quota \
    /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch \
    /usr/sbin/traceroute /usr/sbin/traceroute6 /usr/libexec/authopen 2>/dev/null || true
  /bin/chmod 4755 /bin/ps /usr/bin/su /usr/bin/crontab 2>/dev/null || true
  /bin/chmod 4511 /usr/bin/sudo 2>/dev/null || true
  /bin/chmod 4711 /usr/libexec/security_authtrampoline 2>/dev/null || true
  /usr/sbin/chown 0:4 /usr/bin/write 2>/dev/null || true
  /bin/chmod 2555 /usr/bin/write 2>/dev/null || true
  /usr/bin/touch /private/var/db/.naios-chown-done
  /bin/sync
fi
/bin/rm -rf /private/var/run/* /private/tmp/* 2>/dev/null || true
/usr/bin/chflags -R uchg /System/Volumes/iSCPreboot/* 2>/dev/null || true
exit 0
"#;

pub const RC_SERVER_CORE: &str = r#"#!/bin/sh
echo "[naios] /etc/rc.server invoked (pid=$$)" >/dev/console 2>&1
/sbin/mount -uw / 2>/dev/null || true
exit 0
"#;

pub const COM_NAIOS_AGENT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.naios.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/usr/bin/nai-init.sh</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/dev/console</string>
  <key>StandardErrorPath</key>
  <string>/dev/console</string>
</dict>
</plist>
"#;

/// Minimal immutable bootstrap script installed onto Stock macOS Data volumes at
/// `/Library/Application Support/nai/start-agent.sh`. Mounts the host-injected read-only
/// `nai-tools` virtio-fs share at `/opt/nai` and execs `/opt/nai/bin/nai-agent` so user images
/// never embed a `nai-agent` binary.
pub const STOCK_NAI_AGENT_BOOTSTRAP_SH: &str = r#"#!/bin/sh
/bin/mkdir -p /opt/nai
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
  if [ -x /opt/nai/bin/nai-agent ]; then
    exec /opt/nai/bin/nai-agent --listen 0.0.0.0:9900
  fi
  /sbin/mount_virtiofs -r nai-tools /opt/nai 2>/dev/null || true
  if [ -x /opt/nai/bin/nai-agent ]; then
    exec /opt/nai/bin/nai-agent --listen 0.0.0.0:9900
  fi
  /bin/sleep 0.2
done
echo "[nai] ERROR: /opt/nai/bin/nai-agent not found (nai-tools virtio-fs share missing?)" >&2
exit 1
"#;

/// LaunchDaemon installed onto the APFS `Data` volume of a Stock (SSV-intact) macOS base image.
pub const STOCK_NAI_AGENT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.nai.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/Library/Application Support/nai/start-agent.sh</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/var/log/nai-agent.log</string>
  <key>StandardErrorPath</key>
  <string>/var/log/nai-agent.log</string>
</dict>
</plist>
"#;

/// One-shot LaunchDaemon that runs `/Library/Application Support/nai/firstboot.sh` on Stock first boot.
pub const STOCK_FIRSTBOOT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.nai.firstboot</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>/Library/Application Support/nai/firstboot.sh</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/dev/console</string>
  <key>StandardErrorPath</key>
  <string>/dev/console</string>
</dict>
</plist>
"#;

/// Generate the self-cleaning Stock first-boot convergence script creating the default user,
/// configuring passwordless sudo, disabling Spotlight/Siri/SoftwareUpdate, and marking completion.
pub fn render_stock_firstboot_sh(user: &str, password: &str) -> String {
    let esc_user = shell_single_quote(user);
    let esc_pass = shell_single_quote(password);
    format!(
        r#"#!/bin/sh
set -u
exec >/dev/console 2>&1
if [ -f /var/db/.nai-firstboot-done ]; then
  exit 0
fi
echo "[nai-firstboot] configuring unattended Stock macOS base..."
USER_NAME={esc_user}
USER_PASS={esc_pass}

# Wait briefly for opendirectoryd before sysadminctl
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if /usr/bin/dscl . -list /Users >/dev/null 2>&1; then
    break
  fi
  /bin/sleep 0.5
done

if ! /usr/bin/id "$USER_NAME" >/dev/null 2>&1; then
  if ! /usr/sbin/sysadminctl -addUser "$USER_NAME" -fullName "NAI User" -password "$USER_PASS" -admin -home "/Users/$USER_NAME" 2>&1; then
    echo "[nai-firstboot] sysadminctl failed; falling back to dscl for $USER_NAME"
    NEXT_UID=$(( $(/usr/bin/dscl . -list /Users UniqueID | /usr/bin/awk '$2 >= 500 && $2 < 600 {{if ($2 > m) m = $2}} END {{print (m ? m : 500)}}') + 1 ))
    /usr/bin/dscl . -create "/Users/$USER_NAME"
    /usr/bin/dscl . -create "/Users/$USER_NAME" UserShell /bin/zsh
    /usr/bin/dscl . -create "/Users/$USER_NAME" RealName "NAI User"
    /usr/bin/dscl . -create "/Users/$USER_NAME" UniqueID "$NEXT_UID"
    /usr/bin/dscl . -create "/Users/$USER_NAME" PrimaryGroupID 20
    /usr/bin/dscl . -create "/Users/$USER_NAME" NFSHomeDirectory "/Users/$USER_NAME"
    /usr/bin/dscl . -passwd "/Users/$USER_NAME" "$USER_PASS"
    /usr/bin/dscl . -append /Groups/admin GroupMembership "$USER_NAME"
    /usr/sbin/createhomedir -c -u "$USER_NAME" 2>&1 || true
  fi
fi

if ! /usr/bin/id "$USER_NAME" >/dev/null 2>&1; then
  echo "[nai-firstboot] ERROR: failed to create user $USER_NAME"
  exit 1
fi

/bin/mkdir -p /etc/sudoers.d
printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$USER_NAME" > "/etc/sudoers.d/90-nai-$USER_NAME"
/bin/chmod 440 "/etc/sudoers.d/90-nai-$USER_NAME"

# Disable background noise (Spotlight, automatic software updates, persistent unified logging)
/usr/bin/mdutil -a -i off >/dev/null 2>&1 || true
/usr/sbin/softwareupdate --schedule off >/dev/null 2>&1 || true
/usr/bin/log config --mode "persist:off" >/dev/null 2>&1 || true
/usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool false >/dev/null 2>&1 || true
/usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool false >/dev/null 2>&1 || true
/usr/bin/touch /var/db/.AppleSetupDone
/usr/bin/touch /var/db/.nai-firstboot-done
/bin/rm -f /Library/LaunchDaemons/io.nai.firstboot.plist "/Library/Application Support/nai/firstboot.sh"
/bin/sync
echo "[nai-firstboot] convergence complete"
"#
    )
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

