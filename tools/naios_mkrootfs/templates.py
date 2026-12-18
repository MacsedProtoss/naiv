"""Embedded C/shell/plist templates for guest VM bootstrap."""

from __future__ import annotations

NAI_NETINIT_C = """\
#include <stdio.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkStack.h>

int main(void) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IONetworkStack"));
    if (!svc) {
        fprintf(stderr, "nai-netinit: IONetworkStack not found\\n");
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
        fprintf(stderr, "nai-netinit: IORegistryEntrySetCFProperties failed: 0x%x\\n", kr);
        return 2;
    }
    return 0;
}
"""

NAI_NETINIT_ENTITLEMENTS = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.networking.ionetworkstack.user-client</key>
  <true/>
</dict>
</plist>
"""

NAI_INIT_SH = """\
#!/bin/sh
exec >/dev/console 2>&1
echo "[naios] nai-init starting (pid=$$)"
/sbin/ifconfig lo0 127.0.0.1 up 2>/dev/null || true
/usr/bin/nai-netinit || true
for i in 1 2 3 4 5 6 7 8 9 10; do
  if /sbin/ifconfig en0 >/dev/null 2>&1; then
    /sbin/ifconfig en0 10.0.2.15 netmask 255.255.255.0 up
    /sbin/route -n add default 10.0.2.2 >/dev/null 2>&1 || true
    echo "[naios] en0 UP: $(/sbin/ifconfig en0 | grep 'inet ')"
    break
  fi
  /bin/sleep 0.1
done
echo "[naios] launching /usr/bin/nai-agent --listen 0.0.0.0:9900"
exec /usr/bin/nai-agent --listen 0.0.0.0:9900
"""

RC_SERVER_GUI = """\
#!/bin/sh
echo "[naios] /etc/rc.server (gui) invoked (pid=$$)" >/dev/console 2>&1
/sbin/mount -uw / 2>/dev/null || true
if [ ! -f /private/var/db/.naios-chown-done ]; then
  echo "[naios] running one-time first-boot ownership & setuid fixup..." >/dev/console 2>&1
  /usr/sbin/chown -Rh 0:0 \\
    /bin /sbin /usr /System /Library /private 2>/dev/null || true
  /usr/sbin/chown -R 501:20 /Users/admin 2>/dev/null || true
  /bin/chmod 1777 /private/tmp /private/var/tmp /Users/Shared 2>/dev/null || true
  /bin/chmod 555 /private/var/empty 2>/dev/null || true
  /bin/chmod 750 /private/var/root 2>/dev/null || true
  /bin/chmod 600 /private/etc/kcpassword /private/etc/master.passwd 2>/dev/null || true
  /bin/chmod 440 /private/etc/sudoers 2>/dev/null || true
  /bin/chmod 700 /private/var/db/dslocal/nodes/Default 2>/dev/null || true
  /bin/chmod 4555 /usr/bin/login /usr/bin/top /usr/bin/newgrp /usr/bin/quota \\
    /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch \\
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
exit 0
"""

RC_SERVER_CORE = """\
#!/bin/sh
echo "[naios] /etc/rc.server invoked (pid=$$)" >/dev/console 2>&1
(/bin/sh /usr/bin/nai-init.sh </dev/null >/dev/console 2>&1 &)
exit 0
"""

COM_NAIOS_AGENT_PLIST = """\
<?xml version="1.0" encoding="UTF-8"?>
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
"""
