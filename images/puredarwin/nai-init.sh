#!/bin/sh
set -u
/sbin/ifconfig lo0 127.0.0.1 up 2>/dev/null || true
/usr/local/bin/nai-netinit >/dev/console 2>&1 || true
if [ -x /bin/netsetup ]; then
  /bin/netsetup --wait 10 en0 10.0.2.15 255.255.255.0 10.0.2.2 10.0.2.3 >/dev/console 2>&1 || true
fi
exec /usr/local/bin/nai-agent --listen 0.0.0.0:9900
