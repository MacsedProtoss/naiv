"""Embedded C/shell/plist templates for guest VM bootstrap."""

from __future__ import annotations

NAI_NETINIT_C = r"""\
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/network/IONetworkStack.h>

extern char **environ;

static int register_ionetwork_stack(void) {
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

static int configure_ipv4_if(const char *ifname, const char *ip, const char *mask) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;

    struct ifaliasreq ifra;
    memset(&ifra, 0, sizeof(ifra));
    strlcpy(ifra.ifra_name, ifname, sizeof(ifra.ifra_name));

    struct sockaddr_in *addr = (struct sockaddr_in *)&ifra.ifra_addr;
    addr->sin_len = sizeof(struct sockaddr_in);
    addr->sin_family = AF_INET;
    inet_aton(ip, &addr->sin_addr);

    struct sockaddr_in *netmask = (struct sockaddr_in *)&ifra.ifra_mask;
    netmask->sin_len = sizeof(struct sockaddr_in);
    netmask->sin_family = AF_INET;
    inet_aton(mask, &netmask->sin_addr);

    int rc = ioctl(fd, SIOCAIFADDR, &ifra);

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP;
        (void)ioctl(fd, SIOCSIFFLAGS, &ifr);
    }
    close(fd);
    return rc;
}

static int add_default_route(const char *gw_ip) {
    int rfd = socket(PF_ROUTE, SOCK_RAW, AF_INET);
    if (rfd < 0) return -1;

    struct {
        struct rt_msghdr hdr;
        struct sockaddr_in dst;
        struct sockaddr_in gw;
        struct sockaddr_in mask;
    } msg;
    memset(&msg, 0, sizeof(msg));
    msg.hdr.rtm_msglen = (unsigned short)sizeof(msg);
    msg.hdr.rtm_version = RTM_VERSION;
    msg.hdr.rtm_type = RTM_ADD;
    msg.hdr.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
    msg.hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    msg.hdr.rtm_pid = getpid();
    msg.hdr.rtm_seq = 1;

    msg.dst.sin_len = sizeof(struct sockaddr_in);
    msg.dst.sin_family = AF_INET;
    msg.gw.sin_len = sizeof(struct sockaddr_in);
    msg.gw.sin_family = AF_INET;
    inet_aton(gw_ip, &msg.gw.sin_addr);
    msg.mask.sin_len = sizeof(struct sockaddr_in);
    msg.mask.sin_family = AF_INET;

    ssize_t n = write(rfd, &msg, sizeof(msg));
    int err = errno;
    close(rfd);
    return (n == (ssize_t)sizeof(msg) || err == EEXIST) ? 0 : -1;
}

static void mount_virtiofs_tools(void) {
    (void)mkdir("/opt/nai", 0755);
    char *argv[] = { "/sbin/mount_virtiofs", "-r", "nai-tools", "/opt/nai", NULL };
    for (int i = 0; i < 400; i++) {
        if (access("/opt/nai/bin/nai-agent", X_OK) == 0) return;
        pid_t pid = 0;
        if (posix_spawn(&pid, "/sbin/mount_virtiofs", NULL, NULL, argv, environ) == 0 && pid > 0) {
            int st = 0;
            (void)waitpid(pid, &st, 0);
        }
        if (access("/opt/nai/bin/nai-agent", X_OK) == 0) return;
        usleep(5000);
    }
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--exec-agent") != 0) {
        return register_ionetwork_stack();
    }

    int cfd = open("/dev/console", O_RDWR | O_NOCTTY);
    if (cfd >= 0) {
        (void)dup2(cfd, STDOUT_FILENO);
        (void)dup2(cfd, STDERR_FILENO);
        if (cfd > STDERR_FILENO) close(cfd);
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    (void)configure_ipv4_if("lo0", "127.0.0.1", "255.0.0.0");
    (void)register_ionetwork_stack();

    for (int i = 0; i < 400; i++) {
        if (if_nametoindex("en0") != 0) {
            (void)configure_ipv4_if("en0", "10.0.2.15", "255.255.255.0");
            (void)add_default_route("10.0.2.2");
            (void)sethostname("nai", 3);
            break;
        }
        usleep(5000);
    }

    mount_virtiofs_tools();

    const char *agent = (access("/opt/nai/bin/nai-agent", X_OK) == 0)
        ? "/opt/nai/bin/nai-agent"
        : "/usr/bin/nai-agent";
    printf("[naios] launching %s --listen 0.0.0.0:9900\n", agent);
    fflush(stdout);

    char *agent_argv[] = { (char *)agent, "--listen", "0.0.0.0:9900", NULL };
    execv(agent, agent_argv);
    fprintf(stderr, "[naios] execv(%s) failed: %s\n", agent, strerror(errno));
    return 127;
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
    <string>/usr/bin/nai-netinit</string>
    <string>--exec-agent</string>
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
