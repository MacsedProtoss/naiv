#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
NAI_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT="${1:-$NAI_ROOT/target/release/nai-netinit}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/nai-netinit.c" <<'EOF'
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
EOF

cat > "$TMP_DIR/nai-netinit.entitlements" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.networking.ionetworkstack.user-client</key>
  <true/>
</dict>
</plist>
EOF

mkdir -p "$(dirname "$OUT")"
clang -O2 -arch arm64 "$TMP_DIR/nai-netinit.c" \
  -framework IOKit -framework CoreFoundation \
  -o "$OUT"
codesign -f -s - --entitlements "$TMP_DIR/nai-netinit.entitlements" "$OUT"
chmod 755 "$OUT"
echo "Built and signed $OUT"
