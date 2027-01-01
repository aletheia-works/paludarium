/* The interface requests that set an IPv4 address of a device and what is of
   it: SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFBRDADDR, SIOCSIFDSTADDR, and
   SIOCSIFFLAGS with an address's label, which takes the address away; on the
   loopback and a veth pair, by a device's name, a label and names of none, on
   sockets of several families, and as a user. After each, what the members of
   netlink's groups hear of addresses and routes, and the addresses there are.
   Runs as root, in a network namespace of its own. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { NEWLINK = 16, NEWADDR = 20, REQUEST_ACK_CREATE_EXCL = 0x605 };

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}

/* A netlink request: its header, a fixed part, and attributes. */
static struct {
    uint32_t len;
    uint16_t type, flags;
    uint32_t seq, pid;
    unsigned char rest[496];
} message;
static void begin(uint16_t type, const void *fixed, size_t len) {
    memset(&message, 0, sizeof message);
    message.type = type;
    message.flags = REQUEST_ACK_CREATE_EXCL;
    message.len = (uint32_t)(16 + len);
    memcpy(message.rest, fixed, len);
}
static uint32_t put(uint16_t type, const void *value, size_t len) {
    uint32_t at = message.len;
    uint16_t head[2] = {(uint16_t)(4 + len), type};
    memcpy((char *)&message + at, head, 4);
    if (len) memcpy((char *)&message + at + 4, value, len);
    message.len = at + (uint32_t)((4 + len + 3) & ~(size_t)3);
    return at;
}
static void close_nest(uint32_t at) {
    uint16_t len = (uint16_t)(message.len - at);
    memcpy((char *)&message + at, &len, 2);
}
static void ask_netlink(int s, const char *what) {
    int32_t answer[256];
    need(send(s, &message, message.len, 0), what);
    need(recv(s, answer, sizeof answer, 0), what);
    errno = -answer[4];
    need(answer[4] ? -1 : 0, what);
}
static void address(int s, int index, int bits, const char *local, const char *peer, const char *broadcast,
                    const char *label) {
    unsigned char fixed[8] = {AF_INET, (unsigned char)bits};
    struct in_addr a;
    memcpy(fixed + 4, &index, 4);
    begin(NEWADDR, fixed, sizeof fixed);
    need(inet_pton(AF_INET, peer ? peer : local, &a) - 1, local);
    put(1 /* IFA_ADDRESS */, &a, 4);
    need(inet_pton(AF_INET, local, &a) - 1, local);
    put(2 /* IFA_LOCAL */, &a, 4);
    if (broadcast) {
        need(inet_pton(AF_INET, broadcast, &a) - 1, broadcast);
        put(4 /* IFA_BROADCAST */, &a, 4);
    }
    if (label) put(3 /* IFA_LABEL */, label, strlen(label) + 1);
    ask_netlink(s, local);
}
static void pair(int s) {
    static const unsigned char one[6] = {2, 0, 0, 0, 0, 1}, two[6] = {2, 0, 0, 0, 0, 2};
    int32_t fixed[4] = {0, 1001, 0, 0};
    uint32_t mtu = 1400;
    begin(NEWLINK, fixed, sizeof fixed);
    put(1 /* IFLA_ADDRESS */, one, 6);
    put(3 /* IFLA_IFNAME */, "one", 4);
    put(4 /* IFLA_MTU */, &mtu, 4);
    uint32_t info = put(18 /* IFLA_LINKINFO */, NULL, 0);
    put(1 /* IFLA_INFO_KIND */, "veth", 4);
    uint32_t data = put(2 /* IFLA_INFO_DATA */, NULL, 0);
    uint32_t peer = put(1 /* VETH_INFO_PEER */, NULL, 0);
    fixed[1] = 1000;
    memcpy((char *)&message + message.len, fixed, sizeof fixed);
    message.len += sizeof fixed;
    put(1, two, 6);
    put(3, "two", 4);
    close_nest(peer);
    close_nest(data);
    close_nest(info);
    ask_netlink(s, "a pair");
}


static int hears;
static void say(const char *before, const void *ip) {
    char text[INET_ADDRSTRLEN] = "none";
    if (ip) inet_ntop(AF_INET, ip, text, sizeof text);
    printf("%s%s", before, text);
}
/* The notices there are of addresses and routes. */
static void heard(void) {
    static _Alignas(8) char got[65536];
    for (;;) {
        long n = recv(hears, got, sizeof got, MSG_DONTWAIT);
        if (n < 0) return;
        for (long at = 0; at < n;) {
            uint32_t len;
            uint16_t type;
            memcpy(&len, got + at, 4), memcpy(&type, got + at + 4, 2);
            const unsigned char *fixed = (unsigned char *)got + at + 16;
            int is_route = type >= 24;
            const void *value[32] = {0};
            for (long a = at + 16 + (is_route ? 12 : 8); a + 4 <= at + len;) {
                uint16_t h[2];
                memcpy(h, got + a, 4);
                if (h[0] < 4) break;
                if (h[1] < 32) value[h[1]] = got + a + 4;
                a += (h[0] + 3) & ~3;
            }
            if (is_route) {
                int out = 0;
                if (value[4]) memcpy(&out, value[4], 4);
                say(type == 24 ? "    new route " : "    gone route ", value[1]);
                printf("/%d kind %d scope %d table %d by %d", fixed[1], fixed[7], fixed[6], fixed[4], out);
                say(" from ", value[7]);
                printf("\n");
            } else {
                int index;
                uint32_t flags = fixed[2];
                memcpy(&index, fixed + 4, 4);
                if (value[8]) memcpy(&flags, value[8], 4);
                say(type == NEWADDR ? "    new address " : "    gone address ", value[2]);
                say(" of ", value[1]);
                printf("/%d on %d, scope %d, flags %#x", fixed[1], index, fixed[3], flags);
                say(", broadcast ", value[4]);
                printf(", label %s\n", value[3] ? (const char *)value[3] : "none");
            }
            at += (len + 3) & ~3u;
        }
    }
}
/* The addresses there are, by SIOCGIFCONF. */
static void list(int s) {
    struct ifreq entry[32];
    struct ifconf conf = {.ifc_len = sizeof entry, .ifc_req = entry};
    need(ioctl(s, SIOCGIFCONF, &conf), "a list");
    printf("    now");
    for (size_t i = 0; i < (size_t)conf.ifc_len / sizeof *entry; i++) {
        struct sockaddr_in *a = (struct sockaddr_in *)&entry[i].ifr_addr;
        printf(" %s", entry[i].ifr_name);
        say(" ", &a->sin_addr);
        static const unsigned asks[] = {SIOCGIFNETMASK, SIOCGIFBRDADDR, SIOCGIFDSTADDR};
        for (unsigned k = 0; k < 3; k++) {
            struct ifreq r = entry[i];
            need(ioctl(s, asks[k], &r), "an address's");
            say(" ", &((struct sockaddr_in *)&r.ifr_addr)->sin_addr);
        }
        printf(";");
    }
    printf("\n");
}
static const char *name_of(unsigned r) {
    return r == SIOCSIFADDR      ? "address"
           : r == SIOCSIFNETMASK ? "mask"
           : r == SIOCSIFBRDADDR ? "broadcast"
           : r == SIOCSIFDSTADDR ? "peer"
                                 : "flags";
}
static int ours;
static void set_on(int s, const char *of, unsigned r, const char *device, const char *ip, int family) {
    struct ifreq q = {0};
    struct sockaddr_in a = {.sin_family = (sa_family_t)family, .sin_port = htons(7)};
    need(inet_pton(AF_INET, ip, &a.sin_addr), ip);
    memcpy(&q.ifr_addr, &a, sizeof a);
    strncpy(q.ifr_name, device, sizeof q.ifr_name);
    errno = 0;
    int done = ioctl(s, r, &q);
    int failed = done ? errno : 0;
    printf("  %s%s", of, name_of(r));
    printf(" of %.16s to %s: %d %s\n", device, ip, done, failed ? strerror(failed) : "");
    heard();
}
static void set(unsigned r, const char *device, const char *ip) {
    set_on(ours, "", r, device, ip, AF_INET);
    list(ours);
}
static void flags(int s, const char *of, const char *device, int value) {
    struct ifreq q = {0};
    q.ifr_flags = (short)value;
    strncpy(q.ifr_name, device, sizeof q.ifr_name);
    int done = ioctl(s, SIOCSIFFLAGS, &q);
    printf("  %sflags of %.16s to %#x: %d %s\n", of, device, (unsigned)value, done, done ? strerror(errno) : "");
    heard();
    list(ours);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "a network namespace");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    pair(netlink);
    ours = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket");
    hears = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    uint32_t a[3] = {AF_NETLINK, 0, 0x10 | 0x40 /* RTMGRP_IPV4_IFADDR, _ROUTE */};
    need(bind(hears, (struct sockaddr *)a, sizeof a), "its groups");
    static const unsigned each[] = {SIOCSIFADDR, SIOCSIFNETMASK, SIOCSIFBRDADDR, SIOCSIFDSTADDR};

    puts("of no address yet");
    static const char *const names[] = {"one", "lo", "one:1", "none", "none:1", "", ":", "one:"};
    for (unsigned n = 0; n < COUNT(names); n++)
        for (unsigned r = 1; r < 4; r++) set_on(ours, "", each[r], names[n], "10.0.0.1", AF_INET);
    flags(ours, "", "one:1", 0);

    for (int up = 0; up < 2; up++) {
        printf("while the ends are %s\n", up ? "up" : "down");
        if (up) flags(ours, "", "one", IFF_UP), flags(ours, "", "two", IFF_UP), flags(ours, "", "lo", IFF_UP);
        static const char *const values[] = {"10.1.2.3",  "10.1.2.3",      "172.16.5.5", "192.168.7.7", "191.255.255.255", "223.0.0.0", "127.3.3.3",
                                             "224.0.0.1", "239.255.255.1", "240.0.0.5",  "0.1.2.3",     "255.255.255.255", "0.0.0.0",   "0.0.0.0"};
        for (unsigned d = 0; d < 2; d++)
            for (unsigned v = 0; v < COUNT(values); v++) set(SIOCSIFADDR, d ? "lo" : "one", values[v]);
        set(SIOCSIFADDR, "one", "10.0.0.1");
        static const char *const masks[] = {"255.255.255.0", "255.255.255.0", "255.0.255.0", "0.0.0.255", "0.0.0.0", "255.255.255.254", "255.255.255.255", "255.255.0.0"};
        for (unsigned m = 0; m < COUNT(masks); m++) set(SIOCSIFNETMASK, "one", masks[m]);
        static const char *const others[] = {"10.0.0.255", "10.0.0.255", "0.0.0.0", "224.0.0.1", "1.2.3.4", "255.255.255.255"};
        for (unsigned b = 0; b < COUNT(others); b++) set(SIOCSIFBRDADDR, "one", others[b]);
        set(SIOCSIFNETMASK, "one", "255.255.255.0");
        for (unsigned b = 0; b < COUNT(others); b++) set(SIOCSIFDSTADDR, "one", others[b]);
        set(SIOCSIFDSTADDR, "one", "10.0.0.1");

        puts("  labels");
        set(SIOCSIFADDR, "one:1", "10.0.0.2"), set(SIOCSIFNETMASK, "one:1", "255.255.255.0");
        set(SIOCSIFADDR, "one:long name of it", "10.0.0.3"), set(SIOCSIFADDR, "one:", "192.168.1.1"), set(SIOCSIFADDR, "one:1", "192.168.1.2");
        set(SIOCSIFNETMASK, "one:1", "255.255.255.0"), set(SIOCSIFADDR, "one:2", "192.168.1.2"), set(SIOCSIFADDR, "one:1", "192.168.1.1");
        set(SIOCSIFADDR, "one:1", "10.0.0.2"), set(SIOCSIFNETMASK, "one:1", "255.255.255.0");
        flags(ours, "", "one:1", IFF_UP), flags(ours, "", "one:3", 0), flags(ours, "", "one:", 0), flags(ours, "", "two:1", IFF_UP);
        /* The first, which takes those of its subnet with it. */
        set(SIOCSIFADDR, "one:1", "10.0.0.2"), set(SIOCSIFNETMASK, "one:1", "255.255.255.0");
        set(SIOCSIFNETMASK, "one", "255.255.0.0");
        set(SIOCSIFADDR, "one:1", "10.0.0.2"), set(SIOCSIFNETMASK, "one:1", "255.255.0.0");
        flags(ours, "", "one:1", 0);
        set(SIOCSIFADDR, "one", "0.0.0.0");
        set(SIOCSIFADDR, "lo", "0.0.0.0");
    }

    puts("by netlink, then by these");
    address(netlink, 1001, 24, "10.0.5.1", NULL, NULL, NULL), address(netlink, 1001, 24, "10.0.5.2", NULL, "10.0.5.255", "one:n");
    heard();
    set(SIOCSIFBRDADDR, "one:n", "10.0.5.7"), set(SIOCSIFADDR, "one:n", "10.0.5.3"), set(SIOCSIFADDR, "one", "10.0.6.1");

    puts("families, and who may");
    static const int families[] = {AF_UNIX, 0, AF_INET6, AF_INET};
    for (unsigned f = 0; f < COUNT(families); f++)
        for (unsigned r = 0; r < 4; r++) set_on(ours, "", each[r], f < 3 ? "none" : "two", "10.0.9.1", families[f]);
    list(ours);
    int stream = (int)need(socket(AF_INET, SOCK_STREAM, 0), "a stream"), local = (int)need(socket(AF_UNIX, SOCK_DGRAM, 0), "a local one");
    struct { const char *name; int fd; } on[] = {{"a stream's ", stream}, {"a local one's ", local}, {"netlink's ", netlink}};
    for (unsigned o = 0; o < COUNT(on); o++) {
        for (unsigned r = 0; r < 4; r++) set_on(on[o].fd, on[o].name, each[r], "two", "10.0.10.1", AF_INET);
        flags(on[o].fd, on[o].name, "two:4", 0), flags(on[o].fd, on[o].name, "two:", IFF_UP), flags(on[o].fd, on[o].name, "two", IFF_UP);
    }
    struct ifreq *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct sockaddr_in in = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x0a000b01)};
    strcpy(page->ifr_name, "two"), memcpy(&page->ifr_addr, &in, sizeof in);
    need(mprotect(page, 4096, PROT_READ), "a page to read");
    printf("from a page that may be read: %d\n", ioctl(ours, SIOCSIFADDR, page) ? errno : 0);
    heard(), list(ours);
    for (int user = 0; user < 2; user++) {
        if (user) need(setresuid(1000, 1000, 1000), "a user");
        for (unsigned r = 0; r < 4; r++) printf("%s", name_of(each[r])), printf(", from nowhere: %d\n", ioctl(ours, each[r], (void *)8) ? errno : 0);
        printf("an IPv6 one's alone: %d\n", ioctl(ours, SIOCDIFADDR, page) ? errno : 0);
        if (!user) continue;
        for (unsigned n = 0; n < 4; n++)
            for (unsigned r = 0; r < 4; r++) set_on(ours, "a user's ", each[r], names[n], "10.0.0.1", n % 2 ? AF_INET : AF_UNIX);
        flags(ours, "a user's ", "two", 0), flags(ours, "a user's ", "two:1", 0);
        set_on(local, "a user's local ", SIOCSIFADDR, "two", "10.0.0.1", AF_INET);
    }
    return 0;
}
