/* SIOCSIFADDR and SIOCDIFADDR of an IPv6 socket, which give a device of a
   network namespace an address and take it away, and its SIOCSIFDSTADDR: on the
   loopback, a veth pair and indices of none, up and down; what each answers,
   what the members of netlink's groups hear of addresses and routes, and the
   addresses /proc/net/if_inet6 lists. Runs as root, in a network namespace of
   its own, and asks as a user too. */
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
enum { NEWLINK = 16, NEWADDR = 20, DELADDR = 21, REQUEST_ACK_CREATE_EXCL = 0x605 };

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


static int hears, ours;
static const char *text_of(const void *ip) {
    static char text[4][INET6_ADDRSTRLEN];
    static int at;
    at = (at + 1) % 4;
    return ip ? inet_ntop(AF_INET6, ip, text[at], sizeof text[at]) : "none";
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
            int is_route = type >= 24, index = 0;
            const void *value[32] = {0};
            for (long a = at + 16 + (is_route ? 12 : 8); a + 4 <= at + len;) {
                uint16_t h[2];
                memcpy(h, got + a, 4);
                if (h[0] < 4) break;
                if (h[1] < 32) value[h[1]] = got + a + 4;
                a += (h[0] + 3) & ~3;
            }
            if (is_route) {
                if (value[4]) memcpy(&index, value[4], 4);
                printf("    %s route %s/%d kind %d table %d by %d\n", type == 24 ? "new" : "gone", value[1] ? text_of(value[1]) : "all", fixed[1], fixed[7],
                       fixed[4], index);
            } else {
                uint32_t flags = fixed[2];
                memcpy(&index, fixed + 4, 4);
                if (value[8]) memcpy(&flags, value[8], 4);
                printf("    %s address %s/%d on %d, scope %d, flags %#x\n", type == NEWADDR ? "new" : "gone", text_of(value[1]), fixed[1], index, fixed[3], flags);
            }
            at += (len + 3) & ~3u;
        }
    }
}
static void list(void) {
    FILE *f = fopen("/proc/thread-self/net/if_inet6", "r");
    need(f ? 0 : -1, "if_inet6");
    char line[128];
    while (fgets(line, sizeof line, f)) printf("    has %s", line);
    fclose(f);
}
struct request {
    struct in6_addr ip;
    uint32_t len;
    int32_t index;
};
static void ask(int s, const char *of, unsigned r, int index, const char *ip, uint32_t len) {
    /* A name that is none for the others, which read a struct ifreq. */
    union {
        struct request in6;
        struct ifreq other;
    } q = {0};
    q.in6.len = len, q.in6.index = index;
    need(inet_pton(AF_INET6, ip, &q.in6.ip), ip);
    int done = ioctl(s, r, &q);
    printf("  %s%s of %d, %s/%u: %d %s\n", of, r == SIOCSIFADDR ? "set" : r == SIOCDIFADDR ? "delete" : "peer", index, ip, len, done, done ? strerror(errno) : "");
    heard();
}
static void up(const char *name, int is) {
    struct ifreq q = {0};
    strcpy(q.ifr_name, name);
    need(ioctl(ours, SIOCGIFFLAGS, &q), name);
    q.ifr_flags = (short)(is ? q.ifr_flags | IFF_UP : q.ifr_flags & ~IFF_UP);
    need(ioctl(ours, SIOCSIFFLAGS, &q), name);
}
static void off(const char *what, const char *value) {
    FILE *f = fopen(what, "w");
    need(f ? 0 : -1, what);
    fputs(value, f);
    need(fclose(f), what);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "a network namespace");
    /* No detection of duplicates. */
    off("/proc/sys/net/ipv6/conf/all/accept_dad", "0");
    off("/proc/sys/net/ipv6/conf/default/accept_dad", "0");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    pair(netlink);
    ours = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket");
    hears = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    uint32_t a[3] = {AF_NETLINK, 0, 0x100 | 0x400 /* RTMGRP_IPV6_IFADDR, _ROUTE */};
    need(bind(hears, (struct sockaddr *)a, sizeof a), "its groups");
    static const struct {
        const char *ip;
        uint32_t len;
    } each[] = {{"2001:db8::1", 64},  {"2001:db8::1", 64}, {"2001:db8::1", 48}, {"2001:db8::2", 128}, {"2001:db8::3", 0},  {"2001:db8::4", 129},
                {"2001:db8::4", 256}, {"2001:db8::4", 320}, {"2001:db8::4", 0xffffffff}, {"fe80::1", 64}, {"fe80::1", 10}, {"::1", 128},
                {"::", 64},           {"::ffff:10.0.0.1", 96}, {"ff02::5", 64}, {"fec0::1", 64}};
    static const int of[] = {1001, 1, 0, -1, 77};
    for (int is = 0; is < 2; is++) {
        printf("%s\n", is ? "up" : "down");
        if (is) up("one", 1), up("two", 1), up("lo", 1), heard();
        for (size_t d = 0; d < COUNT(of); d++) {
            for (size_t i = 0; i < COUNT(each); i++) ask(ours, "", SIOCSIFADDR, of[d], each[i].ip, each[i].len);
            list();
            ask(ours, "", SIOCSIFDSTADDR, of[d], "2001:db8::1", 64);
            for (size_t i = 0; i < COUNT(each); i++) ask(ours, "", SIOCDIFADDR, of[d], each[i].ip, each[i].len);
            list();
        }
    }
    puts("without IPv6");
    off("/proc/sys/net/ipv6/conf/two/disable_ipv6", "1");
    heard();
    ask(ours, "", SIOCSIFADDR, 1000, "2001:db8:1::1", 64), ask(ours, "", SIOCDIFADDR, 1000, "2001:db8:1::1", 64);

    puts("other sockets, and who may");
    int stream = (int)need(socket(AF_INET6, SOCK_STREAM, 0), "a stream"), four = (int)need(socket(AF_INET, SOCK_DGRAM, 0), "one of IPv4"),
        local = (int)need(socket(AF_UNIX, SOCK_DGRAM, 0), "a local one");
    ask(stream, "a stream's ", SIOCSIFADDR, 1001, "2001:db8:2::1", 64), ask(stream, "a stream's ", SIOCDIFADDR, 1001, "2001:db8:2::1", 64);
    ask(four, "IPv4's ", SIOCDIFADDR, 1001, "2001:db8:2::1", 64), ask(local, "a local one's ", SIOCSIFADDR, 1001, "2001:db8:2::1", 64);
    ask(ours, "", SIOCSIFNETMASK, 1001, "2001:db8:2::1", 64), ask(ours, "", SIOCSIFBRDADDR, 1001, "2001:db8:2::1", 64);
    for (int user = 0; user < 2; user++) {
        if (user) need(setresuid(1000, 1000, 1000), "a user");
        for (size_t i = 0; i < 3; i++) {
            static const unsigned r[] = {SIOCSIFADDR, SIOCDIFADDR, SIOCSIFDSTADDR};
            ask(ours, user ? "a user's " : "", r[i], 1001, "2001:db8:3::1", 64);
            printf("  from nowhere: %d\n", ioctl(ours, r[i], (void *)8) ? errno : 0);
        }
    }
    puts("end");
    return 0;
}
