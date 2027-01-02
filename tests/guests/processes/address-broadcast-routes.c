/* Which of the kernel's IPv4 routes an address brings and takes with it where
   another address of its device, or of another, has one to the same
   destination. Each address of a pair is added and then deleted, in both
   orders, and the notices of addresses and routes are printed. Runs as root, in
   a network namespace of its own. */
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
/* A veth pair, `one` of index `index` and of `mtu`, and `two` of `index` - 1. */
static void pair(int s, int index, uint32_t mtu, const char *first, const char *second) {
    unsigned char one[6] = {2, 0, 0, 0, (unsigned char)(index & 2), 1}, two[6] = {2, 0, 0, 0, (unsigned char)(index & 2), 2};
    int32_t fixed[4] = {0, index, 0, 0};
    begin(NEWLINK, fixed, sizeof fixed);
    put(1 /* IFLA_ADDRESS */, one, 6);
    put(3 /* IFLA_IFNAME */, first, strlen(first) + 1);
    put(4 /* IFLA_MTU */, &mtu, 4);
    uint32_t info = put(18 /* IFLA_LINKINFO */, NULL, 0);
    put(1 /* IFLA_INFO_KIND */, "veth", 4);
    uint32_t data = put(2 /* IFLA_INFO_DATA */, NULL, 0);
    uint32_t peer = put(1 /* VETH_INFO_PEER */, NULL, 0);
    fixed[1] = index - 1;
    memcpy((char *)&message + message.len, fixed, sizeof fixed);
    message.len += sizeof fixed;
    put(1, two, 6);
    put(3, second, strlen(second) + 1);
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
                say(type == 24 ? "    new route " : "    gone route ", value[1]);
                printf("/%d kind %d table %d by %d", fixed[1], fixed[7], fixed[4], index);
                say(" from ", value[7]);
            } else {
                memcpy(&index, fixed + 4, 4);
                say(type == NEWADDR ? "    new address " : "    gone address ", value[2]);
                printf("/%d on %d, flags %#x", fixed[1], index, fixed[2]);
            }
            printf("\n");
            at += (len + 3) & ~3u;
        }
    }
}
struct address {
    const char *local;
    int bits;
    const char *broadcast;
};
static void change(int s, int add, int index, const struct address *a) {
    unsigned char fixed[8] = {AF_INET, (unsigned char)a->bits};
    int32_t answer[256];
    struct in_addr ip;
    memcpy(fixed + 4, &index, 4);
    begin(add ? NEWADDR : 21 /* RTM_DELADDR */, fixed, sizeof fixed);
    if (!add) message.flags = 5 /* NLM_F_REQUEST | NLM_F_ACK */;
    need(inet_pton(AF_INET, a->local, &ip) - 1, a->local);
    put(2 /* IFA_LOCAL */, &ip, 4);
    if (a->broadcast) {
        need(inet_pton(AF_INET, a->broadcast, &ip) - 1, a->broadcast);
        put(4 /* IFA_BROADCAST */, &ip, 4);
    }
    need(send(s, &message, message.len, 0), "an address");
    need(recv(s, answer, sizeof answer, 0), "its answer");
    printf("  %s %s/%d to %s on %d: %d\n", add ? "add" : "delete", a->local, a->bits, a->broadcast ? a->broadcast : "none", index,
           answer[4]);
    heard();
}
static void up(const char *name) {
    struct ifreq q = {0};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(q.ifr_name, name);
    need(ioctl(s, SIOCGIFFLAGS, &q), name);
    q.ifr_flags |= IFF_UP;
    need(ioctl(s, SIOCSIFFLAGS, &q), name);
    close(s);
}

int main(void) {
    static const struct address each[] = {
        {"10.0.0.1", 8, "10.255.255.255"},  {"10.0.0.1", 24, "10.0.0.255"},     {"10.0.0.2", 24, "10.0.0.255"},
        {"10.0.0.1", 16, NULL},             {"10.0.1.1", 16, "10.255.255.255"}, {"10.0.0.255", 32, NULL},
        {"10.0.0.0", 24, "10.0.0.0"},       {"10.255.255.255", 8, NULL},        {"10.0.0.1", 32, "10.0.0.255"},
        {"10.0.0.254", 31, "10.0.0.255"},
    };
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    need(unshare(CLONE_NEWNET), "a network namespace");
    int s = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    pair(s, 1001, 1500, "one", "two");
    hears = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("one"), up("two");
    usleep(200000);
    uint32_t a[3] = {AF_NETLINK, 0, 0x10 | 0x40 /* RTMGRP_IPV4_IFADDR, _ROUTE */};
    need(bind(hears, (struct sockaddr *)a, sizeof a), "its groups");
    for (int other = 0; other < 2; other++)
        for (size_t i = 0; i < COUNT(each); i++)
            for (size_t j = 0; j < COUNT(each); j++) {
                int second = other ? 1000 : 1001;
                if (i == j && !other) continue;
                printf("%s/%d and %s/%d, %s device\n", each[i].local, each[i].bits, each[j].local, each[j].bits,
                       other ? "another" : "one");
                change(s, 1, 1001, &each[i]);
                change(s, 1, second, &each[j]);
                change(s, 0, 1001, &each[i]);
                change(s, 0, second, &each[j]);
            }
    puts("end");
    return 0;
}
