/* veth-over-mtu.c of IPv6: packets longer than the MTU of the veth end they
   come in on, what their send says with IPV6_RECVERR and without, and what
   UDP and the devices count of them. Runs as root, in network namespaces of
   its own. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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
static void address(int s, int index, int bits, const char *local) {
    unsigned char fixed[8] = {(unsigned char)(strchr(local, ':') ? AF_INET6 : AF_INET), (unsigned char)bits,
                              2 /* IFA_F_NODAD */};
    unsigned char a[16];
    memcpy(fixed + 4, &index, 4);
    if (fixed[0] == AF_INET) fixed[2] = 0;
    begin(NEWADDR, fixed, sizeof fixed);
    need(inet_pton(fixed[0], local, a) - 1, local);
    put(1 /* IFA_ADDRESS */, a, fixed[0] == AF_INET ? 4 : 16);
    put(2 /* IFA_LOCAL */, a, fixed[0] == AF_INET ? 4 : 16);
    ask_netlink(s, local);
}
static void address4(int s, int index, const char *local) {
    unsigned char fixed[8] = {AF_INET, 24};
    struct in_addr a;
    memcpy(fixed + 4, &index, 4);
    begin(NEWADDR, fixed, sizeof fixed);
    need(inet_pton(AF_INET, local, &a) - 1, local);
    put(1 /* IFA_ADDRESS */, &a, 4);
    put(2 /* IFA_LOCAL */, &a, 4);
    ask_netlink(s, local);
}

/* A veth pair, `name` of index `index` and `other` of `index` + 1 in the
   namespace of `where`, of an MTU of its own. */
static void pair(int s, int index, const char *name, const char *other, int where, int mtu) {
    int32_t fixed[4] = {0, index, 0, 0};
    unsigned char mac[6] = {2, 0, 0, 0, 0, (unsigned char)index};
    begin(NEWLINK, fixed, sizeof fixed);
    put(1 /* IFLA_ADDRESS */, mac, 6);
    put(3 /* IFLA_IFNAME */, name, strlen(name) + 1);
    uint32_t info = put(18 /* IFLA_LINKINFO */, NULL, 0);
    put(1 /* IFLA_INFO_KIND */, "veth", 4);
    uint32_t data = put(2 /* IFLA_INFO_DATA */, NULL, 0);
    uint32_t peer = put(1 /* VETH_INFO_PEER */, NULL, 0);
    fixed[1] = index + 1;
    memcpy((char *)&message + message.len, fixed, sizeof fixed);
    message.len += sizeof fixed;
    mac[5]++;
    put(1, mac, 6);
    put(3, other, strlen(other) + 1);
    put(28 /* IFLA_NET_NS_FD */, &where, 4);
    put(4 /* IFLA_MTU */, &mtu, 4);
    close_nest(peer);
    close_nest(data);
    close_nest(info);
    ask_netlink(s, name);
}
static void up(const char *name) {
    struct ifreq of = {.ifr_flags = IFF_UP};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCGIFFLAGS, &of), name);
    of.ifr_flags |= IFF_UP;
    need(ioctl(s, SIOCSIFFLAGS, &of), name);
    close(s);
}

/* How many packets the device of `name` has dropped as they came, or, with
   `first` 8, as they were to go. */
static long dropped(const char *name, int first) {
    char line[512];
    long count = -1;
    FILE *f = fopen("/proc/self/net/dev", "r");
    need(f ? 0 : -1, "its counters");
    while (fgets(line, sizeof line, f)) {
        char *at = strstr(line, name);
        if (!at || at[strlen(name)] != ':') continue;
        at += strlen(name) + 1;
        for (int i = 0; i < first + 4; i++) count = (long)strtoll(at, &at, 10);
    }
    fclose(f);
    return count;
}
/* A counter of /proc/net/snmp6. */
static long counter(const char *name) {
    char line[256], item[128];
    long long value, found = -1;
    FILE *f = fopen("/proc/self/net/snmp6", "r");
    need(f ? 0 : -1, "its counters");
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%127s %lld", item, &value) == 2 && !strcmp(item, name)) found = value;
    fclose(f);
    return (long)found;
}
static struct sockaddr_in6 at(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET6, ip, &a.sin6_addr) - 1, ip);
    return a;
}
static char bytes[70000];
static int there, plainly, errors, own, peers;
static struct sockaddr_in6 to;
static void before(long *at) {
    at[0] = dropped("one", 8);
    at[1] = counter("Udp6OutDatagrams");
    at[2] = counter("Udp6SndbufErrors");
    need(setns(peers, CLONE_NEWNET), "there");
    at[3] = dropped("peer", 0);
    need(setns(own, CLONE_NEWNET), "back");
}
/* What came of it: how many packets each end dropped, how many datagrams
   UDP counts as sent and as failed, and the lengths that came. */
static void after(const long *at, long n) {
    long now[4], gave = n < 0 ? -(long)errno : n;
    before(now);
    printf(" %ld: %ld dropped, %ld sent, %ld failed, there %ld dropped, came", gave, now[0] - at[0], now[1] - at[1],
           now[2] - at[2], now[3] - at[3]);
    for (;;) {
        struct pollfd p = {there, POLLIN, 0};
        if (poll(&p, 1, 20) <= 0) break;
        printf(" %ld", (long)recv(there, bytes, sizeof bytes, MSG_DONTWAIT));
    }
    printf("\n");
}
static void send_to(const char *what, int s, int len) {
    long at[4];
    before(at);
    long n = sendto(s, bytes, (size_t)len, 0, (struct sockaddr *)&to, sizeof to);
    printf("%s, %d bytes:", what, len);
    after(at, n);
}
static int sender(int recverr, int recverr6) {
    int s = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender"), off = 0, through = 1000;
    need(setsockopt(s, IPPROTO_IP, 11 /* IP_RECVERR */, &recverr, sizeof recverr), "its errors");
    need(setsockopt(s, IPPROTO_IPV6, 25 /* IPV6_RECVERR */, &recverr6, sizeof recverr6), "its IPv6 errors");
    need(setsockopt(s, IPPROTO_IPV6, 23 /* IPV6_MTU_DISCOVER */, &off, sizeof off), "fragments");
    need(setsockopt(s, IPPROTO_IPV6, 17 /* IPV6_MULTICAST_IF */, &through, sizeof through), "its end");
    return s;
}
/* Datagrams of one byte until one comes, as the ends carry, and then no more
   than come for a while. */
static void warm(void) {
    for (int tries = 0; tries < 50; tries++) {
        struct pollfd p = {there, POLLIN, 0};
        need(sendto(plainly, bytes, 1, 0, (struct sockaddr *)&to, sizeof to), "a datagram");
        if (poll(&p, 1, 100) <= 0) continue;
        while (poll(&p, 1, 100) > 0) recv(there, bytes, sizeof bytes, MSG_DONTWAIT);
        return;
    }
    need(-1, "a datagram that comes");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers, 1300);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    address(theirs, 1001, 64, "2001:db8::2");
    address4(theirs, 1001, "10.0.0.2");
    there = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in6 a = at("::", 5000);
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    struct {
        struct in6_addr group;
        int index;
    } group = {at("ff05::77", 0).sin6_addr, 1001};
    need(setsockopt(there, IPPROTO_IPV6, 20 /* IPV6_JOIN_GROUP */, &group, sizeof group), "its group");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 64, "2001:db8::1");
    address4(netlink, 1000, "10.0.0.1");
    plainly = sender(0, 0);
    errors = sender(0, 1);

    static const int lengths[] = {1252, 1253, 1256, 1257, 1452, 1453, 3000};
    static const char *const each[] = {"2001:db8::2", "ff05::77"};
    for (unsigned i = 0; i < COUNT(each); i++) {
        printf("to %s\n", each[i]);
        to = at(each[i], 5000);
        warm();
        for (unsigned j = 0; j < COUNT(lengths); j++) {
            send_to("plain", plainly, lengths[j]);
            send_to("with errors", errors, lengths[j]);
        }
    }
    to = at("2001:db8::2", 5000);
    /* A segment of its own each, which goes whatever its length where there
       are two at least. */
    static const int cut[][2] = {{1257, 2514}, {1452, 2904}, {1452, 1452}, {1452, 1453}};
    for (unsigned i = 0; i < COUNT(cut); i++) {
        need(setsockopt(errors, 17 /* SOL_UDP */, 103 /* UDP_SEGMENT */, &cut[i][0], 4), "segments");
        printf("in segments of %d: ", cut[i][0]);
        send_to("with errors", errors, cut[i][1]);
    }
    int none = 0;
    need(setsockopt(errors, 17, 103, &none, sizeof none), "no segments");
    /* One made of two sends, which the second sends. */
    for (int k = 0; k < 2; k++) {
        int s = k ? errors : plainly;
        long at[4];
        need(sendto(s, bytes, 1200, MSG_MORE, (struct sockaddr *)&to, sizeof to), "the first part");
        before(at);
        long n = send(s, bytes, 100, 0);
        printf("in two sends, %s:", k ? "with errors" : "plain");
        after(at, n);
    }
    /* To an IPv4 address, whose errors another option asks for. */
    to = at("::ffff:10.0.0.2", 5000);
    warm();
    for (int k = 0; k < 4; k++) {
        int s = sender(k & 1, k >> 1);
        printf("to IPv4, IP_RECVERR %d, IPV6_RECVERR %d: ", k & 1, k >> 1);
        send_to("in one packet", s, 1400);
        close(s);
    }
    puts("end");
    return 0;
}
