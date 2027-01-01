/* The MTU of a veth end changed after it is made, by SIOCSIFMTU and by
   IFLA_MTU: the values taken and refused, what netlink's listeners are told,
   and what goes then: the longest datagram that is not cut, how many packets
   a longer one goes in, and the segments of a connection made then. Runs as
   root, in network namespaces of its own. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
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

/* A veth pair, `name` of index `index` and `other` of `index` + 1 in the
   namespace of `where`. */
static void pair(int s, int index, const char *name, const char *other, int where) {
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


/* What the listener was told: each link's index, change mask and MTU. */
static void told(int s) {
    unsigned char bytes[8192];
    long n;
    while ((n = recv(s, bytes, sizeof bytes, MSG_DONTWAIT)) > 0)
        for (long at = 0; at + 32 <= n;) {
            uint32_t len, change, mtu = 0;
            uint16_t type;
            int32_t index;
            memcpy(&len, bytes + at, 4);
            memcpy(&type, bytes + at + 4, 2);
            memcpy(&index, bytes + at + 20, 4);
            memcpy(&change, bytes + at + 28, 4);
            for (long a = at + 32; a + 4 <= at + (long)len;) {
                uint16_t head[2];
                memcpy(head, bytes + a, 4);
                if (head[1] == 4 /* IFLA_MTU */) memcpy(&mtu, bytes + a + 4, 4);
                a += (head[0] + 3) & ~3;
            }
            printf(" told %d of %d by %x, %u", type, index, change, mtu);
            at += (len + 3) & ~3u;
        }
}
static int mtu_of(const char *name) {
    struct ifreq of = {0};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCGIFMTU, &of), name);
    close(s);
    return of.ifr_mtu;
}
static long by_request(const char *name, int mtu) {
    struct ifreq of = {.ifr_mtu = mtu};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    long r = ioctl(s, SIOCSIFMTU, &of) ? -errno : 0;
    close(s);
    return r;
}
/* By IFLA_MTU, with its `message`, if any. */
static long by_netlink(int s, uint16_t type, int index, int mtu, int change, const char *name) {
    unsigned char answer[1024];
    int32_t fixed[4] = {0, index, 0, change}, error;
    begin(type, fixed, sizeof fixed);
    message.flags = 5 /* NLM_F_REQUEST | NLM_F_ACK */;
    put(4 /* IFLA_MTU */, &mtu, 4);
    if (name) put(3 /* IFLA_IFNAME */, name, strlen(name) + 1);
    need(send(s, &message, message.len, 0), "a change");
    long n = need(recv(s, answer, sizeof answer, 0), "its answer");
    memcpy(&error, answer + 16, 4);
    uint16_t of;
    memcpy(&of, answer + 6, 2);
    /* An error's report follows the request it carries; a success's is
       capped. */
    if (of & 0x200 /* NLM_F_ACK_TLVS */) {
        long at = of & 0x100 /* NLM_F_CAPPED */ ? 36 : 20 + (long)message.len;
        uint16_t head[2];
        memcpy(head, answer + at, 4);
        if (at < n && head[1] == 1) printf(" \"%s\"", (char *)answer + at + 4);
    }
    return error;
}

/* How many packets the device of `name` has sent, and how many it dropped. */
static void sent(const char *name, long *packets, long *dropped) {
    char line[512];
    FILE *f = fopen("/proc/self/net/dev", "r");
    need(f ? 0 : -1, "its counters");
    *packets = *dropped = -1;
    while (fgets(line, sizeof line, f)) {
        char *at = strstr(line, name);
        if (!at || at[strlen(name)] != ':') continue;
        long long v[16];
        at += strlen(name) + 1;
        for (int i = 0; i < 16; i++) v[i] = strtoll(at, &at, 10);
        *packets = (long)v[9];
        *dropped = (long)v[11];
    }
    fclose(f);
}
static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET, ip, &a.sin_addr) - 1, ip);
    return a;
}
/* No IPv6 on the devices made from now on, whose packets would count. */
static void no_ipv6(void) {
    int f = open("/proc/sys/net/ipv6/conf/default/disable_ipv6", O_WRONLY | O_CLOEXEC);
    if (f < 0) return;
    need(write(f, "1", 1), "no IPv6");
    close(f);
}
static char bytes[70000];
/* One datagram of `len` bytes: its error, or how many packets it went in, how
   many more were dropped, and what came. */
static void datagram(int from, int to, int discover, int len) {
    long before[2], after[2];
    need(setsockopt(from, IPPROTO_IP, IP_MTU_DISCOVER, &discover, sizeof discover), "discovery");
    sent("one", &before[0], &before[1]);
    long n = send(from, bytes, (size_t)len, 0);
    if (n < 0) {
        printf(" %d: error %d,", len, errno);
        return;
    }
    sent("one", &after[0], &after[1]);
    struct pollfd p = {to, POLLIN, 0};
    long came = poll(&p, 1, 30) > 0 ? recv(to, bytes, sizeof bytes, 0) : -1;
    printf(" %d: %ld packets, %ld dropped, %ld came,", len, after[0] - before[0], after[1] - before[1], came);
}
/* The size of the connection's segments. */
static unsigned segments(int s) {
    struct tcp_info info = {0};
    socklen_t len = sizeof info;
    need(getsockopt(s, IPPROTO_TCP, TCP_INFO, &info, &len), "its state");
    return info.tcpi_snd_mss;
}
/* A connection made now: what each end's segments hold. */
static void connection(int listening, const struct sockaddr_in *to) {
    int c = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "a client");
    need(connect(c, (const struct sockaddr *)to, sizeof *to), "connect");
    int d = (int)need(accept4(listening, NULL, NULL, SOCK_CLOEXEC), "accept");
    printf(" segments of %u", segments(c));
    printf(" and %u", segments(d));
    close(c);
    close(d);
}

int main(void) {
    static const int values[] = {1500, 1400, 1400, 576, 68, 67, 0, -1, 1279, 1280, 9000, 65535, 65536, 1 << 30, 1500};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    no_ipv6();
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    no_ipv6();
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    int on = 1, links = 1 /* RTNLGRP_LINK */;
    need(setsockopt(netlink, 270 /* SOL_NETLINK */, 11 /* NETLINK_EXT_ACK */, &on, sizeof on), "its reports");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    address(theirs, 1001, 24, "10.0.0.9", NULL, NULL, NULL);
    int listening = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "a listener");
    int there = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in a = at("10.0.0.9", 5000);
    need(bind(listening, (struct sockaddr *)&a, sizeof a), "its address");
    need(listen(listening, 1), "listen");
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    need(setns(own, CLONE_NEWNET), "back");
    int listener = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "a listener of links");
    uint32_t self[3] = {AF_NETLINK, 0, 0};
    need(bind(listener, (struct sockaddr *)self, sizeof self), "its name");
    need(setsockopt(listener, 270, 1 /* NETLINK_ADD_MEMBERSHIP */, &links, sizeof links), "its group");

    for (unsigned i = 0; i < COUNT(values); i++) {
        printf("by a request %d: %ld,", values[i], by_request("one", values[i]));
        printf(" %d,", mtu_of("one"));
        told(listener);
        printf("\n");
    }
    for (unsigned i = 0; i < COUNT(values); i++) {
        printf("by netlink %d:", values[i]);
        printf(" %ld,", by_netlink(netlink, 19 /* RTM_SETLINK */, 1000, values[i], 0, NULL));
        printf(" %d,", mtu_of("one"));
        told(listener);
        printf("\n");
    }
    printf("of no device: %ld,", by_request("none", 1400));
    printf(" %ld,", by_netlink(netlink, 19, 77, 1400, 0, NULL));
    printf(" %ld\n", by_netlink(netlink, 16, 0, 1400, 0, "none"));
    printf("by its name: %ld,", by_netlink(netlink, 19, 0, 1400, 0, "one"));
    printf(" %ld,", by_netlink(netlink, 16, 0, 1450, 0, "one"));
    printf(" %d,", mtu_of("one"));
    told(listener);
    printf("\nand down: %ld,", by_netlink(netlink, 19, 1000, 1400, IFF_UP, NULL));
    printf(" %d,", mtu_of("one"));
    told(listener);
    printf("\n");

    /* Datagrams, as each end's MTU changes. */
    up("one");
    address(netlink, 1000, 24, "10.0.0.1", NULL, NULL, NULL);
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    need(connect(s, (struct sockaddr *)&a, sizeof a), "connect");
    /* The first finds the other end's link address. */
    need(send(s, bytes, 1, 0), "a datagram");
    need(recv(there, bytes, 1, 0), "it");
    static const int ends[][2] = {{1500, 1500}, {1000, 1500}, {1000, 1000}, {9000, 9000}, {68, 1500},
                                 {296, 1500},  {100, 100},   {88, 88},     {68, 68},     {1500, 1500}};
    for (unsigned i = 0; i < COUNT(ends); i++) {
        need(by_request("one", ends[i][0]), "its MTU");
        need(setns(peers, CLONE_NEWNET), "there");
        need(by_request("peer", ends[i][1]), "the other's MTU");
        need(setns(own, CLONE_NEWNET), "back");
        printf("of %d to %d:", ends[i][0], ends[i][1]);
        int most = ends[i][0] - 28;
        datagram(s, there, IP_PMTUDISC_DO, most);
        datagram(s, there, IP_PMTUDISC_DO, most + 1);
        datagram(s, there, IP_PMTUDISC_DONT, most + 1);
        datagram(s, there, IP_PMTUDISC_DONT, 3000);
        /* An end whose MTU is less than the other's 296 or more is offered a
           greater MSS than its own, which one MSS for both has not. */
        if (ends[i][0] >= 296 || ends[i][1] < 296) connection(listening, &a);
        printf("\n");
    }

    need(unshare(CLONE_NEWUSER), "a user namespace");
    printf("with no capability: %ld,", by_request("one", 1400));
    printf(" %ld,", by_request("none", 1400));
    int late = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    printf(" %ld\n", by_netlink(late, 19, 1000, 1400, 0, NULL));
    puts("end");
    return 0;
}
