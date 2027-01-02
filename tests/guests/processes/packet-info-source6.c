/* The source address and the device that a send's IPV6_PKTINFO names: to
   addresses of its own network namespace and of a peer's over a veth pair,
   link-local ones with and without a scope, one no route goes to and a group,
   from addresses the namespace has and has not, by each device, from sockets
   that are bound, connected, of a device, or have a sticky IPV6_PKTINFO,
   IPV6_MULTICAST_IF or IPV6_UNICAST_IF. Each row gives the error or where the
   datagram came from. Runs as root, in network namespaces of its own. */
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
/* `local`, which no duplicate address detection waits for. */
static void address(int s, int index, int bits, const char *local) {
    unsigned char fixed[8] = {AF_INET6, (unsigned char)bits, 2 /* IFA_F_NODAD */};
    struct in6_addr a;
    memcpy(fixed + 4, &index, 4);
    begin(NEWADDR, fixed, sizeof fixed);
    need(inet_pton(AF_INET6, local, &a) - 1, local);
    put(2 /* IFA_LOCAL */, &a, sizeof a);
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

/* No device's link-local address waits for detection either. */
static void no_detection(void) {
    int f = (int)need(open("/proc/sys/net/ipv6/conf/default/accept_dad", O_WRONLY | O_CLOEXEC), "accept_dad");
    need(write(f, "0", 1), "accept_dad");
    close(f);
}

static void set(int s, int level, int option, int value) {
    need(setsockopt(s, level, option, &value, sizeof value), "an option");
}
static struct sockaddr_in6 at(const char *ip, int port, int scope) {
    struct sockaddr_in6 a = {
        .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port), .sin6_scope_id = (uint32_t)scope};
    need(inet_pton(AF_INET6, ip, &a.sin6_addr) - 1, ip);
    return a;
}
static int receiver(void) {
    int s = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in6 a = at("::", 5000, 0);
    set(s, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1);
    need(bind(s, (struct sockaddr *)&a, sizeof a), "bind");
    return s;
}

/* The namespace's own receiver, and the peer's. */
static int here, there;
static void came(const char *who, int s, int wait) {
    char bytes[64], text[INET6_ADDRSTRLEN];
    union {
        char bytes[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        struct cmsghdr align;
    } control;
    struct sockaddr_in6 from;
    struct iovec v = {bytes, sizeof bytes};
    struct pollfd p = {s, POLLIN, 0};
    while (poll(&p, 1, wait) > 0) {
        struct msghdr m = {.msg_name = &from,
                           .msg_namelen = sizeof from,
                           .msg_iov = &v,
                           .msg_iovlen = 1,
                           .msg_control = &control,
                           .msg_controllen = sizeof control};
        long n = need(recvmsg(s, &m, 0), who);
        printf(" %s %ld from %s%%%u", who, n, inet_ntop(AF_INET6, &from.sin6_addr, text, sizeof text),
               from.sin6_scope_id);
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        if (c && c->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo info;
            memcpy(&info, CMSG_DATA(c), sizeof info);
            printf(" in %u", info.ipi6_ifindex);
        }
        printf(",");
        wait = 0;
    }
}
/* The port `give` sends to. */
static int port = 5000;
static long give(int s, const char *to, int scope, int device, const char *source) {
    union {
        char bytes[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        struct cmsghdr align;
    } control = {0};
    struct in6_pktinfo info = {.ipi6_ifindex = (unsigned)device};
    struct sockaddr_in6 a;
    need(inet_pton(AF_INET6, source, &info.ipi6_addr) - 1, source);
    struct iovec v = {"abc", 3};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    control.align =
        (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof info), .cmsg_level = IPPROTO_IPV6, .cmsg_type = IPV6_PKTINFO};
    memcpy(CMSG_DATA(&control.align), &info, sizeof info);
    if (to) {
        a = at(to, port, scope);
        m.msg_name = &a;
        m.msg_namelen = sizeof a;
    }
    return sendmsg(s, &m, 0);
}
static void row(const char *what, int s, const char *to, int scope, int device, const char *source) {
    long n = give(s, to, scope, device, source);
    printf("%s to %s%%%d from %s by %d:", what, to ? to : "its peer", scope, source, device);
    if (n < 0) {
        printf(" %d\n", errno);
        return;
    }
    printf(" %ld,", n);
    int own = to && (!strcmp(to, "::1") || !strcmp(to, "2001:db8:1::1"));
    came("here", here, 0);
    came("there", there, own ? 0 : 50);
    printf("\n");
}

/* Two in one send: each is looked at in turn, and what the second leaves out
   is the first's. */
static void twice(int s, int device, const char *source, int then, const char *other) {
    union {
        char bytes[2 * CMSG_SPACE(sizeof(struct in6_pktinfo))];
        struct cmsghdr align;
    } control = {0};
    struct in6_pktinfo info[2] = {{.ipi6_ifindex = (unsigned)device}, {.ipi6_ifindex = (unsigned)then}};
    struct sockaddr_in6 a = at("2001:db8:1::9", 5000, 0);
    struct iovec v = {"abc", 3};
    struct msghdr m = {.msg_name = &a,
                       .msg_namelen = sizeof a,
                       .msg_iov = &v,
                       .msg_iovlen = 1,
                       .msg_control = &control,
                       .msg_controllen = sizeof control};
    need(inet_pton(AF_INET6, source, &info[0].ipi6_addr) - 1, source);
    need(inet_pton(AF_INET6, other, &info[1].ipi6_addr) - 1, other);
    for (int i = 0; i < 2; i++) {
        struct cmsghdr *c = (struct cmsghdr *)(control.bytes + i * CMSG_SPACE(sizeof *info));
        *c =
            (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof *info), .cmsg_level = IPPROTO_IPV6, .cmsg_type = IPV6_PKTINFO};
        memcpy(CMSG_DATA(c), &info[i], sizeof *info);
    }
    long n = sendmsg(s, &m, 0);
    printf("from %s by %d, then %s by %d: %ld,", source, device, other, then, n < 0 ? -errno : n);
    came("there", there, n < 0 ? 0 : 50);
    printf("\n");
}

/* What the sender, which is bound to no device, is told of a port there is
   nothing at: the answer comes back by the other side's route to the source. */
static void refusal(int s, int device, const char *source) {
    struct pollfd p = {s, 0, 0};
    char bytes[64];
    port = 5001;
    long n = give(s, "2001:db8:1::9", 0, device, source);
    port = 5000;
    printf("refused, from %s by %d: %ld", source, device, n);
    int woken = poll(&p, 1, 200);
    struct iovec v = {bytes, sizeof bytes};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    printf(" %d, %ld", woken, recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT));
    int error;
    socklen_t length = sizeof error;
    need(getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &length), "an error");
    printf(" %d\n", error);
}

/* Waits for the route of the end `name` to groups, which comes with its
   carrier. */
static void settled(const char *name) {
    for (int tries = 0; tries < 500; tries++) {
        char line[256];
        FILE *f = fopen("/proc/thread-self/net/ipv6_route", "r");
        need(f ? 0 : -1, "the routes");
        while (fgets(line, sizeof line, f)) {
            size_t at = strcspn(line, "\n"), len = strlen(name);
            line[at] = 0;
            while (at && line[at - 1] == ' ') line[--at] = 0;
            if (!strncmp(line, "ff00", 4) && at > len && !strcmp(line + at - len, name)) {
                fclose(f);
                return;
            }
        }
        fclose(f);
        usleep(10000);
    }
    errno = ETIMEDOUT;
    need(-1, name);
}

int main(void) {
    static const struct {
        const char *ip;
        int scope;
    } to[] = {{"::1", 0},        {"2001:db8:1::1", 0}, {"2001:db8:1::9", 0}, {"2001:db8:9::9", 0}, {"fe80::9", 0},
              {"fe80::9", 1000}, {"fe80::9", 1002},    {"ff02::1", 0},       {"ff02::1", 1000}};
    static const char *const from[] = {"::",      "::1",     "2001:db8:1::1", "2001:db8:1::2", "2001:db8:2::1",
                                       "fe80::1", "fe80::2", "fe80::9",       "2001:db8:1::9", "::ffff:127.0.0.1",
                                       "ff02::1"};
    static const int devices[] = {0, 1, 1000, 1002, 77};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    no_detection();
    need(unshare(CLONE_NEWNET), "a namespace");
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    no_detection();
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    pair(netlink, 1002, "two", "last", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    need(setns(own, CLONE_NEWNET), "back");
    /* One pair after the other: a lookup that names no device takes the one
       whose routes came first. */
    up("one");
    settled("one");
    need(setns(peers, CLONE_NEWNET), "there");
    settled("peer");
    up("last");
    need(setns(own, CLONE_NEWNET), "back");
    up("two");
    settled("two");
    need(setns(peers, CLONE_NEWNET), "there");
    settled("last");
    need(setns(own, CLONE_NEWNET), "back");
    address(netlink, 1000, 64, "2001:db8:1::1");
    address(netlink, 1000, 64, "2001:db8:1::2");
    address(netlink, 1000, 64, "fe80::1");
    address(netlink, 1002, 64, "2001:db8:2::1");
    address(netlink, 1002, 64, "fe80::2");
    here = receiver();
    need(setns(peers, CLONE_NEWNET), "there");
    address(theirs, 1001, 64, "2001:db8:1::9");
    address(theirs, 1001, 64, "fe80::9");
    address(theirs, 1003, 64, "2001:db8:2::9");
    address(theirs, 1003, 64, "fe80::9");
    there = receiver();
    need(setns(own, CLONE_NEWNET), "back");

    int s = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    for (unsigned t = 0; t < COUNT(to); t++)
        for (unsigned f = 0; f < COUNT(from); f++)
            for (unsigned d = 0; d < COUNT(devices); d++) row("sent", s, to[t].ip, to[t].scope, devices[d], from[f]);
    row("sent", s, "2001:db8:1::9", 0, -1, "2001:db8:1::2");

    int told = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    set(told, IPPROTO_IPV6, IPV6_RECVERR, 1);
    static const char *const ours[] = {"::", "2001:db8:1::2", "2001:db8:2::1"};
    for (unsigned f = 0; f < COUNT(ours); f++)
        for (unsigned d = 0; d < 4; d++)
            if (d != 1) refusal(told, devices[d], ours[f]);
    close(told);
    /* One with an address hears of what it sent from that alone. */
    told = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    struct sockaddr_in6 second = at("2001:db8:1::2", 0, 0);
    need(bind(told, (struct sockaddr *)&second, sizeof second), "bind");
    set(told, IPPROTO_IPV6, IPV6_RECVERR, 1);
    refusal(told, 0, "::");
    refusal(told, 0, "2001:db8:1::1");
    refusal(told, 0, "2001:db8:1::2");
    close(told);

    static const struct {
        int device;
        const char *source;
    } names[] = {{0, "::"},   {1000, "::"}, {1002, "::"}, {0, "2001:db8:1::1"}, {1000, "2001:db8:1::2"},
                 {0, "9::9"}, {77, "::"}};
    for (unsigned a = 0; a < COUNT(names); a++)
        for (unsigned b = 0; b < COUNT(names); b++)
            twice(s, names[a].device, names[a].source, names[b].device, names[b].source);

    /* Sockets that have an address, a peer or a device of their own. */
    static const struct {
        const char *name, *bound, *peer, *device, *sticky;
        int by, group, unicast;
    } sockets[] = {{"bound", "2001:db8:1::2", NULL, NULL, NULL, 0, 0, 0},
                   {"connected", NULL, "2001:db8:1::9", NULL, NULL, 0, 0, 0},
                   {"of a device", NULL, NULL, "two", NULL, 0, 0, 0},
                   {"with a sticky source", NULL, NULL, NULL, "2001:db8:1::2", 1000, 0, 0},
                   {"with a device for groups", NULL, NULL, NULL, NULL, 0, 1000, 0},
                   {"with a device for one", NULL, NULL, NULL, NULL, 0, 0, 1002}};
    static const char *const few[] = {"::", "2001:db8:1::1", "fe80::1", "2001:db8:1::9"};
    static const int by[] = {0, 1000, 1002};
    for (unsigned i = 0; i < COUNT(sockets); i++) {
        int of = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), sockets[i].name);
        if (sockets[i].bound) {
            struct sockaddr_in6 a = at(sockets[i].bound, 0, 0);
            need(bind(of, (struct sockaddr *)&a, sizeof a), "bind");
        }
        if (sockets[i].peer) {
            struct sockaddr_in6 a = at(sockets[i].peer, 5000, 0);
            need(connect(of, (struct sockaddr *)&a, sizeof a), "connect");
        }
        if (sockets[i].device) need(setsockopt(of, SOL_SOCKET, SO_BINDTODEVICE, sockets[i].device, 4), "a device");
        if (sockets[i].sticky) {
            struct in6_pktinfo info = {.ipi6_ifindex = (unsigned)sockets[i].by};
            need(inet_pton(AF_INET6, sockets[i].sticky, &info.ipi6_addr) - 1, "sticky");
            need(setsockopt(of, IPPROTO_IPV6, IPV6_PKTINFO, &info, sizeof info), "sticky");
        }
        if (sockets[i].group) set(of, IPPROTO_IPV6, IPV6_MULTICAST_IF, sockets[i].group);
        if (sockets[i].unicast)
            set(of, IPPROTO_IPV6, 76 /* IPV6_UNICAST_IF */, (int)htonl((uint32_t)sockets[i].unicast));
        static const char *const where[] = {NULL, "::1", "2001:db8:1::9", "ff02::1"};
        for (unsigned t = sockets[i].peer ? 0 : 1; t < COUNT(where); t++)
            for (unsigned f = 0; f < COUNT(few); f++)
                for (unsigned d = 0; d < COUNT(by); d++) row(sockets[i].name, of, where[t], 0, by[d], few[f]);
        close(of);
    }
    set(s, IPPROTO_IPV6, 75 /* IPV6_TRANSPARENT */, 1);
    row("transparent", s, "::1", 0, 0, "2001:db8:9::9");
    row("transparent", s, "::1", 0, 0, "::ffff:127.0.0.1");
    row("transparent", s, "::1", 0, 0, "::ffff:9.9.9.9");
    puts("end");
    return 0;
}
