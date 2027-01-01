/* IPv6 addresses that no device has and a local route covers (`ip -6 route add
   local`), across a veth pair: one of the peer's side that is sent to and
   connected to, and one of this side that a socket with IPV6_FREEBIND sends
   and connects from, each with a route to it on the other side and without.
   Runs as root, in network namespaces of its own. */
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

enum { NEWLINK = 16, NEWADDR = 20, NEWROUTE = 24, REQUEST_ACK_CREATE_EXCL = 0x605 };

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
/* To 64 bits of `to`: a local route through `lo`, or one by `via`. */
static void route(int s, const char *to, const char *via) {
    unsigned char fixed[12] = {AF_INET6, 64, 0, 0, via ? 254 : 255, 3 /* RTPROT_BOOT */, 0, via ? 1 : 2};
    struct in6_addr a;
    int lo = 1;
    begin(NEWROUTE, fixed, sizeof fixed);
    need(inet_pton(AF_INET6, to, &a) - 1, to);
    put(1 /* RTA_DST */, &a, sizeof a);
    if (via) {
        need(inet_pton(AF_INET6, via, &a) - 1, via);
        put(5 /* RTA_GATEWAY */, &a, sizeof a);
    } else {
        put(4 /* RTA_OIF */, &lo, sizeof lo);
    }
    ask_netlink(s, to);
}
static int opened(int type, const char *ip, int port) {
    int s = (int)need(socket(AF_INET6, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), "a socket");
    struct sockaddr_in6 a = at(ip, port, 0);
    set(s, IPPROTO_IPV6, 78 /* IPV6_FREEBIND */, 1);
    need(bind(s, (struct sockaddr *)&a, sizeof a), ip);
    return s;
}
static int ready(int s, int events) {
    struct pollfd p = {s, (short)events, 0};
    return poll(&p, 1, 200);
}
static void show(const char *what, const struct sockaddr_in6 *a) {
    char text[INET6_ADDRSTRLEN];
    printf(" %s %s", what, inet_ntop(AF_INET6, &a->sin6_addr, text, sizeof text));
}

/* A datagram and a connection from `from` to `to`, whose sockets there are `r`
   and `l`, each answered. */
static void exchange(const char *what, const char *from, const char *to, int r, int l) {
    struct sockaddr_in6 a = at(to, 5000, 0), peer = {0};
    socklen_t size = sizeof peer;
    char byte = 0;
    int u = opened(SOCK_DGRAM, from, 0);
    printf("%s, from %s to %s:", what, from, to);
    long n = sendto(u, "u", 1, 0, (struct sockaddr *)&a, sizeof a);
    printf(" send %ld", n < 0 ? -errno : n);
    int came = ready(r, POLLIN);
    printf(" comes %d", came);
    if (came && recvfrom(r, &byte, 1, 0, (struct sockaddr *)&peer, &size) == 1) {
        show("of", &peer);
        n = sendto(r, "v", 1, 0, (struct sockaddr *)&peer, size);
        printf(" back %ld", n < 0 ? -errno : n);
        printf(" comes %d", ready(u, POLLIN));
    }
    /* A port there is nothing at, where the address is there. */
    if (came) {
        a.sin6_port = htons(5001);
        set(u, IPPROTO_IPV6, IPV6_RECVERR, 1);
        n = sendto(u, "w", 1, 0, (struct sockaddr *)&a, sizeof a);
        printf("; to none %ld", n < 0 ? -errno : n);
        int error = ready(u, 0);
        if (error) {
            char control[512];
            struct msghdr m = {.msg_control = control, .msg_controllen = sizeof control};
            n = recvmsg(u, &m, MSG_ERRQUEUE);
            for (struct cmsghdr *c = n < 0 ? NULL : CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
                if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR) {
                    /* A `struct sock_extended_err` of 16 bytes, then who told. */
                    uint32_t code;
                    memcpy(&code, CMSG_DATA(c), 4);
                    memcpy(&peer, CMSG_DATA(c) + 16, sizeof peer);
                    printf(" is %u", code);
                    show("by", &peer);
                }
        } else {
            printf(" says nothing");
        }
    }
    close(u);

    a.sin6_port = htons(5000);
    int c = opened(SOCK_STREAM, from, 0);
    n = connect(c, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
    printf("; connect %ld", n);
    came = n == -EINPROGRESS || !n ? ready(l, POLLIN) : 0;
    printf(" comes %d", came);
    if (came) {
        size = sizeof peer;
        int b = (int)need(accept(l, (struct sockaddr *)&peer, &size), "accept");
        show("of", &peer);
        printf(" goes %d", ready(c, POLLOUT));
        n = send(c, "x", 1, MSG_NOSIGNAL);
        printf(" send %ld", n < 0 ? -errno : n);
        printf(" comes %d", ready(b, POLLIN));
        close(b);
    }
    printf("\n");
    close(c);
}

/* Waits until a datagram to `r` comes, and one back: the kernel turns a new
   pair's ends on a little later, and they then ask for each other. */
static void warm(int r) {
    struct sockaddr_in6 a = at("2001:db8:1::9", 5000, 0), peer;
    socklen_t size = sizeof peer;
    char byte;
    int u = opened(SOCK_DGRAM, "2001:db8:1::1", 0), back = 0;
    for (int tries = 0; tries < 50 && !back; tries++) {
        need(sendto(u, "u", 1, 0, (struct sockaddr *)&a, sizeof a), "a first datagram");
        while (ready(r, POLLIN) > 0)
            if (recvfrom(r, &byte, 1, 0, (struct sockaddr *)&peer, &size) == 1)
                sendto(r, "v", 1, 0, (struct sockaddr *)&peer, size);
        back = ready(u, POLLIN) > 0;
    }
    need(back - 1, "the pair");
    close(u);
}

int main(void) {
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
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    address(theirs, 1001, 64, "2001:db8:1::9");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 64, "2001:db8:1::1");

    need(setns(peers, CLONE_NEWNET), "there");
    int r = opened(SOCK_DGRAM, "::", 5000), l = opened(SOCK_STREAM, "::", 5000);
    need(listen(l, 4), "listen");
    need(setns(own, CLONE_NEWNET), "back");
    warm(r);
    exchange("plain", "2001:db8:1::1", "2001:db8:1::9", r, l);
    route(netlink, "2001:db8:5::", "2001:db8:1::9");
    exchange("not there", "2001:db8:1::1", "2001:db8:5::1", r, l);
    need(setns(peers, CLONE_NEWNET), "there");
    route(theirs, "2001:db8:5::", NULL);
    need(setns(own, CLONE_NEWNET), "back");
    exchange("there", "2001:db8:1::1", "2001:db8:5::1", r, l);
    route(netlink, "2001:db8:6::", NULL);
    exchange("no way back", "2001:db8:6::1", "2001:db8:1::9", r, l);
    need(setns(peers, CLONE_NEWNET), "there");
    route(theirs, "2001:db8:6::", "2001:db8:1::1");
    need(setns(own, CLONE_NEWNET), "back");
    exchange("here", "2001:db8:6::1", "2001:db8:1::9", r, l);
    exchange("both", "2001:db8:6::1", "2001:db8:5::1", r, l);
    puts("end");
    return 0;
}
