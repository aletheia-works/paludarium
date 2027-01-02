/* IPV6_MTU and IPV6_PATHMTU: the MTU of the route an IPv6 socket keeps, of
   datagram sockets and connections, to an IPv4 address too, as the device's
   MTU and the routes change. Runs as root, in network namespaces of its own. */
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

static void set_mtu(const char *name, int mtu) {
    struct ifreq of = {.ifr_mtu = mtu};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCSIFMTU, &of), name);
    close(s);
}
static struct sockaddr_in6 at(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET6, ip, &a.sin6_addr) - 1, ip);
    return a;
}
/* Each option's value, or the error: IPV6_MTU, IPV6_PATHMTU, IP_MTU. */
static void tell(int s, const char *what) {
    static const int names[][2] = {{IPPROTO_IPV6, 24}, {IPPROTO_IPV6, 61}, {IPPROTO_IP, 14}};
    printf("%s:", what);
    for (unsigned i = 0; i < COUNT(names); i++) {
        uint32_t value[8] = {0};
        socklen_t len = i == 1 ? 32 : 4;
        if (getsockopt(s, names[i][0], names[i][1], value, &len))
            printf(" error %d", errno);
        else
            printf(" %u of %u", value[i == 1 ? 7 : 0], len);
    }
    printf("\n");
}
static int datagrams(void) { return (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket"); }
static int streams(int flags) { return (int)need(socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC | flags, 0), "a socket"); }
static long join(int s, const char *ip, int port) {
    struct sockaddr_in6 a = at(ip, port);
    return connect(s, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
}
static void leave(int s) {
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    need(connect(s, &none, sizeof none), "to none");
}
/* A route of the main table to `to` through `one`. */
static long route(int s, int type, const char *to, int bits, int mtu) {
    unsigned char fixed[12] = {AF_INET6, (unsigned char)bits, 0, 0, 254, 4, 0, 1}, a[16];
    int32_t index = 1000, answer[256];
    if (type == 25) memset(fixed + 5, 0, 3);
    begin((uint16_t)type, fixed, sizeof fixed);
    if (type == 25) message.flags = 5 /* NLM_F_REQUEST | NLM_F_ACK */;
    need(inet_pton(AF_INET6, to, a) - 1, to);
    put(1 /* RTA_DST */, a, 16);
    put(4 /* RTA_OIF */, &index, 4);
    if (mtu) {
        uint32_t metrics = put(8 /* RTA_METRICS */, NULL, 0);
        put(2 /* RTAX_MTU */, &mtu, 4);
        close_nest(metrics);
    }
    need(send(s, &message, message.len, 0), "a route");
    need(recv(s, answer, sizeof answer, 0), "its answer");
    return answer[4];
}
static void send_one(int s, const char *what) {
    long n = send(s, "x", 1, MSG_DONTWAIT);
    printf("%s: sent %ld,", what, n < 0 ? -errno : n);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    address(theirs, 1001, 64, "2001:db8::9");
    address(theirs, 1001, 16, "10.0.0.9");
    int listening = streams(0), there = datagrams();
    struct sockaddr_in6 a = at("::", 5000);
    need(bind(listening, (struct sockaddr *)&a, sizeof a), "its address");
    need(listen(listening, 4), "listen");
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 64, "2001:db8::1");
    address(netlink, 1000, 16, "10.0.0.1");

    int s = datagrams();
    tell(s, "a new socket");
    need(join(s, "::1", 6001), "connect");
    tell(s, "on the loopback");
    for (int room = 0; room < 40; room += room < 8 || room > 30 ? 1 : 8) {
        unsigned char value[40];
        uint32_t path = 0;
        memset(value, 0xaa, sizeof value);
        socklen_t len = (socklen_t)room, whole = (socklen_t)room;
        long r = getsockopt(s, IPPROTO_IPV6, 24, value, &len) ? -errno : 0;
        printf("in room for %d: %ld, %d, %02x%02x%02x%02x;", room, r, (int)len, value[0], value[1], value[2], value[3]);
        memset(value, 0xaa, sizeof value);
        r = getsockopt(s, IPPROTO_IPV6, 61, value, &whole) ? -errno : 0;
        memcpy(&path, value + 28, 4);
        printf(" %ld, %d, %02x %u %02x\n", r, (int)whole, value[0], path, value[32]);
    }
    leave(s);
    tell(s, "disconnected");
    need(join(s, "::ffff:127.0.0.1", 6001), "connect");
    tell(s, "to an IPv4 address");
    leave(s);
    need(join(s, "::ffff:10.0.0.9", 5000), "connect");
    tell(s, "to an IPv4 address there");
    send_one(s, "a send");
    tell(s, " and then");
    leave(s);
    need(join(s, "2001:db8::9", 5000), "connect");
    tell(s, "through the end");
    set_mtu("one", 1400);
    tell(s, "of 1400");
    send_one(s, "a send");
    tell(s, " and now");
    set_mtu("one", 65535);
    tell(s, "of 65535");
    set_mtu("one", 1500);
    printf("to nowhere: %ld,", join(s, "::ffff:192.0.2.1", 1));
    tell(s, " which leaves");
    leave(s);
    need(join(s, "2001:db8::1", 7000), "connect");
    tell(s, "to its own address");
    close(s);

    /* The routes change. */
    s = datagrams();
    printf("a route: %ld,", route(netlink, 24, "2001:db8:1::", 48, 0));
    printf(" connected %ld,", join(s, "2001:db8:1::5", 7000));
    tell(s, " which has");
    printf("one of 1300: %ld,", route(netlink, 24, "2001:db8:1::", 64, 1300));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    printf("without: %ld,", route(netlink, 25, "2001:db8:1::", 64, 0));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    printf("with none: %ld,", route(netlink, 25, "2001:db8:1::", 48, 0));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    close(s);

    /* Connections. */
    int l = streams(0);
    a = at("::", 6100);
    need(bind(l, (struct sockaddr *)&a, sizeof a), "its name");
    need(listen(l, 4), "listen");
    tell(l, "a listener");
    static const char *const ours[] = {"::1", "::ffff:127.0.0.1"};
    for (unsigned i = 0; i < COUNT(ours); i++) {
        int c = streams(0);
        need(join(c, ours[i], 6100), "connect");
        int d = (int)need(accept4(l, NULL, NULL, SOCK_CLOEXEC), "accept");
        printf("%s, ", ours[i]);
        tell(c, "a client");
        tell(d, "its server");
        close(d);
        usleep(20000);
        tell(c, "whose other has gone");
        leave(c);
        tell(c, "disconnected");
        close(c);
    }
    static const char *const far[] = {"2001:db8::9", "::ffff:10.0.0.9"};
    for (unsigned i = 0; i < COUNT(far); i++) {
        int c = streams(0);
        need(join(c, far[i], 5000), "connect");
        int d = (int)need(accept4(listening, NULL, NULL, SOCK_CLOEXEC), "accept");
        printf("%s, ", far[i]);
        tell(c, "a client");
        tell(d, "its server");
        set_mtu("one", 1400);
        tell(c, "of 1400");
        tell(d, "its server");
        set_mtu("one", 1500);
        close(d);
        close(c);
    }

    /* A route's own MTU follows its device's down. */
    s = datagrams();
    printf("a route of 1400: %ld,", route(netlink, 24, "2001:db8:2::", 48, 1400));
    printf(" connected %ld,", join(s, "2001:db8:2::5", 7000));
    tell(s, " which has");
    set_mtu("one", 1300);
    tell(s, "of 1300");
    send_one(s, "a send");
    tell(s, " and then");
    set_mtu("one", 1500);
    tell(s, "of 1500");
    close(s);
    /* A send with a control message keeps no route, nor lets one go. */
    s = datagrams();
    need(join(s, "2001:db8:2::5", 7000), "connect");
    printf("one of 1350: %ld,", route(netlink, 24, "2001:db8:2::", 64, 1350));
    union {
        struct cmsghdr head;
        char bytes[CMSG_SPACE(4)];
    } control = {.head = {CMSG_LEN(4), IPPROTO_IPV6, 52 /* IPV6_HOPLIMIT */}};
    int hops = 9;
    memcpy(CMSG_DATA(&control.head), &hops, 4);
    struct iovec part = {"x", 1};
    struct msghdr message = {
        .msg_iov = &part, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    printf(" with a hop limit: sent %ld,", sendmsg(s, &message, 0));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    close(s);

    /* IPv6 goes from the end, and the end itself. */
    s = datagrams();
    need(join(s, "2001:db8::9", 5000), "connect");
    set_mtu("one", 1000);
    tell(s, "of 1000");
    send_one(s, "a send");
    tell(s, " and then");
    puts("end");
    return 0;
}
