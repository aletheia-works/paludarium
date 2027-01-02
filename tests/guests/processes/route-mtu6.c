/* A route's own MTU, of IPv6: the longest datagram that is not cut, what its
   error says, and the segments of connections, as the routes of each side
   change. Runs as root, in network namespaces of its own. */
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

static struct sockaddr_in6 at(const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET6, ip, &a.sin6_addr) - 1, ip);
    return a;
}
/* A route of the main table to `to` through the end `index`. */
static long route(int s, int index, int type, const char *to, int bits, int mtu) {
    unsigned char fixed[12] = {AF_INET6, (unsigned char)bits, 0, 0, 254, 4, 0, 1}, a[16];
    int32_t answer[256];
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
/* The size of the connection's segments. */
static unsigned segments(int s) {
    struct tcp_info info = {0};
    socklen_t len = sizeof info;
    need(getsockopt(s, IPPROTO_TCP, TCP_INFO, &info, &len), "its state");
    return info.tcpi_snd_mss;
}
/* A connection made now: what each end's segments hold. */
static void connection(int listening, const struct sockaddr_in6 *to) {
    int c = (int)need(socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0), "a client");
    need(connect(c, (const struct sockaddr *)to, sizeof *to), "connect");
    int d = (int)need(accept4(listening, NULL, NULL, SOCK_CLOEXEC), "accept");
    printf(" segments of %u", segments(c));
    printf(" and %u", segments(d));
    close(c);
    close(d);
}

static char bytes[70000];
/* A datagram of `len` bytes: its error, or what came, and the MTU the error
   queue has. */
static void datagram(int from, int to, int discover, int len) {
    char control[512];
    struct msghdr m = {.msg_control = control, .msg_controllen = sizeof control};
    need(setsockopt(from, IPPROTO_IPV6, 23 /* IPV6_MTU_DISCOVER */, &discover, sizeof discover), "discovery");
    long n = send(from, bytes, (size_t)len, 0);
    printf(" %d by %d: %ld", len, discover, n < 0 ? -(long)errno : n);
    struct pollfd p = {to, POLLIN, 0};
    if (n >= 0) printf(", %ld came", poll(&p, 1, 1000) > 0 ? recv(to, bytes, sizeof bytes, 0) : -1);
    if (recvmsg(from, &m, MSG_ERRQUEUE | MSG_DONTWAIT) >= 0)
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == 25 /* IPV6_RECVERR */) {
                uint32_t code, info;
                memcpy(&code, CMSG_DATA(c), 4);
                memcpy(&info, CMSG_DATA(c) + 8, 4);
                printf(" queued %u of %u", code, info);
            }
    printf(";");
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
    address(theirs, 1001, 128, "2001:db8:1::9");
    need(route(theirs, 1001, 24, "2001:db8::", 64, 0), "a route back");
    int listening = (int)need(socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0), "a listener");
    int there = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in6 a = at("::", 5000);
    need(bind(listening, (struct sockaddr *)&a, sizeof a), "its address");
    need(listen(listening, 1), "listen");
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 64, "2001:db8::1");
    a = at("2001:db8:1::9", 5000);

    static const int each[][2] = {{0, 0}, {1400, 0}, {1280, 0}, {0, 1400}, {1300, 1400}, {1400, 1300}, {0, 0}};
    int s = -1, on = 1;
    for (unsigned i = 0; i < COUNT(each); i++) {
        if (i) {
            need(route(netlink, 1000, 25, "2001:db8:1::", 48, 0), "no route");
            need(setns(peers, CLONE_NEWNET), "there");
            need(route(theirs, 1001, 25, "2001:db8::", 64, 0), "no route back");
            need(route(theirs, 1001, 24, "2001:db8::", 64, each[i][1]), "a route back");
            need(setns(own, CLONE_NEWNET), "back");
        }
        need(route(netlink, 1000, 24, "2001:db8:1::", 48, each[i][0]), "a route");
        int most = (each[i][0] ? each[i][0] : 1500) - 48;
        int t = (int)need(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
        need(connect(t, (struct sockaddr *)&a, sizeof a), "connect");
        need(setsockopt(t, IPPROTO_IPV6, 25 /* IPV6_RECVERR */, &on, sizeof on), "its errors");
        /* Until the pair carries, and each end has found the other. */
        for (int tries = 0; !i && tries < 50; tries++) {
            struct pollfd p = {there, POLLIN, 0};
            need(send(t, bytes, 1, 0), "a datagram");
            if (poll(&p, 1, 100) <= 0) continue;
            while (recv(there, bytes, 1, MSG_DONTWAIT) > 0) usleep(100000);
            break;
        }
        for (int kept = 0; kept < 2; kept++) {
            if (kept && !i) continue;
            int of = kept ? s : t;
            printf("%d and %d%s:", each[i][0], each[i][1], kept ? ", a socket of before" : "");
            datagram(of, there, 2, most);
            datagram(of, there, 2, most + 1);
            datagram(of, there, 3, most + 1);
            datagram(of, there, 4, 1452);
            datagram(of, there, 1, most + 1);
            datagram(of, there, 0, 3000);
            printf("\n");
        }
        if (s >= 0) close(s);
        s = t;
        connection(listening, &a);
        printf("\n");
    }
    puts("end");
    return 0;
}
