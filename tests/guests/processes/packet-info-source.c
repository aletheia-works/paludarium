/* The source address and the device that a send's IP_PKTINFO names: to
   addresses of its own network namespace and of a peer's over a veth pair, to
   one no route goes to, a group and broadcast addresses, from addresses the
   namespace has and has not, by each device, from a bound, a connected and a
   corked socket, and beside SO_BINDTODEVICE and IP_MULTICAST_IF. Each row gives
   the error or where the datagram came from. Runs as root, in network
   namespaces of its own. */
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
enum { NEWLINK = 16, NEWADDR = 20, DELADDR = 21, NEWROUTE = 24, REQUEST_ACK_CREATE_EXCL = 0x605 };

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

static void address_goes(int s, int index, int bits, const char *local) {
    unsigned char fixed[8] = {AF_INET, (unsigned char)bits};
    struct in_addr a;
    memcpy(fixed + 4, &index, 4);
    begin(DELADDR, fixed, sizeof fixed);
    message.flags = 5 /* NLM_F_REQUEST, NLM_F_ACK */;
    need(inet_pton(AF_INET, local, &a) - 1, local);
    put(2 /* IFA_LOCAL */, &a, 4);
    ask_netlink(s, local);
}
/* A default route out through the device `index`. */
static void default_route(int s, int index) {
    static const unsigned char fixed[12] = {AF_INET, 0, 0, 0, 254, 3, 253, 1};
    begin(NEWROUTE, fixed, sizeof fixed);
    put(4 /* RTA_OIF */, &index, 4);
    ask_netlink(s, "a route");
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

static void set(int s, int level, int option, int value) {
    need(setsockopt(s, level, option, &value, sizeof value), "an option");
}
static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET, ip, &a.sin_addr) - 1, ip);
    return a;
}
static int bound(const char *ip, int port) {
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket");
    struct sockaddr_in a = at(ip, port);
    set(s, SOL_SOCKET, SO_REUSEADDR, 1);
    set(s, IPPROTO_IP, IP_PKTINFO, 1);
    need(bind(s, (struct sockaddr *)&a, sizeof a), ip);
    return s;
}

/* The namespace's own receiver, and the peer's. */
static int here, there;
static void came(const char *who, int s, int wait) {
    char bytes[64], text[INET_ADDRSTRLEN];
    union {
        char bytes[CMSG_SPACE(sizeof(struct in_pktinfo))];
        struct cmsghdr align;
    } control;
    struct sockaddr_in from;
    struct iovec v = {bytes, sizeof bytes};
    struct pollfd p = {s, POLLIN, 0};
    while (poll(&p, 1, wait) > 0) {
        struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &v, .msg_iovlen = 1,
                           .msg_control = &control, .msg_controllen = sizeof control};
        long n = need(recvmsg(s, &m, 0), who);
        printf(" %s %ld from %s", who, n, inet_ntop(AF_INET, &from.sin_addr, text, sizeof text));
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        if (c && c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo info;
            memcpy(&info, CMSG_DATA(c), sizeof info);
            printf(" in %d", info.ipi_ifindex);
            printf(" answer %s", inet_ntop(AF_INET, &info.ipi_spec_dst, text, sizeof text));
        }
        printf(",");
        wait = 0;
    }
}
/* The port `give` sends to. */
static int port = 5000;
static long give(int s, const char *to, int device, const char *source, const char *unused) {
    union {
        char bytes[CMSG_SPACE(sizeof(struct in_pktinfo))];
        struct cmsghdr align;
    } control = {0};
    struct in_pktinfo info = {.ipi_ifindex = device};
    struct sockaddr_in a;
    need(inet_pton(AF_INET, source, &info.ipi_spec_dst) - 1, source);
    need(inet_pton(AF_INET, unused, &info.ipi_addr) - 1, unused);
    struct iovec v = {"abc", 3};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    control.align = (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof info), .cmsg_type = IP_PKTINFO};
    memcpy(CMSG_DATA(&control.align), &info, sizeof info);
    if (to) {
        a = at(to, port);
        m.msg_name = &a;
        m.msg_namelen = sizeof a;
    }
    return sendmsg(s, &m, 0);
}
static void row(const char *what, int s, const char *to, int device, const char *source) {
    long n = give(s, to, device, source, "0.0.0.0");
    printf("%s to %s from %s by %d:", what, to ? to : "its peer", source, device);
    if (n < 0) {
        printf(" %d\n", errno);
        return;
    }
    printf(" %ld,", n);
    int own = to && (!strncmp(to, "127.", 4) || !strcmp(to, "10.0.0.1") || !strcmp(to, "12.0.0.1"));
    came("here", here, 0);
    came("there", there, own ? 0 : 50);
    printf("\n");
}

/* What the sender, which is bound to no device, is told of a port there is
   nothing at: the answer comes back by the other side's route to the source. */
static void refusal(int s, const char *to, int device, const char *source) {
    struct pollfd p = {s, 0, 0};
    char bytes[64];
    port = 5001;
    long n = give(s, to, device, source, "0.0.0.0");
    port = 5000;
    printf("refused by %s, from %s by %d: %ld", to, source, device, n);
    int woken = poll(&p, 1, 200);
    struct iovec v = {bytes, sizeof bytes};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    printf(" %d, %ld", woken, recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT));
    int error;
    socklen_t length = sizeof error;
    need(getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &length), "an error");
    printf(" %d\n", error);
}

int main(void) {
    static const char *const to[] = {"127.0.0.1", "10.0.0.1",  "12.0.0.1",        "10.0.0.9",
                                     "9.9.9.9",   "224.0.0.7", "255.255.255.255", "10.0.0.255"};
    static const char *const from[] = {"0.0.0.0",  "127.0.0.1", "127.0.0.77", "10.0.0.1",  "10.0.0.2",       "11.0.0.1",
                                       "12.0.0.1", "10.0.0.9",  "10.0.0.255", "224.0.0.7", "255.255.255.255"};
    static const int devices[] = {0, 1, 1000, 1002, 77};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    pair(netlink, 1002, "two", "last", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    up("last");
    address(theirs, 1001, 24, "10.0.0.9", NULL, "10.0.0.255", NULL);
    address(theirs, 1003, 24, "11.0.0.9", NULL, NULL, NULL);
    there = bound("0.0.0.0", 5000);
    struct ip_mreqn group = {.imr_ifindex = 1001};
    need(inet_pton(AF_INET, "224.0.0.7", &group.imr_multiaddr) - 1, "a group");
    need(setsockopt(there, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group, sizeof group), "a group");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    up("two");
    address(netlink, 1000, 24, "10.0.0.1", NULL, "10.0.0.255", NULL);
    address(netlink, 1000, 24, "10.0.0.2", NULL, "10.0.0.255", NULL);
    address(netlink, 1002, 24, "11.0.0.1", NULL, "11.0.0.255", NULL);
    address(netlink, 1, 32, "12.0.0.1", NULL, NULL, NULL);
    here = bound("0.0.0.0", 5000);

    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    set(s, SOL_SOCKET, SO_BROADCAST, 1);
    for (unsigned t = 0; t < COUNT(to); t++)
        for (unsigned f = 0; f < COUNT(from); f++)
            for (unsigned d = 0; d < COUNT(devices); d++) row("sent", s, to[t], devices[d], from[f]);
    row("sent", s, "10.0.0.9", -1, "10.0.0.2");
    row("sent", s, "10.0.0.9", 0, "0.0.0.5");
    row("sent", s, "10.0.0.9", 0, "127.255.255.255");
    printf("by a source unused: %ld\n", give(s, "127.0.0.1", 0, "127.0.0.3", "9.9.9.9"));
    came("here", here, 0);
    printf("\n");

    int told = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    set(told, IPPROTO_IP, IP_RECVERR, 1);
    static const char *const ours[] = {"0.0.0.0", "10.0.0.2", "11.0.0.1"};
    for (unsigned f = 0; f < COUNT(ours); f++)
        for (unsigned d = 0; d < 4; d++)
            if (d != 1) refusal(told, "10.0.0.9", devices[d], ours[f]);
    close(told);
    /* One with an address hears of what it sent from that alone. */
    static const char *const ends[][3] = {{"10.0.0.2", "10.0.0.9", "10.0.0.1"}, {"127.0.0.1", "127.0.0.1", "127.0.0.2"}};
    for (unsigned e = 0; e < COUNT(ends); e++)
        for (int connects = 0; connects < 2; connects++) {
            struct sockaddr_in a = at(ends[e][0], 0), closed = at(ends[e][1], 5001);
            told = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
            need(bind(told, (struct sockaddr *)&a, sizeof a), "bind");
            if (!connects) set(told, IPPROTO_IP, IP_RECVERR, 1);
            if (connects) need(connect(told, (struct sockaddr *)&closed, sizeof closed), "connect");
            refusal(told, ends[e][1], 0, "0.0.0.0");
            refusal(told, ends[e][1], 0, ends[e][2]);
            refusal(told, ends[e][1], 0, ends[e][0]);
            close(told);
        }

    /* Sockets that have an address, a peer or a device of their own. */
    static const struct {
        const char *name, *bound, *peer, *device, *group, *unicast;
    } sockets[] = {{"bound", "10.0.0.2", NULL, NULL, NULL, NULL},
                   {"bound to lo's", "127.0.0.1", NULL, NULL, NULL, NULL},
                   {"connected", NULL, "10.0.0.9", NULL, NULL, NULL},
                   {"bound, connected", "10.0.0.2", "10.0.0.9", NULL, NULL, NULL},
                   {"of a device", NULL, NULL, "two", NULL, NULL},
                   {"with a group's source", NULL, NULL, NULL, "11.0.0.1", NULL},
                   {"with a device for one", NULL, NULL, NULL, NULL, "two"}};
    static const char *const few[] = {"0.0.0.0", "10.0.0.1", "127.0.0.1", "10.0.0.9"};
    static const int by[] = {0, 1, 1000, 1002};
    for (unsigned i = 0; i < COUNT(sockets); i++) {
        int of = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), sockets[i].name);
        set(of, SOL_SOCKET, SO_BROADCAST, 1);
        if (sockets[i].bound) {
            struct sockaddr_in a = at(sockets[i].bound, 0);
            need(bind(of, (struct sockaddr *)&a, sizeof a), "bind");
        }
        if (sockets[i].peer) {
            struct sockaddr_in a = at(sockets[i].peer, 5000);
            need(connect(of, (struct sockaddr *)&a, sizeof a), "connect");
        }
        if (sockets[i].device)
            need(setsockopt(of, SOL_SOCKET, SO_BINDTODEVICE, sockets[i].device, 4), "a device");
        if (sockets[i].group) {
            struct in_addr a = at(sockets[i].group, 0).sin_addr;
            need(setsockopt(of, IPPROTO_IP, IP_MULTICAST_IF, &a, sizeof a), "a group's");
        }
        if (sockets[i].unicast) set(of, IPPROTO_IP, IP_UNICAST_IF, (int)htonl(1002));
        static const char *const where[] = {NULL, "10.0.0.9", "224.0.0.7", "127.0.0.1"};
        for (unsigned t = sockets[i].peer ? 0 : 1; t < COUNT(where); t++)
            for (unsigned f = 0; f < COUNT(few); f++)
                for (unsigned d = 0; d < COUNT(by); d++) row(sockets[i].name, of, where[t], by[d], few[f]);
        /* Corked: the first part's. */
        set(of, IPPROTO_UDP, 1 /* UDP_CORK */, 1);
        long first = give(of, "10.0.0.9", 1000, "10.0.0.2", "0.0.0.0");
        long second = give(of, "10.0.0.9", 1, "10.0.0.1", "0.0.0.0");
        set(of, IPPROTO_UDP, 1, 0);
        printf("%s, corked: %ld %ld,", sockets[i].name, first, second);
        came("here", here, 0);
        came("there", there, 50);
        printf("\n");
        close(of);
    }

    /* One whose source goes as it waits. */
    address(netlink, 1000, 24, "10.0.0.3", NULL, "10.0.0.255", NULL);
    set(s, IPPROTO_UDP, 1, 1);
    long waits = give(s, "10.0.0.9", 0, "10.0.0.3", "0.0.0.0");
    address_goes(netlink, 1000, 24, "10.0.0.3");
    printf("its source goes: %ld %d,", waits, setsockopt(s, IPPROTO_UDP, 1, &(int){0}, sizeof(int)) ? errno : 0);
    came("there", there, 50);
    printf("\n");
    row("after it", s, "10.0.0.9", 0, "10.0.0.3");

    /* A device that is down, and a transparent socket's source. */
    struct ifreq down = {.ifr_name = "two"};
    need(ioctl(s, SIOCGIFFLAGS, &down), "two");
    down.ifr_flags &= (short)~IFF_UP;
    need(ioctl(s, SIOCSIFFLAGS, &down), "two");
    for (unsigned f = 0; f < COUNT(few); f++) row("by one that is down", s, "10.0.0.9", 1002, few[f]);
    set(s, IPPROTO_IP, IP_TRANSPARENT, 1);
    row("transparent", s, "127.0.0.1", 0, "9.9.9.9");
    row("transparent", s, "127.0.0.1", 0, "224.0.0.7");

    /* From no address, which the default route there says nothing of. */
    up("two");
    need(setns(peers, CLONE_NEWNET), "there");
    default_route(theirs, 1001);
    need(setns(own, CLONE_NEWNET), "back");
    address_goes(netlink, 1000, 24, "10.0.0.2");
    address_goes(netlink, 1000, 24, "10.0.0.1");
    address_goes(netlink, 1002, 24, "11.0.0.1");
    address_goes(netlink, 1, 32, "12.0.0.1");
    row("from none", s, "255.255.255.255", 1002, "0.0.0.0");
    puts("end");
    return 0;
}
