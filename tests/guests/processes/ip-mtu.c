/* IP_MTU: the MTU of the route a socket keeps, from its connect until it lets
   the route go, of datagram sockets and connections, as the device's MTU and
   the routes change. Runs as root, in network namespaces of its own. */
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

static void set_mtu(const char *name, int mtu) {
    struct ifreq of = {.ifr_mtu = mtu};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCSIFMTU, &of), name);
    close(s);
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
/* The option's value, or the error. */
static void tell(int s, const char *what) {
    int value = -1;
    socklen_t len = sizeof value;
    if (getsockopt(s, IPPROTO_IP, 14 /* IP_MTU */, &value, &len))
        printf("%s: error %d\n", what, errno);
    else
        printf("%s: %d\n", what, value);
}
static int datagrams(void) { return (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket"); }
static int streams(int flags) { return (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | flags, 0), "a socket"); }
static long join(int s, const char *ip, int port) {
    struct sockaddr_in a = at(ip, port);
    return connect(s, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
}
static void leave(int s) {
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    need(connect(s, &none, sizeof none), "to none");
}
/* A route of the main table to 10.1.0.0/16, or the end's own, through `one`. */
static long route(int s, int type, const char *to, int bits, int mtu) {
    unsigned char fixed[12] = {AF_INET, (unsigned char)bits, 0, 0, 254, 4, 253 /* link */, 1};
    int32_t index = 1000, answer[256];
    struct in_addr a;
    if (type == 25) memcpy(fixed + 5, "\0\377", 3 /* of any scope */);
    begin((uint16_t)type, fixed, sizeof fixed);
    if (type == 25) message.flags = 5 /* NLM_F_REQUEST | NLM_F_ACK */;
    need(inet_pton(AF_INET, to, &a) - 1, to);
    put(1 /* RTA_DST */, &a, 4);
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
/* A local route of the local table through `lo`. */
static long local(int s, const char *to, int bits, int mtu) {
    unsigned char fixed[12] = {AF_INET, (unsigned char)bits, 0, 0, 255, 4, 254 /* host */, 2};
    int32_t index = 1, answer[256];
    struct in_addr a;
    begin(24, fixed, sizeof fixed);
    need(inet_pton(AF_INET, to, &a) - 1, to);
    put(1 /* RTA_DST */, &a, 4);
    put(4 /* RTA_OIF */, &index, 4);
    uint32_t metrics = put(8 /* RTA_METRICS */, NULL, 0);
    put(2 /* RTAX_MTU */, &mtu, 4);
    close_nest(metrics);
    need(send(s, &message, message.len, 0), "a route");
    need(recv(s, answer, sizeof answer, 0), "its answer");
    return answer[4];
}
static void send_one(int s, const char *what) {
    long n = send(s, "x", 1, MSG_DONTWAIT);
    printf("%s: sent %ld,", what, n < 0 ? -errno : n);
}
static void down(const char *name) {
    struct ifreq of = {0};
    int s = datagrams();
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCSIFFLAGS, &of), name);
    close(s);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    no_ipv6();
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    no_ipv6();
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    up("lo");
    up("peer");
    address(theirs, 1001, 16, "10.0.0.9", NULL, NULL, NULL);
    int listening = streams(0), there = datagrams();
    struct sockaddr_in a = at("10.0.0.9", 5000);
    need(bind(listening, (struct sockaddr *)&a, sizeof a), "its address");
    need(listen(listening, 4), "listen");
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 16, "10.0.0.1", NULL, "10.0.255.255", NULL);

    /* What it takes. */
    int s = datagrams();
    tell(s, "a new socket");
    struct sockaddr_in here = at("127.0.0.1", 6000);
    need(bind(s, (struct sockaddr *)&here, sizeof here), "its name");
    tell(s, "bound");
    need(sendto(s, "x", 1, 0, (struct sockaddr *)&here, sizeof here), "a datagram");
    tell(s, "that has sent");
    need(join(s, "127.0.0.1", 6001), "connect");
    tell(s, "on the loopback");
    for (int room = -1; room < 9; room++) {
        unsigned char value[8];
        memset(value, 0xaa, sizeof value);
        socklen_t len = (socklen_t)room;
        long r = getsockopt(s, IPPROTO_IP, 14, value, &len);
        printf("in room for %d: %ld, %d,", room, r ? -(long)errno : 0, (int)len);
        for (unsigned i = 0; i < sizeof value; i++) printf(" %02x", value[i]);
        printf("\n");
    }
    int mtu = 1400;
    long set = setsockopt(s, IPPROTO_IP, 14, &mtu, sizeof mtu) ? -errno : 0;
    printf("set: %ld\n", set);
    leave(s);
    tell(s, "disconnected");
    close(s);

    /* A device's. */
    s = datagrams();
    need(join(s, "10.0.0.9", 5000), "connect");
    tell(s, "through the end");
    set_mtu("one", 1400);
    tell(s, "of 1400");
    send_one(s, "a send");
    tell(s, " and now");
    set_mtu("one", 200);
    tell(s, "of 200");
    for (int room = 1; room < 5; room++) {
        unsigned char value[4] = {0xaa, 0xaa, 0xaa, 0xaa};
        socklen_t len = (socklen_t)room;
        need(getsockopt(s, IPPROTO_IP, 14, value, &len), "one byte");
        printf("in room for %d: %d, %02x %02x\n", room, (int)len, value[0], value[1]);
    }
    set_mtu("one", 65535);
    tell(s, "of 65535");
    set_mtu("one", 1500);
    /* A connect that fails lets the route go and keeps the peer. */
    printf("to nowhere: %ld,", join(s, "192.0.2.1", 1));
    tell(s, " which leaves");
    send_one(s, "a send there");
    tell(s, " and then");
    need(join(s, "10.0.0.1", 7000), "connect");
    tell(s, "to its own address");
    need(join(s, "224.1.2.3", 7000) + 101, "to a group");
    tell(s, "to a group");
    int on = 1;
    need(setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on), "broadcasts");
    need(join(s, "10.0.255.255", 7000), "to all");
    tell(s, "to all there");
    close(s);

    /* The routes change. */
    s = datagrams();
    printf("a route: %ld,", route(netlink, 24, "10.1.0.0", 16, 0));
    printf(" connected %ld,", join(s, "10.1.0.5", 7000));
    tell(s, " which has");
    printf("one of 1300: %ld,", route(netlink, 24, "10.1.0.0", 24, 1300));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    printf("without: %ld,", route(netlink, 25, "10.1.0.0", 24, 0));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    printf("with none: %ld,", route(netlink, 25, "10.1.0.0", 16, 0));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    /* Once there is a route again, which sends keep it. */
    printf("again: %ld,", route(netlink, 24, "10.1.0.0", 16, 1200));
    tell(s, " which has");
    printf("on the link: sent %ld,", send(s, "x", 1, MSG_DONTROUTE));
    tell(s, " and then");
    union {
        struct cmsghdr head;
        char bytes[CMSG_SPACE(4)];
    } control = {.head = {CMSG_LEN(4), IPPROTO_IP, 2 /* IP_TTL */}};
    int ttl = 9;
    memcpy(CMSG_DATA(&control.head), &ttl, 4);
    struct iovec part = {"x", 1};
    struct msghdr one = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    printf("with a TTL: sent %ld,", sendmsg(s, &one, 0));
    tell(s, " and then");
    a = at("10.1.0.6", 7000);
    printf("to another: sent %ld,", sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a));
    tell(s, " and then");
    send_one(s, "a send");
    tell(s, " and then");
    int twelve = 1;
    need(setsockopt(s, SOL_SOCKET, SO_DONTROUTE, &twelve, sizeof twelve), "on the link");
    tell(s, "set to stay on the link");
    need(setsockopt(s, IPPROTO_IP, IP_TOS, &twelve, sizeof twelve), "its TOS");
    tell(s, "of another TOS");
    close(s);

    /* A route's own MTU to an address of this side, and to a group and all. */
    s = datagrams();
    printf("a local route: %ld,", local(netlink, "10.9.0.0", 16, 1300));
    printf(" connected %ld,", join(s, "10.9.1.1", 7000));
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    close(s);
    printf("one to all: %ld,", route(netlink, 24, "0.0.0.0", 0, 1250));
    s = datagrams();
    printf(" connected %ld,", join(s, "192.0.2.1", 7000));
    tell(s, " which has");
    close(s);
    s = datagrams();
    need(join(s, "224.1.2.3", 7000), "connect");
    tell(s, "to a group");
    close(s);
    s = datagrams();
    need(setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on), "broadcasts");
    need(join(s, "255.255.255.255", 7000), "connect");
    tell(s, "to all");
    close(s);
    s = datagrams();
    need(join(s, "192.0.2.1", 7000), "connect");
    printf("without: %ld,", route(netlink, 25, "0.0.0.0", 0, 0));
    static char many[70000];
    printf(" too many: %ld,", send(s, many, sizeof many, 0) < 0 ? -(long)errno : 0);
    tell(s, " which has");
    send_one(s, "a send");
    tell(s, " and then");
    close(s);

    /* Connections. */
    int l = streams(0);
    tell(l, "a stream socket");
    here = at("127.0.0.1", 6100);
    need(bind(l, (struct sockaddr *)&here, sizeof here), "its name");
    need(listen(l, 4), "listen");
    tell(l, "a listener");
    int c = streams(0);
    need(join(c, "127.0.0.1", 6100), "connect");
    int d = (int)need(accept4(l, NULL, NULL, SOCK_CLOEXEC), "accept");
    tell(c, "a client");
    tell(d, "its server");
    need(shutdown(c, SHUT_WR), "shutdown");
    tell(c, "shut");
    tell(d, "the other of one shut");
    close(d);
    usleep(20000);
    tell(c, "whose other has gone");
    close(c);
    c = streams(0);
    need(join(c, "127.0.0.1", 6100), "connect");
    d = (int)need(accept4(l, NULL, NULL, SOCK_CLOEXEC), "accept");
    struct linger now = {1, 0};
    need(setsockopt(d, SOL_SOCKET, SO_LINGER, &now, sizeof now), "a reset");
    close(d);
    usleep(20000);
    tell(c, "one reset");
    leave(c);
    tell(c, "disconnected");
    printf("refused: %ld,", join(c, "127.0.0.1", 6101));
    tell(c, " which leaves");
    close(c);
    c = streams(0);
    need(join(c, "10.0.0.9", 5000), "connect");
    d = (int)need(accept4(listening, NULL, NULL, SOCK_CLOEXEC), "accept");
    tell(c, "through the end");
    tell(d, "its server");
    set_mtu("one", 1400);
    tell(c, "of 1400");
    tell(d, "its server");
    send_one(c, "a send");
    tell(c, " and then");
    need(setns(peers, CLONE_NEWNET), "there");
    set_mtu("peer", 1200);
    need(setns(own, CLONE_NEWNET), "back");
    tell(c, "the other of 1200");
    tell(d, "its server");
    set_mtu("one", 1500);
    int waiting = streams(SOCK_NONBLOCK);
    printf("with no answer: %ld,", join(waiting, "10.0.0.77", 5000));
    tell(waiting, " which has");

    /* The end goes down. */
    s = datagrams();
    need(join(s, "10.0.0.9", 5000), "connect");
    down("one");
    tell(s, "down");
    tell(c, "its connection");
    send_one(s, "a send");
    tell(s, " and then");
    up("one");
    tell(s, "up");
    send_one(s, "a send");
    tell(s, " and then");
    /* The end goes. */
    int32_t fixed[4] = {0, 1000, 0, 0};
    begin(17 /* RTM_DELLINK */, fixed, sizeof fixed);
    message.flags = 5;
    ask_netlink(netlink, "its end");
    tell(s, "gone");
    tell(c, "its connection");
    send_one(s, "a send");
    tell(s, " and then");
    puts("end");
    return 0;
}
