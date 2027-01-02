/* A route's own MTU (`ip route add ... mtu`): the longest datagram that is not
   cut, how many packets a longer one goes in, what its error says, and the
   segments of connections, as the routes of each side change. Runs as root, in
   network namespaces of its own. */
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

/* A route of the main table through the end `index`. */
static long route(int s, int index, int type, const char *to, int bits, int mtu) {
    unsigned char fixed[12] = {AF_INET, (unsigned char)bits, 0, 0, 254, 4, 253 /* link */, 1};
    int32_t answer[256];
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
/* What the error queue of `s` has of a datagram too long: the MTU. */
static void queued(int s) {
    char control[512];
    struct msghdr m = {.msg_control = control, .msg_controllen = sizeof control};
    if (recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) {
        printf(" none queued,");
        return;
    }
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) {
            /* A `struct sock_extended_err`: its error, and its `ee_info`. */
            uint32_t code, info;
            memcpy(&code, CMSG_DATA(c), 4);
            memcpy(&info, CMSG_DATA(c) + 8, 4);
            printf(" queued %u of %u,", code, info);
        }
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
    address(theirs, 1001, 32, "10.1.0.9", NULL, NULL, NULL);
    need(route(theirs, 1001, 24, "10.0.0.0", 24, 0), "a route back");
    int listening = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "a listener");
    int there = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in a = at("10.1.0.9", 5000);
    need(bind(listening, (struct sockaddr *)&a, sizeof a), "its address");
    need(listen(listening, 1), "listen");
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    need(setns(own, CLONE_NEWNET), "back");
    up("one");
    address(netlink, 1000, 24, "10.0.0.1", NULL, NULL, NULL);

    /* The MTUs of each side's route to the other, 0 for the device's. */
    static const int each[][2] = {{0, 0},       {1300, 0},    {1000, 0},  {0, 1300},
                                  {1200, 1300}, {1300, 1200}, {576, 576}, {0, 0}};
    int s = -1, on = 1;
    for (unsigned i = 0; i < COUNT(each); i++) {
        if (i) {
            need(route(netlink, 1000, 25, "10.1.0.0", 16, 0), "no route");
            need(setns(peers, CLONE_NEWNET), "there");
            need(route(theirs, 1001, 25, "10.0.0.0", 24, 0), "no route back");
            need(route(theirs, 1001, 24, "10.0.0.0", 24, each[i][1]), "a route back");
            need(setns(own, CLONE_NEWNET), "back");
        }
        need(route(netlink, 1000, 24, "10.1.0.0", 16, each[i][0]), "a route");
        int most = (each[i][0] ? each[i][0] : 1500) - 28;
        /* A new socket, then the one that was connected as the route changed. */
        for (int kept = 0; kept < 2; kept++) {
            if (kept && !i) continue;
            int t = kept ? s : (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
            if (!kept) need(connect(t, (struct sockaddr *)&a, sizeof a), "connect");
            if (!kept && !i) {
                /* The first finds the other end's link address. */
                need(send(t, bytes, 1, 0), "a datagram");
                need(recv(there, bytes, 1, 0), "it");
            }
            printf("%d and %d%s:", each[i][0], each[i][1], kept ? ", a socket of before" : "");
            datagram(t, there, IP_PMTUDISC_DO, most);
            datagram(t, there, IP_PMTUDISC_DO, most + 1);
            need(setsockopt(t, IPPROTO_IP, IP_RECVERR, &on, sizeof on), "its errors");
            datagram(t, there, IP_PMTUDISC_DO, most + 1);
            queued(t);
            int off = 0;
            need(setsockopt(t, IPPROTO_IP, IP_RECVERR, &off, sizeof off), "no errors");
            datagram(t, there, IP_PMTUDISC_PROBE, most + 1);
            datagram(t, there, IP_PMTUDISC_INTERFACE, 1472);
            datagram(t, there, IP_PMTUDISC_WANT, most + 1);
            datagram(t, there, IP_PMTUDISC_DONT, 3000);
            printf("\n");
            if (!kept) {
                if (s >= 0 && i != 1) close(s);
                s = t;
            }
        }
        /* One that names its destination each time. */
        int u = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
        int always = IP_PMTUDISC_DO;
        need(setsockopt(u, IPPROTO_IP, IP_MTU_DISCOVER, &always, sizeof always), "discovery");
        for (int more = 0; more < 2; more++) {
            long n = sendto(u, bytes, (size_t)(most + more), 0, (struct sockaddr *)&a, sizeof a);
            printf("  unconnected: %ld,", n < 0 ? -(long)errno : n);
            if (n >= 0) need(recv(there, bytes, sizeof bytes, 0), "it");
        }
        /* In segments, each in a packet of its own. */
        for (int more = 0; more < 2; more++) {
            int size = most + more;
            need(setsockopt(u, 17 /* SOL_UDP */, 103 /* UDP_SEGMENT */, &size, sizeof size), "segments");
            long n = sendto(u, bytes, 4000, 0, (struct sockaddr *)&a, sizeof a);
            printf(" in segments of %d: %ld,", size - most, n < 0 ? -(long)errno : n);
            while (recv(there, bytes, sizeof bytes, MSG_DONTWAIT) > 0) {
            }
        }
        connection(listening, &a);
        printf("\n");
        close(u);
    }
    puts("end");
    return 0;
}
