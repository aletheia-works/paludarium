/* Packets longer than the MTU of the veth end they come in on: how long one
   may be, what the send of one it drops says, with IP_RECVERR and without,
   and what the devices and UDP count of it, for datagrams in one packet, in
   fragments and in segments, to one address, to all and to a group. Runs as
   root, in network namespaces of its own. */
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
static void turn(const char *name, int up) {
    struct ifreq of = {.ifr_flags = IFF_UP};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    need(ioctl(s, SIOCGIFFLAGS, &of), name);
    of.ifr_flags = (short)(up ? of.ifr_flags | IFF_UP : of.ifr_flags & ~IFF_UP);
    need(ioctl(s, SIOCSIFFLAGS, &of), name);
    close(s);
}

/* How many packets the device of `name` has taken in, or from `first` 8 on
   has sent, and how many of them it dropped. */
static void sent(const char *name, long *packets, long *dropped, int first) {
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
        *packets = (long)v[first + 1];
        *dropped = (long)v[first + 3];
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
/* A count of UDP's in /proc/net/snmp: 4, OutDatagrams, or 6, SndbufErrors. */
static void counted(long *went, long *failed) {
    char line[512];
    FILE *f = fopen("/proc/self/net/snmp", "r");
    need(f ? 0 : -1, "UDP's counters");
    while (fgets(line, sizeof line, f)) {
        long long v[6];
        char *at = line + 5;
        if (strncmp(line, "Udp: ", 5) || line[5] < '0' || line[5] > '9') continue;
        for (int i = 0; i < 6; i++) v[i] = strtoll(at, &at, 10);
        *went = (long)v[3];
        *failed = (long)v[5];
    }
    fclose(f);
}
static char bytes[70000];
static int there, plainly, errors, own, peers;
static struct sockaddr_in to;
static void before(long *at) {
    sent("one", &at[0], &at[1], 8);
    counted(&at[2], &at[3]);
    need(setns(peers, CLONE_NEWNET), "there");
    sent("peer", &at[4], &at[5], 0);
    need(setns(own, CLONE_NEWNET), "back");
}
/* What came of it: how many packets were sent and dropped, how many datagrams
   UDP counts as sent and as failed, and the lengths that came. */
static void after(const long *at, long n) {
    long now[6], gave = n < 0 ? -(long)errno : n;
    before(now);
    printf(" %ld: %ld packets, %ld dropped, %ld sent, %ld failed, there %ld and %ld dropped, came", gave,
           now[0] - at[0], now[1] - at[1], now[2] - at[2], now[3] - at[3], now[4] - at[4], now[5] - at[5]);
    for (;;) {
        struct pollfd p = {there, POLLIN, 0};
        if (poll(&p, 1, 20) <= 0) break;
        printf(" %ld", (long)recv(there, bytes, sizeof bytes, MSG_DONTWAIT));
    }
    printf("\n");
}
static void send_to(const char *what, int s, int len) {
    long at[6];
    before(at);
    long n = sendto(s, bytes, (size_t)len, 0, (struct sockaddr *)&to, sizeof to);
    printf("%s, %d bytes:", what, len);
    after(at, n);
}
static int sender(int recverr) {
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender"), on = 1, off = 0;
    need(setsockopt(s, IPPROTO_IP, IP_RECVERR, &recverr, sizeof recverr), "its errors");
    need(setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on), "broadcasts");
    need(setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &off, sizeof off), "fragments");
    return s;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    no_ipv6();
    peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    no_ipv6();
    own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    turn("lo", 1);
    pair(netlink, 1000, "one", "peer", peers, 1000);
    need(setns(peers, CLONE_NEWNET), "there");
    int theirs = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    turn("lo", 1);
    turn("peer", 1);
    address(theirs, 1001, 24, "10.0.0.2", NULL, "10.0.0.255", NULL);
    there = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    struct sockaddr_in a = at("0.0.0.0", 5000);
    need(bind(there, (struct sockaddr *)&a, sizeof a), "its address");
    struct ip_mreqn group = {at("224.0.0.77", 0).sin_addr, {0}, 1001};
    need(setsockopt(there, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group, sizeof group), "its group");
    need(setns(own, CLONE_NEWNET), "back");
    turn("one", 1);
    address(netlink, 1000, 24, "10.0.0.1", NULL, "10.0.0.255", NULL);
    plainly = sender(0);
    errors = sender(1);

    static const int lengths[] = {972, 973, 976, 977, 1472, 1473, 2448, 2456, 3000};
    static const char *const each[] = {"10.0.0.2", "10.0.0.255", "224.0.0.77"};
    for (unsigned i = 0; i < COUNT(each); i++) {
        printf("to %s\n", each[i]);
        to = at(each[i], 5000);
        struct ip_mreqn through = {{0}, {0}, 1000};
        for (int k = 0; k < 2; k++)
            need(setsockopt(k ? errors : plainly, IPPROTO_IP, IP_MULTICAST_IF, &through, sizeof through), "its end");
        /* The neighbour, then that the datagram came. */
        send_to("the first", errors, 1200);
        send_to("the next", errors, 1);
        for (unsigned j = 0; j < COUNT(lengths); j++) {
            send_to("plain", plainly, lengths[j]);
            send_to("with errors", errors, lengths[j]);
        }
    }
    to = at("10.0.0.2", 5000);
    /* A segment of its own each, which goes whatever its length where there
       are two at least. */
    static const int cut[][2] = {{976, 1952}, {977, 1954}, {1472, 2944}, {1472, 1472}, {1472, 1000}, {1472, 1473}};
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
        long at[6];
        need(sendto(s, bytes, 900, MSG_MORE, (struct sockaddr *)&to, sizeof to), "the first part");
        before(at);
        long n = send(s, bytes, 100, 0);
        printf("in two sends, %s:", k ? "with errors" : "plain");
        after(at, n);
    }
    /* A connected socket's, and whether its error is kept for the next. */
    need(connect(errors, (struct sockaddr *)&to, sizeof to), "connect");
    for (int i = 0; i < 2; i++) {
        long at[6];
        before(at);
        long n = send(errors, bytes, i ? 10 : 1400, 0);
        printf("connected, %d bytes:", i ? 10 : 1400);
        after(at, n);
    }
    int kept = 1;
    socklen_t size = sizeof kept;
    need(getsockopt(errors, SOL_SOCKET, SO_ERROR, &kept, &size), "its error");
    struct msghdr m = {0};
    long n = recvmsg(errors, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
    printf("its error %d, queued %ld\n", kept, n < 0 ? -(long)errno : n);
    /* With its peer down, the end drops what it sends itself. */
    need(setns(peers, CLONE_NEWNET), "there");
    turn("peer", 0);
    need(setns(own, CLONE_NEWNET), "back");
    for (unsigned i = 0; i < COUNT(each); i++) {
        to = at(each[i], 5000);
        printf("its peer down, to %s, ", each[i]);
        send_to("with errors", errors, 1400);
    }
    puts("end");
    return 0;
}
