/* IPv6 on a veth end whose MTU changes: below 1280 the end has none, at 1280
   and more it has it again, up with its carrier, up without, and down. Each
   change gives what netlink's listeners are told in its order, then the end's
   routes and their MTUs, neighbours, addresses, groups and settings. Runs as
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

/* The attributes of a message that `show` takes. */
static void show(const unsigned char *at, uint32_t len) {
    uint16_t type;
    memcpy(&type, at + 4, 2);
    char text[INET6_ADDRSTRLEN] = "";
    int32_t index = 0;
    uint32_t mtu = 0, lock = 0, count = 0;
    size_t fixed = type <= 17 ? 16 : type >= 80 ? 4 : type >= 24 && type <= 30 ? 12 : 8;
    const unsigned char *body = at + 16;
    if (type <= 17 || type == 20 || type == 21 || type == 56 || type == 57) memcpy(&index, body + 4, 4);
    for (size_t a = 16 + fixed; a + 4 <= len;) {
        uint16_t head[2];
        memcpy(head, at + a, 4);
        const unsigned char *value = at + a + 4;
        count++;
        if (type <= 17) {
            if (head[1] == 4 /* IFLA_MTU */) memcpy(&mtu, value, 4);
        } else if (type >= 80) {
            if (head[1] == 1 /* NETCONFA_IFINDEX */) memcpy(&index, value, 4);
        } else if (type >= 24 && type <= 26) {
            if (head[1] == 1 /* RTA_DST */) inet_ntop(AF_INET6, value, text, sizeof text);
            if (head[1] == 4 /* RTA_OIF */) memcpy(&index, value, 4);
            if (head[1] == 8 /* RTA_METRICS */)
                for (const unsigned char *m = value; m < at + a + head[0];) {
                    uint16_t metric[2];
                    memcpy(metric, m, 4);
                    if (metric[1] == 1 /* RTAX_LOCK */) memcpy(&lock, m + 4, 4);
                    if (metric[1] == 2 /* RTAX_MTU */) memcpy(&mtu, m + 4, 4);
                    m += (metric[0] + 3) & ~3;
                }
        } else if (type >= 28 && type <= 30) {
            if (head[1] == 1 /* NDA_DST */)
                inet_ntop(body[0] == AF_INET6 ? AF_INET6 : AF_INET, value, text, sizeof text);
        } else if (head[1] == (type >= 56 ? 7 /* IFA_MULTICAST */ : 1 /* IFA_ADDRESS */))
            inet_ntop(AF_INET6, value, text, sizeof text);
        a += (size_t)((head[0] + 3) & ~3);
    }
    if (type >= 24 && type <= 26) {
        if (index != 1000) return;
        printf("  route %d: %s/%d of table %d, kind %d, by %d", type, text, body[1], body[4], body[7], body[5]);
        if (mtu) printf(", an MTU of %u", mtu);
        if (lock) printf(" locked");
    } else if (type >= 28 && type <= 30) {
        uint16_t state;
        memcpy(&state, body + 8, 2);
        if (state != 0x80 /* NUD_PERMANENT */) return;
        printf("  neighbour %d: %s", type, text);
    } else if (type >= 80)
        printf("  settings %d: of %d, %u of them", type, index, count);
    else if (type <= 17)
        printf("  link %d: %d, an MTU of %u", type, index, mtu);
    else
        printf("  address %d: %s/%d of %d", type, text, body[1], index);
    puts("");
}
/* What `s` is sent within `wait` of the last of it, or the answer to a dump. */
static void hear(int s, int wait, int quiet) {
    static unsigned char bytes[65536];
    struct pollfd p = {s, POLLIN, 0};
    while (poll(&p, 1, wait) > 0) {
        long n = need(recv(s, bytes, sizeof bytes, 0), "netlink");
        for (long at = 0; at + 16 <= n;) {
            uint32_t len;
            uint16_t type;
            memcpy(&len, bytes + at, 4);
            memcpy(&type, bytes + at + 4, 2);
            if (type == 3 /* NLMSG_DONE */) return;
            if (!quiet) show(bytes + at, len);
            at += (len + 3) & ~3u;
        }
    }
}
static int route_socket(void) {
    int s = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    uint32_t self[3] = {AF_NETLINK, 0, 0};
    need(bind(s, (struct sockaddr *)self, sizeof self), "its name");
    return s;
}
static void route(int s, const char *to, uint32_t mtu, int lock) {
    unsigned char fixed[12] = {AF_INET6, 64, 0, 0, 254 /* RT_TABLE_MAIN */, 3 /* RTPROT_BOOT */,
                               0,        1 /* RTN_UNICAST */};
    struct in6_addr a;
    int index = 1000;
    uint32_t locked = 1 << 2;
    need(inet_pton(AF_INET6, to, &a) - 1, to);
    begin(24 /* RTM_NEWROUTE */, fixed, sizeof fixed);
    put(1, &a, 16);
    put(4, &index, 4);
    if (mtu) {
        uint32_t metrics = put(8, NULL, 0);
        if (lock) put(1, &locked, 4);
        put(2, &mtu, 4);
        close_nest(metrics);
    }
    ask_netlink(s, to);
}
/* A permanent neighbour of IPv4 and one of IPv6: more would be told in the
   order of a hash made with a random number. */
static void neighbours(int s) {
    for (int v6 = 0; v6 < 2; v6++) {
        unsigned char fixed[12] = {v6 ? AF_INET6 : AF_INET}, mac[6] = {2, 0, 0, 0, 0, 9};
        int index = 1000, state = 0x80 /* NUD_PERMANENT */;
        unsigned char to[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 1, [15] = 9};
        unsigned char to4[4] = {10, 0, 0, 9};
        memcpy(fixed + 4, &index, 4);
        memcpy(fixed + 8, &state, 2);
        begin(28 /* RTM_NEWNEIGH */, fixed, sizeof fixed);
        message.flags = 0x505 /* NLM_F_REQUEST, _ACK, _REPLACE, _CREATE */;
        put(1, v6 ? to : to4, v6 ? 16 : 4);
        put(2, mac, 6);
        ask_netlink(s, "a neighbour");
    }
}
static int by_text(const void *a, const void *b) { return strcmp(a, b); }
/* The lines of a file of /proc that name the device "one", by its columns from
   `first` up to `last`; those of if_inet6, which has them as the namespace
   hashes them, sorted. */
static void lines(const char *path, int first, int last) {
    char line[256], shown[16][256];
    int count = 0;
    FILE *f = fopen(path, "r");
    need(f ? 0 : -1, path);
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, " one")) continue;
        if (count == 16) break;
        char *at = shown[count++];
        *at = 0;
        int i = 0;
        for (char *word = strtok(line, " \n"); word; word = strtok(NULL, " \n"), i++)
            if (i >= first && i < last) at += sprintf(at, " %s", word);
    }
    fclose(f);
    if (strstr(path, "if_inet6")) qsort(shown, (size_t)count, sizeof shown[0], by_text);
    for (int i = 0; i < count; i++) printf("  %s:%s\n", strrchr(path, '/') + 1, shown[i]);
}
static void setting(const char *value) {
    char text[32] = "";
    int f = open("/proc/sys/net/ipv6/conf/one/hop_limit", value ? O_WRONLY | O_CLOEXEC : O_RDONLY | O_CLOEXEC);
    if (f < 0) {
        printf("  its settings: error %d\n", errno);
        return;
    }
    if (value)
        need(write(f, value, strlen(value)), "a setting");
    else {
        need(read(f, text, sizeof text - 1), "a setting");
        printf("  its hop limit: %s", text);
    }
    close(f);
}
static void now(int dumps, int listener, const char *what, int mtu) {
    printf("%s, %d:\n", what, mtu);
    hear(listener, 100, 0);
    unsigned char fixed[12] = {AF_INET6};
    puts(" and has:");
    begin(26 /* RTM_GETROUTE */, fixed, sizeof fixed);
    message.flags = 0x301 /* NLM_F_REQUEST | NLM_F_DUMP */;
    need(send(dumps, &message, message.len, 0), "a dump");
    hear(dumps, 1000, 0);
    begin(30 /* RTM_GETNEIGH */, fixed, sizeof fixed);
    message.flags = 0x301;
    need(send(dumps, &message, message.len, 0), "a dump");
    hear(dumps, 1000, 0);
    lines("/proc/self/net/if_inet6", 0, 4);
    lines("/proc/self/net/igmp6", 2, 4);
    setting(NULL);
}
static void device(const char *name, int is_up, int mtu) {
    struct ifreq of = {.ifr_mtu = mtu};
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), name);
    strcpy(of.ifr_name, name);
    if (mtu)
        need(ioctl(s, SIOCSIFMTU, &of), name);
    else {
        need(ioctl(s, SIOCGIFFLAGS, &of), name);
        of.ifr_flags = (short)(is_up ? of.ifr_flags | IFF_UP : of.ifr_flags & ~IFF_UP);
        need(ioctl(s, SIOCSIFFLAGS, &of), name);
    }
    close(s);
}

int main(void) {
    static const int ready[] = {1450, 1400, 1300, 1400, 1280, 1279, 1000, 1280, 1500, 9000};
    static const int groups[] = {1 /* RTNLGRP_LINK */,          3 /* RTNLGRP_NEIGH */,
                                 9 /* RTNLGRP_IPV6_IFADDR */,   11 /* RTNLGRP_IPV6_ROUTE */,
                                 25 /* RTNLGRP_IPV6_NETCONF */, 38 /* RTNLGRP_IPV6_MCADDR */};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "the peer's namespace");
    int peers = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    need(unshare(CLONE_NEWNET), "a namespace");
    no_detection();
    int own = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    int netlink = route_socket(), listener = route_socket();
    up("lo");
    pair(netlink, 1000, "one", "peer", peers);
    need(setns(peers, CLONE_NEWNET), "there");
    up("peer");
    need(setns(own, CLONE_NEWNET), "back");
    for (unsigned i = 0; i < COUNT(groups); i++)
        need(setsockopt(listener, 270 /* SOL_NETLINK */, 1 /* NETLINK_ADD_MEMBERSHIP */, &groups[i], sizeof groups[i]),
             "a group");
    up("one");
    address(netlink, 1000, 64, "2001:db8:1::1");
    route(netlink, "2001:db8:5::", 0, 0);
    route(netlink, "2001:db8:6::", 1500, 0);
    route(netlink, "2001:db8:7::", 1350, 0);
    route(netlink, "2001:db8:8::", 1500, 1);
    setting("33");
    neighbours(netlink);
    /* The link watch tells of it within a second. */
    hear(listener, 1500, 1);
    now(netlink, listener, "up", 1500);
    for (unsigned i = 0; i < COUNT(ready); i++) {
        device("one", 0, ready[i]);
        now(netlink, listener, "up", ready[i]);
        if (ready[i] == 1280 && i > 5) {
            route(netlink, "2001:db8:6::", 1280, 0);
            neighbours(netlink);
        }
        hear(listener, 100, 1);
    }
    /* Without its carrier. */
    need(setns(peers, CLONE_NEWNET), "there");
    device("peer", 0, 0);
    need(setns(own, CLONE_NEWNET), "back");
    hear(listener, 1500, 1);
    static const int few[] = {1000, 1500};
    for (unsigned i = 0; i < COUNT(few); i++) {
        device("one", 0, few[i]);
        now(netlink, listener, "no carrier", few[i]);
    }
    need(setns(peers, CLONE_NEWNET), "there");
    device("peer", 1, 0);
    need(setns(own, CLONE_NEWNET), "back");
    hear(listener, 1500, 1);
    now(netlink, listener, "a carrier", 1500);
    device("one", 0, 0);
    hear(listener, 1500, 1);
    for (unsigned i = 0; i < COUNT(few); i++) {
        device("one", 0, few[i]);
        now(netlink, listener, "down", few[i]);
    }
    device("one", 0, 1000);
    device("one", 1, 0);
    hear(listener, 1500, 1);
    now(netlink, listener, "up again", 1000);
    device("one", 0, 1500);
    now(netlink, listener, "up again", 1500);
    puts("end");
    return 0;
}
