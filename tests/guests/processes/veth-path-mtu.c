/* The path MTU options of IPv4 and IPv6 sockets, across a veth pair of MTU
   1500 (so as root): a child, B, in a network namespace of its own, has one
   end, and the parent, A, in another has the other. First each option's
   values, on stream and datagram sockets: IP_MTU_DISCOVER,
   IPV6_MTU_DISCOVER and IPV6_DONTFRAG. Then for each way to
   discover the MTU what A's datagrams to B do about it: a size past it is
   sent in fragments or is EMSGSIZE, with an error queued that tells the MTU;
   B tells the length that came, and by a filter which keeps as many bytes
   as the byte of the IPv4 header with the don't fragment bit, that bit. The
   same of a connection's segments, its SYN and its answer, the most a
   datagram on the loopback holds, and whether what a closed side sends
   last passes a filter that asks for the bit. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define NETLINK_ROUTE_ 0
#define RTM_NEWLINK 16
#define RTM_NEWADDR 20
#define RTM_NEWROUTE 24
#define RTM_DELROUTE 25
#define RTA_DST 1
#define RTA_OIF 4
#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_EXCL 0x200
#define NLM_F_CREATE 0x400
#define IFLA_ADDRESS 1
#define IFLA_IFNAME 3
#define IFLA_LINKINFO 18
#define IFLA_NET_NS_PID 19
#define IFLA_CARRIER 33
#define IFLA_INFO_KIND 1
#define IFLA_INFO_DATA 2
#define VETH_INFO_PEER 1
#define IFA_ADDRESS 1
#define IFA_LOCAL 2
#define A_INDEX 1000
#define B_INDEX 1001

struct nl_address {
    unsigned short family;
    unsigned short pad;
    unsigned pid;
    unsigned groups;
};
struct nl_header {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, pid;
};
struct ifinfo {
    unsigned char family, pad;
    unsigned short type;
    int index;
    unsigned flags, change;
};
struct ifaddrmsg_ {
    unsigned char family, prefix, flags, scope;
    int index;
};
struct body {
    unsigned char bytes[1024];
    size_t len;
};

static const char *side = "A";
static unsigned seq;

static long result(long r) { return r < 0 ? -errno : r; }

static void raw(struct body *b, const void *value, size_t len) {
    memcpy(b->bytes + b->len, value, len);
    b->len += (len + 3) & ~3u;
}
static void put(struct body *b, unsigned short type, const void *value, size_t len) {
    unsigned short attribute[2] = {(unsigned short)(4 + len), type};
    memcpy(b->bytes + b->len, attribute, 4);
    memcpy(b->bytes + b->len + 4, value, len);
    b->len += (4 + len + 3) & ~3u;
}
static void put32(struct body *b, unsigned short type, unsigned value) { put(b, type, &value, 4); }
static size_t begin(struct body *b, unsigned short type) {
    size_t at = b->len;
    put(b, type, NULL, 0);
    return at;
}
static void end(struct body *b, size_t at) {
    unsigned short len = (unsigned short)(b->len - at);
    memcpy(b->bytes + at, &len, 2);
}
static void info(struct body *b, int index, unsigned flags, unsigned change) {
    struct ifinfo i = {.index = index, .flags = flags, .change = change};
    raw(b, &i, sizeof i);
}
static int route_socket(unsigned groups) {
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE_);
    struct nl_address at = {.family = AF_NETLINK, .groups = groups};
    bind(fd, (void *)&at, sizeof at);
    return fd;
}
/* Sends a request and prints its acknowledgement's error. */
static void request(int fd, unsigned short type, unsigned short flags, const struct body *b, const char *label) {
    unsigned char buf[4096] = {0};
    struct nl_header *h = (void *)buf;
    h->len = sizeof *h + b->len;
    h->type = type;
    h->flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    h->seq = ++seq;
    memcpy(buf + sizeof *h, b->bytes, b->len);
    struct nl_address kernel = {.family = AF_NETLINK};
    if (sendto(fd, buf, h->len, 0, (void *)&kernel, sizeof kernel) < 0) printf("%s: send=%d\n", side, -errno);
    for (;;) {
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        if (poll(&ready, 1, 2000) <= 0) {
            printf("%s: %s: no answer\n", side, label);
            return;
        }
        long n = recv(fd, buf, sizeof buf, 0);
        if (n < (long)sizeof *h + 4) return;
        if (h->type == 2) {
            int error;
            memcpy(&error, buf + sizeof *h, 4);
            printf("%s: %s: error=%d\n", side, label, error);
            return;
        }
    }
}

static void set_link(int fd, int index, int up, const char *label) {
    struct body b = {0};
    info(&b, index, up ? IFF_UP : 0, IFF_UP);
    request(fd, RTM_NEWLINK, 0, &b, label);
}
static void address(int fd, int index, const char *ip, const char *label) {
    struct body b = {0};
    struct ifaddrmsg_ a = {.family = AF_INET, .prefix = 24, .index = index};
    struct in_addr in;
    inet_pton(AF_INET, ip, &in);
    raw(&b, &a, sizeof a);
    put(&b, IFA_LOCAL, &in, 4);
    put(&b, IFA_ADDRESS, &in, 4);
    request(fd, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
/* Waits, up to 5 s, until the member links hears that the device of
   `index` has its carrier, or has lost it. */
static void carrier(int links, int index, int want) {
    static unsigned char buf[65536];
    for (;;) {
        struct pollfd ready = {.fd = links, .events = POLLIN};
        if (poll(&ready, 1, 5000) <= 0) {
            printf("%s: no carrier change on %d\n", side, index);
            return;
        }
        long n = recv(links, buf, sizeof buf, MSG_DONTWAIT);
        if (n <= 0) return;
        for (long at = 0; at + (long)sizeof(struct nl_header) <= n;) {
            const struct nl_header *h = (const void *)(buf + at);
            if (h->len < sizeof *h || at + h->len > n) break;
            const unsigned char *body = (const unsigned char *)(h + 1);
            int body_len = (int)(h->len - sizeof *h);
            struct ifinfo i;
            if (h->type == RTM_NEWLINK && body_len >= (int)sizeof i) {
                memcpy(&i, body, sizeof i);
                for (int a = 16; i.index == index && a + 4 <= body_len;) {
                    unsigned short alen, kind;
                    memcpy(&alen, body + a, 2);
                    memcpy(&kind, body + a + 2, 2);
                    if (alen < 4 || a + alen > body_len) break;
                    if ((kind & 0x3fff) == IFLA_CARRIER && alen >= 5 && body[a + 4] == want) return;
                    a += (alen + 3) & ~3;
                }
            }
            at += (h->len + 3) & ~3u;
        }
    }
}


static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

#define IP_MTU_DISCOVER_ 10
#define IP_RECVERR_ 11
#define IPV6_MTU_DISCOVER_ 23
#define IPV6_RECVERR_ 25
#define IPV6_DONTFRAG_ 62
#define UDP_SEGMENT_ 103

struct sf {
    unsigned short code;
    unsigned char jt, jf;
    unsigned k;
};
struct fprog {
    unsigned short len;
    const struct sf *filter;
};

union name {
    struct sockaddr any;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};
static socklen_t to(union name *n, int v6, const char *ip, int port) {
    memset(n, 0, sizeof *n);
    if (v6) {
        n->v6.sin6_family = AF_INET6;
        n->v6.sin6_port = htons((unsigned short)port);
        inet_pton(AF_INET6, ip, &n->v6.sin6_addr);
        return sizeof n->v6;
    }
    n->v4 = at(ip, port);
    return sizeof n->v4;
}
#define B4 "10.77.0.2"
#define B6 "fd77::2"
static void address6(int fd, int index, const char *ip, const char *label) {
    struct body b = {0};
    /* IFA_F_NODAD: it is ready at once. */
    struct ifaddrmsg_ a = {.family = AF_INET6, .prefix = 64, .flags = 2, .index = index};
    struct in6_addr in;
    inet_pton(AF_INET6, ip, &in);
    raw(&b, &a, sizeof a);
    put(&b, IFA_LOCAL, &in, 16);
    put(&b, IFA_ADDRESS, &in, 16);
    request(fd, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
static long set(int fd, int level, int name, int value) {
    return result(setsockopt(fd, level, name, &value, sizeof value));
}
static void got(int fd, int level, int name) {
    int value = -99;
    socklen_t size = sizeof value;
    long r = result(getsockopt(fd, level, name, &value, &size));
    if (r) printf("%ld", r);
    else printf("%d", value);
}

/* B: does what A writes, a letter and a number at a time: 'r' and 'R', the
   length of the IPv4 or IPv6 datagram that came; 'f', the flags of an IPv4
   one, 'F' those of a connected socket's, 'g' where its ID is random; 't', those of a segment of the connection
   that comes. */
/* Whether it is the mode of the rows that only Linux master matches: there
   the ID of a packet with the don't fragment bit is 0 for a connection's
   segments and SYN and a connected socket's IP_PMTUDISC_DO or
   IP_PMTUDISC_PROBE datagrams. The other mode does not tell those IDs. */
static int ids;
/* Keeps one byte more than: the byte of the IPv4 header with the don't
   fragment bit, 0x40, and 1 where that is set and the packet's ID is not 0. */
static void flags_only(int fd, int tcp) {
    struct sf head[] = {
        {0x30, 0, 0, 12}, /* TCP's data offset */
        {0x74, 0, 0, 2},            /* >> 2: the header's length */
        {0x54, 0, 0, 0x3c},
        {0x02, 0, 0, 0}, /* M[0] = the header's length */
        {0x30, 0, 0, (unsigned)-0x100000 + 6},
        {0x02, 0, 0, 1}, /* M[1] = the flags */
        {0x45, 0, 5, 0x40},
        {0x28, 0, 0, (unsigned)-0x100000 + 4},
        {0x15, 3, 0, 0},
        {0x60, 0, 0, 1},
        {0x04, 0, 0, 1},
        {0x02, 0, 0, 1},
        {0x60, 0, 0, 1},
        {0x04, 0, 0, 1},
        {0x61, 0, 0, 0},
        {0x0c, 0, 0, 0},
        {0x16, 0, 0, 0},
    };
    if (!tcp) head[0] = (struct sf){0x00, 0, 0, 32}; /* a UDP header is 8 bytes */
    struct fprog p = {sizeof head / sizeof *head, head};
    long r = result(setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p));
    if (r) printf("B: attach=%ld\n", r);
}
static void child(int in, int out) {
    side = "B";
    if (unshare(CLONE_NEWNET) < 0) printf("B: unshare=%d\n", -errno);
    int ctl = route_socket(0), links = route_socket(1), fds[4] = {-1, -1, -1, -1};
    static char buf[65536];
    fflush(stdout);
    if (write(out, "r", 1) != 1) _exit(2);
    for (char command; read(in, &command, 1) == 1;) {
        union name n;
        socklen_t size;
        struct pollfd ready = {.events = POLLIN};
        if (command == 'u') {
            set_link(ctl, 1, 1, "up lo");
            address(ctl, B_INDEX, B4, "add 10.77.0.2/24");
            address6(ctl, B_INDEX, B6, "add fd77::2/64");
            set_link(ctl, B_INDEX, 1, "up vb");
            carrier(links, B_INDEX, 1);
            for (int i = 0; i < 4; i++) {
                /* IPv4, IPv6, IPv4 for its flags, and a listener. */
                size = to(&n, i == 1, i == 1 ? B6 : B4, 7000 + i);
                fds[i] = socket(n.any.sa_family, i == 3 ? SOCK_STREAM : SOCK_DGRAM, 0);
                long r = result(bind(fds[i], &n.any, size));
                if (r) printf("B: bind %d=%ld\n", i, r);
            }
            flags_only(fds[2], 0);
            printf("B: listen=%ld\n", result(listen(fds[3], 8)));
        } else if (command == 'r' || command == 'R' || command == 'f' || command == 'F' || command == 'g') {
            ready.fd = fds[command == 'r' ? 0 : command == 'R' ? 1 : 2];
            if (poll(&ready, 1, 5000) <= 0) printf(" nothing came");
            else {
                long n = result(recv(ready.fd, buf, sizeof buf, MSG_DONTWAIT));
                if (n > 0 && (command == 'f' || command == 'F')) n -= 1;
                if (n > 0 && command == 'F' && !ids) n &= ~1L;
                /* The ID is random. */
                if (command == 'g') n = (n - 1) & ~1L;
                printf(command == 'r' || command == 'R' ? " came=%ld" : " flags=%#lx", n);
            }
        } else if (command == 't') {
            ready.fd = fds[3];
            poll(&ready, 1, 5000);
            int s = accept(fds[3], NULL, NULL);
            printf(" accepted discover=");
            got(s, IPPROTO_IP, IP_MTU_DISCOVER_);
            flags_only(s, 1);
            fflush(stdout);
            if (write(out, "a", 1) != 1) _exit(2);
            ready.fd = s;
            if (poll(&ready, 1, 5000) <= 0) printf(" nothing came");
            else {
                long flags = result(recv(s, buf, sizeof buf, MSG_DONTWAIT)) - 1;
                printf(" flags=%#lx\n", ids ? flags : flags & ~1L);
            }
            close(s);
        } else if (command == 'x') {
            fflush(stdout);
            _exit(0);
        }
        fflush(stdout);
        if (write(out, "d", 1) != 1) _exit(2);
    }
    _exit(0);
}

static int to_b[2], to_a[2];
static void b_does(char command) {
    char ready;
    fflush(stdout);
    if (write(to_b[1], &command, 1) != 1 || read(to_a[0], &ready, 1) != 1) printf("A: B gone\n");
}
static void queued(int fd) {
    char data[8], control[512];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
    if (recvmsg(fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT) < 0) return;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        /* struct sock_extended_err: errno, origin, type, code, pad, info. */
        unsigned e[4];
        memcpy(e, CMSG_DATA(c), sizeof e);
        printf(" queued %d/%d errno=%u origin=%u info=%u", c->cmsg_level, c->cmsg_type, e[0], e[1] & 0xff, e[2]);
    }
}
static void values(int family, int type) {
    static const struct {
        int level, name;
        const char *label;
    } options[] = {{IPPROTO_IP, IP_MTU_DISCOVER_, "IP_MTU_DISCOVER"},
                   {IPPROTO_IPV6, IPV6_MTU_DISCOVER_, "IPV6_MTU_DISCOVER"},
                   {IPPROTO_IPV6, IPV6_DONTFRAG_, "IPV6_DONTFRAG"}};
    static const int tried[] = {-1, 0, 1, 2, 3, 4, 5, 6, 1279, 1280, 1400, 65536};
    const unsigned char byte = 3;
    printf("%s %s\n", family == AF_INET ? "IPv4" : "IPv6", type == SOCK_STREAM ? "stream" : "datagram");
    for (size_t i = 0; i < sizeof options / sizeof *options; i++) {
        int fd = socket(family, type, 0);
        printf("  %s: ", options[i].label);
        got(fd, options[i].level, options[i].name);
        for (size_t v = 0; v < sizeof tried / sizeof *tried; v++) {
            printf(" %d=%ld,", tried[v], set(fd, options[i].level, options[i].name, tried[v]));
            got(fd, options[i].level, options[i].name);
        }
        printf(" a byte=%ld,", result(setsockopt(fd, options[i].level, options[i].name, &byte, 1)));
        got(fd, options[i].level, options[i].name);
        printf(" none=%ld\n", result(setsockopt(fd, options[i].level, options[i].name, &byte, 0)));
        close(fd);
    }
}
static char payload[65536];
/* A datagram of `len` bytes to B, connected or not, and what became of it. */
static void sent(int fd, int v6, long len, int connected) {
    union name n;
    socklen_t size = to(&n, v6, v6 ? B6 : B4, v6 ? 7001 : 7000);
    long r = connected ? result(send(fd, payload, len, 0)) : result(sendto(fd, payload, len, 0, &n.any, size));
    printf(" %ld:%ld", len, r);
    queued(fd);
    if (r >= 0) b_does(v6 ? 'R' : 'r');
}
/* A connected socket's datagram to B, and its flags there. */
static void connected(int mode) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    union name n;
    socklen_t size = to(&n, 0, B4, 7002);
    if (mode >= 0) set(fd, IPPROTO_IP, IP_MTU_DISCOVER_, mode);
    connect(fd, &n.any, size);
    printf("A: IPv4 discover %d, connected: %ld", mode, result(send(fd, payload, 1000, 0)));
    b_does(mode == 2 || mode == 3 ? 'F' : 'g');
    printf("\n");
    close(fd);
}
static void datagrams(int v6, int mode, int dontfrag) {
    int level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    printf("A: %s discover %d", v6 ? "IPv6" : "IPv4", mode);
    if (mode >= 0) printf("=%ld", set(fd, level, v6 ? IPV6_MTU_DISCOVER_ : IP_MTU_DISCOVER_, mode));
    if (dontfrag) printf(" dontfrag=%ld", set(fd, level, IPV6_DONTFRAG_, 1));
    set(fd, level, v6 ? IPV6_RECVERR_ : IP_RECVERR_, 1);
    /* The most that goes whole at MTU 1500, a byte more, and fragments. */
    long most = v6 ? 1452 : 1472;
    sent(fd, v6, 100, 0), sent(fd, v6, most, 0), sent(fd, v6, most + 1, 0), sent(fd, v6, 5000, 0);
    /* Two halves held together. */
    union name n;
    socklen_t size = to(&n, v6, v6 ? B6 : B4, v6 ? 7001 : 7000);
    long first = result(sendto(fd, payload, 1000, MSG_MORE, &n.any, size));
    long second = result(sendto(fd, payload, 1000, 0, &n.any, size));
    printf(" corked:%ld,%ld", first, second);
    queued(fd);
    if (second >= 0) b_does(v6 ? 'R' : 'r');
    printf(" connect=%ld", result(connect(fd, &n.any, size)));
    sent(fd, v6, most + 1, 1);
    /* Segments a byte longer than one packet holds. */
    printf(" segment:%ld", set(fd, IPPROTO_UDP, UDP_SEGMENT_, (int)most + 1));
    printf(",%ld", result(send(fd, payload, 5000, 0)));
    queued(fd);
    printf("\n");
    close(fd);
    if (v6) return;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (mode >= 0) set(fd, level, IP_MTU_DISCOVER_, mode);
    size = to(&n, 0, B4, 7002);
    for (long len = 1000; len <= 3000; len += 2000) {
        long r = result(sendto(fd, payload, len, 0, &n.any, size));
        printf("A: IPv4 discover %d, %ld bytes: %ld", mode, len, r);
        if (r >= 0) b_does(mode == 2 || mode == 3 ? 'f' : 'g');
        printf("\n");
    }
    close(fd);
    connected(mode);
}
static void segments(int mode) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    union name n;
    socklen_t size = to(&n, 0, B4, 7003);
    printf("A: stream discover %d", mode);
    if (mode >= 0) printf("=%ld", set(fd, IPPROTO_IP, IP_MTU_DISCOVER_, mode));
    printf(" connect=%ld", result(connect(fd, &n.any, size)));
    b_does('t');
    char done;
    if (send(fd, payload, 1000, 0) != 1000 || read(to_a[0], &done, 1) != 1) printf("A: B gone\n");
    close(fd);
}

/* Whether a SYN, or its answer, passes a filter on the side it comes to that
   asks for the don't fragment bit, or with it for an ID of 0: the side that
   sends it has the way `mode`. */
static void shake(int answer, int mode, int id) {
    struct sf f[] = {{0x30, 0, 0, (unsigned)-0x100000 + 6}, {0x45, 0, 3, 0x40}, {0x28, 0, 0, (unsigned)-0x100000 + 4},
                     {0x15, 0, 1, 0},                       {0x06, 0, 0, 0xffffffff}, {0x06, 0, 0, 0}};
    if (!id) f[2] = (struct sf){0x00, 0, 0, 0};
    struct fprog p = {6, f};
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    union name n;
    socklen_t size = to(&n, 0, "127.0.0.1", 0);
    bind(l, &n.any, size);
    listen(l, 8);
    getsockname(l, &n.any, &size);
    set(answer ? l : c, IPPROTO_IP, IP_MTU_DISCOVER_, mode);
    long r = result(setsockopt(answer ? c : l, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p));
    if (r) printf("A: attach=%ld\n", r);
    r = result(connect(c, &n.any, size));
    struct pollfd ready = {.fd = c, .events = POLLOUT};
    if (r == -EINPROGRESS) r = poll(&ready, 1, 300) == 1 ? 0 : -EINPROGRESS;
    printf("A: %s discover %d %s: %ld\n", answer ? "SYN-ACK" : "SYN", mode, id ? "ID 0" : "whole", r);
    close(c), close(l);
}
/* The most that goes whole on the loopback, which never fragments. */
static void loopback(void) {
    static const char *const names[] = {"127.0.0.1", "::1", "::ffff:127.0.0.1"};
    for (int i = 0; i < 3; i++) {
        union name n;
        socklen_t size = to(&n, i > 0, names[i], 0);
        int l = socket(n.any.sa_family, SOCK_DGRAM, 0), c = socket(n.any.sa_family, SOCK_DGRAM, 0);
        bind(l, &n.any, size);
        getsockname(l, &n.any, &size);
        set(c, IPPROTO_IP, IP_MTU_DISCOVER_, 2);
        set(c, IPPROTO_IPV6, IPV6_DONTFRAG_, 1);
        long whole = result(sendto(c, payload, i == 1 ? 65488 : 65507, 0, &n.any, size));
        long over = result(sendto(c, payload, i == 1 ? 65489 : 65508, 0, &n.any, size));
        printf("A: %s: %ld %ld\n", names[i], whole, over);
        close(c), close(l);
    }
}
/* Whether the acknowledgement that a side sends after it closed, for the
   other's end, passes a filter that asks for the don't fragment bit: the
   state of the other side, which is closed (7) once it comes, and the
   last acknowledgement's (9) until then. The side that closed has the way
   `mode`. The wait is longer than the time until an end is sent again, so
   an acknowledgement that answers the first end cannot be told from one
   that answers the second. */
static void last(int mode) {
    struct sf f[] = {{0x30, 0, 0, (unsigned)-0x100000 + 6}, {0x45, 0, 1, 0x40}, {0x06, 0, 0, 0xffffffff}, {0x06, 0, 0, 0}};
    struct fprog p = {4, f};
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    union name n;
    socklen_t size = to(&n, 0, "127.0.0.1", 0);
    bind(l, &n.any, size);
    listen(l, 8);
    getsockname(l, &n.any, &size);
    set(c, IPPROTO_IP, IP_MTU_DISCOVER_, mode);
    long r = result(connect(c, &n.any, size));
    int a = accept(l, NULL, NULL);
    close(c);
    char end;
    long ended = result(read(a, &end, 1));
    long attached = result(setsockopt(a, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p));
    long shut = result(shutdown(a, SHUT_WR));
    unsigned char info[8] = {0};
    for (int tries = 0; tries < 30; tries++) {
        socklen_t room = sizeof info;
        if (getsockopt(a, IPPROTO_TCP, TCP_INFO, info, &room) < 0 || info[0] == 7) break;
        poll(NULL, 0, 10);
    }
    printf("A: last acknowledgement discover %d: connect=%ld end=%ld attach=%ld shutdown=%ld state=%u\n", mode, r, ended, attached, shut, info[0]);
    close(a), close(l);
}
int main(int argc, char **argv) {
    if (argc < 2 || (strcmp(argv[1], "veth-path-mtu") && strcmp(argv[1], "veth-path-mtu-ids"))) return 99;
    ids = !strcmp(argv[1], "veth-path-mtu-ids");
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (pipe(to_b) < 0 || pipe(to_a) < 0) return 98;
    pid_t b = fork();
    if (b == 0) {
        close(to_b[1]), close(to_a[0]);
        child(to_b[0], to_a[1]);
    }
    close(to_b[0]), close(to_a[1]);
    char ready;
    if (read(to_a[0], &ready, 1) != 1) return 97;
    printf("A: unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    if (!ids) {
        values(AF_INET, SOCK_STREAM);
        values(AF_INET, SOCK_DGRAM);
        values(AF_INET6, SOCK_STREAM);
        values(AF_INET6, SOCK_DGRAM);
    }
    int ctl = route_socket(0), links = route_socket(1);
    struct body m = {0};
    const unsigned char mac_a[6] = {2, 0, 0, 0, 0, 0x0a}, mac_b[6] = {2, 0, 0, 0, 0, 0x0b};
    info(&m, A_INDEX, 0, 0);
    put(&m, IFLA_IFNAME, "va", 3);
    put(&m, IFLA_ADDRESS, mac_a, 6);
    size_t link = begin(&m, IFLA_LINKINFO);
    put(&m, IFLA_INFO_KIND, "veth", 5);
    size_t data = begin(&m, IFLA_INFO_DATA);
    size_t peer = begin(&m, VETH_INFO_PEER);
    info(&m, B_INDEX, 0, 0);
    put(&m, IFLA_IFNAME, "vb", 3);
    put(&m, IFLA_ADDRESS, mac_b, 6);
    put32(&m, IFLA_NET_NS_PID, (unsigned)b);
    end(&m, peer);
    end(&m, data);
    end(&m, link);
    request(ctl, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &m, "make");
    set_link(ctl, 1, 1, "up lo");
    address(ctl, A_INDEX, "10.77.0.1", "add 10.77.0.1/24");
    address6(ctl, A_INDEX, "fd77::1", "add fd77::1/64");
    set_link(ctl, A_INDEX, 1, "up va");
    b_does('u');
    carrier(links, A_INDEX, 1);
    if (ids) {
        segments(-1), segments(1), segments(2);
        connected(2), connected(3);
        shake(0, 1, 1), shake(0, 2, 1);
    } else {
        for (int mode = -1; mode <= 5; mode++) {
            datagrams(0, mode, 0);
            datagrams(1, mode, 0);
            datagrams(1, mode, 1);
            segments(mode);
        }
        loopback();
        for (int mode = 0; mode <= 5; mode++) last(mode);
        for (int answer = 0; answer < 2; answer++) {
            for (int mode = 0; mode <= 5; mode++) {
                shake(answer, mode, 0);
                /* A SYN's ID with the bit is the other mode's row. */
                if (answer || (mode != 1 && mode != 2)) shake(answer, mode, 1);
            }
        }
    }
    fflush(stdout);
    if (write(to_b[1], "x", 1) != 1) printf("A: B gone\n");
    int status = 0;
    waitpid(b, &status, 0);
    printf("A: B exited=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
