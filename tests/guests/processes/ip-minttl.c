/* IP_MINTTL and IPV6_MINHOPCOUNT (do_ip_setsockopt, do_ipv6_setsockopt): the
   least TTL, or hop limit, of the TCP segments a socket takes, 0 to 255; the
   IPv4 one of one byte too, the IPv6 one of an int alone. A listener drops a
   SYN of less, a client the SYN-ACK, and a connected socket what comes after
   (tcp_v4_rcv, tcp_v6_rcv), which comes again once it takes it. An IPv6
   socket's IPv4 connections go by IP_MINTTL; an accepted socket has its
   listener's. On the loopback of a network namespace of its own (so as root),
   where what is sent goes with the sender's IP_TTL, or IPV6_UNICAST_HOPS.
   Last, out through a veth pair to addresses nobody has, where ICMP's host
   unreachable, which goes with the default TTL, tells a connecting socket
   that ARP or neighbour discovery gave up (tcp_v4_err, tcp_v6_err): one that
   takes no less than 65 does not hear of it, until it takes less. */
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
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IP_MINTTL
#define IP_MINTTL 21
#endif
#ifndef IPV6_MINHOPCOUNT
#define IPV6_MINHOPCOUNT 73
#endif

static long result(long r) { return r < 0 ? -errno : r; }
static int got(int fd, int level, int name) {
    int value = -1;
    socklen_t size = sizeof value;
    long r = result(getsockopt(fd, level, name, &value, &size));
    return r < 0 ? (int)r : value;
}
static void set(int fd, int level, int name, const void *value, socklen_t len, const char *label) {
    long r = result(setsockopt(fd, level, name, value, len));
    printf("  %s: set=%ld get=%d\n", label, r, got(fd, level, name));
}
static void set_int(int fd, int level, int name, int value) { setsockopt(fd, level, name, &value, sizeof value); }

static void values(int family, int level, int name, const char *label) {
    int fd = socket(family, SOCK_STREAM, 0);
    printf("%s\n", label);
    printf("  unset: get=%d\n", got(fd, level, name));
    int v;
    v = 1, set(fd, level, name, &v, 4, "1");
    v = 255, set(fd, level, name, &v, 4, "255");
    v = 256, set(fd, level, name, &v, 4, "256");
    v = -1, set(fd, level, name, &v, 4, "-1");
    unsigned char seven[4] = {7, 1, 1, 1};
    set(fd, level, name, seven, 1, "7 in 1 byte");
    set(fd, level, name, seven, 3, "7 in 3 bytes");
    set(fd, level, name, seven, 0, "none");
    v = 9, set(fd, level, name, &v, 8, "9 in 8 bytes");
    v = 0, set(fd, level, name, &v, 4, "0");
    close(fd);
}

/* A listener on `ip`, port 0. */
static int listener(int family, const char *ip) {
    int l = socket(family, SOCK_STREAM, 0);
    struct sockaddr_storage at;
    memset(&at, 0, sizeof at);
    socklen_t len;
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&at;
        a->sin_family = AF_INET;
        inet_pton(AF_INET, ip, &a->sin_addr);
        len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&at;
        a->sin6_family = AF_INET6;
        inet_pton(AF_INET6, ip, &a->sin6_addr);
        len = sizeof *a;
    }
    bind(l, (struct sockaddr *)&at, len);
    listen(l, 8);
    return l;
}
static int port(int l) {
    struct sockaddr_storage at;
    socklen_t len = sizeof at;
    getsockname(l, (struct sockaddr *)&at, &len);
    return at.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&at)->sin_port) : ntohs(((struct sockaddr_in6 *)&at)->sin6_port);
}
/* A client of `family` to `ip` at the listener's port, with the TTL or hop
   limit `ttl` and the least `least` where they are not 0. */
static int client(int family, const char *ip, int l, int ttl, int least) {
    int c = socket(family, SOCK_STREAM, 0);
    int v6 = family == AF_INET6;
    if (ttl) set_int(c, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_HOPS : IP_TTL, ttl);
    if (least) set_int(c, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MINHOPCOUNT : IP_MINTTL, least);
    fcntl(c, F_SETFL, O_NONBLOCK);
    struct sockaddr_storage at;
    memset(&at, 0, sizeof at);
    socklen_t len;
    if (!v6) {
        struct sockaddr_in *a = (struct sockaddr_in *)&at;
        a->sin_family = AF_INET;
        a->sin_port = htons(port(l));
        inet_pton(AF_INET, ip, &a->sin_addr);
        len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&at;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port(l));
        inet_pton(AF_INET6, ip, &a->sin6_addr);
        len = sizeof *a;
    }
    connect(c, (struct sockaddr *)&at, len);
    return c;
}
/* Whether `c` connects within 500 ms. */
static const char *connects(int c) {
    struct pollfd p = {.fd = c, .events = POLLOUT};
    int n = poll(&p, 1, 500);
    int error = -1;
    socklen_t size = sizeof error;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &error, &size);
    if (n == 1 && !error) return "connected";
    if (n == 0) return "waiting";
    return "failed";
}
static void shake(const char *label, int family, const char *lip, int level, int name, int least, int cfamily, const char *cip,
                  int ttl, int cleast) {
    int l = listener(family, lip);
    if (least) set_int(l, level, name, least);
    int c = client(cfamily, cip, l, ttl, cleast);
    printf("  %s: %s\n", label, connects(c));
    close(c);
    close(l);
}

static int readable(int fd, int ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    return poll(&p, 1, ms);
}
/* A connection of `family` on `ip`, its accepted side `a` taking no less
   than `least` once `c` has sent; then any. */
static void segments(int family, const char *ip, int level, int name, int least) {
    int l = listener(family, ip);
    set_int(l, level, name, 50);
    int c = client(family, ip, l, 0, 0);
    printf("  connect: %s\n", connects(c));
    int a = accept(l, NULL, NULL);
    printf("  accepted: least=%d\n", got(a, level, name));
    set_int(a, level, name, least);
    long w = result(write(c, "x", 1));
    int first = readable(a, 500);
    set_int(a, level, name, 0);
    int then = readable(a, 3000);
    char byte = 0;
    long r = then == 1 ? result(read(a, &byte, 1)) : -1;
    printf("  least %d: write=%ld first=%d then=%d read=%ld %c\n", least, w, first, then, r, byte ? byte : '-');
    close(a);
    close(c);
    close(l);
}

/* A netlink request to a route socket, and its acknowledgement's error. */
struct request {
    unsigned char bytes[512];
    unsigned len;
};
static void raw(struct request *r, const void *value, unsigned len) {
    memcpy(r->bytes + r->len, value, len);
    r->len += (len + 3) & ~3u;
}
static unsigned begin(struct request *r, unsigned short type) {
    unsigned short head[2] = {4, type};
    raw(r, head, 4);
    return r->len - 4;
}
static void end(struct request *r, unsigned at) {
    unsigned short len = (unsigned short)(r->len - at);
    memcpy(r->bytes + at, &len, 2);
}
static void put(struct request *r, unsigned short type, const void *value, unsigned len) {
    unsigned short head[2] = {(unsigned short)(4 + len), type};
    raw(r, head, 4);
    raw(r, value, len);
}
static void send_request(int fd, struct request *r, const char *label) {
    memcpy(r->bytes, &r->len, 4);
    send(fd, r->bytes, r->len, 0);
    unsigned char answer[1024];
    int error = 1;
    if (recv(fd, answer, sizeof answer, 0) >= 20) memcpy(&error, answer + 16, 4);
    printf("  %s: error=%d\n", label, error);
}
/* A request with its acknowledgement, which makes something new (NLM_F_CREATE
   and NLM_F_EXCL) where `flags` is NEW. */
enum { NEW = 0x600 };
static struct request header(unsigned short type, int flags) {
    struct request r = {.len = 0};
    /* NLM_F_REQUEST and NLM_F_ACK. */
    struct {
        unsigned len;
        unsigned short type, flags;
        unsigned seq, pid;
    } h = {0, type, (unsigned short)(5 | flags), 1, 0};
    raw(&r, &h, sizeof h);
    return r;
}
static void address(int fd, int family, int index, const char *ip) {
    struct request r = header(20, NEW); /* RTM_NEWADDR, IFA_F_NODAD */
    unsigned char m[4] = {(unsigned char)family, family == AF_INET ? 24 : 64, family == AF_INET ? 0 : 2, 0};
    unsigned char in[16];
    inet_pton(family, ip, in);
    raw(&r, m, 4);
    raw(&r, &index, 4);
    put(&r, 2, in, family == AF_INET ? 4 : 16);
    send_request(fd, &r, ip);
}
/* va (1000) and vb (1001), up, with addresses on va alone. */
static void pair(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    struct request r = header(16, NEW); /* RTM_NEWLINK */
    unsigned a[4] = {0, 1000, 0, 0}, b[4] = {0, 1001, 0, 0};
    raw(&r, a, sizeof a);
    put(&r, 3, "va", 3);
    unsigned info = begin(&r, 18);
    put(&r, 1, "veth", 4);
    unsigned data = begin(&r, 2), peer = begin(&r, 1);
    raw(&r, b, sizeof b);
    put(&r, 3, "vb", 3);
    end(&r, peer);
    end(&r, data);
    end(&r, info);
    send_request(fd, &r, "va and vb");
    for (unsigned index = 1000; index < 1002; index++) {
        struct request up = header(16, 0);
        unsigned i[4] = {0, index, IFF_UP, IFF_UP};
        raw(&up, i, sizeof i);
        send_request(fd, &up, index == 1000 ? "va up" : "vb up");
    }
    address(fd, AF_INET, 1000, "10.0.0.1");
    address(fd, AF_INET6, 1000, "2001:db8::1");
    close(fd);
}
/* What `c`'s connection has come to after `ms` more at most. For an IPv4 one,
   tcp_v4_err queues the error that ends it, which wakes the poll, and only then
   makes it the pending error, all under the socket's lock, which TCP_INFO takes
   too: once that is read, the error is in place. An IPv6 one's is in place as
   the poll wakes: tcp_v6_err queues it for a socket with IPV6_RECVERR alone. */
static int error_within(int c, int ms) {
    struct pollfd p = {.fd = c, .events = POLLOUT};
    if (poll(&p, 1, ms) == 0) return 0;
    struct tcp_info info;
    socklen_t size = sizeof info;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &info, &size);
    return got(c, SOL_SOCKET, SO_ERROR);
}
static void unreachable(void) {
    pair();
    static const struct {
        const char *label, *ip;
        int family, least;
    } rows[] = {
        {"least 64", "10.0.0.8", AF_INET, 64},
        {"least 65", "10.0.0.9", AF_INET, 65},
        {"IPv6, least 64", "2001:db8::8", AF_INET6, 64},
        {"IPv6, least 65", "2001:db8::9", AF_INET6, 65},
    };
    int c[4];
    for (int i = 0; i < 4; i++) {
        int v6 = rows[i].family == AF_INET6;
        c[i] = socket(rows[i].family, SOCK_STREAM | SOCK_NONBLOCK, 0);
        set_int(c[i], v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_MINHOPCOUNT : IP_MINTTL, rows[i].least);
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(7000)};
        struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = htons(7000)};
        inet_pton(rows[i].family, rows[i].ip, v6 ? (void *)&to6.sin6_addr : (void *)&to.sin_addr);
        long r = result(connect(c[i], v6 ? (void *)&to6 : (void *)&to, v6 ? sizeof to6 : sizeof to));
        printf("  %s: connect=%ld\n", rows[i].label, r);
    }
    /* ARP and neighbour discovery give up after 3 s, then 3 s after the
       SYN sent again at 4 s. */
    printf("  least 64: error=%d\n", error_within(c[0], 5000));
    printf("  IPv6, least 64: error=%d\n", error_within(c[2], 5000));
    printf("  least 65: error=%d\n", error_within(c[1], 500));
    printf("  IPv6, least 65: error=%d\n", error_within(c[3], 0));
    set_int(c[1], IPPROTO_IP, IP_MINTTL, 64);
    set_int(c[3], IPPROTO_IPV6, IPV6_MINHOPCOUNT, 64);
    printf("  least 65, then 64: error=%d\n", error_within(c[1], 12000));
    printf("  IPv6, least 65, then 64: error=%d\n", error_within(c[3], 12000));
    for (int i = 0; i < 4; i++) close(c[i]);
}

int main(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(s, SIOCSIFFLAGS, &ifr)));
    close(s);

    values(AF_INET, IPPROTO_IP, IP_MINTTL, "IP_MINTTL");
    values(AF_INET6, IPPROTO_IP, IP_MINTTL, "IPv6's IP_MINTTL");
    values(AF_INET6, IPPROTO_IPV6, IPV6_MINHOPCOUNT, "IPV6_MINHOPCOUNT");
    int v4 = socket(AF_INET, SOCK_STREAM, 0), v = 5;
    printf("IPv4's IPV6_MINHOPCOUNT: set=%ld\n", result(setsockopt(v4, IPPROTO_IPV6, IPV6_MINHOPCOUNT, &v, sizeof v)));
    close(v4);

    printf("handshakes\n");
    shake("listener 64, TTL 64", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 64, AF_INET, "127.0.0.1", 0, 0);
    shake("listener 65, TTL 64", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 65, AF_INET, "127.0.0.1", 0, 0);
    shake("listener 64, TTL 10", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 64, AF_INET, "127.0.0.1", 10, 0);
    shake("listener 10, TTL 10", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 10, AF_INET, "127.0.0.1", 10, 0);
    shake("client 65", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 0, AF_INET, "127.0.0.1", 0, 65);
    shake("client 64", AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 0, AF_INET, "127.0.0.1", 0, 64);
    shake("IPv6 listener 64, hops 64", AF_INET6, "::1", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 64, AF_INET6, "::1", 0, 0);
    shake("IPv6 listener 65, hops 64", AF_INET6, "::1", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 65, AF_INET6, "::1", 0, 0);
    shake("IPv6 listener 64, hops 9", AF_INET6, "::1", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 64, AF_INET6, "::1", 9, 0);
    shake("IPv6 client 65", AF_INET6, "::1", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 0, AF_INET6, "::1", 0, 65);
    shake("IPv6 listener's IP_MINTTL 65", AF_INET6, "::1", IPPROTO_IP, IP_MINTTL, 65, AF_INET6, "::1", 0, 0);
    shake("dual listener's IP_MINTTL 65, IPv4", AF_INET6, "::", IPPROTO_IP, IP_MINTTL, 65, AF_INET, "127.0.0.1", 0, 0);
    shake("dual listener's IPV6_MINHOPCOUNT 65, IPv4", AF_INET6, "::", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 65, AF_INET, "127.0.0.1", 0, 0);

    printf("segments\n");
    segments(AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 65);
    segments(AF_INET, "127.0.0.1", IPPROTO_IP, IP_MINTTL, 64);
    segments(AF_INET6, "::1", IPPROTO_IPV6, IPV6_MINHOPCOUNT, 65);

    printf("unreachable\n");
    unreachable();
    return 0;
}
