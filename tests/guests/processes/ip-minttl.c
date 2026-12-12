/* IP_MINTTL and IPV6_MINHOPCOUNT (do_ip_setsockopt, do_ipv6_setsockopt): the
   least TTL, or hop limit, of the TCP segments a socket takes, 0 to 255; the
   IPv4 one of one byte too, the IPv6 one of an int alone. A listener drops a
   SYN of less, a client the SYN-ACK, and a connected socket what comes after
   (tcp_v4_rcv, tcp_v6_rcv), which comes again once it takes it. An IPv6
   socket's IPv4 connections go by IP_MINTTL; an accepted socket has its
   listener's. On the loopback of a network namespace of its own (so as root),
   where what is sent goes with the sender's IP_TTL, or IPV6_UNICAST_HOPS. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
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
    return 0;
}
