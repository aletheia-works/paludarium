/* The `int` options of the level IPPROTO_IP, set and read in other sizes than
   an int's (do_ip_setsockopt, do_ip_getsockopt): of fewer than 4 bytes the
   first is the value, and of none it is 0, without a look at the pointer;
   read in room for fewer, a value one byte holds is one byte. IP_TOS of a
   datagram socket keeps its two bits of ECN, of a stream socket its own
   (__ip_sock_set_tos), and a new one sets SO_PRIORITY. Of IPv4's and IPv6's
   sockets, in a network namespace of its own (so as root). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }
static void sized(int fd, int option, const unsigned char *bytes, socklen_t len) {
    long r = result(setsockopt(fd, IPPROTO_IP, option, bytes, len));
    int value = -1, priority = -1;
    socklen_t size = sizeof value;
    long g = result(getsockopt(fd, IPPROTO_IP, option, &value, &size));
    socklen_t other = sizeof priority;
    getsockopt(fd, SOL_SOCKET, SO_PRIORITY, &priority, &other);
    printf("  %d bytes: set=%ld get=%ld value=%#x size=%u priority=%d\n", (int)len, r, g, (unsigned)value, size, priority);
}
static void room(int fd, int option, socklen_t len) {
    unsigned char bytes[8];
    memset(bytes, 0xee, sizeof bytes);
    long r = result(getsockopt(fd, IPPROTO_IP, option, bytes, &len));
    printf("  room: get=%ld size=%u", r, len);
    for (int i = 0; i < 5; i++) printf(" %02x", bytes[i]);
    printf("\n");
}
static void options(int family, int type, const char *label) {
    int fd = socket(family, type, 0);
    static const unsigned char full[8] = {0x13, 0, 0, 0, 0xff, 0xff, 0xff, 0xff}, big[8] = {0x10, 1, 0, 0}, one[8] = {0x08, 0xff, 0xff, 0xff},
                               minus[8] = {0xff, 0xff, 0xff, 0xff};
    printf("%s\n", label);
    sized(fd, IP_TOS, full, 4);
    sized(fd, IP_TOS, full, 8);
    for (socklen_t n = 0; n < 5; n++) sized(fd, IP_TOS, one, n);
    sized(fd, IP_TOS, big, 4);
    sized(fd, IP_TOS, big, 4);
    sized(fd, IP_TOS, minus, 4);
    sized(fd, IP_TOS, minus, 1);
    sized(fd, IP_TOS, full, (socklen_t)-1);
    printf("  no pointer: %ld", result(setsockopt(fd, IPPROTO_IP, IP_TOS, NULL, 0)));
    printf(" %ld", result(setsockopt(fd, IPPROTO_IP, IP_TOS, NULL, 1)));
    printf(" %ld\n", result(setsockopt(fd, IPPROTO_IP, IP_TOS, NULL, 4)));
    sized(fd, IP_TOS, full, 1);
    for (socklen_t n = 0; n < 6; n++) room(fd, IP_TOS, n);
    /* A priority of its own lasts until another type of service. */
    const int five = 5;
    setsockopt(fd, SOL_SOCKET, SO_PRIORITY, &five, sizeof five);
    sized(fd, IP_TOS, full, 1);
    sized(fd, IP_TOS, one, 1);
    close(fd);
}

/* ip-ttl: the time to live and hop limit, in a network namespace of its
   own (so as root), whose sysctls are its own: net.ipv4.ip_default_ttl
   (proc_dou8vec_minmax, 1 to 255) and each IPv6 device's hop_limit
   (proc_dointvec_minmax, 1 to 255). IP_TTL takes -1 or 1 to 255, from one
   byte too, and reads the namespace's default while -1; IPV6_UNICAST_HOPS
   takes -1 to 255 in an int, and reads -1 as the route's device's
   hop_limit, or conf/all's without a route (do_ipv6_getsockopt). A
   datagram's TTL is the socket's, or the default; its hop limit the
   socket's, or its output device's (ip6_dst_hoplimit): lo's here.
   IP_RECVTTL and IPV6_RECVHOPLIMIT give it as an int (IP_TTL, IPV6_HOPLIMIT)
   after the datagram's timestamp, cut to the control buffer as put_cmsg
   cuts it. Only root writes the sysctls (mode 0644). */
static long sysctl_read(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -errno;
    long v = -2;
    if (fscanf(f, "%ld", &v) != 1) v = -3;
    fclose(f);
    return v;
}
static long sysctl_write(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    long r = result(write(fd, value, strlen(value)));
    close(fd);
    return r;
}
static void opt(int fd, int level, int name, int value, socklen_t len, const char *label) {
    long set = result(setsockopt(fd, level, name, &value, len));
    int got = -9;
    socklen_t size = sizeof got;
    long get = result(getsockopt(fd, level, name, &got, &size));
    printf("  %s: set=%ld get=%ld value=%d\n", label, set, get, got);
}
static int got(int fd, int level, int name) {
    int value = -9;
    socklen_t size = sizeof value;
    if (getsockopt(fd, level, name, &value, &size)) return -errno;
    return value;
}
/* A datagram from `from` to `to`'s own name, received on `to` with `room`
   bytes of control buffer: its cmsgs, as level, type, length and int. */
static void received(int from, int to, socklen_t room, const char *label) {
    struct sockaddr_storage at;
    socklen_t alen = sizeof at;
    getsockname(to, (struct sockaddr *)&at, &alen);
    long sent = result(sendto(from, "x", 1, 0, (struct sockaddr *)&at, alen));
    char data[4], control[64];
    memset(control, 0xaa, sizeof control);
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                       .msg_controllen = room};
    long r = result(recvmsg(to, &m, MSG_DONTWAIT));
    printf("  %s: sent=%ld recv=%ld controllen=%zu flags=%#x", label, sent, r,
           (size_t)m.msg_controllen, m.msg_flags);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        printf(" [%d %d len=%zu", c->cmsg_level, c->cmsg_type, (size_t)c->cmsg_len);
        if (c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int v;
            memcpy(&v, CMSG_DATA(c), sizeof v);
            printf(" %d", v);
        }
        printf("]");
    }
    printf("\n");
}
static int bound(int family, const char *ip) {
    int fd = socket(family, SOCK_DGRAM, 0);
    if (family == AF_INET) {
        struct sockaddr_in a = {.sin_family = AF_INET};
        inet_pton(AF_INET, ip, &a.sin_addr);
        bind(fd, (struct sockaddr *)&a, sizeof a);
    } else {
        struct sockaddr_in6 a = {.sin6_family = AF_INET6};
        inet_pton(AF_INET6, ip, &a.sin6_addr);
        bind(fd, (struct sockaddr *)&a, sizeof a);
    }
    return fd;
}
#define TTL "/proc/sys/net/ipv4/ip_default_ttl"
#define HOPS(dev) "/proc/sys/net/ipv6/conf/" dev "/hop_limit"
static int ttl_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);
    long ttl = sysctl_read(TTL), all6 = sysctl_read(HOPS("all"));
    long default6 = sysctl_read(HOPS("default"));
    printf("defaults: ttl=%ld hop_limit all=%ld default=%ld lo=%ld\n", ttl, all6, default6,
           sysctl_read(HOPS("lo")));

    printf("IPv4\n");
    int v4 = bound(AF_INET, "127.0.0.1");
    printf("  first: get=%d\n", got(v4, IPPROTO_IP, IP_TTL));
    opt(v4, IPPROTO_IP, IP_TTL, 0, 4, "0");
    opt(v4, IPPROTO_IP, IP_TTL, 256, 4, "256");
    opt(v4, IPPROTO_IP, IP_TTL, -2, 4, "-2");
    opt(v4, IPPROTO_IP, IP_TTL, 7, 1, "one byte 7");
    opt(v4, IPPROTO_IP, IP_TTL, 8, 0, "no bytes");
    opt(v4, IPPROTO_IP, IP_TTL, -1, 4, "-1");
    opt(v4, IPPROTO_IP, IP_RECVTTL, 1, 4, "IP_RECVTTL");
    received(v4, v4, 64, "default");
    opt(v4, IPPROTO_IP, IP_TTL, 33, 4, "33");
    received(v4, v4, 64, "33");
    received(v4, v4, CMSG_LEN(0), "cut");
    received(v4, v4, CMSG_LEN(0) - 1, "no room");
    /* One call to a statement: an argument list has no order. */
    long w0 = sysctl_write(TTL, "0"), w256 = sysctl_write(TTL, "256");
    long w100 = sysctl_write(TTL, "100");
    printf("  sysctl: 0=%ld 256=%ld 100=%ld read=%ld\n", w0, w256, w100, sysctl_read(TTL));
    opt(v4, IPPROTO_IP, IP_TTL, -1, 4, "-1 after");
    received(v4, v4, 64, "default 100");
    int t = socket(AF_INET, SOCK_STREAM, 0);
    printf("  stream: get=%d\n", got(t, IPPROTO_IP, IP_TTL));
    close(t);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        long w = sysctl_write(TTL, "50");
        printf("  nobody: write=%ld read=%ld\n", w, sysctl_read(TTL));
        printf("  nobody hop_limit: write=%ld\n", sysctl_write(HOPS("lo"), "50"));
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);

    printf("IPv6\n");
    int v6 = bound(AF_INET6, "::1");
    printf("  first: get=%d\n", got(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    long h0 = sysctl_write(HOPS("lo"), "0"), h256 = sysctl_write(HOPS("lo"), "256");
    long h77 = sysctl_write(HOPS("lo"), "77"), h55 = sysctl_write(HOPS("all"), "55");
    long all = sysctl_read(HOPS("all")), dflt = sysctl_read(HOPS("default"));
    printf("  sysctl lo: 0=%ld 256=%ld 77=%ld all 55=%ld read all=%ld default=%ld lo=%ld\n", h0,
           h256, h77, h55, all, dflt, sysctl_read(HOPS("lo")));
    printf("  unconnected: get=%d\n", got(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    opt(v6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 1, 4, "IPV6_RECVHOPLIMIT");
    received(v6, v6, 64, "lo's");
    struct sockaddr_storage self;
    socklen_t slen = sizeof self;
    getsockname(v6, (struct sockaddr *)&self, &slen);
    long connected = result(connect(v6, (struct sockaddr *)&self, slen));
    printf("  connect=%ld get=%d\n", connected, got(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS));
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -2, 4, "-2");
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 256, 4, "256");
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 9, 1, "one byte 9");
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 0, 4, "0");
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, 9, 4, "9");
    received(v6, v6, 64, "9");
    opt(v6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, -1, 4, "-1");
    printf("  v6 IP_TTL: get=%d\n", got(v6, IPPROTO_IP, IP_TTL));

    /* An IPv4 datagram to a dual-stack socket: IPv4's cmsg, not IPv6's. */
    printf("IPv4 to a dual-stack socket\n");
    int dual = bound(AF_INET6, "::");
    opt(dual, IPPROTO_IP, IP_RECVTTL, 1, 4, "IP_RECVTTL");
    opt(dual, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, 1, 4, "IPV6_RECVHOPLIMIT");
    struct sockaddr_in6 port;
    socklen_t plen = sizeof port;
    getsockname(dual, (struct sockaddr *)&port, &plen);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = port.sin6_port};
    inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
    int sender = socket(AF_INET, SOCK_DGRAM, 0);
    opt(sender, IPPROTO_IP, IP_TTL, 21, 4, "sender 21");
    long sent = result(sendto(sender, "y", 1, 0, (struct sockaddr *)&to, sizeof to));
    char data[4], control[64];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                       .msg_controllen = sizeof control};
    long r = result(recvmsg(dual, &m, MSG_DONTWAIT));
    printf("  mapped: sent=%ld recv=%ld", sent, r);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        int v;
        memcpy(&v, CMSG_DATA(c), sizeof v);
        printf(" [%d %d %d]", c->cmsg_level, c->cmsg_type, v);
    }
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(argv[1], "ip-ttl")) return ttl_rows();
    if (strcmp(argv[1], "ip-options")) return 99;
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    options(AF_INET, SOCK_DGRAM, "IPv4 datagram");
    options(AF_INET, SOCK_STREAM, "IPv4 stream");
    options(AF_INET6, SOCK_DGRAM, "IPv6 datagram");
    options(AF_INET6, SOCK_STREAM, "IPv6 stream");
    return 0;
}
