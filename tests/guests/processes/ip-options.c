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
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/errqueue.h>'s, which the guests' headers do not have. */
struct sock_extended_err {
    unsigned int ee_errno;
    unsigned char ee_origin, ee_type, ee_code, ee_pad;
    unsigned int ee_info, ee_data;
};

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
    /* A TCP connection keeps its route: lo's 77, not all's 55, on both
       ends, while neither sets its own. */
    int listener = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 at = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    socklen_t alen = sizeof at;
    bind(listener, (struct sockaddr *)&at, alen);
    listen(listener, 1);
    getsockname(listener, (struct sockaddr *)&at, &alen);
    int tcp = socket(AF_INET6, SOCK_STREAM, 0);
    int before = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    long joined = result(connect(tcp, (struct sockaddr *)&at, alen));
    int accepted = accept(listener, NULL, NULL);
    int client_hops = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    int server_hops = got(accepted, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    int listener_hops = got(listener, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    printf("  tcp: before=%d connect=%ld client=%d accepted=%d listener=%d\n", before, joined,
           client_hops, server_hops, listener_hops);
    /* A new IP_TOS or IPV6_TCLASS lets the kept route go (sk_dst_reset):
       all's 55 until the next segment looks it up again; the same value
       again keeps it. */
    int on = 1;
    setsockopt(tcp, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    int reads[6];
    int tos = 0x10;
    setsockopt(tcp, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    reads[0] = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    write(tcp, "a", 1);
    reads[1] = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    setsockopt(tcp, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    reads[2] = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    int class = 0x20;
    setsockopt(tcp, IPPROTO_IPV6, IPV6_TCLASS, &class, sizeof class);
    reads[3] = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    write(tcp, "b", 1);
    reads[4] = got(tcp, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    reads[5] = got(accepted, IPPROTO_IPV6, IPV6_UNICAST_HOPS);
    printf("  tcp route: tos %d, sent %d, same tos %d, tclass %d, sent %d; accepted %d\n",
           reads[0], reads[1], reads[2], reads[3], reads[4], reads[5]);
    close(accepted);
    close(tcp);
    close(listener);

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

/* ip-cmsg: what sendmsg's control messages do to a UDP datagram, in a
   network namespace of its own (so as root): IP_TTL (an int, 1 to 255) and
   IP_TOS (an int or a byte, 0 to 255) to an IPv4 address (ip_cmsg_send),
   IPV6_HOPLIMIT and IPV6_2292HOPLIMIT, and IPV6_TCLASS (an int, -1 to 255,
   -1 for the socket's) to an IPv6 one (ip6_datagram_send_ctl), each over
   the socket's own values. Each message is checked as CMSG_OK checks it; a
   type of the destination's level that Linux knows not, or a SOL_SOCKET one,
   is EINVAL, and another level is passed over, so an IPv6 socket's
   datagram to an IPv4-mapped address takes IPv4's. The receiver's
   IP_RECVTTL, IP_RECVTOS, IPV6_RECVHOPLIMIT and IPV6_RECVTCLASS tell what
   each datagram carries. */
struct control {
    unsigned char bytes[128];
    size_t len;
};
/* Appends a message of `level` and `type` with `n` bytes of `data`, of
   cmsg_len `len` (CMSG_LEN(n) for 0). */
static void add(struct control *c, int level, int type, const void *data, size_t n, size_t len) {
    struct cmsghdr h = {.cmsg_len = len ? len : CMSG_LEN(n), .cmsg_level = level, .cmsg_type = type};
    memcpy(c->bytes + c->len, &h, sizeof h);
    memcpy(c->bytes + c->len + sizeof h, data, n);
    c->len += CMSG_SPACE(n);
}
static void add_int(struct control *c, int level, int type, int value) {
    add(c, level, type, &value, sizeof value, 0);
}
/* Sends a datagram from `s` to `to` with the messages of `c` (none for
   NULL), then reads it on `r`: what each step gave, and the int or byte
   each message it came with holds. */
static void sent_with(int s, const struct sockaddr *to, socklen_t tlen, const struct control *c, int r,
                      const char *label) {
    struct iovec out = {"c", 1};
    struct msghdr m = {.msg_name = (void *)to, .msg_namelen = tlen, .msg_iov = &out, .msg_iovlen = 1};
    struct control copy;
    if (c) {
        copy = *c;
        m.msg_control = copy.bytes;
        m.msg_controllen = copy.len;
    }
    long sent = result(sendmsg(s, &m, 0));
    printf("  %s: sent=%ld", label, sent);
    if (sent < 0 || r < 0) {
        printf("\n");
        return;
    }
    char data[4], control[128];
    struct iovec in = {data, sizeof data};
    struct msghdr got = {.msg_iov = &in, .msg_iovlen = 1, .msg_control = control,
                         .msg_controllen = sizeof control};
    long n = result(recvmsg(r, &got, MSG_DONTWAIT));
    printf(" recv=%ld", n);
    for (struct cmsghdr *h = n >= 0 ? CMSG_FIRSTHDR(&got) : NULL; h; h = CMSG_NXTHDR(&got, h)) {
        size_t len = h->cmsg_len - CMSG_LEN(0);
        int v = 0;
        if (len == 1)
            v = *CMSG_DATA(h);
        else
            memcpy(&v, CMSG_DATA(h), sizeof v);
        printf(" [%d %d %zu %#x]", h->cmsg_level, h->cmsg_type, len, (unsigned)v);
    }
    printf("\n");
}
static void on(int s, int level, int name) {
    const int one = 1;
    if (setsockopt(s, level, name, &one, sizeof one)) printf("  on %d %d=%d\n", level, name, -errno);
}
#ifndef SO_MARK
#define SO_MARK 36
#endif
/* SO_MARK of IPv4's and IPv6's sockets, in a network namespace of its own
   (sk_setsockopt): 0 at first, any value read back, a short one EINVAL,
   one an accepted connection takes from its listener; and a datagram's
   SO_MARK message, a u32 (__sock_cmsg_send). Then, for nobody, without
   CAP_NET_RAW or CAP_NET_ADMIN: EPERM, after a short value's EINVAL, and
   a datagram's SO_MARK message EPERM before its length is looked at. */
static int mark_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);
    int v4 = bound(AF_INET, "127.0.0.1"), v6 = bound(AF_INET6, "::1");
    int unset_mark = got(v4, SOL_SOCKET, SO_MARK);
    printf("v4: get=%d unset\n", unset_mark);
    opt(v4, SOL_SOCKET, SO_MARK, 7, 4, "v4 7");
    opt(v4, SOL_SOCKET, SO_MARK, -3, 4, "v4 -3");
    opt(v4, SOL_SOCKET, SO_MARK, 5, 2, "v4 two bytes");
    unset_mark = got(v6, SOL_SOCKET, SO_MARK);
    printf("v6: get=%d unset\n", unset_mark);
    opt(v6, SOL_SOCKET, SO_MARK, 9, 4, "v6 9");

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr *at = (void *)&here;
    socklen_t size = sizeof here;
    bind(listener, at, size);
    listen(listener, 1);
    getsockname(listener, at, &size);
    opt(listener, SOL_SOCKET, SO_MARK, 11, 4, "listener 11");
    int client = socket(AF_INET, SOCK_STREAM, 0);
    long joined = result(connect(client, at, size));
    int server = accept(listener, NULL, NULL);
    int accepted_mark = got(server, SOL_SOCKET, SO_MARK);
    int client_mark = got(client, SOL_SOCKET, SO_MARK);
    printf("connect=%ld accepted: get=%d", joined, accepted_mark);
    printf(" client: get=%d connected\n", client_mark);

    struct sockaddr_in to = {.sin_family = AF_INET};
    struct sockaddr *dest = (void *)&to;
    socklen_t tlen = sizeof to;
    int r = bound(AF_INET, "127.0.0.1");
    getsockname(r, dest, &tlen);
    struct control mark = {0}, half = {0};
    add_int(&mark, SOL_SOCKET, SO_MARK, 5);
    unsigned short two = 5;
    add(&half, SOL_SOCKET, SO_MARK, &two, sizeof two, 0);
    sent_with(v4, dest, tlen, &mark, r, "mark message");
    sent_with(v4, dest, tlen, &half, r, "two-byte mark message");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        opt(v4, SOL_SOCKET, SO_MARK, 1, 2, "nobody two bytes");
        opt(v4, SOL_SOCKET, SO_MARK, 1, 4, "nobody 1");
        sent_with(v4, dest, tlen, &mark, r, "nobody mark message");
        sent_with(v4, dest, tlen, &half, r, "nobody two-byte mark message");
        fflush(stdout);
        _exit(0);
    }
    int ended;
    waitpid(child, &ended, 0);
    printf("nobody's child ended %d nobody\n", ended);
    return 0;
}
/* One rtnetlink request of `type` with NLM_F_CREATE and NLM_F_EXCL, and the
   error its acknowledgement gives. */
static int rtnl_new(int nl, unsigned short type, const void *body, unsigned size) {
    unsigned char out[128] = {0}, back[256];
    unsigned total = 16 + size;
    unsigned short kind_flags[2] = {type, 0x605};
    memcpy(out, &total, 4);
    memcpy(out + 4, kind_flags, 4);
    memcpy(out + 16, body, size);
    send(nl, out, total, 0);
    int error = 1;
    if (recv(nl, back, sizeof back, 0) >= 20) memcpy(&error, back + 16, 4);
    return error;
}
/* An attribute of `kind` holding `size` bytes of `value`, at `at`. */
static unsigned attr(unsigned char *at, unsigned short kind, const void *value, unsigned short size) {
    unsigned short head[2] = {(unsigned short)(4 + size), kind};
    memcpy(at, head, 4);
    memcpy(at + 4, value, size);
    return 4 + ((size + 3u) & ~3u);
}
#ifndef SO_DONTROUTE
#define SO_DONTROUTE 5
#endif
/* SO_DONTROUTE (SOCK_LOCALROUTE) and MSG_DONTROUTE: an IPv4 lookup takes
   only routes of link scope or narrower (ip_sock_rt_scope,
   ip_sendmsg_scope). With 10.1.0.1/24 on lo and 10.9.0.0/16 by way of
   10.1.0.2, a send past that gateway, a datagram socket's connect and a TCP
   connect are ENETUNREACH, while 10.1.0.2 on the link still goes. IPv6
   keeps the value, and an accepted connection takes its listener's. */
static int dontroute_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);
    int nl = socket(AF_NETLINK, SOCK_RAW, 0);
    unsigned char body[64] = {0}, own[4] = {10, 1, 0, 1}, far_net[4] = {10, 9, 0, 0}, gateway[4] = {10, 1, 0, 2};
    int lo = 1;
    /* ifaddrmsg: AF_INET, /24, no flags, universe scope, lo. */
    body[0] = AF_INET;
    body[1] = 24;
    memcpy(body + 4, &lo, 4);
    unsigned size = 8;
    size += attr(body + size, 2, own, 4);
    size += attr(body + size, 1, own, 4);
    int added = rtnl_new(nl, 20, body, size);
    printf("address 10.1.0.1/24 on lo: error=%d\n", added);
    /* rtmsg: AF_INET, /16, main table, boot, universe, unicast. */
    unsigned char head[12] = {AF_INET, 16, 0, 0, 254, 3, 0, 1};
    memset(body, 0, sizeof body);
    memcpy(body, head, sizeof head);
    size = sizeof head;
    size += attr(body + size, 1, far_net, 4);
    size += attr(body + size, 5, gateway, 4);
    size += attr(body + size, 4, &lo, 4);
    added = rtnl_new(nl, 24, body, size);
    printf("10.9.0.0/16 by way of 10.1.0.2: error=%d\n", added);
    close(nl);

    struct sockaddr_in far = {.sin_family = AF_INET, .sin_port = htons(9)}, near = far;
    inet_pton(AF_INET, "10.9.0.5", &far.sin_addr);
    inet_pton(AF_INET, "10.1.0.2", &near.sin_addr);
    struct sockaddr *past = (void *)&far, *on_link = (void *)&near;
    socklen_t len = sizeof far;
    int d = socket(AF_INET, SOCK_DGRAM, 0);
    int initially = got(d, SOL_SOCKET, SO_DONTROUTE);
    printf("datagram: dontroute %d at first\n", initially);
    long out = result(sendto(d, "a", 1, 0, past, len));
    printf("  past the gateway: sent %ld\n", out);
    out = result(sendto(d, "b", 1, MSG_DONTROUTE, past, len));
    printf("  past the gateway, MSG_DONTROUTE: sent %ld\n", out);
    out = result(sendto(d, "c", 1, MSG_DONTROUTE, on_link, len));
    printf("  on the link, MSG_DONTROUTE: sent %ld\n", out);
    opt(d, SOL_SOCKET, SO_DONTROUTE, 1, 4, "set 1");
    out = result(sendto(d, "d", 1, 0, past, len));
    printf("  past the gateway: sent %ld\n", out);
    out = result(sendto(d, "e", 1, 0, on_link, len));
    printf("  on the link: sent %ld\n", out);
    long joined = result(connect(d, past, len));
    printf("  connect past the gateway: %ld\n", joined);
    opt(d, SOL_SOCKET, SO_DONTROUTE, 0, 4, "set 0");
    joined = result(connect(d, past, len));
    printf("  connect past the gateway: %ld\n", joined);
    close(d);

    int t = socket(AF_INET, SOCK_STREAM, 0);
    opt(t, SOL_SOCKET, SO_DONTROUTE, 7, 4, "stream: set 7");
    joined = result(connect(t, past, len));
    printf("  connect past the gateway: %ld\n", joined);
    close(t);

    int six = socket(AF_INET6, SOCK_DGRAM, 0);
    opt(six, SOL_SOCKET, SO_DONTROUTE, 1, 4, "IPv6 datagram: set 1");
    struct sockaddr_in6 self6 = {.sin6_family = AF_INET6, .sin6_port = htons(9), .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    struct sockaddr *own6 = (void *)&self6;
    out = result(sendto(six, "f", 1, MSG_DONTROUTE, own6, sizeof self6));
    printf("  to ::1, MSG_DONTROUTE: sent %ld\n", out);
    close(six);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = {.sin_family = AF_INET};
    inet_pton(AF_INET, "127.0.0.1", &here.sin_addr);
    struct sockaddr *at = (void *)&here;
    socklen_t here_len = sizeof here;
    bind(listener, at, here_len);
    listen(listener, 1);
    getsockname(listener, at, &here_len);
    opt(listener, SOL_SOCKET, SO_DONTROUTE, 1, 4, "listener: set 1");
    int client = socket(AF_INET, SOCK_STREAM, 0);
    joined = result(connect(client, at, here_len));
    int server = accept(listener, NULL, NULL);
    int inherited = got(server, SOL_SOCKET, SO_DONTROUTE);
    printf("  connect=%ld accepted: dontroute %d", joined, inherited);
    int own_flag = got(client, SOL_SOCKET, SO_DONTROUTE);
    printf(" client: dontroute %d\n", own_flag);
    return 0;
}
static int cmsg_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    printf("IPv4\n");
    int r4 = bound(AF_INET, "127.0.0.1");
    on(r4, IPPROTO_IP, IP_RECVTTL);
    on(r4, IPPROTO_IP, IP_RECVTOS);
    struct sockaddr_in at4;
    socklen_t len4 = sizeof at4;
    getsockname(r4, (struct sockaddr *)&at4, &len4);
    const struct sockaddr *to4 = (const struct sockaddr *)&at4;
    int s4 = socket(AF_INET, SOCK_DGRAM, 0);
    sent_with(s4, to4, len4, NULL, r4, "none");
    struct control c = {0};
    add_int(&c, IPPROTO_IP, IP_TTL, 9);
    sent_with(s4, to4, len4, &c, r4, "IP_TTL 9");
    c = (struct control){0};
    add_int(&c, IPPROTO_IP, IP_TOS, 0x10);
    sent_with(s4, to4, len4, &c, r4, "IP_TOS 0x10");
    c = (struct control){0};
    const unsigned char byte = 0x20;
    add(&c, IPPROTO_IP, IP_TOS, &byte, 1, 0);
    add_int(&c, IPPROTO_IP, IP_TTL, 7);
    sent_with(s4, to4, len4, &c, r4, "IP_TOS byte 0x20, IP_TTL 7");
    const int own = 33, tos = 0x08;
    setsockopt(s4, IPPROTO_IP, IP_TTL, &own, sizeof own);
    setsockopt(s4, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    sent_with(s4, to4, len4, NULL, r4, "socket's 33 and 0x08");
    c = (struct control){0};
    add_int(&c, IPPROTO_IP, IP_TTL, 9);
    add_int(&c, IPPROTO_IP, IP_TOS, 0x04);
    sent_with(s4, to4, len4, &c, r4, "over the socket's");
    static const struct {
        int level, type, value;
        size_t len;
        const char *label;
    } bad4[] = {
        {IPPROTO_IP, IP_TTL, 0, 0, "IP_TTL 0"},
        {IPPROTO_IP, IP_TTL, 256, 0, "IP_TTL 256"},
        {IPPROTO_IP, IP_TTL, 9, CMSG_LEN(1), "IP_TTL of a byte"},
        {IPPROTO_IP, IP_TOS, 256, 0, "IP_TOS 256"},
        {IPPROTO_IP, IP_TOS, -1, 0, "IP_TOS -1"},
        {IPPROTO_IP, IP_TOS, 1, CMSG_LEN(2), "IP_TOS of two bytes"},
        {IPPROTO_IP, 99, 1, 0, "SOL_IP type 99"},
        {SOL_SOCKET, 999, 1, 0, "SOL_SOCKET type 999"},
        {IPPROTO_IPV6, IPV6_HOPLIMIT, 3, 0, "IPV6_HOPLIMIT, another level"},
        {1234, 1, 1, 0, "level 1234"},
        {SOL_SOCKET, SCM_RIGHTS, 0, 0, "SCM_RIGHTS"},
    };
    for (size_t i = 0; i < sizeof bad4 / sizeof bad4[0]; i++) {
        c = (struct control){0};
        add(&c, bad4[i].level, bad4[i].type, &bad4[i].value, sizeof(int), bad4[i].len);
        sent_with(s4, to4, len4, &c, r4, bad4[i].label);
    }
    /* A message whose length is less than its header's, or past the
       buffer. */
    c = (struct control){0};
    add(&c, IPPROTO_IP, IP_TTL, &own, sizeof own, sizeof(struct cmsghdr) - 1);
    sent_with(s4, to4, len4, &c, r4, "cmsg_len short");
    c = (struct control){0};
    add_int(&c, IPPROTO_IP, IP_TTL, 9);
    struct cmsghdr *first = (struct cmsghdr *)c.bytes;
    first->cmsg_len = c.len + 8;
    sent_with(s4, to4, len4, &c, r4, "cmsg_len past the buffer");
    /* The address's errors come first. */
    c = (struct control){0};
    add_int(&c, IPPROTO_IP, IP_TTL, 0);
    sent_with(socket(AF_INET, SOCK_DGRAM, 0), NULL, 0, &c, -1, "no address, IP_TTL 0");

    printf("IPv6\n");
    int r6 = bound(AF_INET6, "::1");
    on(r6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT);
    on(r6, IPPROTO_IPV6, IPV6_RECVTCLASS);
    int got_on = -1;
    socklen_t olen = sizeof got_on;
    getsockopt(r6, IPPROTO_IPV6, IPV6_RECVTCLASS, &got_on, &olen);
    printf("  IPV6_RECVTCLASS reads %d\n", got_on);
    struct sockaddr_in6 at6;
    socklen_t len6 = sizeof at6;
    getsockname(r6, (struct sockaddr *)&at6, &len6);
    const struct sockaddr *to6 = (const struct sockaddr *)&at6;
    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    sent_with(s6, to6, len6, NULL, r6, "none");
    c = (struct control){0};
    add_int(&c, IPPROTO_IPV6, IPV6_HOPLIMIT, 9);
    add_int(&c, IPPROTO_IPV6, IPV6_TCLASS, 0x28);
    sent_with(s6, to6, len6, &c, r6, "IPV6_HOPLIMIT 9, IPV6_TCLASS 0x28");
    c = (struct control){0};
    add_int(&c, IPPROTO_IPV6, 8, 7); /* IPV6_2292HOPLIMIT */
    sent_with(s6, to6, len6, &c, r6, "IPV6_2292HOPLIMIT 7");
    const int hops = 20;
    setsockopt(s6, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof hops);
    c = (struct control){0};
    add_int(&c, IPPROTO_IPV6, IPV6_HOPLIMIT, -1);
    add_int(&c, IPPROTO_IPV6, IPV6_TCLASS, -1);
    sent_with(s6, to6, len6, &c, r6, "-1s, the socket's 20");
    static const struct {
        int level, type, value;
        size_t len;
        const char *label;
    } bad6[] = {
        {IPPROTO_IPV6, IPV6_HOPLIMIT, 256, 0, "IPV6_HOPLIMIT 256"},
        {IPPROTO_IPV6, IPV6_HOPLIMIT, -2, 0, "IPV6_HOPLIMIT -2"},
        {IPPROTO_IPV6, IPV6_HOPLIMIT, 9, CMSG_LEN(1), "IPV6_HOPLIMIT of a byte"},
        {IPPROTO_IPV6, IPV6_TCLASS, 256, 0, "IPV6_TCLASS 256"},
        {IPPROTO_IPV6, IPV6_TCLASS, -2, 0, "IPV6_TCLASS -2"},
        {IPPROTO_IPV6, 200, 1, 0, "SOL_IPV6 type 200"},
        {IPPROTO_IP, IP_TTL, 3, 0, "IP_TTL, another level"},
        {SOL_SOCKET, 999, 1, 0, "SOL_SOCKET type 999"},
    };
    for (size_t i = 0; i < sizeof bad6 / sizeof bad6[0]; i++) {
        c = (struct control){0};
        add(&c, bad6[i].level, bad6[i].type, &bad6[i].value, sizeof(int), bad6[i].len);
        sent_with(s6, to6, len6, &c, r6, bad6[i].label);
    }

    /* An IPv6 socket's datagram to an IPv4-mapped address: IPv4's. */
    printf("IPv4-mapped\n");
    struct sockaddr_in6 mapped = {.sin6_family = AF_INET6, .sin6_port = at4.sin_port};
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &mapped.sin6_addr);
    int d6 = socket(AF_INET6, SOCK_DGRAM, 0);
    c = (struct control){0};
    add_int(&c, IPPROTO_IP, IP_TTL, 21);
    add_int(&c, IPPROTO_IP, IP_TOS, 0x40);
    sent_with(d6, (struct sockaddr *)&mapped, sizeof mapped, &c, r4, "IP_TTL 21, IP_TOS 0x40");
    c = (struct control){0};
    add_int(&c, IPPROTO_IPV6, IPV6_HOPLIMIT, 3);
    sent_with(d6, (struct sockaddr *)&mapped, sizeof mapped, &c, r4, "IPV6_HOPLIMIT 3");
    return 0;
}

/* ip-pktinfo: where a datagram came, in a network namespace of its own
   with lo up (so as root). IP_PKTINFO gives an IPv4 one's in_pktinfo:
   the device it came in on, the address that answers it and its
   destination (ip_cmsg_recv_pktinfo); the first two are 0 for one that
   came while the socket had neither IP_PKTINFO nor IPV6_RECVPKTINFO
   (ipv4_pktinfo_prepare). An IPv6 socket's IPV6_RECVPKTINFO gives
   IPV6_PKTINFO, of an IPv4 one too, IPv4-mapped, before all of IPv4's
   (ip6_datagram_recv_common_ctl). IP_RECVORIGDSTADDR and
   IPV6_RECVORIGDSTADDR give the destination and port last. The IPv4
   options take a byte too; the IPv6 ones need an int. */
static void arrived(int r, socklen_t room, const char *label) {
    char data[4], control[256];
    memset(control, 0xaa, sizeof control);
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = room};
    long n = result(recvmsg(r, &m, MSG_DONTWAIT));
    printf("  %s: recv=%ld controllen=%zu flags=%#x\n", label, n, (size_t)m.msg_controllen, m.msg_flags);
    for (struct cmsghdr *h = n >= 0 ? CMSG_FIRSTHDR(&m) : NULL; h; h = CMSG_NXTHDR(&m, h)) {
        char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
        printf("    [%d %d len=%zu]", h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len);
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo p;
            memcpy(&p, CMSG_DATA(h), sizeof p);
            inet_ntop(AF_INET, &p.ipi_spec_dst, a, sizeof a);
            inet_ntop(AF_INET, &p.ipi_addr, b, sizeof b);
            printf(" ifindex=%d spec_dst=%s addr=%s", p.ipi_ifindex, a, b);
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) {
            struct in6_pktinfo p;
            memcpy(&p, CMSG_DATA(h), sizeof p);
            inet_ntop(AF_INET6, &p.ipi6_addr, a, sizeof a);
            printf(" addr=%s ifindex=%u", a, p.ipi6_ifindex);
        } else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_ORIGDSTADDR) {
            struct sockaddr_in s;
            memcpy(&s, CMSG_DATA(h), sizeof s);
            inet_ntop(AF_INET, &s.sin_addr, a, sizeof a);
            unsigned char zero[8];
            memcpy(zero, s.sin_zero, 8);
            printf(" family=%d port=%d addr=%s zero=%d", s.sin_family, s.sin_port != 0, a,
                   !memcmp(zero, "\0\0\0\0\0\0\0\0", 8));
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_ORIGDSTADDR) {
            struct sockaddr_in6 s;
            memcpy(&s, CMSG_DATA(h), sizeof s);
            inet_ntop(AF_INET6, &s.sin6_addr, a, sizeof a);
            printf(" family=%d port=%d flow=%u addr=%s scope=%u", s.sin6_family, s.sin6_port != 0,
                   s.sin6_flowinfo, a, s.sin6_scope_id);
        } else if (h->cmsg_len == CMSG_LEN(1)) {
            printf(" %d", *CMSG_DATA(h));
        } else if (h->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int v;
            memcpy(&v, CMSG_DATA(h), sizeof v);
            printf(" %d", v);
        }
        printf("\n");
    }
}
/* Sends a byte from `s` to `ip` at `r`'s port, then reads it on `r`. */
static void to_port(int s, int family, const char *ip, int r, socklen_t room, const char *label) {
    struct sockaddr_storage own;
    socklen_t len = sizeof own;
    getsockname(r, (struct sockaddr *)&own, &len);
    long sent;
    if (family == AF_INET) {
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = ((struct sockaddr_in6 *)&own)->sin6_port};
        inet_pton(AF_INET, ip, &to.sin_addr);
        sent = result(sendto(s, "p", 1, 0, (struct sockaddr *)&to, sizeof to));
    } else {
        struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = ((struct sockaddr_in6 *)&own)->sin6_port};
        inet_pton(AF_INET6, ip, &to.sin6_addr);
        sent = result(sendto(s, "p", 1, 0, (struct sockaddr *)&to, sizeof to));
    }
    printf("%s: sent=%ld\n", label, sent);
    arrived(r, room, label);
}
static int pktinfo_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    printf("options\n");
    int d4 = socket(AF_INET, SOCK_DGRAM, 0), t4 = socket(AF_INET, SOCK_STREAM, 0);
    int d6 = socket(AF_INET6, SOCK_DGRAM, 0), t6 = socket(AF_INET6, SOCK_STREAM, 0);
    opt(d4, IPPROTO_IP, IP_PKTINFO, 5, 4, "IP_PKTINFO 5");
    opt(d4, IPPROTO_IP, IP_PKTINFO, 0, 1, "IP_PKTINFO byte 0");
    opt(d4, IPPROTO_IP, IP_PKTINFO, 1, 1, "IP_PKTINFO byte 1");
    opt(d4, IPPROTO_IP, IP_RECVORIGDSTADDR, 7, 4, "IP_RECVORIGDSTADDR 7");
    opt(t4, IPPROTO_IP, IP_PKTINFO, 1, 4, "stream IP_PKTINFO");
    opt(t4, IPPROTO_IP, IP_RECVORIGDSTADDR, 1, 4, "stream IP_RECVORIGDSTADDR");
    opt(d4, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1, 4, "IPv4 socket's IPV6_RECVPKTINFO");
    opt(d6, IPPROTO_IPV6, IPV6_RECVPKTINFO, 3, 4, "IPV6_RECVPKTINFO 3");
    opt(d6, IPPROTO_IPV6, IPV6_RECVPKTINFO, 0, 1, "IPV6_RECVPKTINFO byte");
    opt(d6, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 9, 4, "IPV6_RECVORIGDSTADDR 9");
    opt(d6, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 0, 2, "IPV6_RECVORIGDSTADDR 2 bytes");
    opt(d6, IPPROTO_IP, IP_PKTINFO, 1, 4, "IPv6 socket's IP_PKTINFO");
    opt(t6, IPPROTO_IPV6, IPV6_RECVPKTINFO, 1, 4, "stream IPV6_RECVPKTINFO");
    opt(t6, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1, 4, "stream IPV6_RECVORIGDSTADDR");
    close(d4);
    close(t4);
    close(d6);
    close(t6);

    printf("IPv4\n");
    int s4 = socket(AF_INET, SOCK_DGRAM, 0), s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    int r4 = bound(AF_INET, "0.0.0.0");
    on(r4, IPPROTO_IP, IP_PKTINFO);
    on(r4, IPPROTO_IP, IP_RECVTTL);
    on(r4, IPPROTO_IP, IP_RECVTOS);
    on(r4, IPPROTO_IP, IP_RECVORIGDSTADDR);
    to_port(s4, AF_INET, "127.0.0.1", r4, 256, "to 127.0.0.1");
    to_port(s4, AF_INET, "127.0.0.5", r4, 256, "to 127.0.0.5");
    to_port(s6, AF_INET6, "::ffff:127.0.0.9", r4, 256, "from an IPv6 socket to ::ffff:127.0.0.9");
    to_port(s4, AF_INET, "127.0.0.1", r4, CMSG_SPACE(sizeof(struct in_pktinfo)), "room for one");
    to_port(s4, AF_INET, "127.0.0.1", r4, CMSG_SPACE(sizeof(struct in_pktinfo)) + 4, "room for one and a half");
    int late = bound(AF_INET, "0.0.0.0");
    struct sockaddr_in at = {0};
    socklen_t alen = sizeof at;
    getsockname(late, (struct sockaddr *)&at, &alen);
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    printf("before IP_PKTINFO: sent=%ld\n", result(sendto(s4, "p", 1, 0, (struct sockaddr *)&at, sizeof at)));
    on(late, IPPROTO_IP, IP_PKTINFO);
    arrived(late, 256, "IP_PKTINFO after it came");
    printf("IP_RECVORIGDSTADDR alone\n");
    int orig = bound(AF_INET, "127.0.0.1");
    on(orig, IPPROTO_IP, IP_RECVORIGDSTADDR);
    to_port(s4, AF_INET, "127.0.0.1", orig, 256, "to 127.0.0.1");

    printf("IPv6\n");
    int r6 = bound(AF_INET6, "::");
    on(r6, IPPROTO_IPV6, IPV6_RECVPKTINFO);
    on(r6, IPPROTO_IPV6, IPV6_RECVHOPLIMIT);
    on(r6, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR);
    to_port(s6, AF_INET6, "::1", r6, 256, "to ::1");
    to_port(s4, AF_INET, "127.0.0.1", r6, 256, "from an IPv4 socket");
    on(r6, IPPROTO_IP, IP_PKTINFO);
    on(r6, IPPROTO_IP, IP_RECVTTL);
    on(r6, IPPROTO_IP, IP_RECVORIGDSTADDR);
    to_port(s4, AF_INET, "127.0.0.3", r6, 256, "from an IPv4 socket, with IPv4's");
    to_port(s6, AF_INET6, "::ffff:127.0.0.1", r6, 256, "to ::ffff:127.0.0.1, with IPv4's");
    to_port(s6, AF_INET6, "::1", r6, 256, "to ::1, with IPv4's");
    int late6 = bound(AF_INET6, "::");
    struct sockaddr_in6 at6 = {0};
    alen = sizeof at6;
    getsockname(late6, (struct sockaddr *)&at6, &alen);
    struct sockaddr_in back = {.sin_family = AF_INET, .sin_port = at6.sin6_port};
    back.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    printf("before IPV6_RECVPKTINFO: sent=%ld", result(sendto(s4, "p", 1, 0, (struct sockaddr *)&back, sizeof back)));
    at6.sin6_addr = in6addr_loopback;
    printf(" %ld\n", result(sendto(s6, "p", 1, 0, (struct sockaddr *)&at6, sizeof at6)));
    on(late6, IPPROTO_IPV6, IPV6_RECVPKTINFO);
    arrived(late6, 256, "IPv4's, IPV6_RECVPKTINFO after it came");
    arrived(late6, 256, "IPv6's, IPV6_RECVPKTINFO after it came");
    return 0;
}

/* ip-recverr: the error queue, in a network namespace of its own with lo
   up (so as root). With IP_RECVERR, ICMP's port unreachable for an IPv4
   datagram is queued with what it holds of the payload, and is the
   pending error of a socket not connected too (__udp4_lib_err); IPv6's
   takes IPV6_RECVERR (__udp6_lib_err). MSG_ERRQUEUE takes the first,
   never waiting: its payload, the destination it was sent to as the name,
   and IP_RECVERR's or IPV6_RECVERR's sock_extended_err and offender, by
   the socket's family (ip_recv_error, ipv6_recv_error); the pending
   error then follows the next ICMP one. A datagram too long for any
   packet queues a local EMSGSIZE, which is no pending error
   (ip_local_error, ipv6_local_error). Turning the option off empties the
   queue. */
static void pollerr(int s, const char *label) {
    struct pollfd p = {s, POLLIN, 0};
    int n = poll(&p, 1, 1000);
    printf("  %s: poll=%d revents=%#x\n", label, n, p.revents);
}
static void pending(int s, const char *label) {
    int e = -1;
    socklen_t len = sizeof e;
    long r = result(getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len));
    printf("  %s: SO_ERROR=%ld %d\n", label, r, e);
}
static void named(const struct sockaddr_storage *a, socklen_t len) {
    char b[INET6_ADDRSTRLEN];
    if (len == 0) {
        printf(" name=none");
    } else if (a->ss_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)a;
        inet_ntop(AF_INET, &s->sin_addr, b, sizeof b);
        printf(" name=%d %s:%d len=%u", s->sin_family, b, ntohs(s->sin_port), len);
    } else {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)a;
        inet_ntop(AF_INET6, &s->sin6_addr, b, sizeof b);
        printf(" name=%d [%s]:%d flow=%u scope=%u len=%u", s->sin6_family, b, ntohs(s->sin6_port),
               s->sin6_flowinfo, s->sin6_scope_id, len);
    }
}
static void queued(int s, size_t size, socklen_t room, const char *label) {
    static char data[4096];
    char control[256];
    memset(data, 0, sizeof data);
    memset(control, 0xaa, sizeof control);
    struct sockaddr_storage name;
    memset(&name, 0xaa, sizeof name);
    struct iovec iov = {data, size};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = control, .msg_controllen = room};
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE));
    printf("  %s: recv=%ld", label, n);
    if (n < 0) {
        printf("\n");
        return;
    }
    printf(" flags=%#x controllen=%zu", m.msg_flags, (size_t)m.msg_controllen);
    named(&name, m.msg_namelen);
    printf(" data=%.*s\n", n > 8 ? 8 : (int)n, data);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        printf("    [%d %d len=%zu]", h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len);
        if (h->cmsg_len >= CMSG_LEN(sizeof(struct sock_extended_err))) {
            struct sock_extended_err e;
            memcpy(&e, CMSG_DATA(h), sizeof e);
            printf(" errno=%u origin=%u type=%u code=%u pad=%u info=%u data=%u", e.ee_errno, e.ee_origin,
                   e.ee_type, e.ee_code, e.ee_pad, e.ee_info, e.ee_data);
            size_t rest = h->cmsg_len - CMSG_LEN(sizeof e);
            struct sockaddr_storage o;
            memset(&o, 0, sizeof o);
            memcpy(&o, CMSG_DATA(h) + sizeof e, rest < sizeof o ? rest : sizeof o);
            printf(" offender");
            if (o.ss_family == 0) {
                const unsigned char *z = CMSG_DATA(h) + sizeof e;
                int zero = 1;
                for (size_t i = 0; i < rest; i++) zero &= z[i] == 0;
                printf(" none zero=%d", zero);
            } else {
                named(&o, o.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));
            }
        }
        printf("\n");
    }
}
/* Sends `n` bytes of digits from `s` to `ip` at `port`. */
static long send_to(int s, int family, const char *ip, int port, size_t n) {
    static char bytes[70000];
    for (size_t i = 0; i < sizeof bytes; i++) bytes[i] = '0' + i % 10;
    if (family == AF_INET) {
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
        inet_pton(AF_INET, ip, &to.sin_addr);
        return result(sendto(s, bytes, n, 0, (struct sockaddr *)&to, sizeof to));
    }
    struct sockaddr_in6 to = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    inet_pton(AF_INET6, ip, &to.sin6_addr);
    return result(sendto(s, bytes, n, 0, (struct sockaddr *)&to, sizeof to));
}
static void plain_recv(int s, const char *label) {
    char b[8];
    printf("  %s: recv=%ld\n", label, result(recv(s, b, sizeof b, MSG_DONTWAIT)));
}
static int recverr_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    printf("options\n");
    int d4 = socket(AF_INET, SOCK_DGRAM, 0), t4 = socket(AF_INET, SOCK_STREAM, 0);
    int d6 = socket(AF_INET6, SOCK_DGRAM, 0), t6 = socket(AF_INET6, SOCK_STREAM, 0);
    opt(d4, IPPROTO_IP, IP_RECVERR, 5, 4, "IP_RECVERR 5");
    opt(d4, IPPROTO_IP, IP_RECVERR, 0, 1, "IP_RECVERR byte 0");
    opt(d4, IPPROTO_IP, IP_RECVERR, 1, 1, "IP_RECVERR byte 1");
    opt(t4, IPPROTO_IP, IP_RECVERR, 1, 4, "stream IP_RECVERR");
    opt(d4, IPPROTO_IPV6, IPV6_RECVERR, 1, 4, "IPv4 socket's IPV6_RECVERR");
    opt(d6, IPPROTO_IPV6, IPV6_RECVERR, 3, 4, "IPV6_RECVERR 3");
    opt(d6, IPPROTO_IPV6, IPV6_RECVERR, 0, 1, "IPV6_RECVERR byte");
    opt(d6, IPPROTO_IP, IP_RECVERR, 1, 4, "IPv6 socket's IP_RECVERR");
    opt(t6, IPPROTO_IPV6, IPV6_RECVERR, 1, 4, "stream IPV6_RECVERR");
    queued(t4, 8, 256, "stream MSG_ERRQUEUE");
    char b[8];
    printf("  stream recvfrom MSG_ERRQUEUE: %ld\n", result(recvfrom(t6, b, sizeof b, MSG_ERRQUEUE, NULL, NULL)));
    close(d4);
    close(t4);
    close(d6);
    close(t6);

    printf("IPv4, not asked\n");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("to 127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 3));
    queued(s, 64, 256, "MSG_ERRQUEUE");
    pending(s, "not connected");
    close(s);

    printf("IPv4, IP_RECVERR\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("to 127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 3));
    pollerr(s, "queued");
    plain_recv(s, "a receive");
    pollerr(s, "after the pending error");
    queued(s, 64, 256, "MSG_ERRQUEUE");
    queued(s, 64, 256, "again");
    pollerr(s, "empty");
    /* Each refusal is the pending error, which the next send would give:
       SO_ERROR takes it between them. */
    printf("to 127.0.0.2:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.2", 9, 4));
    pending(s, "between");
    printf("to 127.0.0.3:7: sent=%ld\n", send_to(s, AF_INET, "127.0.0.3", 7, 5));
    pollerr(s, "two queued");
    pending(s, "two queued");
    queued(s, 64, 256, "first");
    pending(s, "after the first");
    queued(s, 64, 256, "second");
    pending(s, "after the second");
    printf("to 127.0.0.1:9, 1000 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 1000));
    pending(s, "between");
    printf("10 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 10));
    queued(s, 4096, 256, "1000 bytes");
    queued(s, 4, CMSG_SPACE(8), "4 bytes of room, and little control room");
    printf("to 127.0.0.4:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.4", 9, 6));
    struct sockaddr_in from;
    socklen_t flen = sizeof from;
    memset(&from, 0, sizeof from);
    long n = result(recvfrom(s, b, sizeof b, MSG_ERRQUEUE, (struct sockaddr *)&from, &flen));
    char a[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET, &from.sin_addr, a, sizeof a);
    printf("  recvfrom MSG_ERRQUEUE: %ld %s:%d len=%u\n", n, a, ntohs(from.sin_port), flen);
    pending(s, "after recvfrom");
    printf("to 127.0.0.5:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.5", 9, 2));
    pending(s, "between");
    printf("to 127.0.0.5:7: sent=%ld\n", send_to(s, AF_INET, "127.0.0.5", 7, 2));
    struct mmsghdr mm[3];
    char mdata[3][8], mcontrol[3][64];
    struct iovec miov[3];
    memset(mm, 0, sizeof mm);
    for (int i = 0; i < 3; i++) {
        miov[i] = (struct iovec){mdata[i], sizeof mdata[i]};
        mm[i].msg_hdr = (struct msghdr){.msg_iov = &miov[i], .msg_iovlen = 1, .msg_control = mcontrol[i],
                                        .msg_controllen = sizeof mcontrol[i]};
    }
    n = result(recvmmsg(s, mm, 3, MSG_ERRQUEUE, NULL));
    printf("  recvmmsg MSG_ERRQUEUE: %ld", n);
    for (int i = 0; i < n; i++) printf(" [%u %#x %zu]", mm[i].msg_len, mm[i].msg_hdr.msg_flags,
                                       (size_t)mm[i].msg_hdr.msg_controllen);
    printf("\n");
    printf("to 127.0.0.6:9, then IP_RECVERR off: sent=%ld\n", send_to(s, AF_INET, "127.0.0.6", 9, 1));
    opt(s, IPPROTO_IP, IP_RECVERR, 0, 4, "IP_RECVERR 0");
    queued(s, 64, 256, "MSG_ERRQUEUE");
    pending(s, "off");
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("65508 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65508));
    pollerr(s, "too long");
    plain_recv(s, "a receive");
    pending(s, "too long");
    queued(s, 64, 256, "MSG_ERRQUEUE");
    printf("65536 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65536));
    queued(s, 64, 256, "MSG_ERRQUEUE");
    pending(s, "before");
    printf("too long: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65508));
    printf("then refused: sent=%ld\n", send_to(s, AF_INET, "127.0.0.7", 9, 1));
    pending(s, "both");
    queued(s, 64, 256, "the local one");
    pending(s, "after the local one");
    queued(s, 64, 256, "the ICMP one");
    /* A local error after an ICMP one is no pending error once the ICMP
       one is taken: only an ICMP one is followed. */
    printf("refused: sent=%ld\n", send_to(s, AF_INET, "127.0.0.8", 9, 1));
    pending(s, "refused");
    printf("then too long: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65508));
    queued(s, 64, 256, "the ICMP one");
    pending(s, "after the ICMP one");
    queued(s, 64, 256, "the local one");
    pending(s, "after the local one");
    close(s);

    printf("IPv4, connected\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in nine = {.sin_family = AF_INET, .sin_port = htons(9)};
    nine.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    printf("connect=%ld\n", result(connect(s, (struct sockaddr *)&nine, sizeof nine)));
    printf("send: %ld\n", result(send(s, "c", 1, 0)));
    queued(s, 64, 256, "not asked");
    pending(s, "not asked");
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("send: %ld\n", result(send(s, "cd", 2, 0)));
    pending(s, "asked");
    queued(s, 64, 256, "asked");
    printf("elsewhere, to 127.0.0.8:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.8", 9, 1));
    queued(s, 64, 256, "elsewhere");
    pending(s, "elsewhere");
    printf("65508 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65508));
    queued(s, 64, 256, "too long");
    close(s);

    printf("IPv6\n");
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    on(s, IPPROTO_IPV6, IPV6_RECVERR);
    printf("to [::1]:9: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 3));
    pollerr(s, "queued");
    pending(s, "queued");
    queued(s, 64, 256, "MSG_ERRQUEUE");
    printf("to ::ffff:127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 3));
    queued(s, 64, 256, "without IP_RECVERR");
    pending(s, "without IP_RECVERR");
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("to ::ffff:127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 3));
    queued(s, 64, 256, "with IP_RECVERR");
    printf("to [::1]:9, 2000 bytes: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 2000));
    queued(s, 4096, 256, "2000 bytes");
    printf("65528 bytes: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 65528));
    pending(s, "too long");
    queued(s, 64, 256, "too long");
    printf("to ::ffff:127.0.0.1:9, 65508 bytes: sent=%ld\n",
           send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 65508));
    queued(s, 64, 256, "too long, IPv4");
    printf("to [::1]:9, then IPV6_RECVERR off: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 1));
    opt(s, IPPROTO_IPV6, IPV6_RECVERR, 0, 4, "IPV6_RECVERR 0");
    queued(s, 64, 256, "MSG_ERRQUEUE");
    pending(s, "off");
    printf("to [::1]:9: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 1));
    queued(s, 64, 256, "IPV6_RECVERR off");
    close(s);
    return 0;
}

/* ip-recverr-rcvbuf: what the error queue takes of SO_RCVBUF, in a
   network namespace of its own with lo up (so as root), whose ICMP
   credits (a burst of 50, of which an error takes at most 2) let the 10
   ICMP errors here all go: a refusal is the pending error, which the next
   send gives instead of sending, so every other send makes one. A queued
   error takes the truesize of its
   sk_buff, a clone of the ICMP packet's or a local one's of an IP
   header's bytes, from the buffer datagrams take too (sk_rmem_alloc), and
   one that would fill it is dropped, the queue empty or not
   (sock_queue_err_skb). A dropped ICMP error is still the pending one. */
static void drained(int s, const char *label) {
    char data[2048], control[256];
    int n = 0;
    long r;
    for (;;) {
        struct iovec iov = {data, sizeof data};
        struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                           .msg_controllen = sizeof control};
        r = result(recvmsg(s, &m, MSG_ERRQUEUE));
        if (r < 0) break;
        n++;
    }
    printf("  %s: queued=%d then %ld\n", label, n, r);
}
/* A datagram socket of `family` with the smallest SO_RCVBUF, asking for
   its family's errors. */
static int small_buffer(int family) {
    int s = socket(family, SOCK_DGRAM, 0);
    int zero = 0, size = -1;
    socklen_t len = sizeof size;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, &zero, sizeof zero);
    getsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, &len);
    printf("  SO_RCVBUF=%d\n", size);
    if (family == AF_INET) {
        on(s, IPPROTO_IP, IP_RECVERR);
    } else {
        on(s, IPPROTO_IPV6, IPV6_RECVERR);
    }
    return s;
}
/* Sends `n` bytes from `s` to port 9 of `ip`, `times` times. */
static void sent_to_nine(int s, int family, const char *ip, size_t n, int times) {
    printf("  %zu bytes to %s:9, %d times: sent", n, ip, times);
    for (int i = 0; i < times; i++) printf(" %ld", send_to(s, family, ip, 9, n));
    printf("\n");
}
static int recverr_rcvbuf_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    printf("IPv4\n");
    int s = small_buffer(AF_INET);
    sent_to_nine(s, AF_INET, "127.0.0.1", 3, 5);
    pending(s, "refused");
    drained(s, "MSG_ERRQUEUE");
    pending(s, "drained");
    sent_to_nine(s, AF_INET, "127.0.0.1", 1000, 3);
    pending(s, "refused");
    drained(s, "MSG_ERRQUEUE");
    sent_to_nine(s, AF_INET, "127.0.0.1", 65508, 5);
    drained(s, "too long");
    close(s);

    printf("IPv6\n");
    s = small_buffer(AF_INET6);
    sent_to_nine(s, AF_INET6, "::1", 2000, 1);
    pending(s, "refused");
    drained(s, "MSG_ERRQUEUE");
    sent_to_nine(s, AF_INET6, "::1", 65528, 5);
    drained(s, "too long");
    close(s);

    printf("with datagrams\n");
    s = small_buffer(AF_INET);
    struct sockaddr_in at = {.sin_family = AF_INET};
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    printf("  bind=%ld\n", result(bind(s, (struct sockaddr *)&at, sizeof at)));
    socklen_t alen = sizeof at;
    getsockname(s, (struct sockaddr *)&at, &alen);
    int o = socket(AF_INET, SOCK_DGRAM, 0);
    printf("  a datagram: sent=%ld\n", result(sendto(o, "abc", 3, 0, (struct sockaddr *)&at, sizeof at)));
    sent_to_nine(s, AF_INET, "127.0.0.1", 3, 3);
    drained(s, "after a datagram");
    plain_recv(s, "the datagram");
    sent_to_nine(s, AF_INET, "127.0.0.1", 3, 3);
    printf("  then a datagram: sent=%ld\n",
           result(sendto(o, "abc", 3, 0, (struct sockaddr *)&at, sizeof at)));
    drained(s, "before a datagram");
    plain_recv(s, "the datagram");
    close(o);
    close(s);
    return 0;
}

/* IPV6_AUTOFLOWLABEL (70): whether an IPv6 socket's packets carry an auto
   flow label. While unset it reads as net.ipv6.auto_flowlabels says, 1 at 1
   and 3 (ip6_default_np_autolabel); of any length, it sets 0 from fewer
   bytes than an int's or none (do_ipv6_setsockopt). A packet carries the
   label never at 0, always at 3, else as the socket's option
   (ip6_make_flowlabel); an accepted socket has its listener's, and a
   connected one's filter sees its peer's segments labelled as the peer's
   option says. The labels
   are random, so only whether a datagram has one is printed: a classic
   filter on the receiver reads it in the IPv6 header (SKF_NET_OFF) and
   keeps one byte of a labelled datagram's two. The sysctl is written only
   in the namespace this case makes. */
#define IPV6_AUTOFLOWLABEL_ 70
struct sf {
    unsigned short code;
    unsigned char jt, jf;
    unsigned k;
};
struct fprog {
    unsigned short len;
    const struct sf *filter;
};
static long flowlabels(int value) {
    int fd = open("/proc/sys/net/ipv6/auto_flowlabels", O_WRONLY);
    if (fd < 0) return -errno;
    char text[4];
    int n = snprintf(text, sizeof text, "%d\n", value);
    long r = result(write(fd, text, (size_t)n));
    close(fd);
    return r;
}
/* Whether the datagram `s` sends to `r` has a flow label: 1 or 0, else the
   error. */
static long labelled(int s, int r) {
    struct sockaddr_in6 at;
    socklen_t alen = sizeof at;
    getsockname(r, (struct sockaddr *)&at, &alen);
    long sent = result(sendto(s, "ab", 2, 0, (struct sockaddr *)&at, alen));
    if (sent < 0) return sent;
    char b[4];
    long n = result(recv(r, b, sizeof b, MSG_DONTWAIT));
    return n == 1 ? 1 : n == 2 ? 0 : n < 0 ? n : 100 + n;
}
static void sized_label(int s, const void *value, socklen_t len, const char *label) {
    long set = result(setsockopt(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, value, len));
    printf("  %s: set=%ld get=%d\n", label, set, got(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
}
static int accepted(int listener) {
    struct sockaddr_in6 at;
    socklen_t alen = sizeof at;
    getsockname(listener, (struct sockaddr *)&at, &alen);
    int c = socket(AF_INET6, SOCK_STREAM, 0);
    connect(c, (struct sockaddr *)&at, alen);
    int a = accept(listener, NULL, NULL);
    close(c);
    return a;
}
static int autoflowlabel_rows(void) {
    long unshared = result(unshare(CLONE_NEWNET));
    printf("unshare=%ld\n", unshared);
    /* Never the sysctl of the namespace it started in. */
    if (unshared < 0) return 0;
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    long v4 = result(setsockopt(u, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &(int){1}, sizeof(int)));
    printf("IPv4: set=%ld get=%d\n", v4, got(u, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
    close(u);

    int r = bound(AF_INET6, "::1");
    struct sf f[] = {{0x20, 0, 0, (unsigned)-0x100000},
                     {0x54, 0, 0, 0xfffff},
                     {0x15, 1, 0, 0},
                     {0x06, 0, 0, 9},
                     {0x06, 0, 0, 0xffff}};
    struct fprog p = {5, f};
    printf("filter=%ld\n", result(setsockopt(r, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p)));
    int one = 1, zero = 0;
    for (int v = 0; v <= 3; v++) {
        printf("auto_flowlabels=%d: write=%ld\n", v, flowlabels(v));
        int s = socket(AF_INET6, SOCK_DGRAM, 0);
        int value = got(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_);
        printf("  unset: get=%d labelled=%ld\n", value, labelled(s, r));
        long set = result(setsockopt(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &one, sizeof one));
        value = got(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_);
        printf("  1: set=%ld get=%d labelled=%ld\n", set, value, labelled(s, r));
        set = result(setsockopt(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &zero, sizeof zero));
        value = got(s, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_);
        printf("  0: set=%ld get=%d labelled=%ld\n", set, value, labelled(s, r));
        close(s);
    }

    printf("sizes, at 1: write=%ld\n", flowlabels(1));
    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    unsigned char bytes[8] = {1, 1, 1, 1, 0, 0, 0, 0};
    sized_label(s, bytes, 8, "8 bytes of 1");
    sized_label(s, bytes, 3, "3 bytes");
    sized_label(s, bytes, 4, "4 bytes of 1");
    sized_label(s, bytes, 1, "1 byte");
    sized_label(s, bytes, 4, "4 bytes of 1");
    sized_label(s, NULL, 4, "none, 4 bytes");
    sized_label(s, bytes, 4, "4 bytes of 1");
    sized_label(s, bytes, 0, "0 bytes");
    sized_label(s, bytes, 4, "4 bytes of 1");
    sized_label(s, bytes, (socklen_t)-1, "-1 bytes");
    sized_label(s, (const void *)8, 4, "unreadable");
    close(s);

    printf("stream\n");
    int l = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    bind(l, (struct sockaddr *)&any, sizeof any);
    listen(l, 4);
    int a = accepted(l);
    printf("  unset listener's: get=%d\n", got(a, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
    long wrote = flowlabels(2);
    printf("  at 2: write=%ld get=%d\n", wrote, got(a, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
    printf("  listener 1: set=%ld\n",
           result(setsockopt(l, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &one, sizeof one)));
    int b = accepted(l);
    printf("  its: get=%d\n", got(b, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
    wrote = flowlabels(1);
    printf("  at 1: write=%ld listener 0: set=%ld\n", wrote,
           result(setsockopt(l, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &zero, sizeof zero)));
    int c = accepted(l);
    int its = got(c, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_);
    printf("  its: get=%d, the first's: get=%d\n", its, got(a, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_));
    close(a);
    close(b);
    close(c);
    close(l);
    close(r);

    /* A connected socket's filter sees its peer's segments labelled as the
       peer's own option says (ip6_xmit), set here once connected: one that
       drops labelled ones lets the byte through, or none comes within 2 s,
       as each retransmission is labelled too. */
    printf("segments\n");
    const struct sf drop[] = {{0x20, 0, 0, (unsigned)-0x100000},
                              {0x54, 0, 0, 0xfffff},
                              {0x15, 0, 1, 0},
                              {0x06, 0, 0, 0xffff},
                              {0x06, 0, 0, 0}};
    const struct {
        int sysctl, option;
    } rows[] = {{1, 0}, {1, 1}, {2, -1}, {2, 1}};
    for (int i = 0; i < 4; i++) {
        long wrote = flowlabels(rows[i].sysctl);
        int listener = socket(AF_INET6, SOCK_STREAM, 0);
        bind(listener, (struct sockaddr *)&any, sizeof any);
        listen(listener, 1);
        struct sockaddr_in6 at;
        socklen_t alen = sizeof at;
        getsockname(listener, (struct sockaddr *)&at, &alen);
        int sender = socket(AF_INET6, SOCK_STREAM, 0);
        long connected = result(connect(sender, (struct sockaddr *)&at, alen));
        int receiver = accept(listener, NULL, NULL);
        struct fprog dp = {5, drop};
        long attached = result(setsockopt(receiver, SOL_SOCKET, SO_ATTACH_FILTER, &dp, sizeof dp));
        long set = 0;
        if (rows[i].option >= 0)
            set = result(setsockopt(sender, IPPROTO_IPV6, IPV6_AUTOFLOWLABEL_, &rows[i].option,
                                    sizeof rows[i].option));
        long written = result(write(sender, "x", 1));
        struct pollfd p = {receiver, POLLIN, 0};
        int ready = poll(&p, 1, 2000);
        char byte;
        long got = ready > 0 ? result(recv(receiver, &byte, 1, MSG_DONTWAIT)) : 0;
        printf("  at %d, option %d: write=%ld connect=%ld filter=%ld set=%ld sent=%ld %s\n",
               rows[i].sysctl, rows[i].option, wrote, connected, attached, set, written,
               got == 1 ? "got" : "none");
        close(sender);
        close(receiver);
        close(listener);
    }
    return 0;
}

/* ip-tclass: IPV6_TCLASS (do_ipv6_setsockopt), in a network namespace of
   its own (so as root): an int from -1, which is 0, to 0xff, else EINVAL,
   as is one of fewer bytes; a stream socket keeps its own two bits of ECN.
   A datagram goes with it unless a control message gives another
   (ipcm6_init_sk), which IPV6_RECVTCLASS shows; and a connected socket's
   filter sees its peer's segments go with the peer's, set once connected
   (ip6_xmit). */
static void tclass_set(int s, int value, socklen_t len, const char *label) {
    long set = result(setsockopt(s, IPPROTO_IPV6, IPV6_TCLASS, &value, len));
    printf("  %s: set=%ld get=%d\n", label, set, got(s, IPPROTO_IPV6, IPV6_TCLASS));
}
/* The traffic classes NETLINK_SOCK_DIAG gives (INET_DIAG_TCLASS) of the
   namespace's IPv6 UDP sockets, sorted. */
static int by_value(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static void diag_tclass(const char *label) {
    int nl = socket(AF_NETLINK, SOCK_DGRAM, 4);
    struct {
        unsigned len;
        unsigned short type, flags;
        unsigned seq, pid;
        unsigned char family, protocol, ext, pad;
        unsigned states;
        unsigned char id[48];
    } q = {.len = sizeof q, .type = 20, .flags = 1 | 0x300, .seq = 1,
           .family = AF_INET6, .protocol = IPPROTO_UDP, .ext = 1 << 5, .states = ~0u};
    struct {
        unsigned short family, pad;
        unsigned pid, groups;
    } kernel = {.family = AF_NETLINK};
    long sent = result(sendto(nl, &q, sizeof q, 0, (struct sockaddr *)&kernel, sizeof kernel));
    printf("  %s: send=%ld", label, sent);
    static unsigned char buf[16384];
    int classes[16], count = 0;
    for (int done = 0; !done && sent > 0;) {
        struct pollfd p = {nl, POLLIN, 0};
        long n = poll(&p, 1, 2000) > 0 ? recv(nl, buf, sizeof buf, 0) : -1;
        if (n <= 0) {
            printf(" no answer");
            break;
        }
        for (long at = 0; at + 16 <= n && !done;) {
            unsigned len, alen;
            unsigned short type, atype;
            memcpy(&len, buf + at, 4);
            memcpy(&type, buf + at + 4, 2);
            if (len < 16 || at + len > n) break;
            if (type == 2 || type == 3) {
                done = 1;
                break;
            }
            /* After inet_diag_msg (72 bytes), its attributes. */
            for (unsigned a = 16 + 72; a + 4 <= len; a += (alen + 3) & ~3u) {
                memcpy(&alen, buf + at + a, 2);
                alen &= 0xffff;
                memcpy(&atype, buf + at + a + 2, 2);
                if (alen < 4) break;
                if (atype == 6 && count < 16) classes[count++] = buf[at + a + 4];
            }
            at += (len + 3) & ~3u;
        }
    }
    qsort(classes, (size_t)count, sizeof classes[0], by_value);
    for (int i = 0; i < count; i++) printf(" tclass=%#x", classes[i]);
    printf("\n");
    close(nl);
}
static int tclass_rows(void) {
    long unshared = result(unshare(CLONE_NEWNET));
    printf("unshare=%ld\n", unshared);
    if (unshared < 0) return 0;
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    const int types[] = {SOCK_DGRAM, SOCK_STREAM};
    for (int t = 0; t < 2; t++) {
        printf("%s\n", t ? "stream" : "datagram");
        int s = socket(AF_INET6, types[t], 0);
        printf("  unset: get=%d\n", got(s, IPPROTO_IPV6, IPV6_TCLASS));
        tclass_set(s, 0x1f, sizeof(int), "0x1f");
        tclass_set(s, 0xff, sizeof(int), "0xff");
        tclass_set(s, 0x100, sizeof(int), "0x100");
        tclass_set(s, -2, sizeof(int), "-2");
        tclass_set(s, 0x28, 3, "0x28 in 3 bytes");
        tclass_set(s, -1, sizeof(int), "-1");
        tclass_set(s, 0x28, sizeof(int), "0x28");
        close(s);
    }

    printf("datagrams\n");
    int r = bound(AF_INET6, "::1");
    int one = 1;
    setsockopt(r, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
    int s = bound(AF_INET6, "::1");
    received(s, r, 64, "unset");
    tclass_set(s, 0xb8, sizeof(int), "0xb8");
    received(s, r, 64, "0xb8");
    diag_tclass("diag");
    close(s);
    close(r);

    /* Drops a segment whose traffic class is not 0xb8. */
    printf("segments\n");
    const struct sf only[] = {{0x20, 0, 0, (unsigned)-0x100000},
                              {0x54, 0, 0, 0x0ff00000},
                              {0x15, 0, 1, 0x0b800000},
                              {0x06, 0, 0, 0xffff},
                              {0x06, 0, 0, 0}};
    const int classes[] = {-1, 0xb8, 0x28};
    struct sockaddr_in6 any = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    for (int i = 0; i < 3; i++) {
        int listener = socket(AF_INET6, SOCK_STREAM, 0);
        bind(listener, (struct sockaddr *)&any, sizeof any);
        listen(listener, 1);
        struct sockaddr_in6 at;
        socklen_t alen = sizeof at;
        getsockname(listener, (struct sockaddr *)&at, &alen);
        int sender = socket(AF_INET6, SOCK_STREAM, 0);
        long connected = result(connect(sender, (struct sockaddr *)&at, alen));
        int receiver = accept(listener, NULL, NULL);
        struct fprog fp = {5, only};
        long attached = result(setsockopt(receiver, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof fp));
        long set = 0;
        if (classes[i] >= 0)
            set = result(setsockopt(sender, IPPROTO_IPV6, IPV6_TCLASS, &classes[i],
                                    sizeof classes[i]));
        long written = result(write(sender, "x", 1));
        struct pollfd p = {receiver, POLLIN, 0};
        int ready = poll(&p, 1, 2000);
        char byte;
        long n = ready > 0 ? result(recv(receiver, &byte, 1, MSG_DONTWAIT)) : 0;
        printf("  class %#x: connect=%ld filter=%ld set=%ld sent=%ld %s\n", classes[i],
               connected, attached, set, written, n == 1 ? "got" : "none");
        close(sender);
        close(receiver);
        close(listener);
    }
    return 0;
}

/* ip-recverr-cmsgs: what else a message from the error queue brings with
   an ICMP error. Before its IP_RECVERR or IPV6_RECVERR message, Linux adds
   the error packet's timestamp (sock_recv_timestamp), and the control
   messages the socket asks for of the ICMP packet itself: its TTL, type of
   service and in_pktinfo (ip_cmsg_recv), or of IPv6 its hop limit, traffic
   class and in6_pktinfo (ip6_datagram_recv_ctl). IP_RECVERR_RFC4884 and
   IPV6_RECVERR_RFC4884 take 0 or 1; an ICMP error here has no extension,
   so they change nothing of it. IP_RECVORIGDSTADDR and
   IPV6_RECVORIGDSTADDR give the ICMP packet's destination, with the second
   two bytes of the payload the error holds as the port, and nothing for
   one of fewer than 4 (ip_cmsg_recv_dstaddr); IP_RECVOPTS gives nothing of
   a packet with no options. In a network namespace of its own with lo up,
   so as root. */
#ifndef IP_RECVERR_RFC4884
#define IP_RECVERR_RFC4884 26
#endif
#ifndef IPV6_RECVERR_RFC4884
#define IPV6_RECVERR_RFC4884 31
#endif
/* Each control message of an error-queue read: its level, type and
   length, then its bytes, but for a timestamp, whose time is the clock's,
   only whether it is not 0. */
static void errqueue_cmsgs(int s, const char *label) {
    char data[64], control[512];
    struct sockaddr_storage name;
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = control, .msg_controllen = sizeof control};
    memset(control, 0xaa, sizeof control);
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE));
    printf("  %s: recv=%ld", label, n);
    if (n < 0) {
        printf("\n");
        return;
    }
    printf(" flags=%#x controllen=%zu\n", m.msg_flags, (size_t)m.msg_controllen);
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        size_t len = h->cmsg_len - CMSG_LEN(0);
        const unsigned char *d = CMSG_DATA(h);
        printf("    [%d %d len=%zu]", h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len);
        if (h->cmsg_level == SOL_SOCKET) {
            int set = 0;
            for (size_t i = 0; i < len; i++) set |= d[i] != 0;
            printf(" time set=%d", set);
        } else {
            for (size_t i = 0; i < len && i < 48; i++) printf(" %02x", d[i]);
        }
        printf("\n");
    }
}
static int recverr_cmsg_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    printf("options\n");
    int d4 = socket(AF_INET, SOCK_DGRAM, 0), d6 = socket(AF_INET6, SOCK_DGRAM, 0);
    int t4 = socket(AF_INET, SOCK_STREAM, 0);
    int first4 = got(d4, IPPROTO_IP, IP_RECVERR_RFC4884);
    int first6 = got(d6, IPPROTO_IPV6, IPV6_RECVERR_RFC4884);
    printf("  first: %d %d\n", first4, first6);
    opt(d4, IPPROTO_IP, IP_RECVERR_RFC4884, 1, 4, "IP_RECVERR_RFC4884 1");
    opt(d4, IPPROTO_IP, IP_RECVERR_RFC4884, 2, 4, "IP_RECVERR_RFC4884 2");
    opt(d4, IPPROTO_IP, IP_RECVERR_RFC4884, -1, 4, "IP_RECVERR_RFC4884 -1");
    opt(d4, IPPROTO_IP, IP_RECVERR_RFC4884, 0, 1, "IP_RECVERR_RFC4884 byte 0");
    opt(d4, IPPROTO_IP, IP_RECVERR_RFC4884, 1, 1, "IP_RECVERR_RFC4884 byte 1");
    opt(t4, IPPROTO_IP, IP_RECVERR_RFC4884, 1, 4, "stream IP_RECVERR_RFC4884");
    opt(d6, IPPROTO_IPV6, IPV6_RECVERR_RFC4884, 1, 4, "IPV6_RECVERR_RFC4884 1");
    opt(d6, IPPROTO_IPV6, IPV6_RECVERR_RFC4884, 2, 4, "IPV6_RECVERR_RFC4884 2");
    opt(d6, IPPROTO_IPV6, IPV6_RECVERR_RFC4884, 0, 1, "IPV6_RECVERR_RFC4884 byte 0");
    opt(d6, IPPROTO_IP, IP_RECVERR_RFC4884, 1, 4, "IPv6 socket's IP_RECVERR_RFC4884");
    opt(d4, IPPROTO_IPV6, IPV6_RECVERR_RFC4884, 1, 4, "IPv4 socket's IPV6_RECVERR_RFC4884");
    opt(d4, IPPROTO_IP, IP_RECVOPTS, 1, 4, "IP_RECVOPTS 1");
    opt(d4, IPPROTO_IP, IP_RECVOPTS, 0, 1, "IP_RECVOPTS byte 0");
    opt(t4, IPPROTO_IP, IP_RECVOPTS, 1, 4, "stream IP_RECVOPTS");
    close(d4);
    close(d6);
    close(t4);

    printf("IPv4\n");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("to 127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 3));
    errqueue_cmsgs(s, "nothing else asked");
    on(s, IPPROTO_IP, IP_PKTINFO);
    on(s, IPPROTO_IP, IP_RECVTTL);
    on(s, IPPROTO_IP, IP_RECVTOS);
    on(s, IPPROTO_IP, IP_RECVOPTS);
    on(s, IPPROTO_IP, IP_RECVORIGDSTADDR);
    on(s, SOL_SOCKET, SO_TIMESTAMP);
    int tos = 0x10;
    setsockopt(s, IPPROTO_IP, IP_TOS, &tos, sizeof tos);
    printf("to 127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 3));
    errqueue_cmsgs(s, "all asked");
    on(s, IPPROTO_IP, IP_RECVERR_RFC4884);
    printf("to 127.0.0.2:9: sent=%ld\n", send_to(s, AF_INET, "127.0.0.2", 9, 200));
    errqueue_cmsgs(s, "RFC 4884, 200 bytes");
    printf("65508 bytes: sent=%ld\n", send_to(s, AF_INET, "127.0.0.1", 9, 65508));
    errqueue_cmsgs(s, "a local error");
    close(s);

    printf("IPv6\n");
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    on(s, IPPROTO_IPV6, IPV6_RECVERR);
    printf("to [::1]:9: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 3));
    errqueue_cmsgs(s, "nothing else asked");
    on(s, IPPROTO_IPV6, IPV6_RECVPKTINFO);
    on(s, IPPROTO_IPV6, IPV6_RECVHOPLIMIT);
    on(s, IPPROTO_IPV6, IPV6_RECVTCLASS);
    on(s, IPPROTO_IPV6, IPV6_RECVORIGDSTADDR);
    on(s, SOL_SOCKET, SO_TIMESTAMP);
    int tclass = 0x20;
    setsockopt(s, IPPROTO_IPV6, IPV6_TCLASS, &tclass, sizeof tclass);
    printf("to [::1]:9: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 3));
    errqueue_cmsgs(s, "all asked");
    on(s, IPPROTO_IPV6, IPV6_RECVERR_RFC4884);
    printf("to [::1]:9, 200 bytes: sent=%ld\n", send_to(s, AF_INET6, "::1", 9, 200));
    errqueue_cmsgs(s, "RFC 4884, 200 bytes");
    on(s, IPPROTO_IP, IP_RECVERR);
    printf("to ::ffff:127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 3));
    errqueue_cmsgs(s, "IPv4 to it, IPv6's asked");
    on(s, IPPROTO_IP, IP_PKTINFO);
    on(s, IPPROTO_IP, IP_RECVTTL);
    on(s, IPPROTO_IP, IP_RECVTOS);
    on(s, IPPROTO_IP, IP_RECVORIGDSTADDR);
    printf("to ::ffff:127.0.0.1:9: sent=%ld\n", send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 3));
    errqueue_cmsgs(s, "IPv4 to it, IPv4's asked too");
    printf("to ::ffff:127.0.0.1:9, 4 bytes: sent=%ld\n", send_to(s, AF_INET6, "::ffff:127.0.0.1", 9, 4));
    errqueue_cmsgs(s, "4 bytes");
    close(s);
    return 0;
}

/* ip-option-checks: what a socket option's call checks before the option
   itself, at each level and of names there are not: a negative length, and at
   SOL_SOCKET a short one and a pointer to nothing; IPV6_V6ONLY of no pointer;
   the levels a socket does not have, set and read; for nobody, without
   CAP_NET_RAW or CAP_NET_ADMIN, SO_PRIORITY past 6 or below 0; and an
   AF_UNIX socket's options that need a capability, and SO_BUSY_POLL, which
   does not, as root and as nobody. */
static void unix_checks(const char *who, const int *sockets) {
    /* SO_DEBUG, SO_PRIORITY, SO_SNDBUFFORCE, SO_RCVBUFFORCE, SO_MARK and
       SO_BUSY_POLL; no value past the buffers' limits, which are not the
       same on every kernel. A buffer a refused call leaves is told of as
       unchanged: its size may be the machine's own net.core.rmem_default. */
    static const int names[] = {1, 12, 32, 33, 36, 46};
    static const int values[] = {0, 1, 6, 7, 50000, -1};
    for (int s = 0; s < 2; s++)
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            /* What SO_SNDBUFFORCE and its kin set, SO_SNDBUF and its read. */
            int read = names[i] == 32 ? SO_SNDBUF : names[i] == 33 ? SO_RCVBUF : names[i];
            int buffer = names[i] == 32 || names[i] == 33;
            printf("%s, AF_UNIX %s, %d:", who, s ? "datagram" : "stream", names[i]);
            for (size_t v = 0; v < sizeof values / sizeof *values; v++) {
                if (buffer && values[v] < 0) continue;
                int before = got(sockets[s], SOL_SOCKET, read);
                long set = result(setsockopt(sockets[s], SOL_SOCKET, names[i], &values[v], sizeof values[v]));
                int after = got(sockets[s], SOL_SOCKET, read);
                printf(" %d=%ld", values[v], set);
                if (buffer && set < 0 && after == before)
                    printf(",unchanged");
                else
                    printf(",%d", after);
            }
            printf(" 3 bytes=%ld\n", result(setsockopt(sockets[s], SOL_SOCKET, names[i], "\1\0\0", 3)));
        }
}
static int check_rows(void) {
    static const struct {
        int family, type;
        const char *name;
    } kinds[] = {{AF_INET, SOCK_STREAM, "IPv4 stream"}, {AF_INET, SOCK_DGRAM, "IPv4 datagram"}, {AF_INET6, SOCK_STREAM, "IPv6 stream"}, {AF_INET6, SOCK_DGRAM, "IPv6 datagram"}};
    static const int levels[] = {SOL_SOCKET, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, IPPROTO_IPV6, 99};
    /* SO_REUSEADDR, SO_TYPE, SO_PRIORITY, SO_LINGER, SO_RCVTIMEO,
       SO_BINDTODEVICE, SO_DOMAIN and names there are not. */
    static const int names[] = {2, 3, 12, 13, 20, 25, 39, 200, 1000};
    const int one = 1;
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        int fd = socket(kinds[k].family, kinds[k].type, 0);
        printf("%s\n", kinds[k].name);
        for (size_t l = 0; l < sizeof levels / sizeof *levels; l++) {
            int value = 0;
            socklen_t size = sizeof value;
            printf("  level %d: -1 bytes: 1=%ld", levels[l], result(setsockopt(fd, levels[l], 1, &one, (socklen_t)-1)));
            printf(" 1000=%ld", result(setsockopt(fd, levels[l], 1000, &one, (socklen_t)-1)));
            printf(" 1000 set=%ld", result(setsockopt(fd, levels[l], 1000, &one, sizeof one)));
            printf(" get=%ld\n", result(getsockopt(fd, levels[l], 1000, &value, &size)));
        }
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            printf("  socket option %d: 3 bytes=%ld", names[i], result(setsockopt(fd, SOL_SOCKET, names[i], "\1\0\0", 3)));
            printf(" no pointer: 0=%ld", result(setsockopt(fd, SOL_SOCKET, names[i], NULL, 0)));
            printf(" 4=%ld", result(setsockopt(fd, SOL_SOCKET, names[i], NULL, 4)));
            printf(" 16=%ld\n", result(setsockopt(fd, SOL_SOCKET, names[i], NULL, 16)));
        }
        opt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1, 4, "IPV6_V6ONLY 1");
        printf("  IPV6_V6ONLY, no pointer: 3=%ld", result(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, NULL, 3)));
        printf(" 4=%ld", result(setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, NULL, 4)));
        printf(" get=%d\n", got(fd, IPPROTO_IPV6, IPV6_V6ONLY));
        close(fd);
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0), v6 = socket(AF_INET6, SOCK_STREAM, 0);
    opt(fd, SOL_SOCKET, SO_PRIORITY, 100, 4, "root 100");
    opt(fd, SOL_SOCKET, SO_PRIORITY, -1, 4, "root -1");
    int local[2] = {socket(AF_UNIX, SOCK_STREAM, 0), socket(AF_UNIX, SOCK_DGRAM, 0)};
    unix_checks("root", local);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        static const int priorities[] = {0, 6, 7, -1, 0x7fffffff};
        for (size_t i = 0; i < sizeof priorities / sizeof *priorities; i++) {
            opt(fd, SOL_SOCKET, SO_PRIORITY, priorities[i], 4, "nobody IPv4");
            opt(v6, SOL_SOCKET, SO_PRIORITY, priorities[i], 4, "nobody IPv6");
        }
        opt(fd, SOL_SOCKET, SO_PRIORITY, 7, 3, "nobody 3 bytes");
        /* Those root has set, and new ones. */
        unix_checks("nobody", local);
        int own[2] = {socket(AF_UNIX, SOCK_STREAM, 0), socket(AF_UNIX, SOCK_DGRAM, 0)};
        unix_checks("nobody, own", own);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
    return 0;
}

/* ip-options-kept: options that change nothing a program sees, kept and given
   back: SO_DEBUG, SO_BSDCOMPAT, SO_WIFI_STATUS, SO_NOFCS, SO_BUSY_POLL,
   SO_CNX_ADVICE, SO_PREFER_BUSY_POLL, SO_BUSY_POLL_BUDGET, SO_TXREHASH,
   IP_PASSSEC, TCP_THIN_LINEAR_TIMEOUTS, TCP_THIN_DUPACK, TCP_RTO_MAX_MS,
   TCP_RTO_MIN_US and TCP_DELACK_MAX_US. Each is read, set to values in and
   out of its range and read again, as root and as nobody; and an accepted
   connection reads those its listener has. */
static const int kept[][2] = {{SOL_SOCKET, 1}, {SOL_SOCKET, 14}, {SOL_SOCKET, 41}, {SOL_SOCKET, 43}, {SOL_SOCKET, 46}, {SOL_SOCKET, 53}, {SOL_SOCKET, 69}, {SOL_SOCKET, 70}, {SOL_SOCKET, 74}, {IPPROTO_IP, 18}, {IPPROTO_TCP, 16}, {IPPROTO_TCP, 17}, {IPPROTO_TCP, 44}, {IPPROTO_TCP, 45}, {IPPROTO_TCP, 46}};
#define KEPT (sizeof kept / sizeof *kept)
/* What a new socket reads of option `i`: "default" for SO_BUSY_POLL, which is
   the machine's own net.core.busy_read, when it is that of another new one. */
static void kept_default(const char *label, int fd, size_t i) {
    int value = got(fd, kept[i][0], kept[i][1]);
    if (kept[i][0] == SOL_SOCKET && kept[i][1] == 46) {
        int other = socket(AF_INET, SOCK_STREAM, 0);
        int same = other >= 0 && got(other, SOL_SOCKET, 46) == value;
        close(other);
        if (same) {
            printf("%sdefault", label);
            return;
        }
    }
    printf("%s%d", label, value);
}
static void kept_values(const char *who, int family, int type, const char *name) {
    static const int values[] = {1, 2, -1, -2, 0, 999, 1000, 1001, 65535, 65536, 120000, 120001, 200000, 200001};
    printf("%s, %s\n", who, name);
    int fd = socket(family, type, 0);
    for (size_t i = 0; i < KEPT; i++) {
        printf("  %d/%d:", kept[i][0], kept[i][1]);
        kept_default(" ", fd, i);
        for (size_t v = 0; v < sizeof values / sizeof *values; v++) {
            printf(" %d=%ld", values[v], result(setsockopt(fd, kept[i][0], kept[i][1], &values[v], sizeof values[v])));
            printf(",%d", got(fd, kept[i][0], kept[i][1]));
        }
        printf("\n");
    }
    close(fd);
}
static void kept_sockets(const char *who) {
    kept_values(who, AF_INET, SOCK_STREAM, "IPv4 stream");
    kept_values(who, AF_INET, SOCK_DGRAM, "IPv4 datagram");
    kept_values(who, AF_INET6, SOCK_STREAM, "IPv6 stream");
    kept_values(who, AF_INET6, SOCK_DGRAM, "IPv6 datagram");
}
static int kept_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);
    kept_sockets("root");
    int listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    for (size_t i = 0; i < KEPT; i++) {
        const int value = kept[i][0] == IPPROTO_TCP && kept[i][1] >= 44 ? 5000 : kept[i][1] != 74;
        setsockopt(listener, kept[i][0], kept[i][1], &value, sizeof value);
    }
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof here;
    bind(listener, (void *)&here, size);
    listen(listener, 1);
    getsockname(listener, (void *)&here, &size);
    printf("connect=%ld\n", result(connect(client, (void *)&here, size)));
    int server = accept(listener, NULL, NULL);
    for (size_t i = 0; i < KEPT; i++) {
        printf("  %d/%d: accepted=%d", kept[i][0], kept[i][1], got(server, kept[i][0], kept[i][1]));
        kept_default(" client=", client, i);
        printf("\n");
    }
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        kept_sockets("nobody");
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(argv[1], "ip-ttl")) return ttl_rows();
    if (!strcmp(argv[1], "ip-mark")) return mark_rows();
    if (!strcmp(argv[1], "ip-option-checks")) return check_rows();
    if (!strcmp(argv[1], "ip-options-kept")) return kept_rows();
    if (!strcmp(argv[1], "ip-dontroute")) return dontroute_rows();
    if (!strcmp(argv[1], "ip-cmsg")) return cmsg_rows();
    if (!strcmp(argv[1], "ip-pktinfo")) return pktinfo_rows();
    if (!strcmp(argv[1], "ip-recverr")) return recverr_rows();
    if (!strcmp(argv[1], "ip-recverr-rcvbuf")) return recverr_rcvbuf_rows();
    if (!strcmp(argv[1], "ip-recverr-cmsgs")) return recverr_cmsg_rows();
    if (!strcmp(argv[1], "ip-autoflowlabel")) return autoflowlabel_rows();
    if (!strcmp(argv[1], "ip-tclass")) return tclass_rows();
    if (strcmp(argv[1], "ip-options")) return 99;
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    options(AF_INET, SOCK_DGRAM, "IPv4 datagram");
    options(AF_INET, SOCK_STREAM, "IPv4 stream");
    options(AF_INET6, SOCK_DGRAM, "IPv6 datagram");
    options(AF_INET6, SOCK_STREAM, "IPv6 stream");
    return 0;
}
