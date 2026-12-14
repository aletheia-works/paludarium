/* A TCP write's transmit stamps (SO_TIMESTAMPING's
 * SOF_TIMESTAMPING_TX_SCHED, _TX_SOFTWARE and _TX_ACK) on the loopback of a
 * network namespace of its own: tcp_tx_timestamp marks the write's last
 * byte, and the stamps come on the socket's error queue as
 * SO_EE_ORIGIN_TIMESTAMPING notices of ENOMSG as the packet that carries it
 * goes to lo's queue (SCM_TSTAMP_SCHED), as lo sends it (SCM_TSTAMP_SND)
 * and as the peer acknowledges it (SCM_TSTAMP_ACK). With
 * SOF_TIMESTAMPING_OPT_ID the key is the byte's place from snd_una as the
 * flag was set. The times themselves are not printed, nor what the kernel
 * draws at random or takes from a sysctl: the client's port, the sequence
 * numbers, the TCP timestamps, the window, the IPv4 ID, the TTL or hop
 * limit, the checksums and IPv6's flow label. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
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

/* <linux/errqueue.h>'s and <linux/net_tstamp.h>'s, which the guests'
   headers do not have: the same values as Linux's uapi headers
   (include/uapi/linux/errqueue.h, include/uapi/linux/net_tstamp.h). */
struct sock_extended_err {
    unsigned int ee_errno;
    unsigned char ee_origin, ee_type, ee_code, ee_pad;
    unsigned int ee_info, ee_data;
};
#define SO_EE_OFFENDER(ee) ((struct sockaddr *)((ee) + 1))
#define SOF_TIMESTAMPING_TX_SOFTWARE (1 << 1)
#define SOF_TIMESTAMPING_SOFTWARE (1 << 4)
#define SOF_TIMESTAMPING_OPT_ID (1 << 7)
#define SOF_TIMESTAMPING_TX_SCHED (1 << 8)
#define SOF_TIMESTAMPING_TX_ACK (1 << 9)
#define SOF_TIMESTAMPING_OPT_TSONLY (1 << 11)
#ifndef SO_TIMESTAMPING
#define SO_TIMESTAMPING 37
#endif
#ifndef SCM_TS_OPT_ID
#define SCM_TS_OPT_ID 81
#endif

static long result(long r) { return r < 0 ? -errno : r; }

static void stamping(int s, unsigned flags, const char *label) {
    printf("  %s: setsockopt=%ld\n", label,
           result(setsockopt(s, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof flags)));
}

/* A connection on the loopback of `family` to `port`: the client in
 * `client`, the accepted socket returned. */
static int connected(int family, int port, int *client) {
    struct sockaddr_storage a = {0};
    socklen_t len;
    if (family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&a;
        in->sin_family = AF_INET;
        in->sin_port = htons(port);
        in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof *in;
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&a;
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(port);
        in6->sin6_addr = in6addr_loopback;
        len = sizeof *in6;
    }
    int l = socket(family, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(l, (struct sockaddr *)&a, len) || listen(l, 1)) printf("  listen: %d\n", errno);
    *client = socket(family, SOCK_STREAM, 0);
    if (connect(*client, (struct sockaddr *)&a, len)) printf("  connect: %d\n", errno);
    int c = accept(l, NULL, NULL);
    close(l);
    /* Each write goes at once. */
    setsockopt(*client, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    return c;
}

/* A sendmsg of `n` bytes of 'x' from `s` with `flags` and the control
 * messages `control` of `clen` bytes. */
static long send_x(int s, int n, int flags, void *control, size_t clen) {
    char data[64];
    memset(data, 'x', sizeof data);
    struct iovec iov = {data, (size_t)n};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1};
    m.msg_control = control;
    m.msg_controllen = clen;
    return result(sendmsg(s, &m, flags));
}

/* One control message of a u32. */
static size_t one_cmsg(char *buf, int level, int type, unsigned value) {
    struct cmsghdr *c = (struct cmsghdr *)buf;
    c->cmsg_level = level;
    c->cmsg_type = type;
    c->cmsg_len = CMSG_LEN(sizeof value);
    memcpy(CMSG_DATA(c), &value, sizeof value);
    return CMSG_SPACE(sizeof value);
}

static void hex(const char *label, const unsigned char *p, size_t n) {
    printf("    %s:", label);
    for (size_t i = 0; i < n; i++) printf(" %02x", p[i]);
    printf("\n");
}

/* Prints what a MSG_ERRQUEUE recvmsg gives: its result, name length,
 * flags, each control message, and what it holds with what the kernel
 * draws masked; with `frame`, a packet from its Ethernet header on, else
 * the data alone. Returns the result. */
static long read_error(int s, int family, int frame, const char *label) {
    unsigned char buf[256];
    union {
        char raw[512];
        struct cmsghdr align;
    } control;
    struct sockaddr_storage name;
    memset(buf, 0, sizeof buf);
    struct iovec iov = {buf, sizeof buf};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov,
                       .msg_iovlen = 1, .msg_control = control.raw,
                       .msg_controllen = sizeof control.raw};
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT));
    printf("  %s: recvmsg=%ld", label, n);
    if (n < 0) {
        printf("\n");
        return n;
    }
    printf(" namelen=%u flags=%#x\n", m.msg_namelen, m.msg_flags);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        printf("    cmsg level=%d type=%d len=%zu", c->cmsg_level, c->cmsg_type,
               (size_t)c->cmsg_len);
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_TIMESTAMPING) {
            struct timespec *ts = (struct timespec *)CMSG_DATA(c);
            printf(" software=%s", ts[0].tv_sec ? "set" : "zero");
        } else if ((c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR) ||
                   (c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_RECVERR)) {
            struct sock_extended_err *ee = (struct sock_extended_err *)CMSG_DATA(c);
            printf(" errno=%u origin=%u info=%u data=%u", ee->ee_errno, ee->ee_origin,
                   ee->ee_info, ee->ee_data);
            struct sockaddr *off = SO_EE_OFFENDER(ee);
            char text[64] = "";
            if (off->sa_family == AF_INET)
                inet_ntop(AF_INET, &((struct sockaddr_in *)off)->sin_addr, text, sizeof text);
            if (off->sa_family == AF_INET6)
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)off)->sin6_addr, text, sizeof text);
            printf(" offender=%d%s%s", off->sa_family, *text ? " " : "", text);
        }
        printf("\n");
    }
    size_t got = (size_t)n;
    if (!frame) {
        if (got) hex("data", buf, got);
        return n;
    }
    size_t header = family == AF_INET ? 20 : 40;
    if (got < 14 + header + 20) {
        /* An acknowledgement's: the data alone. */
        if (got) hex("data", buf, got);
        return n;
    }
    hex("ethernet", buf, 14);
    unsigned char *ip = buf + 14;
    unsigned char copy[40];
    memcpy(copy, ip, header);
    if (family == AF_INET) {
        /* The ID, the TTL (a sysctl's) and the checksum they give. */
        memset(copy + 4, 0, 2);
        copy[8] = 0;
        memset(copy + 10, 0, 2);
    } else {
        /* The flow label and the hop limit (a sysctl's). */
        copy[1] &= 0xf0;
        copy[2] = copy[3] = 0;
        copy[7] = 0;
    }
    hex("ip", copy, header);
    unsigned char *tcp = ip + header;
    size_t doff = (size_t)(tcp[12] >> 4) * 4;
    /* The server's port, the header's length and flags, the urgent pointer
       and the options' kinds; not the client's port, the sequence numbers,
       the window, the checksum or the timestamps' values. */
    printf("    tcp: to=%u length=%zu flags=%#x urgent=%u options=%02x %02x %02x %02x\n",
           (unsigned)(tcp[2] << 8 | tcp[3]), doff, tcp[13], (unsigned)(tcp[18] << 8 | tcp[19]),
           tcp[20], tcp[21], tcp[22], tcp[23]);
    size_t data = got - 14 - header - doff;
    hex("data", tcp + doff, data < 16 ? data : 16);
    return n;
}

/* Reads `s`'s error queue till it is empty. */
static void drain(int s, int family, int frame) {
    while (read_error(s, family, frame, "stamp") >= 0) {
    }
}

static void pollerr(int s, const char *label) {
    struct pollfd p = {s, 0, 0};
    long n = result(poll(&p, 1, 0));
    printf("  %s: poll=%ld revents=%#x\n", label, n, p.revents & POLLERR);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "tcp-tx-timestamps")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    const unsigned all = SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_SOFTWARE |
                         SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID;
    int b, c;
    char buf[64];

    printf("IPv4, every stamp, numbered, TSONLY\n");
    c = connected(AF_INET, 9100, &b);
    pollerr(b, "nothing sent");
    stamping(b, all | SOF_TIMESTAMPING_OPT_TSONLY, "flags");
    printf("  sent=%ld\n", send_x(b, 4, 0, NULL, 0));
    pollerr(b, "sent");
    drain(b, AF_INET, 0);
    printf("  sent=%ld\n", send_x(b, 3, 0, NULL, 0));
    drain(b, AF_INET, 0);
    pollerr(b, "read");
    close(b);
    close(c);

    /* What the packet holds as it goes; acknowledged, its data alone. */
    printf("IPv4, the packet, then the data acknowledged\n");
    c = connected(AF_INET, 9101, &b);
    stamping(b, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_SOFTWARE,
             "flags");
    printf("  sent=%ld\n", send_x(b, 4, 0, NULL, 0));
    drain(b, AF_INET, 1);
    close(b);
    close(c);

    /* OPT_ID set once data has gone counts from snd_una. */
    printf("IPv4, numbered after data\n");
    c = connected(AF_INET, 9102, &b);
    printf("  sent=%ld\n", send_x(b, 10, 0, NULL, 0));
    printf("  read=%ld\n", result(read(c, buf, sizeof buf)));
    stamping(b, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY,
             "flags");
    printf("  sent=%ld\n", send_x(b, 4, 0, NULL, 0));
    drain(b, AF_INET, 0);
    close(b);
    close(c);

    /* A write that joins one that waits moves its mark; one after
       MSG_EOR starts a buffer of its own. */
    printf("IPv4, MSG_MORE and MSG_EOR\n");
    c = connected(AF_INET, 9103, &b);
    stamping(b, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY,
             "flags");
    printf("  sent=%ld\n", send_x(b, 1, MSG_MORE, NULL, 0));
    printf("  sent=%ld\n", send_x(b, 1, 0, NULL, 0));
    drain(b, AF_INET, 0);
    printf("  sent=%ld\n", send_x(b, 1, MSG_MORE | MSG_EOR, NULL, 0));
    printf("  sent=%ld\n", send_x(b, 1, 0, NULL, 0));
    drain(b, AF_INET, 0);
    close(b);
    close(c);

    printf("IPv4, control messages\n");
    c = connected(AF_INET, 9104, &b);
    stamping(b, SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY, "flags");
    char cm[64];
    size_t n = one_cmsg(cm, SOL_SOCKET, SO_TIMESTAMPING, SOF_TIMESTAMPING_TX_SOFTWARE);
    printf("  software: sent=%ld\n", send_x(b, 2, 0, cm, n));
    printf("  none: sent=%ld\n", send_x(b, 2, 0, NULL, 0));
    drain(b, AF_INET, 0);
    n = one_cmsg(cm, SOL_SOCKET, SCM_TS_OPT_ID, 9);
    printf("  own key: sent=%ld\n", send_x(b, 2, 0, cm, n));
    n = one_cmsg(cm, SOL_SOCKET, SO_TIMESTAMPING, SOF_TIMESTAMPING_SOFTWARE);
    printf("  report flag: sent=%ld\n", send_x(b, 2, 0, cm, n));
    /* Another level's is passed over. */
    n = one_cmsg(cm, SOL_IP, IP_TTL, 9);
    printf("  IP_TTL: sent=%ld\n", send_x(b, 2, 0, cm, n));
    drain(b, AF_INET, 0);
    close(b);
    close(c);

    printf("IPv6, the packet, then the data acknowledged\n");
    c = connected(AF_INET6, 9105, &b);
    stamping(b, SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_ACK | SOF_TIMESTAMPING_OPT_ID,
             "flags");
    printf("  sent=%ld\n", send_x(b, 5, 0, NULL, 0));
    drain(b, AF_INET6, 1);
    close(b);
    close(c);
    return 0;
}
