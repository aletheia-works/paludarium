/* A UDP datagram's transmit stamps (SO_TIMESTAMPING's
 * SOF_TIMESTAMPING_TX_SCHED and _TX_SOFTWARE) on the loopback of a network
 * namespace of its own: each comes on the socket's error queue as a
 * SO_EE_ORIGIN_TIMESTAMPING notice of ENOMSG, first as the datagram goes to
 * lo's queue (SCM_TSTAMP_SCHED), then as lo sends it (SCM_TSTAMP_SND),
 * holding the frame from its Ethernet header on, or nothing with
 * SOF_TIMESTAMPING_OPT_TSONLY, and keyed with SOF_TIMESTAMPING_OPT_ID or
 * SCM_TS_OPT_ID. The times themselves are not printed, only whether they
 * are there; nor is what the kernel draws at random or takes from a
 * sysctl: an unconnected socket's IPv4 ID, the TTL or hop limit, the IPv4
 * checksum they give, and IPv6's flow label. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef SCM_TS_OPT_ID
#define SCM_TS_OPT_ID 81
#endif

/* <linux/errqueue.h>'s and <linux/net_tstamp.h>'s, which the guests'
   headers do not have: the same values as Linux's uapi headers
   (include/uapi/linux/errqueue.h, include/uapi/linux/net_tstamp.h). */
struct sock_extended_err {
    unsigned int ee_errno;
    unsigned char ee_origin, ee_type, ee_code, ee_pad;
    unsigned int ee_info, ee_data;
};
#define SO_EE_ORIGIN_TIMESTAMPING 4
#define SO_EE_OFFENDER(ee) ((struct sockaddr *)((ee) + 1))
#define SCM_TSTAMP_SND 0
#define SCM_TSTAMP_SCHED 1
#define SOF_TIMESTAMPING_TX_SOFTWARE (1 << 1)
#define SOF_TIMESTAMPING_SOFTWARE (1 << 4)
#define SOF_TIMESTAMPING_OPT_ID (1 << 7)
#define SOF_TIMESTAMPING_TX_SCHED (1 << 8)
#define SOF_TIMESTAMPING_OPT_CMSG (1 << 10)
#define SOF_TIMESTAMPING_OPT_TSONLY (1 << 11)
#ifndef SO_TIMESTAMPING
#define SO_TIMESTAMPING 37
#endif

static long result(long r) { return r < 0 ? -errno : r; }

static void stamping(int s, unsigned flags, const char *label) {
    printf("%s: setsockopt=%ld\n", label,
           result(setsockopt(s, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof flags)));
}

/* Binds `s` of `family` to the loopback's address at `port`. */
static void bind_lo(int s, int family, int port) {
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
    if (bind(s, (struct sockaddr *)&a, len)) printf("  bind %d: %d\n", port, errno);
}

/* A sendmsg of `n` bytes of 'x' from `s` to the loopback at `port`, with
 * the control messages `control` of `clen` bytes. */
static long send_lo(int s, int family, int port, int n, void *control, size_t clen) {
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
    char data[64];
    memset(data, 'x', sizeof data);
    struct iovec iov = {data, (size_t)n};
    struct msghdr m = {.msg_name = &a, .msg_namelen = len, .msg_iov = &iov, .msg_iovlen = 1};
    m.msg_control = control;
    m.msg_controllen = clen;
    return result(sendmsg(s, &m, 0));
}

/* One SOL_SOCKET control message of a u32. */
static size_t one_cmsg(char *buf, int type, unsigned value) {
    struct cmsghdr *c = (struct cmsghdr *)buf;
    c->cmsg_level = SOL_SOCKET;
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

/* Prints what a MSG_ERRQUEUE recvmsg into `room` bytes gives: its
 * result, name length, flags, each control message, and the frame with
 * what the kernel draws masked. */
static void read_error(int s, int family, size_t room, const char *label) {
    unsigned char buf[256];
    union {
        char raw[512];
        struct cmsghdr align;
    } control;
    struct sockaddr_storage name;
    memset(buf, 0, sizeof buf);
    struct iovec iov = {buf, room};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov,
                       .msg_iovlen = 1, .msg_control = control.raw,
                       .msg_controllen = sizeof control.raw};
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT));
    printf("  %s: recvmsg=%ld", label, n);
    if (n < 0) {
        printf("\n");
        return;
    }
    printf(" namelen=%u flags=%#x controllen=%zu\n", m.msg_namelen, m.msg_flags,
           (size_t)m.msg_controllen);
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        printf("    cmsg level=%d type=%d len=%zu", c->cmsg_level, c->cmsg_type,
               (size_t)c->cmsg_len);
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SO_TIMESTAMPING) {
            struct timespec *ts = (struct timespec *)CMSG_DATA(c);
            printf(" software=%s hardware=%ld.%ld", ts[0].tv_sec ? "set" : "zero",
                   (long)ts[2].tv_sec, ts[2].tv_nsec);
        } else if (c->cmsg_level == SOL_SOCKET) {
            printf(" (a time)");
        } else if ((c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR) ||
                   (c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_RECVERR)) {
            struct sock_extended_err *ee = (struct sock_extended_err *)CMSG_DATA(c);
            printf(" errno=%u origin=%u type=%u code=%u info=%u data=%u", ee->ee_errno,
                   ee->ee_origin, ee->ee_type, ee->ee_code, ee->ee_info, ee->ee_data);
            struct sockaddr *off = SO_EE_OFFENDER(ee);
            printf(" offender=%d", off->sa_family);
            char text[64] = "";
            if (off->sa_family == AF_INET)
                inet_ntop(AF_INET, &((struct sockaddr_in *)off)->sin_addr, text, sizeof text);
            if (off->sa_family == AF_INET6) {
                struct sockaddr_in6 *o6 = (struct sockaddr_in6 *)off;
                inet_ntop(AF_INET6, &o6->sin6_addr, text, sizeof text);
                printf(" scope=%u", o6->sin6_scope_id);
            }
            if (*text) printf(" %s", text);
        }
        printf("\n");
    }
    size_t got = (size_t)n;
    if (got == 0) return;
    hex("ethernet", buf, got < 14 ? got : 14);
    if (got < 14) return;
    unsigned char *ip = buf + 14;
    size_t left = got - 14, header = family == AF_INET ? 20 : 40;
    if (left >= header) {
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
        left -= header;
        hex("udp and data", ip + header, left < 16 ? left : 16);
    } else {
        hex("ip, cut", ip, left);
    }
}

static void pollerr(int s, const char *label) {
    struct pollfd p = {s, 0, 0};
    long n = result(poll(&p, 1, 0));
    printf("  %s: poll=%ld revents=%#x\n", label, n, p.revents);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "udp-tx-timestamps")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    ioctl(u, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(u, SIOCSIFFLAGS, &ifr)));
    close(u);

    const unsigned both = SOF_TIMESTAMPING_TX_SCHED | SOF_TIMESTAMPING_TX_SOFTWARE |
                          SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_OPT_ID;

    printf("IPv4, sched and software, numbered\n");
    int r = socket(AF_INET, SOCK_DGRAM, 0), s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(r, AF_INET, 9000);
    bind_lo(s, AF_INET, 9001);
    stamping(s, both, "flags");
    pollerr(s, "nothing sent");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 4, NULL, 0));
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 6, NULL, 0));
    pollerr(s, "two sent");
    for (int i = 0; i < 4; i++) read_error(s, AF_INET, 256, "stamp");
    read_error(s, AF_INET, 256, "empty");
    pollerr(s, "read");
    /* Turned off and on, numbered from 0 again. */
    stamping(s, SOF_TIMESTAMPING_SOFTWARE, "OPT_ID off");
    stamping(s, both, "OPT_ID on again");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 4, NULL, 0));
    read_error(s, AF_INET, 10, "cut to 10 bytes");
    read_error(s, AF_INET, 256, "the second");
    close(s);

    printf("IPv4, SO_TIMESTAMP too\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(s, AF_INET, 9002);
    int one = 1;
    printf("  SO_TIMESTAMP=%ld\n", result(setsockopt(s, SOL_SOCKET, SO_TIMESTAMP, &one, sizeof one)));
    stamping(s, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_SOFTWARE, "flags");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 3, NULL, 0));
    read_error(s, AF_INET, 256, "stamp");
    close(s);

    /* The stamp comes before the ICMP error; neither reports a time, as the
       flags report none (an ICMP error's would depend on whether any socket
       on the host takes timestamps). */
    printf("IPv4, an unbound port with IP_RECVERR\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(s, AF_INET, 9005);
    printf("  IP_RECVERR=%ld\n", result(setsockopt(s, IPPROTO_IP, IP_RECVERR, &one, sizeof one)));
    stamping(s, SOF_TIMESTAMPING_TX_SOFTWARE, "flags");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9009, 3, NULL, 0));
    pollerr(s, "two queued");
    read_error(s, AF_INET, 256, "stamp");
    read_error(s, AF_INET, 256, "port unreachable");
    close(s);

    /* An empty receive buffer takes one datagram of any size; its sender's
       own stamp, which goes there first, leaves it no longer empty. */
    printf("IPv4, to itself, past SO_RCVBUF\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(s, AF_INET, 9006);
    /* Each read waits for what comes: the large one, or, where that is
       dropped, the small one another socket sends after it. */
    int other = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(other, AF_INET, 9007);
    struct timeval most = {.tv_sec = 10};
    printf("  SO_RCVTIMEO=%ld\n", result(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most)));
    printf("  SO_RCVBUF=%ld\n", result(setsockopt(s, SOL_SOCKET, SO_RCVBUF, &one, sizeof one)));
    static char large[8000];
    struct sockaddr_in self = {.sin_family = AF_INET, .sin_port = htons(9006)};
    self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int stamped = 0; stamped < 2; stamped++) {
        if (stamped)
            stamping(s, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_TSONLY, "flags");
        printf("  sent=%ld\n",
               result(sendto(s, large, sizeof large, 0, (struct sockaddr *)&self, sizeof self)));
        if (stamped) printf("  the other's sent=%ld\n", send_lo(other, AF_INET, 9006, 4, NULL, 0));
        printf("  received=%ld\n", result(recv(s, large, sizeof large, 0)));
    }
    read_error(s, AF_INET, 256, "stamp");
    close(other);
    close(s);

    printf("IPv4, per message, TSONLY\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(s, AF_INET, 9003);
    stamping(s, SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_OPT_ID | SOF_TIMESTAMPING_OPT_TSONLY,
             "flags");
    char control[64];
    size_t clen = one_cmsg(control, SO_TIMESTAMPING, SOF_TIMESTAMPING_SOFTWARE);
    printf("  report flag in a message: sent=%ld\n", send_lo(s, AF_INET, 9000, 4, control, clen));
    clen = one_cmsg(control, SO_TIMESTAMPING, SOF_TIMESTAMPING_TX_SOFTWARE);
    clen += one_cmsg(control + clen, SCM_TS_OPT_ID, 99);
    printf("  own key: sent=%ld\n", send_lo(s, AF_INET, 9000, 4, control, clen));
    clen = one_cmsg(control, SO_TIMESTAMPING, SOF_TIMESTAMPING_TX_SCHED);
    printf("  sched: sent=%ld\n", send_lo(s, AF_INET, 9000, 4, control, clen));
    printf("  no flags: sent=%ld\n", send_lo(s, AF_INET, 9000, 4, NULL, 0));
    for (int i = 0; i < 3; i++) read_error(s, AF_INET, 256, "stamp");
    stamping(s, SOF_TIMESTAMPING_SOFTWARE, "no OPT_ID");
    clen = one_cmsg(control, SCM_TS_OPT_ID, 1);
    printf("  key without OPT_ID: sent=%ld\n", send_lo(s, AF_INET, 9000, 4, control, clen));
    close(s);

    printf("IPv4, OPT_CMSG\n");
    s = socket(AF_INET, SOCK_DGRAM, 0);
    bind_lo(s, AF_INET, 9004);
    stamping(s, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_CMSG, "flags");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 4, NULL, 0));
    read_error(s, AF_INET, 256, "stamp");
    stamping(s, SOF_TIMESTAMPING_TX_SOFTWARE | SOF_TIMESTAMPING_OPT_CMSG |
                    SOF_TIMESTAMPING_OPT_TSONLY, "with TSONLY");
    printf("  sent=%ld\n", send_lo(s, AF_INET, 9000, 4, NULL, 0));
    read_error(s, AF_INET, 256, "stamp");
    close(s);
    close(r);

    printf("IPv6\n");
    r = socket(AF_INET6, SOCK_DGRAM, 0);
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    bind_lo(r, AF_INET6, 9000);
    bind_lo(s, AF_INET6, 9001);
    stamping(s, both, "flags");
    printf("  sent=%ld\n", send_lo(s, AF_INET6, 9000, 5, NULL, 0));
    read_error(s, AF_INET6, 256, "sched");
    read_error(s, AF_INET6, 256, "software");
    stamping(s, both | SOF_TIMESTAMPING_OPT_TSONLY, "TSONLY");
    printf("  sent=%ld\n", send_lo(s, AF_INET6, 9000, 5, NULL, 0));
    read_error(s, AF_INET6, 256, "sched");
    read_error(s, AF_INET6, 256, "software");
    close(s);
    close(r);
    return 0;
}
