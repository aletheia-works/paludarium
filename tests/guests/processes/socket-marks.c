/* What a socket gives of the mark and the priority its datagrams were sent
   with (SO_RCVMARK, SO_RCVPRIORITY): as the sender's socket has them, as a send
   gives them, with a timestamp and where it came, by a peek, in little room, on
   sockets of each kind, and who may set them. Runs as root, in a network
   namespace of its own, and then as a user. */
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
enum { RCVMARK = 75, RCVPRIORITY = 82 };

/* <linux/filter.h>'s. */
struct sock_filter {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
enum { SKF_AD_OFF = -0x1000 };

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static void set(int s, int level, int option, int value) {
    need(setsockopt(s, level, option, &value, sizeof value), "an option");
}

/* The names of what a receive gives beside the bytes. */
static const struct {
    int level, type;
    const char *name;
} controls[] = {{SOL_SOCKET, SO_MARK, "mark"},
                {SOL_SOCKET, SO_PRIORITY, "priority"},
                {SOL_SOCKET, SO_TIMESTAMP, "timestamp"},
                {SOL_SOCKET, SCM_CREDENTIALS, "credentials"},
                {IPPROTO_IP, IP_PKTINFO, "pktinfo"},
                {IPPROTO_IP, IP_TTL, "ttl"},
                {IPPROTO_IP, IP_RECVERR, "error"}};

/* A receive with `room` bytes for what comes beside. */
static void take(const char *what, int s, size_t room, int flags) {
    char bytes[256];
    union {
        char bytes[512];
        struct cmsghdr align;
    } control;
    struct iovec v = {bytes, sizeof bytes};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = control.bytes, .msg_controllen = room};
    memset(&control, 0xee, sizeof control);
    long n = recvmsg(s, &m, flags | MSG_DONTWAIT);
    if (n < 0) {
        printf("%s: %d\n", what, errno);
        return;
    }
    printf("%s: %ld bytes, control %zu%s", what, n, (size_t)m.msg_controllen, m.msg_flags & MSG_CTRUNC ? ", cut" : "");
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        const char *name = "another";
        for (unsigned i = 0; i < COUNT(controls); i++)
            if (controls[i].level == c->cmsg_level && controls[i].type == c->cmsg_type) name = controls[i].name;
        printf("; %s %zu", name, (size_t)c->cmsg_len);
        if (c->cmsg_level == SOL_SOCKET && (c->cmsg_type == SO_MARK || c->cmsg_type == SO_PRIORITY)) {
            uint32_t value = 0;
            size_t len = (size_t)((char *)CMSG_FIRSTHDR(&m) + m.msg_controllen - (char *)CMSG_DATA(c));
            memcpy(&value, CMSG_DATA(c), len < 4 ? len : 4);
            printf(" %#x", value);
        }
    }
    printf("\n");
}

/* A send of `text` with a mark, a priority or both of its own. */
static void give(const char *what, int s, const struct sockaddr_in *to, const int *mark, const int *priority) {
    union {
        char bytes[2 * CMSG_SPACE(4)];
        struct cmsghdr align;
    } control = {0};
    struct iovec v = {"abc", 3};
    struct msghdr m = {.msg_name = (void *)to, .msg_namelen = to ? sizeof *to : 0, .msg_iov = &v, .msg_iovlen = 1};
    for (int i = 0; i < 2; i++) {
        const int *value = i ? priority : mark;
        if (!value) continue;
        struct cmsghdr *c = (struct cmsghdr *)(control.bytes + m.msg_controllen);
        m.msg_control = control.bytes;
        m.msg_controllen += CMSG_SPACE(4);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = i ? SO_PRIORITY : SO_MARK;
        c->cmsg_len = CMSG_LEN(4);
        memcpy(CMSG_DATA(c), value, 4);
    }
    long n = sendmsg(s, &m, 0);
    printf("%s: %ld\n", what, n < 0 ? -errno : n);
}

static void options(const char *who) {
    static const struct {
        const char *name;
        int family, type, protocol;
    } sockets[] = {{"stream", AF_INET, SOCK_STREAM, 0},
                   {"datagram", AF_INET, SOCK_DGRAM, 0},
                   {"unix stream", AF_UNIX, SOCK_STREAM, 0},
                   {"unix datagram", AF_UNIX, SOCK_DGRAM, 0},
                   {"unix packet", AF_UNIX, SOCK_SEQPACKET, 0}};
    for (unsigned i = 0; i < COUNT(sockets); i++)
        for (int k = 0; k < 2; k++) {
            int s = (int)need(socket(sockets[i].family, sockets[i].type, sockets[i].protocol), sockets[i].name);
            int option = k ? RCVPRIORITY : RCVMARK, got = -1;
            socklen_t len = 4;
            printf("%s, %s, %s:", who, sockets[i].name, k ? "priority" : "mark");
            static const int values[] = {1, 0, -5, 0};
            for (unsigned v = 0; v < COUNT(values); v++) {
                int error = setsockopt(s, SOL_SOCKET, option, &values[v], 4) ? errno : 0;
                int told = getsockopt(s, SOL_SOCKET, option, &got, &len) ? errno : 0;
                printf(" %d %d %d,", error, told, got);
            }
            printf(" short %d", setsockopt(s, SOL_SOCKET, option, &values[0], 3) ? errno : 0);
            printf(", nowhere %d", setsockopt(s, SOL_SOCKET, option, (void *)8, 4) ? errno : 0);
            len = 2;
            got = -1;
            int error = getsockopt(s, SOL_SOCKET, option, &got, &len) ? errno : 0;
            printf(", two bytes %d %x %u\n", error, got, len);
            close(s);
        }
}

/* Lets in what has `mark` (SKF_AD_MARK) alone. */
static void only(int s, uint32_t mark) {
    struct sock_filter code[] = {{0x20, 0, 0, (uint32_t)(SKF_AD_OFF + 20)},
                                 {0x15, 0, 1, mark},
                                 {0x06, 0, 0, 0xffffffff},
                                 {0x06, 0, 0, 0}};
    struct sock_fprog program = {COUNT(code), code};
    need(setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof program), "a filter");
}

static int receiver(struct sockaddr_in *at) {
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    socklen_t len = sizeof *at;
    *at = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    need(bind(s, (struct sockaddr *)at, len), "bind");
    need(getsockname(s, (struct sockaddr *)at, &len), "a port");
    return s;
}

/* A veth pair, "va" here and "vb" in the network namespace `other`. */
static void pair(int other) {
    struct attribute {
        uint16_t len, type;
    };
    struct link {
        uint8_t family, pad;
        uint16_t kind;
        int32_t index;
        uint32_t flags, change;
    };
    struct {
        uint32_t len;
        uint16_t type, flags;
        uint32_t seq, pid;
        struct link a;
        struct attribute a_name;
        char va[4];
        struct attribute info, kind;
        char veth[4];
        struct attribute data, peer;
        struct link b;
        struct attribute b_name;
        char vb[4];
        struct attribute in;
        int32_t other;
    } make = {.len = sizeof make,
              .type = 16 /* RTM_NEWLINK */,
              .flags = 0x605 /* NLM_F_REQUEST, _ACK, _EXCL, _CREATE */,
              .a_name = {7, 3 /* IFLA_IFNAME */},
              .va = "va",
              .info = {52, 18 /* IFLA_LINKINFO */},
              .kind = {8, 1 /* IFLA_INFO_KIND */},
              .veth = {'v', 'e', 't', 'h'},
              .data = {40, 2 /* IFLA_INFO_DATA */},
              .peer = {36, 1 /* VETH_INFO_PEER */},
              .b_name = {7, 3},
              .vb = "vb",
              .in = {8, 28 /* IFLA_NET_NS_FD */},
              .other = other};
    int answer[64] = {0};
    int s = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    need(send(s, &make, sizeof make, 0), "a pair");
    need(recv(s, answer, sizeof answer, 0), "its answer");
    errno = -answer[4];
    need(answer[4], "a pair");
    close(s);
}
/* A broadcast from "va" to `vb`'s end of a pair, in this namespace or another:
   its ends have no address. */
static void across(const char *what, int other, int vb) {
    const int mark = 0x1234, priority = 5;
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(7000)};
    struct ifreq up = {.ifr_name = "vb", .ifr_flags = IFF_UP};
    struct pollfd p = {vb, POLLIN, 0};
    pair(other);
    need(ioctl(vb, SIOCSIFFLAGS, &up), "vb");
    need(setsockopt(vb, SOL_SOCKET, SO_BINDTODEVICE, "vb", 3), "to vb");
    need(bind(vb, (struct sockaddr *)&at, sizeof at), "bind");
    set(vb, SOL_SOCKET, RCVMARK, 1);
    set(vb, SOL_SOCKET, RCVPRIORITY, 1);
    int va = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    strcpy(up.ifr_name, "va");
    need(ioctl(va, SIOCSIFFLAGS, &up), "va");
    need(setsockopt(va, SOL_SOCKET, SO_BINDTODEVICE, "va", 3), "to va");
    set(va, SOL_SOCKET, SO_BROADCAST, 1);
    set(va, SOL_SOCKET, SO_MARK, 0x77);
    at.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    /* Its carrier may come a little later. */
    for (int i = 0; i < 200; i++) {
        struct ifreq va_is = {.ifr_name = "va"};
        need(ioctl(va, SIOCGIFFLAGS, &va_is), "va");
        if (va_is.ifr_flags & IFF_RUNNING) break;
        poll(NULL, 0, 10);
    }
    give(what, va, &at, NULL, &priority);
    poll(&p, 1, 1000);
    take(what, vb, 512, 0);
    only(vb, 0x1234);
    give(what, va, &at, &mark, NULL);
    poll(&p, 1, 100);
    take(what, vb, 512, 0);
    close(va);
}

int main(void) {
    const int mark = 0x1234, high = -2, priority = 5, zero = 0;
    struct sockaddr_in at, other;
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "unshare");
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a sender");
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(ioctl(s, SIOCSIFFLAGS, &lo), "lo");
    options("root");

    int r = receiver(&at);
    give("sent before", s, &at, &mark, &priority);
    take("neither is on", r, 512, MSG_PEEK);
    set(r, SOL_SOCKET, RCVMARK, 1);
    take("the mark is on since", r, 512, MSG_PEEK);
    set(r, SOL_SOCKET, RCVPRIORITY, 1);
    take("both are", r, 512, MSG_PEEK);
    set(r, SOL_SOCKET, RCVMARK, 0);
    take("the priority alone", r, 512, 0);
    set(r, SOL_SOCKET, RCVMARK, 1);

    give("of none", s, &at, NULL, NULL);
    take("of none", r, 512, 0);
    set(s, SOL_SOCKET, SO_MARK, 0x77);
    set(s, SOL_SOCKET, SO_PRIORITY, 3);
    give("the socket's", s, &at, NULL, NULL);
    take("the socket's", r, 512, 0);
    give("a mark", s, &at, &high, NULL);
    take("a mark", r, 512, 0);
    give("a priority", s, &at, NULL, &priority);
    take("a priority", r, 512, 0);
    give("zeros", s, &at, &zero, &zero);
    take("zeros", r, 512, 0);
    set(s, IPPROTO_IP, IP_TOS, 0x10);
    give("after a TOS", s, &at, NULL, NULL);
    take("after a TOS", r, 512, 0);

    /* Beside others, and in little room. */
    set(r, SOL_SOCKET, SO_TIMESTAMP, 1);
    set(r, IPPROTO_IP, IP_PKTINFO, 1);
    set(r, IPPROTO_IP, IP_RECVTTL, 1);
    give("beside others", s, &at, &mark, &priority);
    take("beside others", r, 512, MSG_PEEK);
    set(r, SOL_SOCKET, SO_TIMESTAMP, 0);
    static const size_t rooms[] = {48, 47, 44, 40, 24, 20, 18, 16, 15, 0};
    for (unsigned i = 0; i < COUNT(rooms); i++) {
        char what[32];
        sprintf(what, "room %zu", rooms[i]);
        take(what, r, rooms[i], MSG_PEEK);
    }
    take("all", r, 512, 0);

    /* Corked, in parts of marks of their own. */
    need(connect(s, (struct sockaddr *)&at, sizeof at), "connect");
    set(s, IPPROTO_UDP, 1 /* UDP_CORK */, 1);
    give("a first part", s, NULL, &mark, NULL);
    give("a second", s, NULL, &high, &priority);
    set(s, IPPROTO_UDP, 1, 0);
    take("corked", r, 512, 0);
    set(s, IPPROTO_UDP, 1, 1);
    give("a first part", s, NULL, NULL, NULL);
    set(s, SOL_SOCKET, SO_MARK, 0x88);
    set(s, SOL_SOCKET, SO_PRIORITY, 2);
    give("a second", s, NULL, NULL, NULL);
    set(s, IPPROTO_UDP, 1, 0);
    take("corked, the socket's changed", r, 512, 0);

    /* A filter reads the mark too. */
    int f = receiver(&other);
    only(f, 0x1234);
    give("another mark", s, &other, &high, NULL);
    give("the filter's mark", s, &other, &mark, NULL);
    take("the filter's mark", f, 512, 0);
    take("no more", f, 512, 0);

    /* The error of a datagram to a port of none. */
    int gone = receiver(&other);
    close(gone);
    int e = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "one with errors");
    set(e, IPPROTO_IP, IP_RECVERR, 1);
    set(e, SOL_SOCKET, RCVMARK, 1);
    set(e, SOL_SOCKET, RCVPRIORITY, 1);
    set(e, SOL_SOCKET, SO_MARK, 0x99);
    give("to none", e, &other, NULL, &priority);
    take("its error", e, 512, MSG_ERRQUEUE);

    /* Pairs of AF_UNIX. */
    static const int types[] = {SOCK_DGRAM, SOCK_STREAM, SOCK_SEQPACKET};
    for (unsigned i = 0; i < COUNT(types); i++) {
        int p[2];
        need(socketpair(AF_UNIX, types[i], 0, p), "a pair");
        set(p[1], SOL_SOCKET, RCVMARK, 1);
        set(p[1], SOL_SOCKET, RCVPRIORITY, 1);
        set(p[0], SOL_SOCKET, SO_MARK, 0x55);
        set(p[0], SOL_SOCKET, SO_PRIORITY, 4);
        give("a pair", p[0], NULL, NULL, NULL);
        take("a pair", p[1], 512, 0);
        give("a pair, a mark", p[0], NULL, &mark, &priority);
        take("a pair, a mark", p[1], 512, 0);
        close(p[0]);
        close(p[1]);
    }
    /* A connection, and what it takes of its listener. */
    int l = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "a listener");
    socklen_t len = sizeof at;
    set(l, SOL_SOCKET, RCVMARK, 1);
    set(l, SOL_SOCKET, RCVPRIORITY, 1);
    need(bind(l, (struct sockaddr *)&at, sizeof at) | listen(l, 4), "listen");
    need(getsockname(l, (struct sockaddr *)&at, &len), "its port");
    int c = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), "a client");
    set(c, SOL_SOCKET, SO_MARK, 0x66);
    need(connect(c, (struct sockaddr *)&at, sizeof at), "a connection");
    int a = (int)need(accept(l, NULL, NULL), "accept"), on[2] = {-1, -1};
    for (int k = 0; k < 2; k++) {
        len = 4;
        need(getsockopt(a, SOL_SOCKET, k ? RCVPRIORITY : RCVMARK, &on[k], &len), "the accepted one's");
    }
    printf("accepted: %d %d\n", on[0], on[1]);
    need(write(c, "abc", 3), "write");
    take("a stream", a, 512, 0);

    /* Filters of a stream: a SYN's mark, a segment's, and an answer's. */
    for (int k = 0; k < 2; k++) {
        int t = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), "a stream");
        struct pollfd p = {t, POLLOUT, 0};
        only(l, 0x1234);
        set(l, SOL_SOCKET, SO_MARK, 0x4321);
        if (k) only(t, 0x4321);
        set(t, SOL_SOCKET, SO_MARK, k ? 0x1234 : 0x1235);
        int error = connect(t, (struct sockaddr *)&at, sizeof at) ? errno : 0;
        printf("a mark the listener's filter %s: %d, then %d\n", k ? "takes" : "drops", error, poll(&p, 1, 100));
        if (k) {
            a = (int)need(accept(l, NULL, NULL), "accept");
            len = 4;
            need(getsockopt(a, SOL_SOCKET, SO_MARK, &on[0], &len), "its mark");
            need(write(t, "abc", 3), "write");
            take("bytes of that mark", a, 512, 0);
            need(write(a, "abcd", 4), "write");
            take("an answer", t, 512, 0);
            printf("the accepted one's mark: %#x\n", on[0]);
        }
        close(t);
    }

    /* Across a pair of this namespace's, and one into another's. */
    int here = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "the namespace");
    int vb = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "vb's");
    across("a pair here", here, vb);
    close(vb);
    need(unshare(CLONE_NEWNET), "unshare");
    vb = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "vb's");
    int there = (int)need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "the other namespace");
    need(unshare(CLONE_NEWNET), "unshare");
    across("a pair into another namespace", there, vb);
    need(setns(here, CLONE_NEWNET), "setns");

    need(setresuid(1000, 1000, 1000), "uid");
    int u = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a user's");
    static const int priorities[] = {0, 6, 7, -1};
    r = receiver(&at);
    set(r, SOL_SOCKET, RCVPRIORITY, 1);
    give("a user's mark", u, &at, &zero, NULL);
    for (unsigned i = 0; i < COUNT(priorities); i++) {
        give("a user's priority", u, &at, NULL, &priorities[i]);
        take("a user's priority", r, 512, 0);
    }
    options("a user");
    puts("end");
    return 0;
}
