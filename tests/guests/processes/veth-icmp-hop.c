/* Which next hop of an IPv4 multipath route ICMP's port unreachable takes
   back (so as root): a network namespace with "va" (1000, 10.0.0.1/24)
   and "vc" (1002, 10.1.0.1/24), whose peers "vb" and "vd", in another,
   have 10.0.0.2 and 10.1.0.2, and 10.2.0.1/24 on its lo, which routes
   10.5.0.0/24 back through 10.0.0.1 on vb and 10.1.0.1 on vd by
   net.ipv4.fib_multipath_hash_seed 1. UDP datagrams from 10.5.0.1 go to
   a closed port there through va alone, and which of va and vc takes in
   each error (/proc/net/dev) tells its hop. Linux looks the error's route
   up with the packet it tells of (icmp_route_lookup), so that each
   fib_multipath_hash_policy hashes that packet: its addresses (0), and
   its protocol and ports (1), or the fields named, mixed with no inner
   hash (3, fib_multipath_custom_hash_skb). A connected socket's packets
   carry its random flow hash (sk_set_txhash, skb_set_hash_from_sk), which
   policy 1 takes before all else, so that each such socket's errors take
   one hop of their own, as after a disconnect, which keeps it, and not
   the hops their ports take. (Which hops the sockets take is not
   printed: the differential harness's host gives every socket the same
   random bytes.) IPv6 is
   off, so that nothing else comes in, and no error is rate limited
   (icmp_ratemask). */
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
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* <linux/errqueue.h>'s, which the guests' headers do not have. */
struct sock_extended_err {
    unsigned int ee_errno;
    unsigned char ee_origin, ee_type, ee_code, ee_pad;
    unsigned int ee_info, ee_data;
};

#define NETLINK_ROUTE_ 0
#define RTM_NEWLINK 16
#define RTM_NEWADDR 20
#define RTM_NEWROUTE 24
#define RTM_DELROUTE 25
#define RTM_GETROUTE 26
#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_EXCL 0x200
#define NLM_F_CREATE 0x400
#define IFLA_ADDRESS 1
#define IFLA_IFNAME 3
#define IFLA_LINKINFO 18
#define IFLA_NET_NS_PID 19
#define IFLA_OPERSTATE 16
#define IF_OPER_UP 6
#define IFLA_INFO_KIND 1
#define IFLA_INFO_DATA 2
#define VETH_INFO_PEER 1
#define IFA_LOCAL 2
#define IFA_FLAGS 8
#define IFA_F_NODAD 2
#define RTM_NEWNEIGH 28
#define NDA_DST 1
#define NDA_LLADDR 2
#define NUD_PERMANENT 0x80
#define NLM_F_REPLACE 0x100
#define RTM_DELNEIGH 29
#define IFA_ADDRESS_ 1
#define RTA_DST 1
#define RTA_SRC 2
#define RTA_OIF 4
#define RTA_GATEWAY 5
#define RTA_PREFSRC 7
#define RTA_MULTIPATH 9
#define RTA_METRICS 8
#define RTAX_HOPLIMIT 10
#define VA 1000
#define VB 1001
#define VC 1002
#define VD 1003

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
struct body {
    unsigned char bytes[1024];
    size_t len;
};

static unsigned seq;
/* RTNLGRP_LINK of the first namespace, where va and vc are waited for. */
static int events = -1;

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
/* Sends a request and prints its acknowledgement's error, which it
   gives. */
static int request(int fd, unsigned short type, unsigned short flags, const struct body *b, const char *label) {
    unsigned char buf[4096] = {0};
    struct nl_header *h = (void *)buf;
    h->len = sizeof *h + b->len;
    h->type = type;
    h->flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    h->seq = ++seq;
    memcpy(buf + sizeof *h, b->bytes, b->len);
    struct nl_address kernel = {.family = AF_NETLINK};
    if (sendto(fd, buf, h->len, 0, (void *)&kernel, sizeof kernel) < 0) printf("send=%d\n", -errno);
    for (;;) {
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        if (poll(&ready, 1, 2000) <= 0) {
            printf("%s: no answer\n", label);
            return 1;
        }
        long n = recv(fd, buf, sizeof buf, 0);
        if (n < (long)sizeof *h + 4) return 1;
        if (h->type == 2) {
            int error;
            memcpy(&error, buf + sizeof *h, 4);
            printf("%s: error=%d\n", label, error);
            return error;
        }
    }
}
static void set_link(int fd, int index, int up, const char *label) {
    struct body b = {0};
    info(&b, index, up ? IFF_UP : 0, IFF_UP);
    request(fd, RTM_NEWLINK, 0, &b, label);
}
static void sysctl(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    long r = result(fd < 0 ? fd : write(fd, value, strlen(value)));
    printf("%s=%ld\n", path, r);
    if (fd >= 0) close(fd);
}
static void drain(int fd) {
    static unsigned char buf[65536];
    while (recv(fd, buf, sizeof buf, MSG_DONTWAIT) > 0) {
    }
}
/* Whether `h` tells the device of `index` is up and running
   (IF_OPER_UP). Linux tells that once linkwatch, which may come up to a
   second after the carrier, has put the device's queue in place
   (linkwatch_do_dev: rfc2863_policy, dev_activate, netif_state_change);
   until then what the device sends is dropped (noop_qdisc). The carrier
   alone is told before, as the link comes up. */
static int running(const struct nl_header *h, int index) {
    const unsigned char *body = (const unsigned char *)(h + 1);
    int len = (int)(h->len - sizeof *h), got;
    if (h->type != RTM_NEWLINK) return 0;
    memcpy(&got, body + 4, 4);
    if (got != index) return 0;
    for (int a = 16; a + 4 <= len;) {
        unsigned short alen, kind;
        memcpy(&alen, body + a, 2);
        memcpy(&kind, body + a + 2, 2);
        if (alen < 4 || a + alen > len) break;
        if ((kind & 0x3fff) == IFLA_OPERSTATE && alen >= 5) return body[a + 4] == IF_OPER_UP;
        a += (alen + 3) & ~3;
    }
    return 0;
}
/* Waits, up to 5 s however much else comes, until the monitor `fd` is
   told the device of `index` is up and running. */
static void wait_running(int fd, int index, const char *label) {
    static unsigned char buf[65536];
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long left = 5000 - ((now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000);
        if (left <= 0) break;
        struct pollfd ready = {.fd = fd, .events = POLLIN};
        if (poll(&ready, 1, (int)(left < 1000 ? left : 1000)) <= 0) continue;
        long n;
        while ((n = recv(fd, buf, sizeof buf, MSG_DONTWAIT)) > 0)
            for (long at = 0; at + (long)sizeof(struct nl_header) <= n;) {
                const struct nl_header *h = (const void *)(buf + at);
                if (h->len < sizeof *h || at + h->len > n) break;
                if (running(h, index)) return;
                at += (h->len + 3) & ~3u;
            }
    }
    printf("%s: never came\n", label);
}
static void address4(int fd, int index, const char *ip, int prefix, const char *label) {
    struct body b = {0};
    const unsigned char m[8] = {AF_INET, (unsigned char)prefix, 0, 0, (unsigned char)index,
                                (unsigned char)(index >> 8), 0, 0};
    unsigned char in[4];
    inet_pton(AF_INET, ip, in);
    raw(&b, m, sizeof m);
    put(&b, IFA_LOCAL, in, 4);
    put(&b, IFA_ADDRESS_, in, 4);
    request(fd, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
/* Makes the pair of `a` and, in this process's namespace, `b`. */
static void make_pair(int ctl, int a, const char *name_a, int b, const char *name_b, unsigned char last) {
    struct body m = {0};
    const unsigned char mac_a[6] = {2, 0, 0, 0, 0, last}, mac_b[6] = {2, 0, 0, 0, 0, (unsigned char)(last + 1)};
    info(&m, a, 0, 0);
    put(&m, IFLA_IFNAME, name_a, 3);
    put(&m, IFLA_ADDRESS, mac_a, 6);
    size_t link = begin(&m, IFLA_LINKINFO);
    put(&m, IFLA_INFO_KIND, "veth", 5);
    size_t data = begin(&m, IFLA_INFO_DATA);
    size_t peer = begin(&m, VETH_INFO_PEER);
    info(&m, b, 0, 0);
    put(&m, IFLA_IFNAME, name_b, 3);
    put(&m, IFLA_ADDRESS, mac_b, 6);
    put32(&m, IFLA_NET_NS_PID, (unsigned)getpid());
    end(&m, peer);
    end(&m, data);
    end(&m, link);
    request(ctl, RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &m, "make a pair");
}

/* A next hop of an RTA_MULTIPATH request. */
struct hop {
    const char *via;
    int oif;
    int weight;
};
/* Adds a route to `dst`/24 of the two next hops `hops`, of the preferred
   source `prefsrc` (none for NULL). */
static void route4(int fd, const char *dst, const char *prefsrc, const struct hop *hops, const char *label) {
    struct body b = {0};
    const unsigned char rtm[12] = {AF_INET, 24, 0, 0, 254, 3, 0, 1};
    unsigned char in[4];
    inet_pton(AF_INET, dst, in);
    raw(&b, rtm, sizeof rtm);
    put(&b, RTA_DST, in, 4);
    if (prefsrc) {
        inet_pton(AF_INET, prefsrc, in);
        put(&b, RTA_PREFSRC, in, 4);
    }
    size_t mp = begin(&b, RTA_MULTIPATH);
    for (int i = 0; i < 2; i++) {
        size_t at = b.len;
        unsigned char rtnh[8] = {0, 0, 0, (unsigned char)(hops[i].weight - 1)};
        memcpy(rtnh + 4, &hops[i].oif, 4);
        raw(&b, rtnh, sizeof rtnh);
        inet_pton(AF_INET, hops[i].via, in);
        put(&b, RTA_GATEWAY, in, 4);
        unsigned short len = (unsigned short)(b.len - at);
        memcpy(b.bytes + at, &len, 2);
    }
    end(&b, mp);
    request(fd, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
/* Adds a route to `dst`/24 through `via` on the device of `oif`. */
static void route_via(int fd, const char *dst, const char *via, int oif, const char *label) {
    struct body b = {0};
    const unsigned char rtm[12] = {AF_INET, 24, 0, 0, 254, 3, 0, 1};
    unsigned char in[4];
    raw(&b, rtm, sizeof rtm);
    inet_pton(AF_INET, dst, in);
    put(&b, RTA_DST, in, 4);
    inet_pton(AF_INET, via, in);
    put(&b, RTA_GATEWAY, in, 4);
    put32(&b, RTA_OIF, (unsigned)oif);
    request(fd, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}

#define PORTS 32
#define SEND 1
#define CONNECTED 2
#define DISCONNECTED 3

/* The packets va and vc have taken in, from /proc/net/dev. */
static void taken(long *a, long *c) {
    char line[512];
    *a = *c = -1;
    FILE *f = fopen("/proc/net/dev", "r");
    while (f && fgets(line, sizeof line, f)) {
        char name[32];
        long bytes, packets;
        if (sscanf(line, " %31[^:]: %ld %ld", name, &bytes, &packets) != 3) continue;
        if (!strcmp(name, "va")) *a = packets;
        if (!strcmp(name, "vc")) *c = packets;
    }
    if (f) fclose(f);
}
/* Sends a datagram from `s` (to `to`, or its peer for NULL) and waits up
   to a second for an error to come in: 'a' for va, 'c' for vc, '?' for
   both or none. A connected socket's error is taken (SO_ERROR). */
static char hop(int s, const struct sockaddr_in *to) {
    long a, c, a2, c2;
    taken(&a, &c);
    long r = to ? sendto(s, "x", 1, 0, (const void *)to, sizeof *to) : send(s, "x", 1, 0);
    if (r < 0) return 'e';
    struct timespec start, now, pause = {0, 1000000};
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        taken(&a2, &c2);
        if (a2 + c2 > a + c) break;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000 > 1000) break;
        nanosleep(&pause, NULL);
    }
    /* A connected socket's error comes after the packet is counted. */
    struct pollfd ready = {.fd = s, .events = POLLERR};
    if (!to) poll(&ready, 1, 1000);
    int error = 0;
    socklen_t len = sizeof error;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &error, &len);
    return a2 > a && c2 == c ? 'a' : c2 > c && a2 == a ? 'c' : '?';
}
static int from_port(int port) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons((unsigned short)port)};
    at.sin_addr.s_addr = inet_addr("10.5.0.1");
    int s = socket(AF_INET, SOCK_DGRAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (void *)&at, sizeof at) < 0) printf("bind %d=%d\n", port, -errno);
    return s;
}
/* The hops of the errors of datagrams from ports 7100 on, `how` sent. A
   connected socket sends three, and its line tells whether each socket's
   took one hop, and whether those hops are the ones the ports took when
   last sent with no connect. */
static void errors(int how, const char *label) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    to.sin_addr.s_addr = inet_addr("10.2.0.1");
    static char sent[PORTS + 1];
    char out[PORTS + 1] = {0};
    int same = 0;
    for (int i = 0; i < PORTS; i++) {
        int s = from_port(7100 + i);
        if (how == SEND) {
            out[i] = hop(s, &to);
        } else {
            connect(s, (void *)&to, sizeof to);
            char first = hop(s, NULL), second = hop(s, NULL), third;
            if (how == DISCONNECTED) {
                struct sockaddr none = {.sa_family = AF_UNSPEC};
                connect(s, &none, sizeof none);
                third = hop(s, &to);
            } else {
                third = hop(s, NULL);
            }
            out[i] = first;
            same += first == second && second == third;
        }
        close(s);
    }
    if (how == SEND) {
        memcpy(sent, out, sizeof sent);
        if (label) printf("%s: %s\n", label, out);
    } else if (label) {
        printf("%s: %d of %d the same, %s as their ports' were\n", label, same, PORTS,
               strcmp(out, sent) ? "not" : "just");
    }
}
/* The connected sockets' hops, where they are not random. */
static void connected(const char *label) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    to.sin_addr.s_addr = inet_addr("10.2.0.1");
    char out[PORTS + 1] = {0};
    for (int i = 0; i < PORTS; i++) {
        int s = from_port(7100 + i);
        connect(s, (void *)&to, sizeof to);
        out[i] = hop(s, NULL);
        close(s);
    }
    printf("%s: %s\n", label, out);
}
static void file(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) {
        if (write(fd, value, strlen(value)) < 0) printf("%s: %d\n", path, -errno);
        close(fd);
    }
}
/* The other namespace's policy `policy` and fields `fields`. */
static void policy(int ns, int home, const char *policy, const char *fields) {
    setns(ns, CLONE_NEWNET);
    sysctl("/proc/sys/net/ipv4/fib_multipath_hash_policy", policy);
    if (fields) sysctl("/proc/sys/net/ipv4/fib_multipath_hash_fields", fields);
    setns(home, CLONE_NEWNET);
}

/* veth-hoplimit: the same namespaces with va and vb alone, and 10.2.0.1/24
   and 10.3.0.1/24 on the far lo, routed through 10.0.0.2 with a hoplimit
   metric of 9 and with none. A datagram whose socket has no IP_TTL takes
   its route's metric, else net.ipv4.ip_default_ttl (ip4_dst_hoplimit); one
   with IP_TTL takes that. IP_TTL reads the sysctl, not the metric. The far
   side's IP_RECVTTL tells each one's TTL. */
static int ttl_receiver = -1;
static void route_hops(int fd, const char *dst, const char *via, int oif, unsigned hops, const char *label) {
    struct body b = {0};
    const unsigned char rtm[12] = {AF_INET, 24, 0, 0, 254, 3, 0, 1};
    unsigned char in[4];
    raw(&b, rtm, sizeof rtm);
    inet_pton(AF_INET, dst, in);
    put(&b, RTA_DST, in, 4);
    inet_pton(AF_INET, via, in);
    put(&b, RTA_GATEWAY, in, 4);
    put32(&b, RTA_OIF, (unsigned)oif);
    if (hops) {
        size_t metrics = begin(&b, RTA_METRICS);
        put32(&b, RTAX_HOPLIMIT, hops);
        end(&b, metrics);
    }
    request(fd, RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
/* Sends a datagram from `s` to `ip` port 5000 (none for -1 on a connected
   socket) and prints the TTL the far side took it with. */
static void ttl_to(int s, const char *ip, const char *label) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(5000)};
    long sent;
    if (ip) {
        inet_pton(AF_INET, ip, &to.sin_addr);
        sent = result(sendto(s, "t", 1, 0, (struct sockaddr *)&to, sizeof to));
    } else {
        sent = result(send(s, "t", 1, 0));
    }
    struct pollfd ready = {.fd = ttl_receiver, .events = POLLIN};
    int polled = poll(&ready, 1, 2000);
    char data[4], control[64];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                       .msg_controllen = sizeof control};
    long r = polled > 0 ? result(recvmsg(ttl_receiver, &m, MSG_DONTWAIT)) : -1;
    int ttl = -1;
    for (struct cmsghdr *c = r > 0 ? CMSG_FIRSTHDR(&m) : NULL; c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) memcpy(&ttl, CMSG_DATA(c), sizeof ttl);
    printf("%s: sent=%ld recv=%ld ttl=%d\n", label, sent, r, ttl);
}
static int ttl_of(int s) {
    int v = -9;
    socklen_t len = sizeof v;
    if (getsockopt(s, IPPROTO_IP, IP_TTL, &v, &len)) return -errno;
    return v;
}
static int hoplimit_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address4(far, 1, "10.2.0.1", 24, "add 10.2.0.1/24");
    address4(far, 1, "10.3.0.1", 24, "add 10.3.0.1/24");
    ttl_receiver = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(5000)};
    printf("bind=%ld\n", result(bind(ttl_receiver, (struct sockaddr *)&any, sizeof any)));
    const int on = 1;
    printf("IP_RECVTTL=%ld\n", result(setsockopt(ttl_receiver, IPPROTO_IP, IP_RECVTTL, &on, sizeof on)));
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    route_hops(ctl, "10.2.0.0", "10.0.0.2", VA, 9, "10.2.0.0/24 through va, hoplimit 9");
    route_hops(ctl, "10.3.0.0", "10.0.0.2", VA, 0, "10.3.0.0/24 through va");

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    ttl_to(s, "10.2.0.1", "metric 9");
    ttl_to(s, "10.3.0.1", "no metric");
    printf("IP_TTL reads %d\n", ttl_of(s));
    sysctl("/proc/sys/net/ipv4/ip_default_ttl", "100");
    ttl_to(s, "10.2.0.1", "metric 9, default 100");
    ttl_to(s, "10.3.0.1", "no metric, default 100");
    printf("IP_TTL reads %d\n", ttl_of(s));
    const int own = 33, none = -1;
    setsockopt(s, IPPROTO_IP, IP_TTL, &own, sizeof own);
    ttl_to(s, "10.2.0.1", "IP_TTL 33, metric 9");
    ttl_to(s, "10.3.0.1", "IP_TTL 33");
    setsockopt(s, IPPROTO_IP, IP_TTL, &none, sizeof none);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(5000)};
    inet_pton(AF_INET, "10.2.0.1", &to.sin_addr);
    printf("connect=%ld\n", result(connect(c, (struct sockaddr *)&to, sizeof to)));
    ttl_to(c, NULL, "connected, metric 9");
    printf("connected IP_TTL reads %d\n", ttl_of(c));
    return 0;
}

/* veth-pktinfo: the same namespaces with va and vb alone, 10.2.0.1/24 on
   the far lo routed through 10.0.0.2, and the far side's socket on port
   5000 in 224.1.2.3 on vb. IP_PKTINFO gives the device a datagram came in
   on and, for a unicast one, its destination as the address that answers
   it; for a broadcast or a group the source of the route back to its
   sender (fib_compute_spec_dst). One to this namespace's own address of va
   comes in on lo, but reads va, its route's (inet_iif). IP_RECVORIGDSTADDR
   gives the destination. */
static void came(int r, const char *label) {
    struct pollfd ready = {.fd = r, .events = POLLIN};
    int polled = poll(&ready, 1, 2000);
    char data[4], control[128];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                       .msg_controllen = sizeof control};
    long n = polled > 0 ? result(recvmsg(r, &m, MSG_DONTWAIT)) : -1;
    printf("%s: recv=%ld", label, n);
    for (struct cmsghdr *h = n > 0 ? CMSG_FIRSTHDR(&m) : NULL; h; h = CMSG_NXTHDR(&m, h)) {
        char a[INET_ADDRSTRLEN], b[INET_ADDRSTRLEN];
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo p;
            memcpy(&p, CMSG_DATA(h), sizeof p);
            inet_ntop(AF_INET, &p.ipi_spec_dst, a, sizeof a);
            inet_ntop(AF_INET, &p.ipi_addr, b, sizeof b);
            printf(" [pktinfo ifindex=%d spec_dst=%s addr=%s]", p.ipi_ifindex, a, b);
        } else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_ORIGDSTADDR) {
            struct sockaddr_in o;
            memcpy(&o, CMSG_DATA(h), sizeof o);
            inet_ntop(AF_INET, &o.sin_addr, a, sizeof a);
            printf(" [origdst %s:%d]", a, ntohs(o.sin_port));
        } else {
            printf(" [%d %d]", h->cmsg_level, h->cmsg_type);
        }
    }
    printf("\n");
}
static void send_to(int s, const char *ip, int port, const char *label) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &to.sin_addr);
    printf("%s: sent=%ld\n", label, result(sendto(s, "p", 1, 0, (struct sockaddr *)&to, sizeof to)));
}
static int pktinfo_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address4(far, 1, "10.2.0.1", 24, "add 10.2.0.1/24");
    const int on = 1;
    int r = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = htons(5000)};
    printf("bind=%ld\n", result(bind(r, (struct sockaddr *)&any, sizeof any)));
    printf("IP_PKTINFO=%ld\n", result(setsockopt(r, IPPROTO_IP, IP_PKTINFO, &on, sizeof on)));
    printf("IP_RECVORIGDSTADDR=%ld\n", result(setsockopt(r, IPPROTO_IP, IP_RECVORIGDSTADDR, &on, sizeof on)));
    struct ip_mreqn group = {.imr_ifindex = VB};
    inet_pton(AF_INET, "224.1.2.3", &group.imr_multiaddr);
    printf("join=%ld\n", result(setsockopt(r, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group, sizeof group)));
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    route_hops(ctl, "10.2.0.0", "10.0.0.2", VA, 0, "10.2.0.0/24 through va");
    int own = socket(AF_INET, SOCK_DGRAM, 0);
    any.sin_port = htons(5001);
    printf("bind=%ld\n", result(bind(own, (struct sockaddr *)&any, sizeof any)));
    printf("IP_PKTINFO=%ld\n", result(setsockopt(own, IPPROTO_IP, IP_PKTINFO, &on, sizeof on)));

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("SO_BROADCAST=%ld\n", result(setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on)));
    struct ip_mreqn out = {.imr_ifindex = VA};
    printf("IP_MULTICAST_IF=%ld\n", result(setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &out, sizeof out)));
    send_to(s, "10.0.0.2", 5000, "to 10.0.0.2");
    came(r, "  far");
    send_to(s, "10.2.0.1", 5000, "to 10.2.0.1");
    came(r, "  far");
    send_to(s, "10.0.0.255", 5000, "to 10.0.0.255");
    came(r, "  far");
    send_to(s, "224.1.2.3", 5000, "to 224.1.2.3");
    came(r, "  far");
    send_to(s, "10.0.0.1", 5001, "to 10.0.0.1, va's own");
    came(own, "  here");
    send_to(s, "127.0.0.1", 5001, "to 127.0.0.1");
    came(own, "  here");
    return 0;
}

/* After a poll that an error ended, waits until the kernel is done with that
   error. __udp4_lib_err, for a socket with IP_RECVERR, queues it, which wakes
   the poll, and only then makes it the pending error, so that SO_ERROR read at
   once on another CPU could still be 0. Both are in one softirq, and
   MEMBARRIER_CMD_GLOBAL waits for the softirqs that run to end
   (synchronize_rcu). */
static void settle(void) {
    long r = result(syscall(SYS_membarrier, 1, 0, 0));
    if (r) printf("membarrier=%ld\n", r);
}
/* veth-recverr: ICMP's port unreachable across a veth pair, from the
   namespace whose address the datagram was to, comes back to a socket that
   asked for IP_RECVERR and is queued, named by that destination, with
   that address as its offender (__udp4_lib_err, ip_recv_error); a
   datagram too long for any packet queues a local EMSGSIZE with the MTU of
   the route's device (ip_local_error). The ICMP errors stay under the rate
   Linux lets go to one peer (icmp_ratelimit). */
static void errq(int s, const char *label) {
    struct pollfd p = {s, POLLIN, 0};
    int polled = poll(&p, 1, 1000);
    settle();
    char data[64], control[128];
    struct sockaddr_in name;
    memset(&name, 0, sizeof name);
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = control, .msg_controllen = sizeof control};
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE));
    printf("  %s: poll=%d revents=%#x recv=%ld", label, polled, p.revents, n);
    if (n < 0) {
        printf("\n");
        return;
    }
    char a[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &name.sin_addr, a, sizeof a);
    printf(" flags=%#x namelen=%u name=%s:%d\n", m.msg_flags, m.msg_namelen, a, ntohs(name.sin_port));
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        struct sock_extended_err e;
        struct sockaddr_in o;
        memcpy(&e, CMSG_DATA(h), sizeof e);
        memcpy(&o, CMSG_DATA(h) + sizeof e, sizeof o);
        inet_ntop(AF_INET, &o.sin_addr, a, sizeof a);
        printf("    [%d %d len=%zu] errno=%u origin=%u type=%u code=%u info=%u offender=%d %s\n",
               h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len, e.ee_errno, e.ee_origin, e.ee_type,
               e.ee_code, e.ee_info, o.sin_family, a);
    }
}
static int recverr_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address4(far, 1, "10.2.0.1", 24, "add 10.2.0.1/24");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    route_hops(ctl, "10.2.0.0", "10.0.0.2", VA, 0, "10.2.0.0/24 through va");
    const int on = 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("IP_RECVERR=%ld\n", result(setsockopt(s, IPPROTO_IP, IP_RECVERR, &on, sizeof on)));
    send_to(s, "10.0.0.2", 9, "to 10.0.0.2:9");
    errq(s, "MSG_ERRQUEUE");
    send_to(s, "10.2.0.1", 9, "to 10.2.0.1:9");
    errq(s, "MSG_ERRQUEUE");
    static char big[65508];
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.0.2", &to.sin_addr);
    printf("65508 bytes: sent=%ld\n", result(sendto(s, big, sizeof big, 0, (struct sockaddr *)&to, sizeof to)));
    errq(s, "MSG_ERRQUEUE");
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    printf("connect=%ld\n", result(connect(c, (struct sockaddr *)&to, sizeof to)));
    printf("send=%ld\n", result(send(c, "c", 1, 0)));
    errq(c, "not asked");
    int e = 0;
    socklen_t len = sizeof e;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &len);
    printf("  SO_ERROR=%d\n", e);
    return 0;
}

/* veth-unreachable: a datagram to a neighbour nobody answers ARP for waits
   for it, and once ARP gives up, 3 seconds after its first request, ICMP's
   host unreachable comes back from this namespace itself for each datagram
   that waited (neigh_invalidate, ipv4_link_failure). A socket that asked for
   IP_RECVERR queues it and takes it as its pending error; for any other it
   is no hard error, connected or not (__udp4_lib_err). A neighbour
   resolved while datagrams wait sends them then (__neigh_update), with no
   error, even if it is deleted before ARP would have given up, and even
   one whose socket was closed meanwhile. With the loopback down, the error
   has no way back. */
static long since(const struct timespec *t) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - t->tv_sec) * 1000 + (now.tv_nsec - t->tv_nsec) / 1000000;
}
static void datagram(int s, const char *ip, size_t len, const char *label) {
    static char payload[600];
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, ip, &to.sin_addr);
    printf("%s: sent=%ld\n", label,
           result(sendto(s, payload, len, 0, (struct sockaddr *)&to, sizeof to)));
}
/* Polls `s` for up to 5 seconds, giving the whole seconds waited. */
static void waited(int s, const char *label) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    struct pollfd p = {s, POLLIN, 0};
    int polled = poll(&p, 1, 5000);
    printf("  %s: poll=%d revents=%#x after %lds\n", label, polled, p.revents, since(&t) / 1000);
    settle();
}
static void pending_error(int s) {
    int e = 0;
    socklen_t len = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len);
    printf("  SO_ERROR=%d\n", e);
}
static void unreached(int s, const char *label) {
    char data[1024], control[128];
    struct sockaddr_in name;
    memset(&name, 0, sizeof name);
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {.msg_name = &name, .msg_namelen = sizeof name, .msg_iov = &iov, .msg_iovlen = 1,
                       .msg_control = control, .msg_controllen = sizeof control};
    long n = result(recvmsg(s, &m, MSG_ERRQUEUE | MSG_DONTWAIT));
    printf("  %s: recv=%ld", label, n);
    if (n < 0) {
        printf("\n");
        return;
    }
    char a[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &name.sin_addr, a, sizeof a);
    printf(" flags=%#x namelen=%u name=%s:%d\n", m.msg_flags, m.msg_namelen, a, ntohs(name.sin_port));
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        struct sock_extended_err e;
        struct sockaddr_in o;
        memcpy(&e, CMSG_DATA(h), sizeof e);
        memcpy(&o, CMSG_DATA(h) + sizeof e, sizeof o);
        inet_ntop(AF_INET, &o.sin_addr, a, sizeof a);
        printf("    [%d %d len=%zu] errno=%u origin=%u type=%u code=%u info=%u data=%u offender=%d %s:%d\n",
               h->cmsg_level, h->cmsg_type, (size_t)h->cmsg_len, e.ee_errno, e.ee_origin, e.ee_type,
               e.ee_code, e.ee_info, e.ee_data, o.sin_family, a, ntohs(o.sin_port));
    }
}
/* Makes `ip` a permanent neighbour of the device of `index`, at the link
   address 02:00:00:00:00:`last`. */
static void neighbour4(int fd, int index, const char *ip, unsigned char last, const char *label) {
    struct body b = {0};
    unsigned char m[12] = {AF_INET, 0, 0, 0, (unsigned char)index, (unsigned char)(index >> 8), 0, 0,
                           NUD_PERMANENT, 0, 0, 0};
    const unsigned char mac[6] = {2, 0, 0, 0, 0, last};
    unsigned char in[4];
    inet_pton(AF_INET, ip, in);
    raw(&b, m, sizeof m);
    put(&b, NDA_DST, in, 4);
    put(&b, NDA_LLADDR, mac, 6);
    request(fd, RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, &b, label);
}
/* Deletes the neighbour `ip` of the device of `index`. */
static void forget4(int fd, int index, const char *ip, const char *label) {
    struct body b = {0};
    const unsigned char m[12] = {AF_INET, 0, 0, 0, (unsigned char)index, (unsigned char)(index >> 8)};
    unsigned char in[4];
    inet_pton(AF_INET, ip, in);
    raw(&b, m, sizeof m);
    put(&b, NDA_DST, in, 4);
    request(fd, RTM_DELNEIGH, 0, &b, label);
}
/* Sends `count` datagrams of `len` bytes, each numbered in its first two
   bytes, from a fresh socket to `ip`, whose neighbour nobody answers yet.
   Then vb takes `ip`, `r` binds it, and va learns vb's link address for
   it: what waited comes to `r`, which counts it. Those that wait are
   counted by their buffers' truesize, up to unres_qlen_bytes, the oldest
   dropped (__neigh_event_send). One longer than the MTU waits as its
   fragments, each dropped on its own: one whose first fragments went still
   sends the rest as its neighbour resolves, which va counts, and never
   comes. */
/* The field `field` (from 0) of va's line of /proc/net/dev. */
static long va_stat(int field) {
    char line[512];
    long value = -1;
    FILE *f = fopen("/proc/net/dev", "r");
    while (f && fgets(line, sizeof line, f)) {
        char name[32];
        long n[10];
        if (sscanf(line, " %31[^:]: %ld %ld %ld %ld %ld %ld %ld %ld %ld %ld", name, &n[0], &n[1], &n[2],
                   &n[3], &n[4], &n[5], &n[6], &n[7], &n[8], &n[9]) == 11 &&
            !strcmp(name, "va"))
            value = n[field];
    }
    if (f) fclose(f);
    return value;
}
/* The packets va has sent. */
static long va_sent(void) { return va_stat(9); }
static void burst(int ctl, int far, int r, const char *ip, size_t len, int count) {
    static unsigned char payload[3000];
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, ip, &to.sin_addr);
    int sent = 0;
    for (int i = 0; i < count; i++) {
        payload[0] = (unsigned char)i;
        payload[1] = (unsigned char)(i >> 8);
        if (sendto(s, payload, len, 0, (struct sockaddr *)&to, sizeof to) == (long)len) sent++;
    }
    printf("%d datagrams of %zu bytes to %s: %d sent\n", count, len, ip, sent);
    address4(far, VB, ip, 24, "  vb takes it");
    struct sockaddr_in at = to;
    printf("  bind=%ld\n", result(bind(r, (struct sockaddr *)&at, sizeof at)));
    long before = va_sent();
    neighbour4(ctl, VA, ip, 0x0b, "  at vb's link address");
    printf("  va sent %ld packets\n", va_sent() - before);
    unsigned char data[3000];
    int came = 0, first = -1, last = -1;
    struct pollfd p = {r, POLLIN, 0};
    while (poll(&p, 1, 1000) > 0) {
        long n = recv(r, data, sizeof data, MSG_DONTWAIT);
        if (n < 0) break;
        int i = n >= 2 ? data[0] | data[1] << 8 : data[0];
        if (first < 0) first = i;
        last = i;
        came++;
    }
    printf("  came=%d first=%d last=%d\n", came, first, last);
    close(s);
}
static int unreachable_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    int t = socket(AF_INET, SOCK_DGRAM, 0);
    /* Room for all that may wait for a neighbour. */
    int many[3], room = 400000;
    for (int i = 0; i < 3; i++) {
        many[i] = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(many[i], SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    }
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    const int on = 1;

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("IP_RECVERR=%ld\n", result(setsockopt(s, IPPROTO_IP, IP_RECVERR, &on, sizeof on)));
    datagram(s, "10.0.0.9", 1, "to 10.0.0.9");
    unreached(s, "at once");
    waited(s, "then");
    unreached(s, "MSG_ERRQUEUE");
    pending_error(s);
    datagram(s, "10.0.0.9", 1, "to 10.0.0.9 again, its neighbour failed");
    waited(s, "then");
    pending_error(s);
    unreached(s, "MSG_ERRQUEUE");
    datagram(s, "10.0.0.8", 600, "600 bytes to 10.0.0.8");
    datagram(s, "10.0.0.8", 2, "2 more bytes to 10.0.0.8");
    waited(s, "then");
    unreached(s, "MSG_ERRQUEUE");
    pending_error(s);
    unreached(s, "MSG_ERRQUEUE");
    pending_error(s);
    unreached(s, "MSG_ERRQUEUE");

    /* Those no error comes to wait together, for 4 seconds. */
    int quiet = socket(AF_INET, SOCK_DGRAM, 0);
    datagram(quiet, "10.0.0.7", 1, "not asked, to 10.0.0.7");
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.0.6", &to.sin_addr);
    printf("connect to 10.0.0.6=%ld\n", result(connect(c, (struct sockaddr *)&to, sizeof to)));
    printf("not asked, connected: send=%ld\n", result(send(c, "c", 1, 0)));
    /* Resolved while it waits, it goes then, and nothing comes back. */
    datagram(s, "10.0.0.4", 1, "to 10.0.0.4");
    neighbour4(ctl, VA, "10.0.0.4", 0x44, "10.0.0.4 permanent meanwhile");
    /* Resolved as vb asks for va's address from one of its own that it
       has meanwhile, it comes there then; deleted after, it has gone, and
       nothing comes back either. */
    datagram(s, "10.0.0.3", 1, "to 10.0.0.3");
    address4(far, VB, "10.0.0.3", 24, "add 10.0.0.3 to vb");
    struct sockaddr_in three = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.0.3", &three.sin_addr);
    printf("bind to 10.0.0.3:9=%ld\n", result(bind(t, (struct sockaddr *)&three, sizeof three)));
    struct sockaddr_in one = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.0.1", &one.sin_addr);
    printf("from 10.0.0.3 to 10.0.0.1: sent=%ld\n",
           result(sendto(t, "t", 1, 0, (struct sockaddr *)&one, sizeof one)));
    came(t, "  at 10.0.0.3");
    forget4(ctl, VA, "10.0.0.3", "delete 10.0.0.3 then");
    /* That of a socket closed while it waits goes as well once its
       neighbour resolves, here as vb's link address. */
    int gone = socket(AF_INET, SOCK_DGRAM, 0);
    datagram(gone, "10.0.0.3", 1, "to 10.0.0.3 again");
    printf("close=%ld\n", result(close(gone)));
    neighbour4(ctl, VA, "10.0.0.3", 0x0b, "10.0.0.3 at vb meanwhile");
    came(t, "  at 10.0.0.3");
    forget4(ctl, VA, "10.0.0.3", "delete 10.0.0.3 again");
    struct pollfd all[3] = {{quiet, POLLIN, 0}, {c, POLLIN, 0}, {s, POLLIN, 0}};
    printf("  then: poll=%d revents=%#x %#x %#x\n", poll(all, 3, 4000), all[0].revents, all[1].revents,
           all[2].revents);
    settle();
    pending_error(quiet);
    pending_error(c);
    printf("send again=%ld\n", result(send(c, "c", 1, 0)));
    pending_error(s);
    unreached(s, "MSG_ERRQUEUE");

    burst(ctl, far, many[0], "10.0.0.12", 1, 300);
    burst(ctl, far, many[1], "10.0.0.13", 1000, 150);
    burst(ctl, far, many[2], "10.0.0.14", 3000, 40);

    set_link(ctl, 1, 0, "down lo");
    datagram(s, "10.0.0.5", 1, "lo down, to 10.0.0.5");
    struct pollfd lo_down = {s, POLLIN, 0};
    printf("  then: poll=%d revents=%#x\n", poll(&lo_down, 1, 4000), lo_down.revents);
    pending_error(s);
    unreached(s, "MSG_ERRQUEUE");
    return 0;
}

/* veth-icmp-limit: ICMP's port unreachable from a namespace goes to one
   address six at once, then one a second (icmp_ratelimit, 1000 ms by
   default; inet_peer_xrlim_allow), as va counts the errors it takes in
   (/proc/net/dev). With icmp_ratelimit 0 the namespace's credits alone
   hold them back (icmp_msgs_burst, each error taking up to two), which
   these errors stay under whether it is 7.0's 50 or Linux master's 10000;
   the defaults of it and of icmp_msgs_per_sec, which differ so, are left to
   the unit tests; with icmp_ratemask 0 nothing does. Each end
   knows the other's link address and IPv6 is off, so that nothing else
   comes in. */
static void closed_port(int s, int count, const char *label) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    inet_pton(AF_INET, "10.0.0.2", &to.sin_addr);
    long before = va_stat(1);
    int sent = 0;
    for (int i = 0; i < count; i++)
        if (sendto(s, "x", 1, 0, (struct sockaddr *)&to, sizeof to) == 1) sent++;
    usleep(100000);
    printf("%s: %d sent, va took %ld\n", label, sent, va_stat(1) - before);
}
static void show(const char *path) {
    char value[64] = "";
    int fd = open(path, O_RDONLY);
    long n = result(fd < 0 ? fd : read(fd, value, sizeof value - 1));
    if (n > 0) value[n] = 0;
    printf("%s: %s", path, n > 0 ? value : "(none)\n");
    if (fd >= 0) close(fd);
}
static int limit_rows(void) {
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    int far_ns = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    show("/proc/sys/net/ipv4/icmp_ratelimit");
    show("/proc/sys/net/ipv4/icmp_ratemask");
    show("/proc/sys/net/ipv6/icmp/ratelimit");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    neighbour4(ctl, VA, "10.0.0.2", 0x0b, "vb's link address on va");
    neighbour4(far, VB, "10.0.0.1", 0x0a, "va's link address on vb");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    closed_port(s, 10, "10 to a closed port");
    sleep(1);
    closed_port(s, 3, "a second later, 3 more");
    printf("setns=%ld\n", result(setns(far_ns, CLONE_NEWNET)));
    sysctl("/proc/sys/net/ipv4/icmp_ratelimit", "0");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    closed_port(s, 10, "icmp_ratelimit 0: 10 more");
    printf("setns=%ld\n", result(setns(far_ns, CLONE_NEWNET)));
    sysctl("/proc/sys/net/ipv4/icmp_ratelimit", "1000");
    sysctl("/proc/sys/net/ipv4/icmp_ratemask", "0");
    show("/proc/sys/net/ipv4/icmp_ratelimit");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    closed_port(s, 10, "icmp_ratemask 0: 10 more");
    return 0;
}

static void address6(int fd, int index, const char *ip, const char *label) {
    struct body b = {0};
    const unsigned char m[8] = {AF_INET6, 64, IFA_F_NODAD, 0, (unsigned char)index, (unsigned char)(index >> 8), 0, 0};
    unsigned char in[16];
    inet_pton(AF_INET6, ip, in);
    raw(&b, m, sizeof m);
    put(&b, IFA_LOCAL, in, 16);
    put32(&b, IFA_FLAGS, IFA_F_NODAD);
    request(fd, RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &b, label);
}
/* SO_ERROR of a connecting TCP socket that a poll found ended. tcp_v4_err
   queues the error, which wakes the poll, and only then makes it the pending
   one, all under the socket's lock, which TCP_INFO takes too: once that is
   read, the error is in place. It waits for nothing else, so that what is to
   be done at a time is not late. */
static int connect_error(int fd) {
    struct tcp_info info;
    socklen_t size = sizeof info;
    int error = 0;
    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size);
    size = sizeof error;
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size);
    return error;
}
/* Connections to addresses nobody answers ARP or neighbour discovery for:
   when each fails, and with what. Those made while the neighbour is
   resolving fail with it, whatever began that; one made after begins it
   again. A socket whose IP_MINTTL or IPV6_MINHOPCOUNT is more than the
   error's own goes on, and its next SYN begins it again or waits with the
   others: "goes on" tells of one by when the next connection fails. */
static int together_rows(void) {
    enum { CONNECT, DATAGRAM, DEAF };
    static const struct {
        int at;
        const char *ip;
        int how;
    } all[] = {
        {0, "10.0.0.9", CONNECT},
        {0, "2001:db8::9", CONNECT},
        {0, "10.0.0.7", DATAGRAM},
        {0, "2001:db8::7", DATAGRAM},
        {500, "10.0.0.8", DATAGRAM},
        {500, "2001:db8::8", DATAGRAM},
        {500, "10.0.0.7", DEAF},
        {500, "2001:db8::7", DEAF},
        {1000, "10.0.0.9", CONNECT},
        {1000, "2001:db8::9", CONNECT},
        {2000, "10.0.0.9", CONNECT},
        {2000, "2001:db8::9", CONNECT},
        {2000, "10.0.0.8", CONNECT},
        {2000, "2001:db8::8", CONNECT},
        {5000, "10.0.0.7", CONNECT},
        {5000, "2001:db8::7", CONNECT},
        /* A SYN sent again as the neighbour gives up, 3 seconds in, may ask
           for it anew: these come after that has ended too. */
        {6500, "10.0.0.9", CONNECT},
        {6500, "2001:db8::9", CONNECT},
    };
    enum { COUNT = sizeof all / sizeof *all, END = 10500 };
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address6(ctl, VA, "2001:db8::1", "add va's IPv6 address");
    address6(far, VB, "2001:db8::2", "add vb's IPv6 address");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));

    struct pollfd polls[COUNT];
    long began[COUNT], ended[COUNT];
    int error[COUNT];
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (int next = 0;;) {
        long now = since(&start);
        for (; next < COUNT && all[next].at <= now; next++) {
            int v6 = strchr(all[next].ip, ':') != NULL;
            int fd = socket(v6 ? AF_INET6 : AF_INET, (all[next].how == DATAGRAM ? SOCK_DGRAM : SOCK_STREAM) | SOCK_NONBLOCK, 0);
            const int least = 255;
            if (all[next].how == DEAF)
                printf("deaf=%ld\n", result(setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? 73 : 21, &least, sizeof least)));
            struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
            struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = htons(9)};
            inet_pton(v6 ? AF_INET6 : AF_INET, all[next].ip, v6 ? (void *)&to6.sin6_addr : (void *)&to.sin_addr);
            const struct sockaddr *name = v6 ? (void *)&to6 : (void *)&to;
            socklen_t size = v6 ? sizeof to6 : sizeof to;
            long r = result(all[next].how == DATAGRAM ? sendto(fd, "d", 1, 0, name, size) : connect(fd, name, size));
            printf("%s %s at %d: %ld\n", all[next].how == DATAGRAM ? "datagram" : "connect", all[next].ip, all[next].at, r);
            polls[next] = (struct pollfd){all[next].how == DATAGRAM ? -1 : fd, POLLOUT, 0};
            began[next] = now;
            ended[next] = -1;
            error[next] = 0;
        }
        if (now >= END) break;
        long until = (next < COUNT ? all[next].at : END) - now;
        if (poll(polls, (nfds_t)next, (int)until) <= 0) continue;
        for (int i = 0; i < next; i++) {
            if (polls[i].fd < 0 || !polls[i].revents) continue;
            ended[i] = since(&start);
            error[i] = connect_error(polls[i].fd);
            polls[i].fd = -1;
        }
    }
    for (int i = 0; i < COUNT; i++) {
        if (all[i].how == DATAGRAM) continue;
        printf("%s %s at %d: ", all[i].how == DEAF ? "goes on," : "connect", all[i].ip, all[i].at);
        /* Linux's timers run late, never early. */
        if (ended[i] < 0)
            printf("still connecting\n");
        else
            printf("error=%d at %ld\n", error[i], ended[i] / 500 * 500);
        if (began[i] - all[i].at >= 250) printf("  begun late, at %ld\n", began[i]);
    }
    return 0;
}

/* Adds (RTM_NEWROUTE) or deletes the route to `dst`, of one address, through
   `via` on va. */
static void route_to(int fd, unsigned short type, const char *dst, const char *via, const char *label) {
    struct body b = {0};
    int family = strchr(dst, ':') ? AF_INET6 : AF_INET;
    size_t size = family == AF_INET6 ? 16 : 4;
    const unsigned char rtm[12] = {(unsigned char)family, (unsigned char)(size * 8), 0, 0, 254, 3, 0, 1};
    unsigned char in[16];
    raw(&b, rtm, sizeof rtm);
    inet_pton(family, dst, in);
    put(&b, RTA_DST, in, size);
    if (via) {
        inet_pton(family, via, in);
        put(&b, RTA_GATEWAY, in, size);
    }
    put32(&b, RTA_OIF, via ? VA : 1);
    request(fd, type, type == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_EXCL : 0, &b, label);
}
/* vb has `ip` too. */
static void vb_has(int fd, const char *ip) {
    if (strchr(ip, ':'))
        address6(fd, VB, ip, "vb's address");
    else
        address4(fd, VB, ip, 24, "vb's address");
}
/* va's neighbour `ip` is at 02:00:00:00:00:`last`, for good. */
static void at_address(int fd, const char *ip, unsigned char last) {
    struct body b = {0};
    int family = strchr(ip, ':') ? AF_INET6 : AF_INET;
    const unsigned char n[12] = {(unsigned char)family, 0, 0, 0, VA & 0xff, VA >> 8, 0, 0, NUD_PERMANENT};
    const unsigned char mac[6] = {2, 0, 0, 0, 0, last};
    unsigned char in[16];
    raw(&b, n, sizeof n);
    inet_pton(family, ip, in);
    put(&b, NDA_DST, in, family == AF_INET6 ? 16 : 4);
    put(&b, NDA_LLADDR, mac, 6);
    request(fd, RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE, &b, "va's neighbour");
}
/* It is vb. */
static void at_vb(int fd, const char *ip) {
    at_address(fd, ip, 0x0b);
}
/* The packets of this namespace that found no route, of a family. */
static long no_routes(int v6) {
    static const char name[] = "OutNoRoutes";
    char line[2][2048];
    FILE *f = fopen(v6 ? "/proc/net/snmp6" : "/proc/net/snmp", "r");
    long count = -1;
    if (!f) return -1;
    if (v6) {
        while (fgets(line[0], sizeof line[0], f))
            if (sscanf(line[0], "Ip6OutNoRoutes %ld", &count) == 1) break;
    } else if (fgets(line[0], sizeof line[0], f) && fgets(line[1], sizeof line[1], f)) {
        char *names, *counts;
        char *item = strtok_r(line[0], " \n", &names), *value = strtok_r(line[1], " \n", &counts);
        for (; item && value; item = strtok_r(NULL, " \n", &names), value = strtok_r(NULL, " \n", &counts))
            if (!strcmp(item, name)) count = atol(value);
    }
    fclose(f);
    return count;
}
/* A TCP socket that listens on `port` of every address of both families. */
static void listens(int port) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 at = {.sin6_family = AF_INET6, .sin6_port = htons((unsigned short)port)};
    long bound = result(bind(fd, (void *)&at, sizeof at));
    printf("listens on %d: %ld %ld\n", port, bound, result(listen(fd, 16)));
}
/* TCP's segments sent again by this namespace. */
static long sent_again(void) {
    long count = -1;
    char line[1024];
    FILE *f = fopen("/proc/net/snmp", "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) sscanf(line, "Tcp: %*d %*d %*d %*d %*d %*d %*d %*d %*d %*d %*d %ld", &count);
    fclose(f);
    return count;
}
/* A SYN by a route through lo, which IPv4 loses and IPv6 rejects, whose
   route then takes `gateway`, half a second later; and one that `lost`
   loses, whose route then goes through lo. */
static void lo_rows(int ctl, const char *lost[2], const char *gateway[2]) {
    static const char *ends[2][2] = {{"10.9.6.9", "2001:db8:9:6::9"}, {"10.9.7.9", "2001:db8:9:7::9"}};
    int fds[2][2];
    long before = sent_again();
    for (int into = 0; into < 2; into++)
        for (int v6 = 0; v6 < 2; v6++)
            route_to(ctl, RTM_NEWROUTE, ends[into][v6], into ? lost[v6] : NULL, "a route");
    for (int into = 0; into < 2; into++)
        for (int v6 = 0; v6 < 2; v6++) {
            struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
            struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = to.sin_port};
            int fd = fds[into][v6] = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
            inet_pton(v6 ? AF_INET6 : AF_INET, ends[into][v6], v6 ? (void *)&to6.sin6_addr : (void *)&to.sin_addr);
            printf("%s: connect=%ld\n", ends[into][v6],
                   result(connect(fd, v6 ? (void *)&to6 : (void *)&to, v6 ? sizeof to6 : sizeof to)));
        }
    for (int step = 0; step < 2; step++) {
        usleep(step ? 1000000 : 500000);
        for (int into = 0; into < 2; into++)
            for (int v6 = 0; v6 < 2; v6++) {
                if (step == 0) {
                    route_to(ctl, RTM_DELROUTE, ends[into][v6], into ? lost[v6] : NULL, "delete the route");
                    route_to(ctl, RTM_NEWROUTE, ends[into][v6], into ? NULL : gateway[v6], "another");
                    continue;
                }
                struct pollfd p = {fds[into][v6], POLLOUT, 0};
                int error = 0, ready = poll(&p, 1, 0);
                socklen_t size = sizeof error;
                getsockopt(p.fd, SOL_SOCKET, SO_ERROR, &error, &size);
                printf("%s: ready=%d error=%d\n", ends[into][v6], ready, error);
            }
    }
    printf("RetransSegs=%ld\n", sent_again() - before);
}
/* What becomes of a connection whose SYN waits for a neighbour nobody
   answers for, of each family:
   - "gateway": its route takes another gateway, and then the first
     resolves: the SYN goes to that at once;
   - "route": the host unreachable is not taken notice of (IP_MINTTL,
     IPV6_MINHOPCOUNT), and the next SYN finds no route, but the one after
     does;
   - "dropped": the same, and the neighbour resolves before the next SYN,
     which alone goes: the first went with the neighbour;
   - "reset": the same, and a reset of too low a TTL answers the next SYN,
     which changes nothing: the one after opens the connection.
   And of one whose SYN is lost, sent to a link address nothing has:
   - "lost": its route takes another gateway, which the next SYN goes to;
   - "moved": its neighbour gets its right address;
   - "gone": it has no route for its next three SYNs, but one after;
   - "late": as "lost", but the SYN lost is one sent again after a host
     unreachable that is not taken notice of.
   "route", "dropped" and "reset" begin half a second after a datagram has asked for the
   neighbour, so that no SYN sent again comes as that gives up. Linux's
   timers run late, never early, so times are given in half seconds. */
static int syn_waits_rows(void) {
    enum { GATEWAY, ROUTE, DROPPED, RESET, LOST, MOVED, GONE, LATE, KINDS, END = 6000 };
    static const char *names[] = {"gateway", "route", "dropped", "reset", "lost", "moved", "gone", "late"};
    /* The neighbour each waits for, and where each goes. */
    static const char *hops[2][KINDS] = {
        {"10.0.0.21", "10.0.0.23", "10.0.0.24", "10.0.0.25", "10.0.0.26", "10.0.0.27", "10.0.0.28", "10.0.0.29"},
        {"2001:db8::21", "2001:db8::23", "2001:db8::24", "2001:db8::25", "2001:db8::26", "2001:db8::27", "2001:db8::28",
         "2001:db8::29"}};
    static const char *ends[2][KINDS] = {
        {"10.9.1.9", "10.9.2.9", "10.0.0.24", "10.0.0.25", "10.9.3.9", "10.0.0.27", "10.9.4.9", "10.9.5.9"},
        {"2001:db8:9:1::9", "2001:db8:9:2::9", "2001:db8::24", "2001:db8::25", "2001:db8:9:3::9", "2001:db8::27",
         "2001:db8:9:4::9", "2001:db8:9:5::9"}};
    static const char *others[2][2] = {{"10.0.0.22", "10.0.0.2"}, {"2001:db8::22", "2001:db8::2"}};
    static const int times[] = {0, 500, 750, 3250, 4000, 4250};
    enum { STEPS = sizeof times / sizeof times[0] };
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int there = open("/proc/self/ns/net", O_RDONLY);
    int far = route_socket(0);
    int far_events = route_socket(1);
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    drain(events);
    set_link(ctl, 1, 1, "up lo");
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address6(ctl, VA, "2001:db8::1", "add va's IPv6 address");
    address6(far, VB, "2001:db8::2", "add vb's IPv6 address");
    listens(9);
    for (int v6 = 0; v6 < 2; v6++)
        for (int kind = GATEWAY; kind < KINDS; kind++)
            if (kind != DROPPED && kind != RESET) vb_has(far, ends[v6][kind]);
    vb_has(far, "10.9.6.9");
    vb_has(far, "2001:db8:9:6::9");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
    for (int v6 = 0; v6 < 2; v6++)
        for (int kind = GATEWAY; kind < KINDS; kind++) {
            if (strcmp(ends[v6][kind], hops[v6][kind]))
                route_to(ctl, RTM_NEWROUTE, ends[v6][kind], hops[v6][kind], "a route");
            if (kind >= LOST && kind <= GONE) at_address(ctl, hops[v6][kind], 0x77);
        }
    long unrouted[2] = {no_routes(0), no_routes(1)};

    struct pollfd polls[2 * KINDS];
    long ended[2 * KINDS];
    int error[2 * KINDS] = {0};
    for (int i = 0; i < 2 * KINDS; i++) {
        polls[i] = (struct pollfd){-1, POLLOUT, 0};
        ended[i] = -1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (int next = 0;;) {
        long now = since(&start);
        for (; next < STEPS && times[next] <= now; next++) {
            if (now - times[next] >= 200) printf("late: %d at %ld\n", times[next], now);
            if (next == 4) {
                printf("setns=%ld\n", result(setns(there, CLONE_NEWNET)));
                listens(10);
                printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));
            }
            for (int i = 0; i < 2 * KINDS; i++) {
                int v6 = i / KINDS, kind = i % KINDS;
                /* Those that begin with a datagram, and those that take no notice of an error. */
                int asks = kind >= ROUTE && kind <= RESET, deaf = asks || kind == LATE;
                const char *hop = hops[v6][kind], *end = ends[v6][kind];
                int least = next < (kind == RESET ? 4 : 3) ? 255 : 0;
                struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(kind == RESET ? 10 : 9)};
                struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = to.sin_port};
                const struct sockaddr *name = v6 ? (void *)&to6 : (void *)&to;
                void *ip = v6 ? (void *)&to6.sin6_addr : (void *)&to.sin_addr;
                socklen_t size = v6 ? sizeof to6 : sizeof to;
                if (next == 0 && asks) {
                    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
                    inet_pton(v6 ? AF_INET6 : AF_INET, hop, ip);
                    printf("datagram=%ld\n", result(sendto(fd, "d", 1, 0, name, size)));
                }
                if (next == (asks ? 1 : 0)) {
                    int fd = polls[i].fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
                    if (deaf)
                        setsockopt(fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? 73 : 21, &least, sizeof least);
                    inet_pton(v6 ? AF_INET6 : AF_INET, end, ip);
                    printf("%s %s: connect=%ld\n", names[kind], end, result(connect(fd, name, size)));
                }
                if (next == 1 && kind == GATEWAY) {
                    route_to(ctl, RTM_DELROUTE, end, hop, "delete the route");
                    route_to(ctl, RTM_NEWROUTE, end, others[v6][0], "another");
                }
                if (next == 2 && kind == GATEWAY) at_vb(ctl, hop);
                if (next == (kind == RESET ? 4 : 3) && deaf)
                    printf("least=%ld\n", result(setsockopt(polls[i].fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? 73 : 21,
                                                            &least, sizeof least)));
                if (next == 3 && kind == ROUTE) route_to(ctl, RTM_DELROUTE, end, hop, "delete the route");
                if (next == 4 && kind == ROUTE) route_to(ctl, RTM_NEWROUTE, end, others[v6][1], "another");
                if (next == 3 && (kind == DROPPED || kind == RESET)) vb_has(far, end);
                if (next == 3 && kind == DROPPED) at_vb(ctl, hop);
                if (next == 3 && kind == LATE) at_address(ctl, hop, 0x77);
                if (next == 1 && kind == MOVED) at_vb(ctl, hop);
                if ((next == 1 && (kind == LOST || kind == GONE)) || (next == 5 && kind == LATE))
                    route_to(ctl, RTM_DELROUTE, end, hop, "delete the route");
                if ((next == 1 && kind == LOST) || (next == 3 && kind == GONE) || (next == 5 && kind == LATE))
                    route_to(ctl, RTM_NEWROUTE, end, others[v6][1], "another");
            }
        }
        now = since(&start);
        if (now >= END) break;
        long until = (next < STEPS ? times[next] : END) - now;
        if (poll(polls, 2 * KINDS, (int)(until > 0 ? until : 0)) <= 0) continue;
        for (int i = 0; i < 2 * KINDS; i++) {
            if (polls[i].fd < 0 || !polls[i].revents) continue;
            ended[i] = since(&start);
            error[i] = connect_error(polls[i].fd);
            polls[i].fd = -1;
        }
    }
    for (int i = 0; i < 2 * KINDS; i++) {
        printf("%s %s: ", names[i % KINDS], ends[i / KINDS][i % KINDS]);
        if (ended[i] < 0)
            printf("still connecting\n");
        else
            printf("error=%d at %ld\n", error[i], ended[i] / 500 * 500);
    }
    for (int v6 = 0; v6 < 2; v6++) printf("OutNoRoutes=%ld\n", no_routes(v6) - unrouted[v6]);
    lo_rows(ctl, (const char *[]){hops[0][GONE], hops[1][GONE]}, (const char *[]){others[0][1], others[1][1]});
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "veth-icmp-limit")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return limit_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-unreachable")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return unreachable_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-hoplimit")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return hoplimit_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-pktinfo")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return pktinfo_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-connect-together")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return together_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-syn-waits")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return syn_waits_rows();
    }
    if (argc >= 2 && !strcmp(argv[1], "veth-recverr")) {
        setvbuf(stdout, NULL, _IOLBF, 0);
        return recverr_rows();
    }
    if (argc < 2 || strcmp(argv[1], "veth-icmp-hop")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int ctl = route_socket(0);
    events = route_socket(1);
    int home = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
    sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0");
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int far = route_socket(0);
    int far_events = route_socket(1);
    int ns = open("/proc/self/ns/net", O_RDONLY);
    sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
    sysctl("/proc/sys/net/ipv4/conf/default/rp_filter", "0");
    sysctl("/proc/sys/net/ipv6/conf/default/disable_ipv6", "1");
    sysctl("/proc/sys/net/ipv4/fib_multipath_hash_seed", "1");
    /* No error is rate limited. */
    file("/proc/sys/net/ipv4/icmp_ratemask", "0");
    make_pair(ctl, VA, "va", VB, "vb", 0x0a);
    make_pair(ctl, VC, "vc", VD, "vd", 0x0c);
    set_link(ctl, 1, 1, "up lo");
    set_link(far, 1, 1, "up the other lo");
    set_link(far, VB, 1, "up vb");
    set_link(far, VD, 1, "up vd");
    drain(events);
    set_link(ctl, VA, 1, "up va");
    wait_running(events, VA, "va running");
    wait_running(far_events, VB, "vb running");
    drain(events);
    set_link(ctl, VC, 1, "up vc");
    wait_running(events, VC, "vc running");
    wait_running(far_events, VD, "vd running");
    address4(ctl, VA, "10.0.0.1", 24, "add va's address");
    address4(ctl, VC, "10.1.0.1", 24, "add vc's address");
    address4(ctl, 1, "10.5.0.1", 32, "add 10.5.0.1/32");
    address4(far, VB, "10.0.0.2", 24, "add vb's address");
    address4(far, VD, "10.1.0.2", 24, "add vd's address");
    address4(far, 1, "10.2.0.1", 24, "add 10.2.0.1/24");
    const struct hop back[] = {{"10.0.0.1", VB, 1}, {"10.1.0.1", VD, 1}};
    route4(far, "10.5.0.0", NULL, back, "10.5.0.0/24 through vb and vd");
    route_via(ctl, "10.2.0.0", "10.0.0.2", VA, "10.2.0.0/24 through va");
    printf("setns=%ld\n", result(setns(home, CLONE_NEWNET)));

    /* Neighbours both ways first, so that only errors come in. */
    errors(SEND, NULL);

    policy(ns, home, "0", NULL);
    errors(SEND, "policy 0");
    connected("policy 0 connected");
    policy(ns, home, "1", NULL);
    errors(SEND, "policy 1");
    errors(CONNECTED, "policy 1 connected");
    errors(DISCONNECTED, "policy 1 disconnected");
    static const char *fields[] = {"55", "48", "16", "7", "3"};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
        char label[64];
        policy(ns, home, "3", fields[i]);
        snprintf(label, sizeof label, "policy 3 fields %s", fields[i]);
        errors(SEND, label);
        snprintf(label, sizeof label, "policy 3 fields %s connected", fields[i]);
        connected(label);
    }
    return 0;
}
