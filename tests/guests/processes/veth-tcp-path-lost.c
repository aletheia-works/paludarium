/* What a TCP connection across a veth pair (so as root) does when the
   path its segments take goes while data waits for an acknowledgement.
   A child, B, makes a network namespace and listens on 10.78.0.2:5000;
   the parent, A, makes another and a pair, "va" (1000, 10.78.0.1/24) in A
   and "vb" (1001, 10.78.0.2/24) in B. Each connection sets
   TCP_USER_TIMEOUT to 2.2 s, so a write nothing acknowledges ends it.
   - B's address goes, and a write's segments reach B, which drops them:
     the connection times out with ETIMEDOUT.
   - B's address goes, then A's, which takes A's route to B: the
     retransmissions find no route, and the connection ends with that
     error, ENETUNREACH (Linux keeps it as the soft error,
     inet_sk_rebuild_header, and gives it at the timeout).
   - The same, but both addresses come back before the timeout: a
     retransmission gets through, B reads the bytes, and A has no error.
     The acknowledgement clears the soft error (tcp_ack), so when B's
     address goes again the next write times out with ETIMEDOUT, not
     ENETUNREACH.
   - A's address, and its route, goes before a write: the segment is not
     sent but tried again by the probe timer (tcp_write_xmit,
     tcp_probe_timer), and the connection ends with ETIMEDOUT. Each try
     counts as a segment sent, in tcp_info (__tcp_transmit_skb counts
     before ip_queue_xmit looks up the route), and none as sent again.
     Each try counts in Ip's OutNoRoutes too (ip_queue_xmit), where the
     retransmissions of the second case count nothing
     (inet_sk_rebuild_header).
   - The same over IPv6 (fd00:78::1/64 in A, fd00:78::2/64 in B, with no
     DAD): A's address, and its route, goes before a write, and the
     failed send leaves its error, ENETUNREACH, as the soft error
     (inet6_csk_xmit), which the connection ends with; each try counts in
     Ip6OutNoRoutes.
   Each retransmission timeout counts in TCPTimeouts, the ones that find
   no route too (tcp_retransmit_timer).
   Before all that, while A has no route to B, a connect or a send of TCP
   or UDP is ENETUNREACH and counts in OutNoRoutes (ip_route_connect,
   udp_sendmsg); an IPv6 socket's to an IPv4-mapped address counts there
   too. Of IPv6, while lo is down A has no address to send from, and the
   lookup fails with EADDRNOTAVAIL before it finds no route, which does
   not count; once lo is up it finds none, ENETUNREACH, which counts in
   Ip6OutNoRoutes (ip6_dst_lookup_tail).
   The two processes take turns through pipes, so their lines come in one
   order; no line holds a time. */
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
#include <time.h>
#include <unistd.h>

#define NETLINK_ROUTE_ 0
#define RTM_NEWLINK 16
#define RTM_NEWADDR 20
#define RTM_DELADDR 21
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
#define IFA_F_NODAD 2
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
static void set_up(int fd, int index, const char *label) {
    struct body b = {0};
    info(&b, index, IFF_UP, IFF_UP);
    request(fd, RTM_NEWLINK, 0, &b, label);
}
/* Adds, or removes with RTM_DELADDR, `ip`/`prefix` on the device of
   `index`. */
static void address_of(int fd, unsigned short type, int index, const char *ip, int prefix, const char *label) {
    struct body b = {0};
    struct ifaddrmsg_ a = {.family = AF_INET, .prefix = (unsigned char)prefix, .index = index};
    struct in_addr in;
    inet_pton(AF_INET, ip, &in);
    raw(&b, &a, sizeof a);
    put(&b, IFA_LOCAL, &in, 4);
    put(&b, IFA_ADDRESS, &in, 4);
    request(fd, type, type == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0, &b, label);
}
/* Adds, or removes with RTM_DELADDR, the IPv6 address `ip`/64, with no
   DAD, on the device of `index`. */
static void address6(int fd, unsigned short type, int index, const char *ip, const char *label) {
    struct body b = {0};
    struct ifaddrmsg_ a = {.family = AF_INET6, .prefix = 64, .flags = IFA_F_NODAD, .index = index};
    struct in6_addr in;
    inet_pton(AF_INET6, ip, &in);
    raw(&b, &a, sizeof a);
    put(&b, IFA_LOCAL, &in, 16);
    put(&b, IFA_ADDRESS, &in, 16);
    request(fd, type, type == RTM_NEWADDR ? NLM_F_CREATE | NLM_F_EXCL : 0, &b, label);
}
static void address(int fd, int index, const char *ip, const char *label) {
    address_of(fd, RTM_NEWADDR, index, ip, 24, label);
}
/* Waits, up to 5 s, until the member links hears that the device of
   `index` has its carrier. */
static void carrier(int links, int index) {
    static unsigned char buf[65536];
    for (;;) {
        struct pollfd ready = {.fd = links, .events = POLLIN};
        if (poll(&ready, 1, 5000) <= 0) {
            printf("%s: no carrier on %d\n", side, index);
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
                    if ((kind & 0x3fff) == IFLA_CARRIER && alen >= 5 && body[a + 4] == 1) return;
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
static void pause_ms(long ms) { nanosleep(&(struct timespec){.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000}, 0); }

/* B: makes its namespace, then does what A writes to `in`, one letter at
   a time, writing back to `out` when done. */
static void child(int in, int out) {
    side = "B";
    if (unshare(CLONE_NEWNET) < 0) printf("B: unshare=%d\n", -errno);
    int ctl = route_socket(0), links = route_socket(1);
    int listener = -1, listener6 = -1, conn = -1;
    fflush(stdout);
    if (write(out, "r", 1) != 1) _exit(2);
    for (char command; read(in, &command, 1) == 1;) {
        if (command == 'u') {
            set_up(ctl, 1, "up lo");
            address(ctl, B_INDEX, "10.78.0.2", "add 10.78.0.2/24");
            set_up(ctl, B_INDEX, "up vb");
            carrier(links, B_INDEX);
            listener = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in any = at("0.0.0.0", 5000);
            printf("B: bind=%ld\n", result(bind(listener, (void *)&any, sizeof any)));
            printf("B: listen=%ld\n", result(listen(listener, 4)));
        } else if (command == '6') {
            address6(ctl, RTM_NEWADDR, B_INDEX, "fd00:78::2", "add fd00:78::2/64");
            listener6 = socket(AF_INET6, SOCK_STREAM, 0);
            int only = 1;
            setsockopt(listener6, IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
            struct sockaddr_in6 any6 = {.sin6_family = AF_INET6, .sin6_port = htons(5001)};
            printf("B: bind6=%ld\n", result(bind(listener6, (void *)&any6, sizeof any6)));
            printf("B: listen6=%ld\n", result(listen(listener6, 4)));
        } else if (command == 'a' || command == 'A') {
            conn = (int)result(accept(command == 'a' ? listener : listener6, NULL, NULL));
            printf("B: accept=%d\n", conn >= 0 ? 0 : conn);
        } else if (command == 'P') {
            address_of(ctl, RTM_DELADDR, B_INDEX, "10.78.0.2", 24, "remove 10.78.0.2");
        } else if (command == 'p') {
            address(ctl, B_INDEX, "10.78.0.2", "add 10.78.0.2/24 again");
        } else if (command == 'r') {
            char buf[16] = {0};
            struct pollfd ready = {.fd = conn, .events = POLLIN};
            int polled = poll(&ready, 1, 5000);
            printf("B: poll=%d read=%ld \"%s\"\n", polled, result(recv(conn, buf, sizeof buf - 1, MSG_DONTWAIT)), buf);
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
static void b_does(const char *command) {
    char ready;
    fflush(stdout);
    if (write(to_b[1], command, 1) != 1 || read(to_a[0], &ready, 1) != 1) printf("A: B gone\n");
}
/* A connection to B's listener with a user timeout of 2.2 s, which B
   accepts. */
static int connection(const char *label) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    unsigned timeout = 2200;
    printf("A: %s: user timeout=%ld\n", label, result(setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof timeout)));
    struct sockaddr_in to = at("10.78.0.2", 5000);
    printf("A: %s: connect=%ld\n", label, result(connect(c, (void *)&to, sizeof to)));
    b_does("a");
    return c;
}
/* The connection's tcpi_segs_out, tcpi_data_segs_out, tcpi_bytes_sent
   and tcpi_total_retrans, read at their places in struct tcp_info, as the
   C library's copy of it may end before them. */
static void sent_counts(int c, unsigned long long counts[4]) {
    unsigned char info[232] = {0};
    socklen_t len = sizeof info;
    if (getsockopt(c, IPPROTO_TCP, TCP_INFO, info, &len) < 0) printf("A: TCP_INFO errno=%d\n", errno);
    unsigned word;
    memcpy(&word, info + 136, 4), counts[0] = word;
    memcpy(&word, info + 156, 4), counts[1] = word;
    memcpy(&counts[2], info + 200, 8);
    memcpy(&word, info + 100, 4), counts[3] = word;
}
/* Waits, up to 8 s, for the connection to end, and gives its error. */
static void ends(int c, const char *label) {
    struct pollfd ready = {.fd = c, .events = POLLIN};
    int polled = poll(&ready, 1, 8000);
    int error = 0;
    socklen_t len = sizeof error;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &error, &len);
    printf("A: %s: poll=%d revents=%#x SO_ERROR=%d\n", label, polled, polled > 0 ? ready.revents : 0, error);
    printf("A: %s: write after=%ld\n", label, result(send(c, "late", 4, MSG_NOSIGNAL)));
}
/* TcpExt:'s `item` in /proc/net/netstat, or -1. */
static long tcp_ext(const char *item) {
    char names[16384], values[16384];
    long found = -1;
    FILE *f = fopen("/proc/net/netstat", "r");
    if (!f) return -errno;
    while (fgets(names, sizeof names, f) && fgets(values, sizeof values, f)) {
        if (strncmp(names, "TcpExt: ", 8)) continue;
        char *n_at, *v_at;
        char *n = strtok_r(names + 8, " \n", &n_at), *v = strtok_r(values + 8, " \n", &v_at);
        for (; n && v; n = strtok_r(NULL, " \n", &n_at), v = strtok_r(NULL, " \n", &v_at))
            if (!strcmp(n, item)) found = strtol(v, NULL, 10);
    }
    fclose(f);
    return found;
}
/* Ip's OutNoRoutes in /proc/net/snmp, or Ip6OutNoRoutes in snmp6 if v6,
   of the namespace the process is in. */
static long no_routes(int v6) {
    char line[2048], names[2048] = "";
    long found = -1;
    FILE *f = fopen(v6 ? "/proc/net/snmp6" : "/proc/net/snmp", "r");
    if (!f) return -errno;
    while (fgets(line, sizeof line, f)) {
        if (v6) {
            char name[64];
            unsigned long long value;
            if (sscanf(line, "%63s %llu", name, &value) == 2 && !strcmp(name, "Ip6OutNoRoutes")) found = (long)value;
        } else if (!strncmp(line, "Ip: ", 4)) {
            if (!names[0]) {
                strcpy(names, line);
                continue;
            }
            char *n_at, *v_at;
            char *n = strtok_r(names + 4, " \n", &n_at), *v = strtok_r(line + 4, " \n", &v_at);
            for (; n && v; n = strtok_r(NULL, " \n", &n_at), v = strtok_r(NULL, " \n", &v_at))
                if (!strcmp(n, "OutNoRoutes")) found = strtol(v, NULL, 10);
        }
    }
    fclose(f);
    return found;
}
/* A connect, or a send if `send`, of a socket of `family` and `type` to
   `to`, with what each IP version's OutNoRoutes grew by. */
static const char *lo = "lo down";
static void unrouted(const char *label, int family, int type, int send, const void *to, socklen_t len) {
    long v4 = no_routes(0), v6 = no_routes(1);
    int s = socket(family, type, 0);
    long r = send ? result(sendto(s, "x", 1, 0, to, len)) : result(connect(s, to, len));
    close(s);
    v4 = no_routes(0) - v4;
    v6 = no_routes(1) - v6;
    printf("A: no route, %s: %s=%ld OutNoRoutes+%ld Ip6OutNoRoutes+%ld\n", lo, label, r, v4, v6);
}
/* Each connect and send unrouted() tries, to B's addresses. */
static void unrouted_all(void) {
    struct sockaddr_in far = at("10.78.0.2", 5000);
    struct sockaddr_in6 far6 = {.sin6_family = AF_INET6, .sin6_port = htons(5000)}, mapped = far6;
    inet_pton(AF_INET6, "2001:db8::2", &far6.sin6_addr);
    inet_pton(AF_INET6, "::ffff:10.78.0.2", &mapped.sin6_addr);
    unrouted("tcp connect", AF_INET, SOCK_STREAM, 0, &far, sizeof far);
    unrouted("udp connect", AF_INET, SOCK_DGRAM, 0, &far, sizeof far);
    unrouted("udp send", AF_INET, SOCK_DGRAM, 1, &far, sizeof far);
    unrouted("tcp6 connect", AF_INET6, SOCK_STREAM, 0, &far6, sizeof far6);
    unrouted("udp6 connect", AF_INET6, SOCK_DGRAM, 0, &far6, sizeof far6);
    unrouted("udp6 send", AF_INET6, SOCK_DGRAM, 1, &far6, sizeof far6);
    unrouted("tcp6 connect mapped", AF_INET6, SOCK_STREAM, 0, &mapped, sizeof mapped);
    unrouted("udp6 send mapped", AF_INET6, SOCK_DGRAM, 1, &mapped, sizeof mapped);
}
static void error_now(int c, const char *label) {
    int error = 0;
    socklen_t len = sizeof error;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &error, &len);
    printf("A: %s: SO_ERROR=%d\n", label, error);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "veth-tcp-path-lost")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (pipe(to_b) < 0 || pipe(to_a) < 0) return 98;
    fflush(stdout);
    pid_t b = fork();
    if (b == 0) {
        close(to_b[1]), close(to_a[0]);
        child(to_b[0], to_a[1]);
    }
    close(to_b[0]), close(to_a[1]);
    char ready;
    if (read(to_a[0], &ready, 1) != 1) return 97;
    printf("A: unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    /* No route yet, not even lo's. */
    unrouted_all();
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
    set_up(ctl, 1, "up lo");
    lo = "lo up";
    unrouted_all();
    address(ctl, A_INDEX, "10.78.0.1", "add 10.78.0.1/24");
    set_up(ctl, A_INDEX, "up va");
    b_does("u");
    carrier(links, A_INDEX);

    /* B's address goes: the segments reach B, which drops them. */
    int c = connection("peer gone");
    b_does("P");
    printf("A: peer gone: write=%ld\n", result(write(c, "lost", 4)));
    ends(c, "peer gone");
    close(c);
    b_does("p");

    /* A's address, and with it A's route to B, goes too, before the first
       retransmission. */
    c = connection("route gone");
    long counted = no_routes(0), timeouts = tcp_ext("TCPTimeouts");
    b_does("P");
    printf("A: route gone: write=%ld\n", result(write(c, "lost", 4)));
    pause_ms(50);
    address_of(ctl, RTM_DELADDR, A_INDEX, "10.78.0.1", 24, "remove 10.78.0.1");
    ends(c, "route gone");
    counted = no_routes(0) - counted;
    printf("A: route gone: OutNoRoutes+%ld\n", counted);
    long timed_out = tcp_ext("TCPTimeouts");
    printf("A: route gone: TCPTimeouts grew=%d\n", timeouts >= 0 && timed_out > timeouts);
    close(c);
    address(ctl, A_INDEX, "10.78.0.1", "add 10.78.0.1/24 again");
    b_does("p");

    /* The same, but both come back while A still retransmits. */
    c = connection("back");
    b_does("P");
    printf("A: back: write=%ld\n", result(write(c, "back", 4)));
    pause_ms(50);
    address_of(ctl, RTM_DELADDR, A_INDEX, "10.78.0.1", 24, "remove 10.78.0.1");
    pause_ms(900);
    address(ctl, A_INDEX, "10.78.0.1", "add 10.78.0.1/24 again");
    b_does("p");
    b_does("r");
    error_now(c, "back");
    /* The acknowledgement cleared the soft error: the next loss times
       out. */
    b_does("P");
    printf("A: back, then peer gone: write=%ld\n", result(write(c, "lost", 4)));
    ends(c, "back, then peer gone");
    close(c);
    b_does("p");

    /* A's route is gone before the write: its segment is not sent, the
       probe timer tries it again, and the connection ends with ETIMEDOUT,
       as the failed send leaves no soft error. */
    c = connection("no route at first");
    address_of(ctl, RTM_DELADDR, A_INDEX, "10.78.0.1", 24, "remove 10.78.0.1");
    unsigned long long was[4], tried[4], later[4];
    sent_counts(c, was);
    counted = no_routes(0);
    printf("A: no route at first: write=%ld\n", result(write(c, "none", 4)));
    printf("A: no route at first: OutNoRoutes+%ld\n", no_routes(0) - counted);
    sent_counts(c, tried);
    printf("A: no route at first: counted segs=%llu data=%llu bytes=%llu retrans=%llu\n", tried[0] - was[0],
           tried[1] - was[1], tried[2] - was[2], tried[3] - was[3]);
    ends(c, "no route at first");
    sent_counts(c, later);
    printf("A: no route at first: tried again=%d data=%d bytes=%d retrans=%llu\n", later[0] > tried[0],
           later[1] - tried[1] == later[0] - tried[0], later[2] - tried[2] == 4 * (later[0] - tried[0]),
           later[3] - tried[3]);
    counted = no_routes(0) - counted;
    printf("A: no route at first: OutNoRoutes tried again=%d\n", counted > 1);
    printf("A: no route at first: OutNoRoutes as tries=%d\n", (unsigned long long)counted == later[0] - was[0]);
    close(c);
    address(ctl, A_INDEX, "10.78.0.1", "add 10.78.0.1/24 again");

    /* Over IPv6, A's route is gone before the write: the failed send
       leaves its error as the soft error, which the connection ends
       with. */
    address6(ctl, RTM_NEWADDR, A_INDEX, "fd00:78::1", "add fd00:78::1/64");
    b_does("6");
    c = socket(AF_INET6, SOCK_STREAM, 0);
    unsigned timeout = 2200;
    printf("A: v6 no route at first: user timeout=%ld\n",
           result(setsockopt(c, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof timeout)));
    struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = htons(5001)};
    inet_pton(AF_INET6, "fd00:78::2", &to6.sin6_addr);
    printf("A: v6 no route at first: connect=%ld\n", result(connect(c, (void *)&to6, sizeof to6)));
    b_does("A");
    address6(ctl, RTM_DELADDR, A_INDEX, "fd00:78::1", "remove fd00:78::1");
    counted = no_routes(1);
    printf("A: v6 no route at first: write=%ld\n", result(write(c, "none", 4)));
    error_now(c, "v6 no route at first");
    printf("A: v6 no route at first: Ip6OutNoRoutes+%ld\n", no_routes(1) - counted);
    ends(c, "v6 no route at first");
    counted = no_routes(1) - counted;
    printf("A: v6 no route at first: Ip6OutNoRoutes tried again=%d\n", counted > 1);
    close(c);

    fflush(stdout);
    if (write(to_b[1], "x", 1) != 1) printf("A: B gone\n");
    int status = 0;
    waitpid(b, &status, 0);
    printf("A: B exited=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
