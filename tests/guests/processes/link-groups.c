/* The link-layer multicast addresses of each device as an RTM_GETMULTICAST
   dump of AF_PACKET gives them, which Linux 7.0 does not have; in network
   namespaces of its own, so as root. The devices are lo and a pair, va
   (1000) and vb (1001), never up, whose sockets join groups, two of them of
   one address. It asks for all, for one device's, for one's there is not,
   for another namespace's by its ID, and with requests that are refused.
   Every row needs that dump, so what prepares them is told of only as it
   fails. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_DUMP 0x300
#define NLM_F_CREATE 0x400
#define NLMSG_ERROR 2
#define NLMSG_DONE 3
#define RTM_NEWLINK 16
#define RTM_GETMULTICAST 58
#define RTM_NEWNSID 88
#define IFA_MULTICAST 7
#define IFA_TARGET_NETNSID 10
#define VA 1000
#define VB 1001
#define ID 4

struct body {
    unsigned char bytes[512];
    size_t len;
};
static int ctl = -1;
static unsigned seq;

static void need(int right, const char *what) {
    if (!right) perror(what);
}
static void raw(struct body *b, const void *value, size_t len) {
    memcpy(b->bytes + b->len, value, len);
    b->len += (len + 3) & ~3u;
}
static void put(struct body *b, unsigned short type, const void *value, size_t len) {
    unsigned short attribute[2] = {(unsigned short)(4 + len), type};
    memcpy(b->bytes + b->len, attribute, 4);
    if (len) memcpy(b->bytes + b->len + 4, value, len);
    b->len += (4 + len + 3) & ~3u;
}
static size_t begin(struct body *b, unsigned short type) {
    size_t at = b->len;
    put(b, type, NULL, 0);
    return at;
}
static void end(struct body *b, size_t at) {
    unsigned short len = (unsigned short)(b->len - at);
    memcpy(b->bytes + at, &len, 2);
}
static void ask(unsigned short type, unsigned short flags, const struct body *b) {
    unsigned char buf[1024] = {0};
    const unsigned head[4] = {(unsigned)(16 + b->len), type | (unsigned)(NLM_F_REQUEST | flags) << 16, ++seq, 0};
    memcpy(buf, head, 16);
    memcpy(buf + 16, b->bytes, b->len);
    need(send(ctl, buf, head[0], 0) == (long)head[0], "send");
}
static void request(unsigned short type, const struct body *b, const char *what) {
    int answer[256] = {0};
    ask(type, NLM_F_ACK | NLM_F_CREATE, b);
    need(recv(ctl, answer, sizeof answer, 0) >= 20, what);
    errno = -answer[4];
    need(!answer[4], what);
}
static void make_pair(void) {
    struct body m = {0};
    const unsigned char mac_a[6] = {2, 0, 0, 0, 0, 0x0a}, mac_b[6] = {2, 0, 0, 0, 0, 0x0b};
    const unsigned a[4] = {0, VA, 0, 0}, b[4] = {0, VB, 0, 0};
    raw(&m, a, 16);
    put(&m, 3, "va", 3);
    put(&m, 1, mac_a, 6);
    size_t link = begin(&m, 18);
    put(&m, 1, "veth", 5);
    size_t data = begin(&m, 2), peer = begin(&m, 1);
    raw(&m, b, 16);
    put(&m, 3, "vb", 3);
    put(&m, 1, mac_b, 6);
    end(&m, peer);
    end(&m, data);
    end(&m, link);
    request(RTM_NEWLINK, &m, "make a pair");
}
static void join4(int index, const char *group) {
    struct ip_mreqn m = {.imr_ifindex = index};
    inet_pton(AF_INET, group, &m.imr_multiaddr);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    need(!setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m), group);
}
static void join6(int index, const char *group) {
    struct ipv6_mreq m = {.ipv6mr_interface = (unsigned)index};
    inet_pton(AF_INET6, group, &m.ipv6mr_multiaddr);
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    need(!setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m, sizeof m), group);
}
static void line(const unsigned char *m, unsigned len, unsigned flags, const char *label) {
    int index;
    memcpy(&index, m + 20, 4);
    printf("%s: flags=%#x family=%u prefix=%u ifa_flags=%u scope=%u index=%d", label, flags, m[16], m[17], m[18],
           m[19], index);
    for (unsigned at = 24; at + 4 <= len;) {
        unsigned short alen, kind;
        memcpy(&alen, m + at, 2);
        memcpy(&kind, m + at + 2, 2);
        if (alen < 4 || at + alen > len) break;
        printf(" %u:", kind);
        for (int i = 4; i < alen; i++) printf("%02x", m[at + i]);
        at += (alen + 3) & ~3u;
    }
    printf("\n");
}
/* Dumps as the request `b` asks. */
static void dump(const struct body *b, const char *label) {
    ask(RTM_GETMULTICAST, NLM_F_DUMP, b);
    for (;;) {
        static unsigned char buf[16384];
        struct pollfd ready = {.fd = ctl, .events = POLLIN};
        if (poll(&ready, 1, 2000) <= 0) {
            printf("%s: no answer\n", label);
            return;
        }
        long n = recv(ctl, buf, sizeof buf, 0);
        for (long at = 0; at + 16 <= n;) {
            unsigned len;
            unsigned short type, flags;
            memcpy(&len, buf + at, 4);
            memcpy(&type, buf + at + 4, 2);
            memcpy(&flags, buf + at + 6, 2);
            if (len < 16 || at + len > n) break;
            if (type == NLMSG_DONE || type == NLMSG_ERROR) {
                int error;
                memcpy(&error, buf + at + 16, 4);
                printf("%s: %s %d flags=%#x\n", label, type == NLMSG_DONE ? "done" : "error", error, flags);
                return;
            }
            line(buf + at, len, flags, label);
            at += (len + 3) & ~3u;
        }
    }
}
static struct body of(int index) {
    struct body b = {0};
    const unsigned char family[4] = {AF_PACKET};
    raw(&b, family, 4);
    raw(&b, &index, 4);
    return b;
}
static void open_route(void) {
    ctl = socket(AF_NETLINK, SOCK_RAW, 0);
    need(ctl >= 0, "a route socket");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    int first = open("/proc/self/ns/net", O_RDONLY);
    open_route();
    make_pair();
    join4(VB, "224.1.2.3");
    join4(VA, "224.5.5.5");
    join4(VA, "224.1.2.3");
    /* The 23 bits an address takes of it are 224.1.2.3's too. */
    join4(VA, "239.129.2.3");
    join6(VA, "ff02::1:2");

    struct body b = of(0);
    dump(&b, "all");
    b = of(VA);
    dump(&b, "va's");
    b = of(1);
    dump(&b, "lo's");
    b = of(9);
    dump(&b, "no device's");
    b = of(0);
    b.bytes[1] = 8;
    dump(&b, "a prefix length");
    b = of(0);
    b.len = 4;
    dump(&b, "a short header");
    b = of(0);
    put(&b, IFA_MULTICAST, "\1\0\136\1\2\3", 6);
    dump(&b, "an address");

    /* Asked from another namespace, which gives this one an ID. */
    need(!unshare(CLONE_NEWNET), "unshare again");
    open_route();
    const int id = ID;
    b = of(VA);
    put(&b, IFA_TARGET_NETNSID, &id, 4);
    dump(&b, "a namespace with no ID");
    struct body name = {0};
    raw(&name, "\0\0\0\0", 4);
    put(&name, 1, &id, 4);
    put(&name, 3, &first, 4);
    request(RTM_NEWNSID, &name, "give it an ID");
    dump(&b, "va's by its namespace's ID");
    return 0;
}
