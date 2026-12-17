/* Which of two next hops through one device an IPv6 lookup takes that names
   the device: the first for every destination, where Linux 7.0 lets the hash
   of the flow choose; with a source and with none, in a network namespace of
   its own, so as root. What prepares the rows is told of only as it fails.
   The namespace forwards, so that no hop's neighbour counts. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_CREATE 0x400
#define RTM_NEWLINK 16
#define RTM_NEWADDR 20
#define RTM_NEWROUTE 24
#define RTM_GETROUTE 26
#define RTA_DST 1
#define RTA_SRC 2
#define RTA_OIF 4
#define RTA_GATEWAY 5
#define RTA_MULTIPATH 9
#define VA 1000
#define VB 1001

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
static void up(int index) {
    struct body b = {0};
    const unsigned m[4] = {0, (unsigned)index, IFF_UP, IFF_UP};
    raw(&b, m, 16);
    request(RTM_NEWLINK, &b, "up");
}
static void put6(struct body *b, unsigned short type, const char *text) {
    unsigned char in[16];
    inet_pton(AF_INET6, text, in);
    put(b, type, in, 16);
}
static void address(void) {
    struct body b = {0};
    const unsigned char m[8] = {AF_INET6, 64, 2, 0, VA & 255, VA >> 8, 0, 0};
    raw(&b, m, 8);
    put6(&b, 2, "2001:db8::1");
    request(RTM_NEWADDR, &b, "an address");
}
static void route(void) {
    struct body b = {0};
    const unsigned char m[12] = {AF_INET6, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0};
    raw(&b, m, 12);
    put6(&b, RTA_DST, "2001:db8:2::");
    size_t hops = begin(&b, RTA_MULTIPATH);
    const char *const gateways[] = {"2001:db8::2", "2001:db8::3"};
    for (int i = 0; i < 2; i++) {
        const unsigned char hop[8] = {28, 0, 0, 0, VA & 255, VA >> 8, 0, 0};
        raw(&b, hop, 8);
        put6(&b, RTA_GATEWAY, gateways[i]);
    }
    end(&b, hops);
    request(RTM_NEWROUTE, &b, "a route");
}
/* The last byte of the gateway the lookup gives, or 0. */
static int gateway(const char *to, const char *from) {
    struct body b = {0};
    const unsigned char m[12] = {AF_INET6, 128, (unsigned char)(from ? 128 : 0)};
    const int oif = VA;
    raw(&b, m, 12);
    put6(&b, RTA_DST, to);
    if (from) put6(&b, RTA_SRC, from);
    put(&b, RTA_OIF, &oif, 4);
    ask(RTM_GETROUTE, 0, &b);
    static unsigned char buf[8192];
    long n = recv(ctl, buf, sizeof buf, 0);
    for (long at = 28; at + 4 <= n;) {
        unsigned short len, type;
        memcpy(&len, buf + at, 2);
        memcpy(&type, buf + at + 2, 2);
        if (len < 4) break;
        if (type == RTA_GATEWAY) return buf[at + 19];
        at += (len + 3) & ~3;
    }
    need(0, "a lookup");
    return 0;
}
static void show(const char *from, const char *label) {
    int taken[4] = {0};
    for (int i = 1; i <= 64; i++) {
        char to[32];
        snprintf(to, sizeof to, "2001:db8:2::%x", i);
        taken[gateway(to, from) & 3]++;
    }
    printf("%s: the first hop %d times, the second %d\n", label, taken[2], taken[3]);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    ctl = socket(AF_NETLINK, SOCK_RAW, 0);
    int fd = open("/proc/sys/net/ipv6/conf/all/forwarding", O_WRONLY);
    need(write(fd, "1", 1) == 1, "forwarding");
    close(fd);
    make_pair();
    up(1);
    up(VA);
    up(VB);
    address();
    route();
    show(NULL, "no source");
    show("2001:db8::1", "a source");
    return 0;
}
