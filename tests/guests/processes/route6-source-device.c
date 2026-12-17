/* The device an IPv6 lookup takes that names one (RTA_OIF), with a source
   and with none, where two devices, va (1000) and vc (1002), have the same
   prefix and vc a longer one too: with none only a route through the device
   named will do, and with one it comes first among those of a prefix, but a
   longer prefix before it; in a network namespace of its own, so as root.
   Which device comes first where none is named is not shown. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#define NLM_F_REQUEST 1
#define NLM_F_ACK 4
#define NLM_F_CREATE 0x400
#define NLMSG_ERROR 2
#define RTM_NEWLINK 16
#define RTM_NEWADDR 20
#define RTM_GETROUTE 26
#define RTA_DST 1
#define RTA_SRC 2
#define RTA_OIF 4
#define VA 1000
#define VC 1002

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
/* A pair of `one` (of `index`) and `other` (of the index after it). */
static void make_pair(int index, const char *one, const char *other) {
    struct body m = {0};
    const unsigned a[4] = {0, (unsigned)index, 0, 0}, b[4] = {0, (unsigned)index + 1, 0, 0};
    raw(&m, a, 16);
    put(&m, 3, one, 3);
    size_t link = begin(&m, 18);
    put(&m, 1, "veth", 5);
    size_t data = begin(&m, 2), peer = begin(&m, 1);
    raw(&m, b, 16);
    put(&m, 3, other, 3);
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
static void address(int index, const char *text, int prefix) {
    struct body b = {0};
    const unsigned char m[8] = {AF_INET6, (unsigned char)prefix, 2, 0, (unsigned char)index, (unsigned char)(index >> 8),
                                0, 0};
    raw(&b, m, 8);
    put6(&b, 2, text);
    request(RTM_NEWADDR, &b, "an address");
}
static void show(const char *to, const char *from, int oif) {
    struct body b = {0};
    const unsigned char m[12] = {AF_INET6, 128, (unsigned char)(from ? 128 : 0)};
    raw(&b, m, 12);
    put6(&b, RTA_DST, to);
    if (from) put6(&b, RTA_SRC, from);
    put(&b, RTA_OIF, &oif, 4);
    ask(RTM_GETROUTE, 0, &b);
    static unsigned char buf[8192];
    long n = recv(ctl, buf, sizeof buf, 0);
    unsigned short kind;
    int value = 0;
    memcpy(&kind, buf + 4, 2);
    if (n >= 20 && kind == NLMSG_ERROR) memcpy(&value, buf + 16, 4);
    for (long at = 28; n > 0 && kind != NLMSG_ERROR && at + 4 <= n;) {
        unsigned short len, type;
        memcpy(&len, buf + at, 2);
        memcpy(&type, buf + at + 2, 2);
        if (len < 4) break;
        if (type == RTA_OIF) memcpy(&value, buf + at + 4, 4);
        at += (len + 3) & ~3;
    }
    printf("%s from %s through %d: %d\n", to, from ? from : "none", oif, value);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    ctl = socket(AF_NETLINK, SOCK_RAW, 0);
    make_pair(VA, "va", "vb");
    make_pair(VC, "vc", "vd");
    for (int i = 0; i < 4; i++) up(VA + i);
    up(1);
    address(VA, "2001:db8::1", 64);
    address(VC, "2001:db8::2", 64);
    address(VC, "2001:db8:0:0:1::1", 80);
    const char *const sources[] = {NULL, "2001:db8::1", "2001:db8::2"};
    for (int i = 0; i < 3; i++) {
        show("2001:db8::9", sources[i], VA);
        show("2001:db8::9", sources[i], VC);
        show("2001:db8:0:0:1::9", sources[i], VA);
        show("2001:db8:0:0:1::9", sources[i], VC);
    }
    return 0;
}
