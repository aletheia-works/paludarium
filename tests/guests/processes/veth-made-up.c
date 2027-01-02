/* A veth pair that RTM_NEWLINK makes with flags in the ifinfomsg of either end:
   which ends it brings up, what each request answers, which devices there are
   then, and what a member of RTNLGRP_LINK hears. Runs as root, in network
   namespaces of its own. */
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
#include <sys/socket.h>
#include <unistd.h>

enum { NEWLINK = 16, DELLINK = 17, GETLINK = 18, SETLINK = 19, REQUEST = 1, ACK = 4, EXCL = 0x200, CREATE = 0x400, DUMP = 0x300 };
enum { A_IFNAME = 3, A_LINK = 5, A_LINKINFO = 18, A_NET_NS_FD = 28, INFO_KIND = 1, INFO_DATA = 2, INFO_PEER = 1 };
struct header {
    uint32_t len;
    uint16_t type, flags;
    uint32_t seq, pid;
};
struct link {
    uint8_t family, pad;
    uint16_t type;
    int32_t index;
    uint32_t flags, change;
};
struct netlink {
    uint16_t family, pad;
    uint32_t pid, groups;
};
static _Alignas(8) char request[1024], answer[65536];
static size_t used;
static uint32_t seq = 100;
static int control;

static int need(int r, const char *what) {
    if (r < 0) perror(what), exit(1);
    return r;
}
static size_t put(int type, const void *data, size_t n) {
    uint16_t head[2] = {(uint16_t)(n + 4), (uint16_t)type};
    size_t at = used;
    memcpy(request + used, head, 4);
    if (n) memcpy(request + used + 4, data, n);
    used += (n + 7) & ~3ul;
    return at;
}
static void close_nest(size_t at) {
    uint16_t n = (uint16_t)(used - at);
    memcpy(request + at, &n, 2);
}
static void append(const struct link *l) {
    memcpy(request + used, l, sizeof *l);
    used += sizeof *l;
}
static int answered(void) {
    struct header *h = (struct header *)request;
    h->len = (uint32_t)used, h->seq = ++seq, h->pid = 0;
    need((int)send(control, request, used, 0), "a request");
    need((int)recv(control, answer, sizeof answer, 0), "an answer");
    int error;
    memcpy(&error, answer + 16, 4);
    return error;
}
static void begin(int type, int flags, const struct link *l) {
    struct header h = {.type = (uint16_t)type, .flags = (uint16_t)(REQUEST | ACK | flags)};
    memset(request, 0, sizeof request);
    memcpy(request, &h, sizeof h);
    used = sizeof h;
    append(l);
}
static const char *attribute(const char *from, const char *end, int type, size_t *n) {
    while (from + 4 <= end) {
        uint16_t head[2];
        memcpy(head, from, 4);
        if (head[0] < 4) break;
        if ((head[1] & 0x3fff) == type) {
            *n = head[0] - 4u;
            return from + 4;
        }
        from += (head[0] + 3) & ~3;
    }
    return NULL;
}
/* Each link of `n` bytes of messages, but for `lo`. */
static int links(const char *at, const char *end, int heard) {
    for (; at < end;) {
        struct header h;
        memcpy(&h, at, sizeof h);
        if (h.type == 3 /* NLMSG_DONE */) return 1;
        struct link l;
        memcpy(&l, at + sizeof h, sizeof l);
        size_t n = 0;
        const char *from = at + sizeof h + sizeof l, *name = attribute(from, at + h.len, A_IFNAME, &n);
        const char *peer = attribute(from, at + h.len, A_LINK, &n);
        if (name && strcmp(name, "lo")) {
            uint32_t other = 0;
            if (peer) memcpy(&other, peer, 4);
            /* The link watch's own, which come as it runs. */
            if (!heard || l.change) {
                printf("    %s %s", !heard ? "there" : h.type == NEWLINK ? "new" : h.type == DELLINK ? "gone" : "?", name);
                if (heard) printf(", change %#x", l.change);
                /* And what it finds. */
                printf(", flags %#x, %s\n", l.flags & ~(uint32_t)(IFF_RUNNING | 0x10000 /* IFF_LOWER_UP */), other ? "with a peer" : "alone");
            }
        }
        at += (h.len + 3) & ~3u;
    }
    return 0;
}
static void hears(int s) {
    struct pollfd p = {s, POLLIN, 0};
    while (poll(&p, 1, 0) == 1) {
        int n = need((int)recv(s, answer, sizeof answer, 0), "a notice");
        links(answer, answer + n, 1);
    }
}
static void there(void) {
    int s = need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    struct link l = {0};
    begin(GETLINK, DUMP, &l);
    ((struct header *)request)->len = (uint32_t)used;
    need((int)send(s, request, used, 0), "a dump");
    for (int done = 0; !done;) {
        int n = need((int)recv(s, answer, sizeof answer, 0), "a dump");
        done = links(answer, answer + n, 0);
    }
    close(s);
}
static int listener(void) {
    int s = need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    struct netlink a = {AF_NETLINK, 0, 0, 1 /* RTMGRP_LINK */};
    need(bind(s, (struct sockaddr *)&a, sizeof a), "a listener");
    return s;
}
struct flags {
    uint32_t flags, change;
};
static int own, other, here, away;
/* The pair `one` and `two`, each in this namespace or the other. */
static void pair(const char *name, struct flags one, struct flags two, int first_away, int second_away) {
    struct link first = {.flags = one.flags, .change = one.change}, second = {.flags = two.flags, .change = two.change};
    begin(NEWLINK, CREATE | EXCL, &first);
    put(A_IFNAME, "one", 4);
    if (first_away) put(A_NET_NS_FD, &other, 4);
    size_t info = put(A_LINKINFO, NULL, 0);
    put(INFO_KIND, "veth", 5);
    size_t data = put(INFO_DATA, NULL, 0), peer = put(INFO_PEER, NULL, 0);
    append(&second);
    put(A_IFNAME, "two", 4);
    if (second_away) put(A_NET_NS_FD, &other, 4);
    close_nest(peer), close_nest(data), close_nest(info);
    int error = answered();
    printf("%s: %s\n", name, error ? strerror(-error) : "made");
    printf("  here\n");
    hears(here);
    there();
    printf("  the other\n");
    hears(away);
    need(setns(other, CLONE_NEWNET), "the other");
    there();
    need(setns(own, CLONE_NEWNET), "back");
    if (error) return;
    /* What a request of an end that is there tells. */
    for (int i = 0; i < 2; i++) {
        struct link l = {.flags = IFF_UP, .change = IFF_UP};
        if (i ? second_away : first_away) continue;
        begin(SETLINK, 0, &l);
        put(A_IFNAME, i ? "two" : "one", 4);
        error = answered();
        printf("  up %s: %s\n", i ? "two" : "one", error ? strerror(-error) : "done");
        hears(here);
    }
    struct link l = {0};
    begin(DELLINK, 0, &l);
    put(A_IFNAME, first_away ? "two" : "one", 4);
    error = answered();
    printf("  deleted: %s\n", error ? strerror(-error) : "done");
    hears(here);
    printf("  the other\n");
    hears(away);
}

int main(void) {
    need(unshare(CLONE_NEWNET), "a namespace");
    other = need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    away = listener();
    need(unshare(CLONE_NEWNET), "a namespace");
    own = need(open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC), "it");
    here = listener();
    control = need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    struct flags none = {0, 0}, up = {IFF_UP, IFF_UP}, all = {IFF_UP | IFF_MULTICAST, 0}, down = {0, IFF_UP}, unasked = {IFF_UP | IFF_MULTICAST, IFF_MULTICAST};
    pair("plain", none, none, 0, 0);
    pair("the first up", up, none, 0, 0);
    pair("the first up, by all flags", all, none, 0, 0);
    pair("the first down", down, down, 0, 0);
    pair("the first up, unasked", unasked, none, 0, 0);
    pair("the peer up", none, up, 0, 0);
    pair("the peer up, by all flags", none, all, 0, 0);
    pair("both up", up, up, 0, 0);
    pair("the first up, the peer away", up, none, 0, 1);
    pair("the first up and away", up, none, 1, 0);
    pair("the peer up and away", none, up, 0, 1);
    pair("plain, the peer away", none, none, 0, 1);
    return 0;
}
