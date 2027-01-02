/* What a program sends to a group of a netlink protocol, and the protocol
   of its own that programs have (NETLINK_USERSOCK): who hears it, from
   whom and as what, what the send gives and who may send, join and
   connect. Each case has a network namespace of its own (so as root), and
   the sockets have ports that the guest picks. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOL_NETLINK_ 270
#define ADD_MEMBERSHIP 1
#define DROP_MEMBERSHIP 2
#define PKTINFO 3
#define LISTEN_ALL_NSID 8
#define LIST_MEMBERSHIPS 9
#define ROUTE 0
#define USERSOCK 2
#define SOCK_DIAG 4
#define GENERIC 16
#define GROUP(n) (1u << ((n) - 1))

struct address {
    unsigned short family, pad;
    unsigned port, groups;
};
struct header {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, port;
};

static long result(long r) { return r < 0 ? -errno : r; }
static int protocol = USERSOCK;

/* A socket that does not wait, bound to `port` and `groups` if there is a
   port, which is told the group and the sender of what it receives. */
static int opened(unsigned port, unsigned groups) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, protocol), one = 1;
    struct address own = {AF_NETLINK, 0, port, groups};
    if (port && bind(fd, (void *)&own, sizeof own)) printf("bind %u: %ld\n", port, result(-1));
    setsockopt(fd, SOL_NETLINK_, PKTINFO, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    return fd;
}
static long sent(int fd, const void *bytes, size_t len, unsigned port, unsigned groups, int flags) {
    struct address to = {AF_NETLINK, 0, port, groups};
    return result(sendto(fd, bytes, len, flags, (void *)&to, sizeof to));
}
/* All that waits at `fd`. */
static void heard(const char *who, int fd) {
    printf("  %s:", who);
    for (;;) {
        char bytes[64] = {0}, control[128];
        struct address from = {0};
        struct iovec iov = {bytes, sizeof bytes - 1};
        struct msghdr m = {.msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &iov,
                           .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
        long n = result(recvmsg(fd, &m, 0));
        if (n < 0) {
            printf(" %ld\n", n);
            return;
        }
        printf(" [%ld", n);
        if (bytes[0] >= 'a') printf(" %s", bytes);
        printf(" from %u groups %x", from.port, from.groups);
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            int *data = (int *)CMSG_DATA(c);
            if (c->cmsg_level == SOL_NETLINK_ && c->cmsg_type == PKTINFO) printf(" group %d", *data);
            if (c->cmsg_level == SOL_NETLINK_ && c->cmsg_type == LISTEN_ALL_NSID)
                printf(" nsid %d", *data);
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS)
                printf(" %s uid %d", data[0] == getpid() ? "own" : data[0] ? "another" : "none",
                       data[1]);
        }
        printf("]");
    }
}

static void groups(void) {
    int a = opened(101, 0), b = opened(102, GROUP(3) | GROUP(5)), c = opened(103, GROUP(4));
    int d = opened(104, GROUP(3)), own = opened(105, GROUP(3)), unbound = opened(0, 0), three = 3;
    printf("join unbound: %ld\n", result(setsockopt(unbound, SOL_NETLINK_, ADD_MEMBERSHIP, &three, 4)));
    struct {
        const char *name;
        int from;
        unsigned port, groups;
    } rows[] = {
        {"one", a, 0, GROUP(3)},          {"two", a, 0, GROUP(4) | GROUP(3)},
        {"port", a, 103, 0},              {"both", a, 103, GROUP(3)},
        {"member", a, 102, GROUP(3)},     {"self", own, 0, GROUP(3)},
        {"itself", own, 105, GROUP(3)},   {"nobody", a, 0, GROUP(9)},
        {"gone", a, 999, 0},              {"gone-too", a, 999, GROUP(4)},
        {"kernel", a, 0, 0},              {"last", a, 0, GROUP(32)},
    };
    for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
        long r = sent(rows[i].from, rows[i].name, strlen(rows[i].name), rows[i].port, rows[i].groups, 0);
        printf("%s: %ld\n", rows[i].name, r);
        heard("a", a), heard("b", b), heard("c", c), heard("d", d), heard("own", own);
        heard("unbound", unbound);
    }
    printf("empty: %ld", sent(a, "", 0, 0, GROUP(3), 0));
    printf(" oob: %ld\n", sent(a, "x", 1, 0, GROUP(3), MSG_OOB));
    heard("b", b);
}

/* Through the peer: write, send, and after it is forgotten. */
static void connected(void) {
    int a = opened(0, 0), b = opened(202, GROUP(2)), c = opened(203, 0);
    struct address to = {AF_NETLINK, 0, 0, GROUP(2) | GROUP(7)}, name = {0};
    socklen_t len = sizeof name;
    printf("connect: %ld\n", result(connect(a, (void *)&to, sizeof to)));
    getpeername(a, (void *)&name, &len);
    printf("peer %u %x\n", name.port, name.groups);
    len = sizeof name;
    getsockname(a, (void *)&name, &len);
    printf("name %d %x\n", name.port == (unsigned)getpid(), name.groups);
    printf("write: %ld", result(write(a, "write", 5)));
    printf(" send: %ld\n", result(send(a, "send", 4, 0)));
    struct address from = {0};
    char bytes[8];
    len = sizeof from;
    long n = result(recvfrom(b, bytes, sizeof bytes, 0, (void *)&from, &len));
    printf("b: %ld %d %x\n", n, from.port == (unsigned)getpid(), from.groups);
    n = result(recv(b, bytes, sizeof bytes, 0));
    printf("b: %ld\n", n);
    heard("b", b);
    to.port = 203;
    printf("connect: %ld", result(connect(a, (void *)&to, sizeof to)));
    printf(" write: %ld\n", result(write(a, "write", 5)));
    printf("b: %ld", result(recv(b, bytes, sizeof bytes, 0)));
    printf(" c: %ld\n", result(recv(c, bytes, sizeof bytes, 0)));
    to.family = AF_UNSPEC;
    printf("forget: %ld", result(connect(a, (void *)&to, sizeof to)));
    printf(" write: %ld\n", result(write(a, "write", 5)));
    heard("b", b);
    /* One that has a peer takes nothing from another but by its groups. */
    to = (struct address){AF_NETLINK, 0, 203, 0};
    printf("connect b: %ld\n", result(connect(b, (void *)&to, sizeof to)));
    int d = opened(204, 0);
    printf("to b: %ld", sent(d, "port", 4, 202, 0, 0));
    printf(" its group: %ld\n", sent(d, "group", 5, 0, GROUP(2), 0));
    heard("b", b);
}

static void options(void) {
    int fd = socket(AF_NETLINK, SOCK_DGRAM, USERSOCK), value = 0;
    socklen_t len = sizeof value;
    printf("protocol: %ld", result(getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &value, &len)));
    printf(" %d\n", value);
    for (int group = 31; group < 35; group++)
        printf("join %d: %ld\n", group,
               result(setsockopt(fd, SOL_NETLINK_, ADD_MEMBERSHIP, &group, sizeof group)));
    unsigned list[4] = {0};
    len = sizeof list;
    printf("list: %ld", result(getsockopt(fd, SOL_NETLINK_, LIST_MEMBERSHIPS, list, &len)));
    printf(" %u %x %x\n", len, list[0], list[1]);
    struct address own = {AF_NETLINK, 0, 301, GROUP(1)};
    printf("bind: %ld\n", result(bind(fd, (void *)&own, sizeof own)));
    char line[256];
    FILE *f = fopen("/proc/net/netlink", "r");
    while (f && fgets(line, sizeof line, f)) {
        unsigned eth, port, mask;
        if (sscanf(line, "%*s %u %u %x", &eth, &port, &mask) == 3 && eth == USERSOCK)
            printf("shown %u %u %08x\n", eth, port, mask);
    }
}

/* As a user without capabilities. */
static void plain_user(void) {
    int b = opened(401, GROUP(1)), route = socket(AF_NETLINK, SOCK_RAW, ROUTE), one = 1;
    if (syscall(SYS_setresuid, 1000, 1000, 1000)) return;
    int a = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, USERSOCK);
    struct address own = {AF_NETLINK, 0, 402, GROUP(1)}, to = {AF_NETLINK, 0, 401, GROUP(1)};
    printf("bind: %ld", result(bind(a, (void *)&own, sizeof own)));
    printf(" join: %ld", result(setsockopt(a, SOL_NETLINK_, ADD_MEMBERSHIP, &one, 4)));
    own.groups = 0;
    printf(" bind to none: %ld\n", result(bind(a, (void *)&own, sizeof own)));
    /* What may not be named is not looked at. */
    own.port = 403;
    own.groups = GROUP(1);
    printf("another port: %ld", result(bind(a, (void *)&own, sizeof own)));
    static const int groups[] = {0, 1, 32, 33};
    for (unsigned i = 0; i < 4; i++) {
        printf(" join %d: %ld", groups[i], result(setsockopt(a, SOL_NETLINK_, ADD_MEMBERSHIP, &groups[i], 4)));
        printf(" leave: %ld", result(setsockopt(a, SOL_NETLINK_, DROP_MEMBERSHIP, &groups[i], 4)));
    }
    printf("\n");
    printf("port: %ld", sent(a, "port", 4, 401, 0, 0));
    printf(" group: %ld", sent(a, "group", 5, 0, GROUP(1), 0));
    printf(" connect: %ld\n", result(connect(a, (void *)&to, sizeof to)));
    heard("b", b);
    printf("route: %ld", sent(route, "port", 4, 401, 0, 0));
    printf(" %ld", sent(route, "group", 5, 0, GROUP(1), 0));
    printf(" connect: %ld\n", result(connect(route, (void *)&to, sizeof to)));
}

/* To a group and to a port whose socket has no room: the group hears it
   once, whether the send waits for room or not. */
static void waiting(void) {
    int a = opened(501, 0), full = opened(502, 0), b = opened(503, GROUP(1)), least = 1;
    static char bytes[1000];
    bytes[0] = 'z';
    setsockopt(full, SOL_SOCKET, SO_RCVBUF, &least, sizeof least);
    while (sent(a, bytes, sizeof bytes, 502, 0, 0) > 0) {
    }
    printf("no room: %ld\n", sent(a, "again", 5, 502, GROUP(1), 0));
    heard("b", b);
    fflush(stdout);
    int child = fork();
    if (!child) {
        usleep(100000);
        /* The one that waits comes as there is room, after those there. */
        struct pollfd p = {full, POLLIN, 0};
        long n = 0;
        while (n != 5 && poll(&p, 1, 5000) > 0) n = result(recv(full, bytes, sizeof bytes, 0));
        printf("waited for: %ld\n", n);
        fflush(stdout);
        _exit(0);
    }
    int blocking = socket(AF_NETLINK, SOCK_RAW, USERSOCK);
    struct address own = {AF_NETLINK, 0, 504, 0};
    bind(blocking, (void *)&own, sizeof own);
    long r = sent(blocking, "waits", 5, 502, GROUP(1), 0);
    waitpid(child, 0, 0);
    printf("waits: %ld\n", r);
    heard("b", b);
    /* A member without room loses it, and is told. */
    setsockopt(b, SOL_SOCKET, SO_RCVBUF, &least, sizeof least);
    for (int i = 0; i < 20; i++) sent(a, bytes, sizeof bytes, 0, GROUP(1), 0);
    printf("overrun: %ld", result(recv(b, bytes, sizeof bytes, 0)));
    printf(" then %ld\n", result(recv(b, bytes, sizeof bytes, 0)));
}

/* A request to the kernel and a group of its protocol: the group hears the
   request, and the kernel answers it. */
static void requests(void) {
    struct {
        int protocol, type;
    } rows[] = {{ROUTE, 18 /* RTM_GETLINK */}, {SOCK_DIAG, 99}, {GENERIC, 99}};
    for (unsigned i = 0; i < 3; i++) {
        protocol = rows[i].protocol;
        int a = opened(601, 0), b = opened(602, GROUP(2));
        struct {
            struct header h;
            unsigned char body[16];
        } request = {{sizeof request, (unsigned short)rows[i].type, 5, 1, 0}, {0}};
        if (protocol == ROUTE) request.body[4] = 1;
        long r = sent(a, &request, sizeof request, 0, GROUP(2), 0);
        printf("protocol %d: %ld\n", protocol, r);
        heard("b", b);
        struct {
            struct header h;
            int error;
            char rest[8192];
        } answer;
        for (long n; (n = recv(a, &answer, sizeof answer, 0)) > 0;)
            printf("  answer %u %d\n", answer.h.type, answer.h.type == 2 ? answer.error : 0);
        printf("  to a port: %ld\n", sent(a, "port", 4, 602, 0, 0));
        heard("b", b);
    }
    protocol = USERSOCK;
}

/* Members of another namespace, which has an ID for this one. */
static void namespaces(void) {
    int away = opened(701, GROUP(1)), deaf = opened(702, GROUP(1)), one = 1;
    setsockopt(away, SOL_NETLINK_, LISTEN_ALL_NSID, &one, sizeof one);
    int route = socket(AF_NETLINK, SOCK_RAW, ROUTE), ready[2], go[2];
    if (pipe(ready) || pipe(go)) return;
    int child = fork();
    if (!child) {
        char c;
        unshare(CLONE_NEWNET);
        int a = opened(701, 0), b = opened(703, GROUP(1));
        write(ready[1], "r", 1);
        read(go[0], &c, 1);
        printf("send: %ld\n", sent(a, "before", 6, 0, GROUP(1), 0));
        heard("b", b);
        fflush(stdout);
        write(ready[1], "r", 1);
        read(go[0], &c, 1);
        printf("send: %ld", sent(a, "after", 5, 0, GROUP(1), 0));
        /* Its port is the one of a socket there. */
        printf(" %ld\n", sent(b, "port", 4, 701, GROUP(1), 0));
        heard("a", a), heard("b", b);
        fflush(stdout);
        _exit(0);
    }
    char c;
    read(ready[0], &c, 1);
    write(go[1], "g", 1);
    read(ready[0], &c, 1);
    heard("away", away), heard("deaf", deaf);
    struct {
        struct header h;
        unsigned char family[4];
        unsigned short len1, type1;
        int id;
        unsigned short len2, type2;
        int pid;
    } request = {{sizeof request, 88 /* RTM_NEWNSID */, 5, 1, 0}, {0}, 8, 1, 7, 8, 2, child};
    struct {
        struct header h;
        int error;
        char rest[256];
    } answer = {0};
    sent(route, &request, sizeof request, 0, 0, 0);
    recv(route, &answer, sizeof answer, 0);
    printf("nsid: %d\n", answer.error);
    fflush(stdout);
    write(go[1], "g", 1);
    waitpid(child, 0, 0);
    heard("away", away), heard("deaf", deaf);
}

int main(void) {
    struct {
        const char *name;
        void (*run)(void);
    } cases[] = {{"groups", groups},   {"connected", connected}, {"options", options},
                 {"user", plain_user}, {"waiting", waiting},     {"requests", requests},
                 {"namespaces", namespaces}};
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        fflush(stdout);
        int child = fork();
        if (!child) {
            printf("== %s\n", cases[i].name);
            if (unshare(CLONE_NEWNET)) printf("unshare: %ld\n", result(-1));
            cases[i].run();
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, 0, 0);
    }
    return 0;
}
