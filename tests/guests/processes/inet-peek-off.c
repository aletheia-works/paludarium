/* SO_PEEK_OFF of internet sockets: the values it takes, and where a peek
   starts: on a connection, with an urgent byte and at its end, and past
   datagrams; what reads and splices do to it. Times are told only as
   whether a call waited. In a network namespace of its own (so as root),
   whose lo it brings up. */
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
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static char bytes[4096];
static long result(long r) { return r < 0 ? -errno : r; }
static long set(int fd, int name, int value) {
    return result(setsockopt(fd, SOL_SOCKET, name, &value, sizeof value));
}
static int get(int fd, int name) {
    int value = -99;
    socklen_t size = sizeof value;
    return getsockopt(fd, SOL_SOCKET, name, &value, &size) < 0 ? -errno : value;
}
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int ready(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLRDHUP};
    return poll(&p, 1, 0) < 0 ? -errno : p.revents;
}
static int queued(int fd) {
    int n = -1;
    ioctl(fd, FIONREAD, &n);
    return n;
}
static int listener(int family, struct sockaddr_storage *name, socklen_t *size) {
    struct sockaddr_in *v4 = (void *)name;
    struct sockaddr_in6 *v6 = (void *)name;
    memset(name, 0, sizeof *name);
    name->ss_family = (sa_family_t)family;
    if (family == AF_INET) v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else v6->sin6_addr = in6addr_loopback;
    *size = family == AF_INET ? sizeof *v4 : sizeof *v6;
    int l = socket(family, SOCK_STREAM, 0);
    bind(l, (void *)name, *size);
    listen(l, 8);
    getsockname(l, (void *)name, size);
    return l;
}
/* A connection: end[0] reads what end[1] sends. */
static void pair(int family, int end[2]) {
    struct sockaddr_storage name;
    socklen_t size;
    int l = listener(family, &name, &size), one = 1;
    end[1] = socket(family, SOCK_STREAM, 0);
    if (connect(end[1], (void *)&name, size) < 0) printf("connect=%d\n", -errno);
    end[0] = accept(l, NULL, NULL);
    setsockopt(end[1], IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    close(l);
}
static void both(const int end[2]) { close(end[0]), close(end[1]); }
static void patience(int fd, int ms) {
    struct timeval t = {ms / 1000, ms % 1000 * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
}
/* A receive, and whether it waited. */
static void timed(const char *what, int fd, size_t len, int flags) {
    static char into[4096];
    long start = now_ms();
    long r = result(recv(fd, into, len, flags));
    printf("%s: %ld%s\n", what, r, now_ms() - start >= 90 ? ", waited" : "");
}

static void values(int family, int type) {
    static const int tried[] = {-5, -1, 0, 1, 1000, 1000000, 0x7fffffff};
    int fd = socket(family, type, 0);
    printf("family %d type %d: peek %d\n", family, type, get(fd, SO_PEEK_OFF));
    for (size_t i = 0; i < sizeof tried / sizeof *tried; i++) {
        long r = set(fd, SO_PEEK_OFF, tried[i]);
        printf("  %d: peek %ld,%d\n", tried[i], r, get(fd, SO_PEEK_OFF));
    }
    close(fd);
}

/* A splice of `len` bytes from `fd`, and a read() of as many. */
static void spliced(int fd, size_t len) {
    int p[2];
    pipe(p);
    long r = result(splice(fd, NULL, p[1], NULL, len, SPLICE_F_NONBLOCK));
    printf("splice: %ld at %d\n", r, get(fd, SO_PEEK_OFF));
    char into[16];
    r = result(read(fd, into, len));
    printf("read(): %ld at %d\n", r, get(fd, SO_PEEK_OFF));
    close(p[0]), close(p[1]);
}

/* A peek, or a read, from `fd`: what came, and where the next peek starts. */
static void look(const char *what, int fd, size_t len, int flags) {
    char into[64] = {0};
    struct iovec iov = {into, len};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1};
    long r = result(recvmsg(fd, &m, flags | MSG_DONTWAIT));
    printf("%s %zu: %ld \"%s\" flags %#x at %d\n", what, len, r, into, m.msg_flags & ~MSG_CMSG_CLOEXEC, get(fd, SO_PEEK_OFF));
}
static void stream_peeks(int family) {
    int end[2];
    pair(family, end);
    printf("stream peeks, family %d: set %ld\n", family, set(end[0], SO_PEEK_OFF, 0));
    look("peek", end[0], 4, MSG_PEEK);
    send(end[1], "abcdefghij", 10, 0);
    look("peek", end[0], 3, MSG_PEEK);
    look("peek", end[0], 3, MSG_PEEK);
    look("read", end[0], 2, 0);
    look("peek", end[0], 2, MSG_PEEK);
    look("peek", end[0], 1, MSG_PEEK | MSG_TRUNC);
    look("peek", end[0], 9, MSG_PEEK);
    look("peek", end[0], 9, MSG_PEEK);
    look("peek", end[0], 0, MSG_PEEK);
    printf("poll %#x", ready(end[0]));
    printf(" queued %d\n", queued(end[0]));
    patience(end[0], 100);
    timed("peek past it all", end[0], 9, MSG_PEEK);
    look("read", end[0], 3, 0);
    look("read", end[0], 3, MSG_TRUNC);
    send(end[1], "klm", 3, 0);
    look("peek", end[0], 9, MSG_PEEK);
    /* A splice, and a read(). */
    send(end[1], "nopq", 4, 0);
    set(end[0], SO_PEEK_OFF, 5);
    spliced(end[0], 2);
    set(end[0], SO_PEEK_OFF, -1);
    look("peek", end[0], 9, MSG_PEEK);
    set(end[0], SO_PEEK_OFF, 100);
    look("peek", end[0], 9, MSG_PEEK);
    shutdown(end[1], SHUT_WR);
    look("peek at the end", end[0], 9, MSG_PEEK);
    set(end[0], SO_PEEK_OFF, 3);
    look("peek at the end", end[0], 9, MSG_PEEK);
    look("read", end[0], 9, 0);
    look("peek at the end", end[0], 9, MSG_PEEK);
    both(end);

    for (int in = 0; in < 2; in++) {
        pair(family, end);
        printf("an urgent byte, inline %d: %ld\n", in, set(end[0], SO_OOBINLINE, in));
        set(end[0], SO_PEEK_OFF, 0);
        send(end[1], "ab", 2, 0);
        send(end[1], "X", 1, MSG_OOB);
        send(end[1], "cd", 2, 0);
        look("peek", end[0], 9, MSG_PEEK);
        look("peek", end[0], 9, MSG_PEEK);
        look("peek", end[0], 9, MSG_PEEK);
        look("read", end[0], 9, 0);
        look("peek", end[0], 9, MSG_PEEK);
        look("read", end[0], 9, 0);
        both(end);
    }
}
static void inherited(int family) {
    struct sockaddr_storage name;
    socklen_t size;
    int l = listener(family, &name, &size);
    set(l, SO_PEEK_OFF, 7);
    int c = socket(family, SOCK_STREAM, 0);
    set(c, SO_PEEK_OFF, 8);
    connect(c, (void *)&name, size);
    int a = accept(l, NULL, NULL);
    printf("accepted: peek %d", get(a, SO_PEEK_OFF));
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    connect(c, &none, sizeof none);
    printf(", disconnected: peek %d\n", get(c, SO_PEEK_OFF));
    close(a), close(c), close(l);
}
static void datagrams(int family) {
    struct sockaddr_storage name;
    struct sockaddr_in *v4 = (void *)&name;
    struct sockaddr_in6 *v6 = (void *)&name;
    memset(&name, 0, sizeof name);
    name.ss_family = (sa_family_t)family;
    if (family == AF_INET) v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else v6->sin6_addr = in6addr_loopback;
    socklen_t size = family == AF_INET ? sizeof *v4 : sizeof *v6;
    int fd = socket(family, SOCK_DGRAM, 0);
    bind(fd, (void *)&name, size);
    getsockname(fd, (void *)&name, &size);
    connect(fd, (void *)&name, size);
    printf("datagrams, family %d: peek %ld\n", family, set(fd, SO_PEEK_OFF, 0));
    send(fd, "abcde", 5, 0);
    send(fd, "", 0, 0);
    send(fd, "fgh", 3, 0);
    printf("poll %#x\n", ready(fd));
    timed("read of 0", fd, 0, MSG_PEEK);
    look("peek", fd, 2, MSG_PEEK);
    look("peek", fd, 2, MSG_PEEK | MSG_TRUNC);
    printf("queued %d\n", queued(fd));
    look("peek", fd, 9, MSG_PEEK);
    look("peek", fd, 9, MSG_PEEK);
    look("peek", fd, 9, MSG_PEEK);
    look("peek", fd, 9, MSG_PEEK);
    printf("poll %#x\n", ready(fd));
    patience(fd, 100);
    timed("peek past it all", fd, 9, MSG_PEEK);
    look("read", fd, 2, 0);
    look("peek", fd, 9, MSG_PEEK);
    look("read", fd, 9, 0);
    look("peek", fd, 1, MSG_PEEK);
    set(fd, SO_PEEK_OFF, -1);
    look("peek", fd, 9, MSG_PEEK);
    look("read", fd, 9, 0);
    look("read", fd, 9, 0);
    /* Whether what is left from there fits; what a cut read moves by. */
    send(fd, "abcde", 5, 0);
    for (size_t len = 2; len < 5; len++) {
        set(fd, SO_PEEK_OFF, 2);
        look("peek", fd, len, MSG_PEEK);
    }
    set(fd, SO_PEEK_OFF, 20);
    look("read", fd, 2, MSG_TRUNC);
    /* A splice, and a read(). */
    send(fd, "abc", 3, 0);
    send(fd, "de", 2, 0);
    set(fd, SO_PEEK_OFF, 5);
    spliced(fd, 2);
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    connect(fd, &none, sizeof none);
    printf("disconnected: peek %d\n", get(fd, SO_PEEK_OFF));
    close(fd);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "inet-peek-off")) return 99;
    static const int families[] = {AF_INET, AF_INET6};
    memset(bytes, 'z', sizeof bytes);
    long r = result(unshare(CLONE_NEWNET));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    printf("unshare %ld lo %ld\n", r, result(ioctl(s, SIOCSIFFLAGS, &ifr)));
    close(s);
    for (int i = 0; i < 2; i++) {
        values(families[i], SOCK_STREAM);
        values(families[i], SOCK_DGRAM);
        stream_peeks(families[i]);
        inherited(families[i]);
        datagrams(families[i]);
    }
    return 0;
}
