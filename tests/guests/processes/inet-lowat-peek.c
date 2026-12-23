/* SO_RCVLOWAT and SO_PEEK_OFF of internet sockets: the values they take;
   how a connection's poll, epoll, reads and peeks wait for SO_RCVLOWAT's
   bytes, and a datagram socket's do not; and where a peek starts, on a
   connection, with an urgent byte and at its end, and past datagrams. Times
   are told only as whether a call waited. In a network namespace of its own
   (so as root), whose lo it brings up. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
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
    printf("family %d type %d: lowat %d", family, type, get(fd, SO_RCVLOWAT));
    printf(" peek %d\n", get(fd, SO_PEEK_OFF));
    for (size_t i = 0; i < sizeof tried / sizeof *tried; i++) {
        long a = set(fd, SO_RCVLOWAT, tried[i]), b = set(fd, SO_PEEK_OFF, tried[i]);
        printf("  %d: lowat %ld,", tried[i], a);
        /* A connection's largest is half of net.ipv4.tcp_rmem's. */
        if (type == SOCK_STREAM && get(fd, SO_RCVLOWAT) > 1000000) printf("the largest");
        else printf("%d", get(fd, SO_RCVLOWAT));
        printf(" peek %ld,%d\n", b, get(fd, SO_PEEK_OFF));
    }
    close(fd);
    /* What it does to the buffer, and a buffer set to it. */
    fd = socket(family, type, 0);
    set(fd, SO_RCVLOWAT, 1000);
    int same = get(fd, SO_RCVBUF);
    set(fd, SO_RCVLOWAT, 1000000);
    printf("  buffer grew=%d", get(fd, SO_RCVBUF) != same);
    if (type == SOCK_STREAM) printf(" to %d", get(fd, SO_RCVBUF));
    set(fd, SO_RCVBUF, 10000);
    printf(", of 20000: lowat %d", get(fd, SO_RCVLOWAT));
    set(fd, SO_RCVLOWAT, 1000000);
    printf(" then %d", get(fd, SO_RCVLOWAT));
    printf(", buffer %d\n", get(fd, SO_RCVBUF));
    close(fd);
}

static void low_water(int family) {
    int end[2];
    pair(family, end);
    printf("low water, family %d: set %ld\n", family, set(end[0], SO_RCVLOWAT, 100));
    patience(end[0], 100);
    int e = epoll_create1(0), t = epoll_create1(0);
    struct epoll_event want = {.events = EPOLLIN}, got;
    epoll_ctl(e, EPOLL_CTL_ADD, end[0], &want);
    want.events = EPOLLIN | EPOLLET;
    epoll_ctl(t, EPOLL_CTL_ADD, end[0], &want);
    send(end[1], bytes, 50, 0);
    printf("50 came: poll %#x", ready(end[0]));
    printf(" queued %d", queued(end[0]));
    printf(" epoll %d", epoll_wait(e, &got, 1, 0));
    printf(" edge %d\n", epoll_wait(t, &got, 1, 0));
    timed("peek of 200", end[0], 200, MSG_PEEK);
    timed("peek of 40", end[0], 40, MSG_PEEK);
    timed("peek of 200, not waiting", end[0], 200, MSG_PEEK | MSG_DONTWAIT);
    timed("peek of all 60", end[0], 60, MSG_PEEK | MSG_WAITALL);
    timed("read of 40", end[0], 40, 0);
    timed("read of 200", end[0], 200, 0);
    timed("read of 200 of none", end[0], 200, 0);
    send(end[1], bytes, 99, 0);
    printf("99 came: poll %#x", ready(end[0]));
    printf(" epoll %d", epoll_wait(e, &got, 1, 0));
    printf(" edge %d\n", epoll_wait(t, &got, 1, 0));
    send(end[1], bytes, 1, 0);
    printf("100 came: poll %#x", ready(end[0]));
    printf(" epoll %d", epoll_wait(e, &got, 1, 0));
    printf(" edge %d", epoll_wait(t, &got, 1, 0));
    printf(" again %d\n", epoll_wait(t, &got, 1, 0));
    send(end[1], bytes, 1, 0);
    printf("101 came: edge %d\n", epoll_wait(t, &got, 1, 0));
    timed("read of 200, not waiting", end[0], 200, MSG_DONTWAIT);
    /* Lowered, or raised, while bytes wait. */
    send(end[1], bytes, 50, 0);
    printf("50 came: edge %d", epoll_wait(t, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 10);
    printf(" lowered: poll %#x", ready(end[0]));
    printf(" edge %d", epoll_wait(t, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 60);
    printf(" raised: poll %#x", ready(end[0]));
    printf(" epoll %d", epoll_wait(e, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 100);
    printf("\n");
    /* The rest comes while a read waits. */
    patience(end[0], 5000);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        usleep(150000);
        send(end[1], bytes, 20, 0);
        usleep(150000);
        send(end[1], bytes, 40, 0);
        _exit(0);
    }
    long start = now_ms();
    long r = result(recv(end[0], bytes + 2048, 200, 0));
    printf("read of 200 as more comes: %ld%s\n", r, now_ms() - start >= 290 ? ", waited for it all" : "");
    waitpid(child, NULL, 0);
    /* Its end, with fewer. */
    send(end[1], bytes, 30, 0);
    printf("30 came: poll %#x", ready(end[0]));
    shutdown(end[1], SHUT_WR);
    printf(" and the end: poll %#x\n", ready(end[0]));
    timed("read of 200", end[0], 200, 0);
    timed("read at the end", end[0], 200, 0);
    close(e), close(t);
    both(end);
}

/* Sends `a` and then `b` bytes, 150 ms apart, from another process. */
static pid_t later(int fd, size_t a, size_t b) {
    fflush(stdout);
    pid_t child = fork();
    if (child) return child;
    usleep(150000);
    send(fd, bytes, a, 0);
    usleep(150000);
    if (b) send(fd, bytes, b, 0);
    _exit(0);
}
static volatile sig_atomic_t signals;
static void count(int n) { (void)n, signals++; }
static void waits(int family) {
    int end[2];
    pair(family, end);
    /* A read that asks for fewer sleeps until the mark's bytes come. */
    set(end[0], SO_RCVLOWAT, 100);
    patience(end[0], 5000);
    pid_t child = later(end[1], 50, 60);
    long start = now_ms();
    long r = result(recv(end[0], bytes, 40, 0));
    printf("waits, family %d: read of 40: %ld%s\n", family, r, now_ms() - start >= 290 ? ", waited for the mark" : "");
    waitpid(child, NULL, 0);
    timed("read()", end[0], 4096, MSG_DONTWAIT);
    patience(end[0], 400);
    child = later(end[1], 50, 0);
    timed("read of 40, to its time", end[0], 40, 0);
    waitpid(child, NULL, 0);
    timed("the rest", end[0], 4096, MSG_DONTWAIT);
    /* read(), and peeks as more comes. */
    patience(end[0], 5000);
    child = later(end[1], 50, 60);
    r = result(read(end[0], bytes, 200));
    printf("read(): %ld\n", r);
    waitpid(child, NULL, 0);
    child = later(end[1], 50, 60);
    r = result(recv(end[0], bytes, 200, MSG_PEEK));
    printf("peek: %ld\n", r);
    waitpid(child, NULL, 0);
    timed("the same", end[0], 4096, MSG_DONTWAIT);
    set(end[0], SO_RCVLOWAT, 1);
    child = later(end[1], 50, 60);
    r = result(recv(end[0], bytes, 105, MSG_PEEK | MSG_WAITALL));
    printf("peek of all 105: %ld\n", r);
    waitpid(child, NULL, 0);
    timed("the same", end[0], 4096, MSG_DONTWAIT);
    /* Lowered while its bytes wait: an edge each time. */
    int t = epoll_create1(0);
    struct epoll_event want = {.events = EPOLLIN | EPOLLET}, got;
    send(end[1], bytes, 50, 0);
    epoll_ctl(t, EPOLL_CTL_ADD, end[0], &want);
    printf("edge %d", epoll_wait(t, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 20);
    printf(", set %d", epoll_wait(t, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 60);
    printf(", past them %d", epoll_wait(t, &got, 1, 0));
    set(end[0], SO_RCVLOWAT, 50);
    printf(", back %d\n", epoll_wait(t, &got, 1, 0));
    close(t);
    timed("the same", end[0], 4096, MSG_DONTWAIT);
    /* SIGIO. */
    signal(SIGIO, count);
    fcntl(end[0], F_SETOWN, getpid());
    fcntl(end[0], F_SETFL, O_ASYNC);
    signals = 0;
    send(end[1], bytes, 49, 0);
    printf("SIGIO: 49 came %d", signals);
    send(end[1], bytes, 1, 0);
    printf(", 50 %d", signals);
    set(end[0], SO_RCVLOWAT, 30);
    printf(", lowered %d\n", signals);
    fcntl(end[0], F_SETFL, 0);
    /* At an urgent byte not read inline, one byte more. */
    timed("the same", end[0], 4096, MSG_DONTWAIT);
    set(end[0], SO_RCVLOWAT, 3);
    send(end[1], "X", 1, MSG_OOB);
    send(end[1], "ab", 2, 0);
    printf("at the mark: poll %#x", ready(end[0]));
    send(end[1], "c", 1, 0);
    printf(" and one more %#x\n", ready(end[0]));
    both(end);

    /* A mark its buffer cannot hold. */
    pair(family, end);
    set(end[0], SO_RCVLOWAT, 1000000);
    set(end[0], SO_RCVBUF, 10000);
    fcntl(end[1], F_SETFL, O_NONBLOCK);
    printf("mark %d", get(end[0], SO_RCVLOWAT));
    printf(" past its buffer: %#x", ready(end[0]));
    long sent = 0;
    for (int i = 0; i < 2000 && !(ready(end[0]) & POLLIN); i++) {
        r = send(end[1], bytes, sizeof bytes, 0);
        if (r > 0) sent += r;
        else usleep(1000);
    }
    printf(", full: %#x", ready(end[0]));
    printf(" fewer=%d\n", queued(end[0]) < 1000000);
    both(end);

    /* A splice, which waits for no mark, nor does the peek offset follow it. */
    pair(family, end);
    int p[2];
    pipe(p);
    send(end[1], "abcdefgh", 8, 0);
    set(end[0], SO_RCVLOWAT, 100);
    set(end[0], SO_PEEK_OFF, 5);
    r = result(splice(end[0], NULL, p[1], NULL, 2, 0));
    printf("splice: %ld at %d\n", r, get(end[0], SO_PEEK_OFF));
    r = result(read(end[0], bytes + 2048, 2));
    printf("read(): %ld at %d\n", r, get(end[0], SO_PEEK_OFF));
    close(p[0]), close(p[1]);
    both(end);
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
    set(end[0], SO_PEEK_OFF, 1);
    timed("peek of 5 from 1, for all", end[0], 5, MSG_PEEK | MSG_WAITALL);
    printf("at %d\n", get(end[0], SO_PEEK_OFF));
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
    set(l, SO_RCVLOWAT, 77), set(l, SO_PEEK_OFF, 7);
    int c = socket(family, SOCK_STREAM, 0);
    set(c, SO_RCVLOWAT, 78), set(c, SO_PEEK_OFF, 8);
    connect(c, (void *)&name, size);
    int a = accept(l, NULL, NULL);
    printf("accepted: lowat %d", get(a, SO_RCVLOWAT));
    printf(" peek %d", get(a, SO_PEEK_OFF));
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    connect(c, &none, sizeof none);
    printf(", disconnected: lowat %d", get(c, SO_RCVLOWAT));
    printf(" peek %d\n", get(c, SO_PEEK_OFF));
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
    printf("datagrams, family %d: lowat %ld", family, set(fd, SO_RCVLOWAT, 100));
    printf(" peek %ld\n", set(fd, SO_PEEK_OFF, 0));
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
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    connect(fd, &none, sizeof none);
    printf("disconnected: lowat %d", get(fd, SO_RCVLOWAT));
    printf(" peek %d\n", get(fd, SO_PEEK_OFF));
    close(fd);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "inet-lowat-peek")) return 99;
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
        low_water(families[i]);
        waits(families[i]);
        stream_peeks(families[i]);
        inherited(families[i]);
        datagrams(families[i]);
    }
    return 0;
}
