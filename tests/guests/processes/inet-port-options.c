#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Options of IPv4, TCP and UDP sockets: which port is taken for one and when
 * (IP_LOCAL_PORT_RANGE, IP_BIND_ADDRESS_NO_PORT), which it shows once its
 * connection has ended, how long one nothing answers is tried (TCP_SYNCNT),
 * and those that change nothing for such a socket; and which error comes
 * first. */

enum {
    PORT_RANGE = 51,
    PROTOCOL = 52,
};

static const char *result(int value) { return value < 0 ? strerror(errno) : "ok"; }

static void set(const char *name, int fd, int level, int option, int value, socklen_t length) {
    int done = setsockopt(fd, level, option, &value, length);
    printf("  %s %#x of %u: %s\n", name, value, length, result(done));
}
static void get(const char *name, int fd, int level, int option) {
    int value = -7;
    socklen_t length = 4;
    int got = getsockopt(fd, level, option, &value, &length);
    printf("  %s: %s, %u, %#x\n", name, result(got), length, value);
}
static void each(const char *name, int type, int level, int option) {
    static const int values[] = {1, 0, 2, 127, 128, -1, 300, 0x90008000, 0x80009000, 0x80000000};
    int fd = socket(AF_INET, type, 0);
    printf("%s of type %d\n", name, type);
    get(name, fd, level, option);
    for (unsigned i = 0; i < sizeof values / sizeof *values; i++) {
        set(name, fd, level, option, values[i], 4);
        get(name, fd, level, option);
    }
    set(name, fd, level, option, 1, 1);
    get(name, fd, level, option);
    set(name, fd, level, option, 1, 0);
    get(name, fd, level, option);
    close(fd);
}

static struct sockaddr_in address(const char *ip, int port) {
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &to.sin_addr);
    return to;
}
static void name(const char *what, int fd) {
    struct sockaddr_in own;
    socklen_t length = sizeof own;
    memset(&own, 0, sizeof own);
    int got = getsockname(fd, (struct sockaddr *)&own, &length);
    int port = ntohs(own.sin_port);
    const char *given = result(got), *ip = inet_ntoa(own.sin_addr);
    int shown = port >= 32768 && port != 40000 && port != 40001 ? 1 : port;
    printf("  %s: %s, %s, port %d\n", what, given, ip, shown);
}
static int take(const char *what, int fd, const char *ip, int port) {
    struct sockaddr_in to = address(ip, port);
    int done = bind(fd, (struct sockaddr *)&to, sizeof to);
    printf("  bind %s to %s:%d: %s\n", what, ip, port, result(done));
    name(what, fd);
    return done;
}
static void join(const char *what, int fd, const char *ip, int port) {
    struct sockaddr_in to = address(ip, port);
    int done = connect(fd, (struct sockaddr *)&to, sizeof to);
    printf("  connect %s to %s:%d: %s\n", what, ip, port, result(done));
    name(what, fd);
}

/* Each of the three takes a port of the two there are. */
static void ranges(int type) {
    printf("a range of two ports, type %d\n", type);
    int range = 40001 << 16 | 40000, fds[4];
    for (int i = 0; i < 4; i++) {
        fds[i] = socket(AF_INET, type, 0);
        setsockopt(fds[i], IPPROTO_IP, PORT_RANGE, &range, 4);
    }
    struct sockaddr_in any = address("127.0.0.1", 0);
    int ports = 0;
    for (int i = 0; i < 2; i++) {
        struct sockaddr_in own;
        socklen_t length = sizeof own;
        int done = bind(fds[i], (struct sockaddr *)&any, sizeof any);
        printf("  bind %d: %s\n", i, result(done));
        getsockname(fds[i], (struct sockaddr *)&own, &length);
        ports += ntohs(own.sin_port);
    }
    printf("  the two: %d\n", ports - 80001);
    take("a third", fds[2], "127.0.0.1", 0);
    if (type == SOCK_DGRAM) {
        join("a fourth", fds[3], "127.0.0.1", 9);
        printf("  send: %s\n", result(send(fds[3], "x", 1, 0)));
    }
    get("PROTOCOL", fds[3], IPPROTO_IP, PROTOCOL);
    /* One end of a range the namespace's does not have counts for nothing. */
    range = 40000 << 16 | 80;
    setsockopt(fds[3], IPPROTO_IP, PORT_RANGE, &range, 4);
    if (type == SOCK_STREAM) take("a fourth", fds[3], "127.0.0.2", 0);
    for (int i = 0; i < 4; i++) close(fds[i]);
}

static void later(int type) {
    printf("no port at bind, type %d\n", type);
    int listener = socket(AF_INET, type, 0), fd = socket(AF_INET, type, 0);
    take("the other", listener, "127.0.0.1", 7000);
    if (type == SOCK_STREAM) printf("  listen: %s\n", result(listen(listener, 5)));
    set("NO_PORT", fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1, 4);
    take("it", fd, "127.0.0.2", 0);
    take("it", fd, "127.0.0.3", 0);
    get("PROTOCOL", fd, IPPROTO_IP, PROTOCOL);
    join("it", fd, "127.0.0.1", 7000);
    take("it", fd, "127.0.0.4", 0);
    struct sockaddr none = {.sa_family = AF_UNSPEC};
    printf("  disconnect: %s\n", result(connect(fd, &none, sizeof none)));
    name("it", fd);
    close(fd);
    fd = socket(AF_INET, type, 0);
    set("NO_PORT", fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1, 4);
    take("one", fd, "127.0.0.2", 7001);
    get("PROTOCOL", fd, IPPROTO_IP, PROTOCOL);
    close(fd);
    fd = socket(AF_INET, type, 0);
    set("NO_PORT", fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1, 4);
    take("another", fd, "127.0.0.2", 0);
    if (type == SOCK_STREAM) {
        printf("  listen: %s\n", result(listen(fd, 5)));
    } else {
        struct sockaddr_in to = address("127.0.0.1", 7000);
        printf("  send: %s\n", result(sendto(fd, "x", 1, 0, (struct sockaddr *)&to, sizeof to)));
    }
    name("another", fd);
    close(fd);
    close(listener);
}
/* The port a TCP socket shows once its connection ended, or was refused. */
static void ended(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    take("listener", listener, "127.0.0.1", 7010);
    printf("  listen: %s\n", result(listen(listener, 9)));
    for (int row = 0; row < 16; row++) {
        int late = row & 1, refused = row & 2, bound = row >> 2, fd = socket(AF_INET, SOCK_STREAM, 0);
        printf("bound %d, %s, %s\n", bound, late ? "late" : "at once", refused ? "refused" : "taken");
        set("NO_PORT", fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, late, 4);
        if (bound > 0) take("one", fd, bound == 1 ? "0.0.0.0" : "127.0.0.2", bound == 3 ? 7020 + row : 0);
        join("one", fd, "127.0.0.1", refused ? 7011 : 7010);
        name("one", fd);
        struct sockaddr none = {.sa_family = AF_UNSPEC};
        printf("  disconnect: %s\n", result(connect(fd, &none, sizeof none)));
        name("one", fd);
        get("PROTOCOL", fd, IPPROTO_IP, PROTOCOL);
        close(fd);
    }
    close(listener);
}

/* A full listener answers no more: the connection fails at the sixth second
 * after the five tries of a count of 1. */
static void tries(void) {
    printf("a connection that nothing answers\n");
    int listener = socket(AF_INET, SOCK_STREAM, 0), fds[2];
    take("a listener", listener, "127.0.0.1", 7100);
    listen(listener, 0);
    for (int i = 0; i < 2; i++) {
        fds[i] = socket(AF_INET, SOCK_STREAM, 0);
        set("SYNCNT", fds[i], IPPROTO_TCP, TCP_SYNCNT, 1, 4);
        struct timespec from, to;
        clock_gettime(CLOCK_MONOTONIC, &from);
        join("one", fds[i], "127.0.0.1", 7100);
        clock_gettime(CLOCK_MONOTONIC, &to);
        long ms = (to.tv_sec - from.tv_sec) * 1000 + (to.tv_nsec - from.tv_nsec) / 1000000;
        printf("  after %ld seconds\n", (ms + 1000) / 2000 * 2);
    }
}

static void order(void) {
    printf("which error comes first\n");
    for (int type = 1; type < 4; type++) {
        static const int protocols[] = {-1, 99, 262 + 1, 1000};
        for (int i = 0; i < 4; i++) {
            if (type == SOCK_RAW && protocols[i] == 99) continue;
            printf("  socket %d %d: %s\n", type, protocols[i], result(socket(AF_INET, type, protocols[i])));
        }
    }
    static char much[70000];
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    printf("  send much: %s\n", result(send(fd, much, sizeof much, 0)));
    printf("  send much out of band: %s\n", result(send(fd, much, sizeof much, MSG_OOB)));
    printf("  send out of band: %s\n", result(send(fd, much, 1, MSG_OOB)));
    printf("  send: %s\n", result(send(fd, much, 1, 0)));
    int mark = -1;
    printf("  the mark: %s\n", result(ioctl(fd, 0x8905, &mark)));
    close(fd);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr six = {.sa_family = AF_INET6};
    char longer[28] = {AF_INET6};
    printf("  connect: %s\n", result(connect(fd, &six, sizeof six)));
    listen(fd, 1);
    printf("  connect a listener: %s\n", result(connect(fd, (struct sockaddr *)longer, sizeof longer)));
    printf("  connect it shortly: %s\n", result(connect(fd, &six, 4)));
    close(fd);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (unshare(CLONE_NEWNET) != 0) {
        printf("unshare: %s\n", strerror(errno));
        return 1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq request = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    printf("lo up: %s\n", result(ioctl(fd, SIOCSIFFLAGS, &request)));
    close(fd);
    for (int type = SOCK_STREAM; type <= SOCK_DGRAM; type++) {
        each("ROUTER_ALERT", type, IPPROTO_IP, IP_ROUTER_ALERT);
        each("RETOPTS", type, IPPROTO_IP, IP_RETOPTS);
        each("NODEFRAG", type, IPPROTO_IP, IP_NODEFRAG);
        each("CHECKSUM", type, IPPROTO_IP, IP_CHECKSUM);
        each("NO_PORT", type, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT);
        each("PORT_RANGE", type, IPPROTO_IP, PORT_RANGE);
        each("PROTOCOL", type, IPPROTO_IP, PROTOCOL);
    }
    each("SYNCNT", SOCK_STREAM, IPPROTO_TCP, TCP_SYNCNT);
    ranges(SOCK_STREAM);
    ranges(SOCK_DGRAM);
    later(SOCK_STREAM);
    later(SOCK_DGRAM);
    ended();
    order();
    tries();
    return 0;
}
