#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* TCP_DEFER_ACCEPT: a listener has nothing to accept until the connection
 * sends something, its end too, or the time has passed; what the client, the
 * listener and the tables show meanwhile, and the seconds it is given back
 * as. */

static int port;

static const char *result(int value) { return value < 0 ? strerror(errno) : "ok"; }
static long now(void) {
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return time.tv_sec * 1000 + time.tv_nsec / 1000000;
}
static void defer(int fd, int seconds) {
    int done = setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &seconds, sizeof seconds);
    printf("  set %d: %s", seconds, result(done));
    int value = -7;
    socklen_t length = sizeof value;
    int got = getsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &value, &length);
    printf(", get: %s, %u, %d\n", result(got), length, value);
}
static struct sockaddr_in here(void) {
    return (struct sockaddr_in){
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = port,
    };
}
static int listener(int seconds, int backlog) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    defer(fd, seconds);
    port = 0;
    struct sockaddr_in own = here();
    socklen_t length = sizeof own;
    if (bind(fd, (struct sockaddr *)&own, sizeof own) != 0 || listen(fd, backlog) != 0)
        printf("  listen: %s\n", strerror(errno));
    getsockname(fd, (struct sockaddr *)&own, &length);
    port = own.sin_port;
    return fd;
}
static int client(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = here();
    printf("  connect: %s\n", result(connect(fd, (struct sockaddr *)&to, sizeof to)));
    return fd;
}

static int by_text(const void *one, const void *other) { return strcmp(one, other); }

/* The sockets of the port in /proc/net/tcp: the listener's side first. */
static void table(void) {
    char row[2][8][160];
    int rows[2] = {0, 0};
    char line[256], own[16];
    snprintf(own, sizeof own, ":%04X", ntohs(port));
    FILE *file = fopen("/proc/net/tcp", "r");
    while (fgets(line, sizeof line, file) != NULL) {
        char local[32], remote[32], state[8], queues[32], timer[32], tries[16];
        if (sscanf(line, "%*d: %31s %31s %7s %31s %31s %15s", local, remote, state, queues, timer,
                   tries) != 6 ||
            (strstr(local, own) == NULL && strstr(remote, own) == NULL))
            continue;
        int side = strstr(local, own) == NULL;
        if (rows[side] < 8)
            snprintf(row[side][rows[side]++], sizeof row[0][0], "%s queues %s timer %.2s tries %s",
                     state, queues, timer, tries);
    }
    fclose(file);
    for (int side = 0; side < 2; side++) {
        qsort(row[side], rows[side], sizeof row[side][0], by_text);
        for (int i = 0; i < rows[side]; i++)
            printf("  %s: %s\n", side == 0 ? "listener's" : "client's", row[side][i]);
    }
}
static void look(const char *when, int fd) {
    struct pollfd wait = {.fd = fd, .events = POLLIN};
    int ready = poll(&wait, 1, 20);
    struct tcp_info info;
    socklen_t length = sizeof info;
    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length);
    printf("  %s: %d ready, %#x, %u to accept of %u\n", when, ready, wait.revents,
           info.tcpi_unacked, info.tcpi_sacked);
    table();
}
static void take(int fd) {
    int child = accept(fd, NULL, NULL);
    printf("  accept: %s\n", result(child));
    if (child < 0)
        return;
    int seconds = -7;
    socklen_t length = sizeof seconds;
    getsockopt(child, IPPROTO_TCP, TCP_DEFER_ACCEPT, &seconds, &length);
    struct tcp_info info;
    length = sizeof info;
    getsockopt(child, IPPROTO_TCP, TCP_INFO, &info, &length);
    printf("  accepted: defers %d, state %u, %u segments in, %u with data, %u sent again\n",
           seconds, info.tcpi_state, info.tcpi_segs_in, info.tcpi_data_segs_in,
           info.tcpi_total_retrans);
    char data[8];
    ssize_t got = recv(child, data, sizeof data, MSG_DONTWAIT);
    printf("  recv: %s, %zd\n", result((int)got), got);
    /* A reset leaves no row behind. */
    struct linger now = {.l_onoff = 1, .l_linger = 0};
    setsockopt(child, SOL_SOCKET, SO_LINGER, &now, sizeof now);
    close(child);
}
/* Waits for the listener, for about how many seconds. */
static void until(int fd) {
    struct pollfd wait = {.fd = fd, .events = POLLIN};
    long start = now();
    int ready = poll(&wait, 1, 20000);
    printf("  after %ld s: %d ready\n", (now() - start + 300) / 1000, ready);
}
static void count(void) {
    static const char *const names[] = {"TCPDeferAcceptDrop", "TCPTimeouts", "TCPSynRetrans",
                                        "TCPSYNChallenge",    "ListenDrops", "TCPReqQFullDoCookies",
                                        "SyncookiesSent",     "SyncookiesRecv"};
    char *name[256], *value[256], lines[2][8192] = {"", ""};
    FILE *file = fopen("/proc/net/netstat", "r");
    if (fgets(lines[0], sizeof lines[0], file) == NULL ||
        fgets(lines[1], sizeof lines[1], file) == NULL)
        printf("  no counters\n");
    fclose(file);
    int names_read = 0, values = 0;
    for (char *at = strtok(lines[0], " \n"); at != NULL && names_read < 256; at = strtok(NULL, " \n"))
        name[names_read++] = at;
    for (char *at = strtok(lines[1], " \n"); at != NULL && values < 256; at = strtok(NULL, " \n"))
        value[values++] = at;
    for (unsigned want = 0; want < sizeof names / sizeof *names; want++)
        for (int i = 0; i < names_read && i < values; i++)
            if (strcmp(name[i], names[want]) == 0)
                printf("  %s %s\n", name[i], value[i]);
}

static void values(void) {
    /* The most, 127 timeouts on the newest Linux, was 255 before. */
    static const int seconds[] = {INT_MIN, -1, 0, 1, 2, 3, 4, 7, 8, 15, 127, 128, 1000, 14527};
    printf("seconds\n");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    for (unsigned i = 0; i < sizeof seconds / sizeof *seconds; i++)
        defer(fd, seconds[i]);
    int value = 5;
    for (socklen_t length = 0; length < 6; length++) {
        int done = setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &value, length);
        printf("  of %u bytes: %s\n", length, result(done));
    }
    close(fd);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    printf("  of UDP: %s\n",
           result(setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &value, sizeof value)));
    close(fd);
}

enum { DATA, END, RESET, TIME, LONGER, LATER, NO_LONGER, GONE };

static void run(const char *what, int how, int seconds, int backlog) {
    printf("%s\n", what);
    int fd = listener(how == LATER ? 0 : seconds, backlog);
    if (how == LATER)
        defer(fd, seconds);
    int peer = client();
    look("connected", fd);
    take(fd);
    switch (how) {
    case DATA:
    case LATER:
        printf("  send: %zd\n", send(peer, "abc", 3, 0));
        break;
    case END:
        printf("  shutdown: %s\n", result(shutdown(peer, SHUT_WR)));
        /* Long enough for its acknowledgement. */
        usleep(300000);
        break;
    case RESET: {
        struct linger now = {.l_onoff = 1, .l_linger = 0};
        setsockopt(peer, SOL_SOCKET, SO_LINGER, &now, sizeof now);
        close(peer);
        peer = -1;
        break;
    }
    case NO_LONGER:
        defer(fd, 0);
        look("no longer deferred", fd);
        until(fd);
        break;
    case TIME:
    case LONGER:
        until(fd);
        break;
    case GONE: {
        close(fd);
        fd = -1;
        struct pollfd wait = {.fd = peer, .events = POLLIN};
        int ready = poll(&wait, 1, 20);
        printf("  the client, its listener closed: %d ready, %#x\n", ready, wait.revents);
        printf("  send: %zd\n", send(peer, "x", 1, MSG_NOSIGNAL));
        ready = poll(&wait, 1, 2000);
        printf("  the client then: %d ready, %#x\n", ready, wait.revents);
        break;
    }
    }
    if (fd >= 0) {
        look("then", fd);
        take(fd);
        take(fd);
        close(fd);
    }
    if (peer >= 0)
        close(peer);
    count();
}

/* Those deferred take no place in the queue of two, but once more wait than
 * its backlog, the next is answered with a cookie and waits for nothing. */
static void full(void) {
    printf("more than the queue holds\n");
    int fd = listener(30, 1), peers[4];
    for (int i = 0; i < 4; i++)
        peers[i] = client();
    look("connected", fd);
    for (int i = 3; i >= 2; i--)
        send(peers[i], "abcd", (size_t)i + 1, 0);
    look("two sent", fd);
    take(fd);
    take(fd);
    send(peers[0], "a", 1, 0);
    look("another sent", fd);
    take(fd);
    take(fd);
    for (int i = 0; i < 4; i++)
        close(peers[i]);
    close(fd);
    count();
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
    values();
    run("data", DATA, 30, 4);
    run("the end", END, 30, 4);
    run("a reset", RESET, 30, 4);
    run("a second", TIME, 1, 4);
    run("three seconds", LONGER, 2, 4);
    run("deferred once it listens", LATER, 30, 4);
    run("no longer deferred", NO_LONGER, 30, 4);
    run("the listener closed", GONE, 30, 4);
    full();
    return 0;
}
