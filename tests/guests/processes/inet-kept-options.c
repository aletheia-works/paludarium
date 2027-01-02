#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Options of TCP and UDP sockets that are kept and given back, and the two
 * that do something: TCP_INQ, which tells of what is left to read, and
 * TCP_LINGER2 below 0, which resets a connection that is closed once its
 * end was acknowledged. Which of them an accepted connection takes. */

enum {
    CONGESTION = 13,
    LINGER2 = 8,
    FASTOPEN = 23,
    CC_INFO = 26,
    FASTOPEN_CONNECT = 30,
    ULP = 31,
    INQ = 36,
    NO_CHECK = 11,
    MAX_PACING_RATE = 47,
    BUF_LOCK = 72,
};

static const struct option {
    const char *name;
    int level, option;
} options[] = {
    {"SO_NO_CHECK", SOL_SOCKET, NO_CHECK},
    {"SO_MAX_PACING_RATE", SOL_SOCKET, MAX_PACING_RATE},
    {"SO_BUF_LOCK", SOL_SOCKET, BUF_LOCK},
    {"TCP_LINGER2", IPPROTO_TCP, LINGER2},
    {"TCP_INQ", IPPROTO_TCP, INQ},
    {"TCP_FASTOPEN", IPPROTO_TCP, FASTOPEN},
    {"TCP_FASTOPEN_CONNECT", IPPROTO_TCP, FASTOPEN_CONNECT},
};
#define OPTIONS (sizeof options / sizeof *options)

static const char *result(long value) { return value < 0 ? strerror(errno) : "ok"; }

static void get(const struct option *of, int fd) {
    int value = -7;
    socklen_t length = sizeof value;
    int got = getsockopt(fd, of->level, of->option, &value, &length);
    printf(", get: %s, %u, %d\n", result(got), length, value);
}
static void set(const struct option *of, int fd, int value, socklen_t length) {
    int done = setsockopt(fd, of->level, of->option, &value, length);
    printf("    set %d of %u: %s", value, length, result(done));
    get(of, fd);
}
static void receive(const char *what, int fd, size_t room, int flags, size_t control);

static void values(int family, int type) {
    static const int values[] = {1,   0,   2,   3,      4,      -1,      59,
                                 120, 121, 255, 100000, 262144, INT_MIN, INT_MAX};
    printf("family %d, type %d\n", family, type);
    for (unsigned i = 0; i < OPTIONS; i++) {
        int fd = socket(family, type, 0);
        printf("  %s at first", options[i].name);
        get(&options[i], fd);
        for (unsigned j = 0; j < sizeof values / sizeof *values; j++)
            set(&options[i], fd, values[j], sizeof values[j]);
        set(&options[i], fd, 1, 3);
        set(&options[i], fd, 1, 0);
        close(fd);
    }
}

/* The rate as 8 bytes, and as 4. */
static void rate(void) {
    static const uint64_t rates[] = {1ULL << 40, UINT32_MAX, UINT32_MAX - 1, UINT64_MAX, 0, 5};
    printf("a rate of 8 bytes\n");
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    for (unsigned i = 0; i < sizeof rates / sizeof *rates; i++) {
        int done = setsockopt(fd, SOL_SOCKET, MAX_PACING_RATE, &rates[i], sizeof rates[i]);
        printf("  set %llx: %s", (unsigned long long)rates[i], result(done));
        uint64_t value = 7;
        socklen_t length = sizeof value;
        int got = getsockopt(fd, SOL_SOCKET, MAX_PACING_RATE, &value, &length);
        printf(", get: %s, %u, %llx", result(got), length, (unsigned long long)value);
        get(&options[1], fd);
        struct tcp_info info;
        length = sizeof info;
        getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length);
        printf("  TCP_INFO: %llx of at most %llx\n", (unsigned long long)info.tcpi_pacing_rate,
               (unsigned long long)info.tcpi_max_pacing_rate);
    }
    close(fd);
}

/* A buffer that was sized or is locked keeps its size. */
static void locks(void) {
    printf("locks\n");
    int fd = socket(AF_INET, SOCK_STREAM, 0), size = 20000;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    printf("  SO_SNDBUF");
    get(&options[2], fd);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    printf("  SO_RCVBUF");
    get(&options[2], fd);
    set(&options[2], fd, 0, 4);
    socklen_t length = sizeof size;
    getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, &length);
    printf("  SO_SNDBUF %d\n", size);
    close(fd);
}

static void name(int fd, socklen_t room) {
    char text[32];
    memset(text, '#', sizeof text);
    socklen_t length = room;
    int got = getsockopt(fd, IPPROTO_TCP, CONGESTION, text, &length);
    printf("  get of %u: %s, %u, \"", room, result(got), length);
    for (unsigned i = 0; i < 20; i++)
        printf("%c", text[i] == 0 ? '.' : text[i]);
    printf("\"\n");
}
static void congestion(void) {
    static const struct {
        const char *name;
        socklen_t length;
    } names[] = {{"reno", 4},  {"cubic", 5},   {"reno", 5},         {"cubicle", 5},
                 {"reno", 3},  {"", 1},        {"none_of_these", 13}, {"cubic\0xyz", 9},
                 {"reno", 0},  {"reno ", 5},   {"RENO", 4},         {"reno", 4}};
    printf("congestion\n");
    /* Which is the default is the machine's. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        int done = setsockopt(fd, IPPROTO_TCP, CONGESTION, names[i].name, names[i].length);
        printf("  set \"%s\" of %u: %s\n", names[i].name, names[i].length, result(done));
        name(fd, 16);
    }
    name(fd, 20);
    name(fd, 3);
    name(fd, 0);
    name(fd, (socklen_t)-1);
    /* A name that ends at the end of what can be read. */
    char *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(page + 4096, 4096, PROT_NONE);
    memcpy(page + 4090, "cubic", 6);
    printf("  set at the end of a page: %s\n",
           result(setsockopt(fd, IPPROTO_TCP, CONGESTION, page + 4090, 16)));
    memcpy(page + 4091, "cubic", 5);
    printf("  set past it: %s\n",
           result(setsockopt(fd, IPPROTO_TCP, CONGESTION, page + 4091, 16)));
    static const struct option others[] = {{"TCP_CC_INFO", IPPROTO_TCP, CC_INFO},
                                           {"TCP_ULP", IPPROTO_TCP, ULP}};
    for (unsigned i = 0; i < 2; i++) {
        printf("  %s", others[i].name);
        get(&others[i], fd);
    }
    printf("  TCP_ULP none_of_these: %s\n",
           result(setsockopt(fd, IPPROTO_TCP, ULP, "none_of_these", 13)));
    printf("  TCP_ULP of no length: %s\n", result(setsockopt(fd, IPPROTO_TCP, ULP, "tls", 0)));
    close(fd);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    printf("  of UDP: %s\n", result(setsockopt(fd, IPPROTO_TCP, CONGESTION, "reno", 4)));
    name(fd, 16);
    close(fd);
}

/* A connection of the loopback: the client's end, then the accepted one,
 * whose listener was given `value` for `of` first. */
static void pair(int ends[2], const struct option *of, int value) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (of != NULL)
        setsockopt(listener, of->level, of->option, &value, sizeof value);
    struct sockaddr_in own = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof own;
    if (bind(listener, (struct sockaddr *)&own, sizeof own) != 0 || listen(listener, 1) != 0)
        printf("  listen: %s\n", strerror(errno));
    getsockname(listener, (struct sockaddr *)&own, &length);
    ends[0] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(ends[0], (struct sockaddr *)&own, sizeof own) != 0)
        printf("  connect: %s\n", strerror(errno));
    ends[1] = accept(listener, NULL, NULL);
    close(listener);
}
static void taken(void) {
    printf("what an accepted connection has of its listener\n");
    int ends[2];
    for (unsigned i = 0; i < OPTIONS; i++) {
        pair(ends, &options[i], 1);
        printf("  %s", options[i].name);
        get(&options[i], ends[1]);
        close(ends[0]);
        close(ends[1]);
    }
}

/* No side has a cookie here, so the connection opens as any. */
static void fast_open(void) {
    printf("fast open\n");
    int ends[2], on = 1;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in own = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof own;
    bind(listener, (struct sockaddr *)&own, sizeof own);
    listen(listener, 4);
    for (unsigned i = 5; i < 7; i++) {
        printf("  %s of a listener\n", options[i].name);
        set(&options[i], listener, 1, 4);
    }
    getsockname(listener, (struct sockaddr *)&own, &length);
    for (int i = 0; i < 2; i++) {
        ends[0] = socket(AF_INET, SOCK_STREAM, 0);
        if (i == 0)
            setsockopt(ends[0], IPPROTO_TCP, FASTOPEN_CONNECT, &on, sizeof on);
        else
            printf("  sendto: %zd\n", sendto(ends[0], "abc", 3, MSG_FASTOPEN,
                                            (struct sockaddr *)&own, sizeof own));
        if (i == 0)
            printf("  connect: %s\n", result(connect(ends[0], (struct sockaddr *)&own, sizeof own)));
        ends[1] = accept(listener, NULL, NULL);
        for (int end = 0; end < 2; end++) {
            unsigned char info[256];
            length = sizeof info;
            getsockopt(ends[end], IPPROTO_TCP, TCP_INFO, info, &length);
            printf("  %s: state %u, flags %#x\n", end == 0 ? "connected" : "accepted", info[0],
                   info[7]);
            for (unsigned of = 5; of < 7; of++) {
                printf("  %s\n", options[of].name);
                set(&options[of], ends[end], 0, 4);
                set(&options[of], ends[end], 1, 4);
                set(&options[of], ends[end], 2, 4);
            }
        }
        receive("what came", ends[1], 9, MSG_DONTWAIT, 64);
        close(ends[0]);
        close(ends[1]);
    }
    close(listener);
}

static void receive(const char *what, int fd, size_t room, int flags, size_t control) {
    char data[32];
    union {
        struct cmsghdr header;
        char bytes[64];
    } ancillary;
    memset(&ancillary, 0, sizeof ancillary);
    struct iovec vector = {.iov_base = data, .iov_len = room};
    struct msghdr message = {
        .msg_iov = &vector,
        .msg_iovlen = 1,
        .msg_control = ancillary.bytes,
        .msg_controllen = control,
    };
    ssize_t got = recvmsg(fd, &message, flags);
    printf("  %s: %zd (%s), flags %#x, %zu of control", what, got, result(got), message.msg_flags,
           (size_t)message.msg_controllen);
    if (message.msg_controllen >= CMSG_LEN(sizeof(int))) {
        int left;
        memcpy(&left, CMSG_DATA(&ancillary.header), sizeof left);
        printf(": level %d, type %d, length %zu, %d", ancillary.header.cmsg_level,
               ancillary.header.cmsg_type, (size_t)ancillary.header.cmsg_len, left);
    }
    printf("\n");
}
static void left_to_read(void) {
    printf("what is left to read\n");
    int ends[2], on = 1;
    pair(ends, NULL, 0);
    setsockopt(ends[1], IPPROTO_TCP, INQ, &on, sizeof on);
    send(ends[0], "0123456789", 10, 0);
    receive("peek at 4", ends[1], 4, MSG_PEEK, 64);
    receive("4 of 10", ends[1], 4, 0, 64);
    receive("none", ends[1], 0, 0, 64);
    receive("2 with no room", ends[1], 2, 0, 0);
    receive("1 with room for less", ends[1], 1, 0, 18);
    receive("1 with no room for the number", ends[1], 1, 0, 16);
    receive("the last 2", ends[1], 9, 0, 64);
    receive("nothing there", ends[1], 9, MSG_DONTWAIT, 64);
    send(ends[0], "abc", 3, 0);
    shutdown(ends[0], SHUT_WR);
    receive("2 before the end", ends[1], 2, 0, 64);
    receive("1 before the end", ends[1], 1, 0, 64);
    receive("the end", ends[1], 1, 0, 64);
    int off = 0;
    setsockopt(ends[1], IPPROTO_TCP, INQ, &off, sizeof off);
    receive("the end, turned off", ends[1], 1, 0, 64);
    close(ends[0]);
    close(ends[1]);
}

/* A close once the end was acknowledged, with TCP_LINGER2 of `seconds`. */
static void linger(int seconds, int first) {
    printf("closed with %d seconds%s\n", seconds, first ? ", its end sent before" : "");
    int ends[2];
    pair(ends, NULL, 0);
    setsockopt(ends[0], IPPROTO_TCP, LINGER2, &seconds, sizeof seconds);
    if (first) {
        shutdown(ends[0], SHUT_WR);
        /* Long enough for the acknowledgement. */
        struct timespec while_acknowledged = {.tv_nsec = 300000000};
        nanosleep(&while_acknowledged, NULL);
        struct tcp_info info;
        socklen_t length = sizeof info;
        getsockopt(ends[0], IPPROTO_TCP, TCP_INFO, &info, &length);
        printf("  state %u\n", info.tcpi_state);
    }
    close(ends[0]);
    struct pollfd wait = {.fd = ends[1], .events = POLLIN | POLLOUT | POLLRDHUP};
    int ready = poll(&wait, 1, 300);
    printf("  the other end: %d ready, %#x\n", ready, wait.revents);
    char byte;
    ssize_t got = recv(ends[1], &byte, 1, MSG_DONTWAIT);
    printf("  recv: %zd (%s)\n", got, result(got));
    got = send(ends[1], "x", 1, MSG_NOSIGNAL);
    printf("  send: %zd (%s)\n", got, result(got));
    close(ends[1]);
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
    values(AF_INET, SOCK_STREAM);
    values(AF_INET, SOCK_DGRAM);
    rate();
    locks();
    congestion();
    taken();
    left_to_read();
    fast_open();
    linger(-1, 1);
    linger(-1, 0);
    linger(5, 1);
    return 0;
}
