#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* The SOL_SOCKET options that do nothing for an AF_UNIX socket, or that it
 * refuses: what each takes and gives back, who may set it, and what the two
 * that tell of a connection's other end give. */

/* asm-generic/socket.h, of numbers that C libraries may not name. */
enum {
    BINDTODEVICE = 25,
    PEERNAME = 28,
    RXQ_OVFL = 40,
    WIFI_STATUS = 41,
    NOFCS = 43,
    SELECT_ERR_QUEUE = 45,
    MAX_PACING_RATE = 47,
    ATTACH_REUSEPORT_CBPF = 51,
    ATTACH_REUSEPORT_EBPF = 52,
    CNX_ADVICE = 53,
    MEMINFO = 55,
    INCOMING_NAPI_ID = 56,
    PEERGROUPS = 59,
    ZEROCOPY = 60,
    TXTIME = 61,
    BINDTOIFINDEX = 62,
    DETACH_REUSEPORT_BPF = 68,
    PREFER_BUSY_POLL = 69,
    BUSY_POLL_BUDGET = 70,
    BUF_LOCK = 72,
    RESERVE_MEM = 73,
    TXREHASH = 74,
    RCVMARK = 75,
    DEVMEM_DONTNEED = 80,
    RCVPRIORITY = 82,
};
#define NAMED(x)                                                                                                       \
    { x, #x }
static const struct {
    int option;
    const char *name;
} options[] = {
    NAMED(RXQ_OVFL),
    NAMED(WIFI_STATUS),
    NAMED(NOFCS),
    NAMED(SELECT_ERR_QUEUE),
    NAMED(MAX_PACING_RATE),
    NAMED(ATTACH_REUSEPORT_CBPF),
    NAMED(ATTACH_REUSEPORT_EBPF),
    NAMED(CNX_ADVICE),
    NAMED(INCOMING_NAPI_ID),
    NAMED(ZEROCOPY),
    NAMED(TXTIME),
    NAMED(BINDTOIFINDEX),
    NAMED(DETACH_REUSEPORT_BPF),
    NAMED(PREFER_BUSY_POLL),
    NAMED(BUSY_POLL_BUDGET),
    NAMED(BUF_LOCK),
    NAMED(RESERVE_MEM),
    NAMED(TXREHASH),
    NAMED(RCVMARK),
    NAMED(DEVMEM_DONTNEED),
    NAMED(RCVPRIORITY),
};

static const char *result(int value) { return value < 0 ? strerror(errno) : "ok"; }

static void get(const char *name, int fd, int option, socklen_t room) {
    unsigned words[4] = {0x55555555, 0x55555555, 0x55555555, 0x55555555};
    socklen_t length = room;
    int got = getsockopt(fd, SOL_SOCKET, option, words, &length);
    printf("  %s in %u: %s, %u", name, room, result(got), length);
    if (got == 0) printf(", %x %x %x", words[0], words[1], words[2]);
    printf("\n");
}
static void set(const char *name, int fd, int option, int first, int second, socklen_t length) {
    int words[2] = {first, second};
    int done = setsockopt(fd, SOL_SOCKET, option, words, length);
    printf("%s %d %d of %u: %s\n", name, first, second, length, result(done));
}

static void each(int type, int most) {
    static const int values[] = {1, 0, 2, 3, 4, -1, 70000};
    printf("type %d\n", type);
    for (unsigned i = 0; i < sizeof options / sizeof *options; i++) {
        int fd = socket(AF_UNIX, type, 0);
        get(options[i].name, fd, options[i].option, 2);
        set(options[i].name, fd, options[i].option, 1, 0, 3);
        for (int k = 0; k < most; k++) {
            set(options[i].name, fd, options[i].option, values[k], 0, 4);
            get(options[i].name, fd, options[i].option, 4);
        }
        set(options[i].name, fd, options[i].option, 1, 1, 8);
        get(options[i].name, fd, options[i].option, 16);
        close(fd);
    }
}

/* What sets the locks of the sizes, and the clocks of SO_TXTIME. */
static void more(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    set("SNDBUF", fd, SO_SNDBUF, 9000, 0, 4);
    get("BUF_LOCK", fd, BUF_LOCK, 4);
    set("BUF_LOCK", fd, BUF_LOCK, 0, 0, 4);
    set("RCVBUF", fd, SO_RCVBUF, 9000, 0, 4);
    get("BUF_LOCK", fd, BUF_LOCK, 4);
    for (int clock = -1; clock < 13; clock++) set("TXTIME", fd, TXTIME, clock, 3, 8);
    get("TXTIME", fd, TXTIME, 8);
    set("TXTIME", fd, TXTIME, 1, 4, 8);
    /* A lock on the filter keeps a group's program too. */
    set("LOCK_FILTER", fd, SO_LOCK_FILTER, 1, 0, 4);
    set("ATTACH_REUSEPORT_EBPF", fd, ATTACH_REUSEPORT_EBPF, -1, 0, 4);
    close(fd);
}

static void devices(const char *who, int first) {
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    char name[20];
    static const struct {
        const char *name;
        int length;
    } names[] = {{"lo", 3}, {"lo", 2}, {"nothere", 8}, {"lo", 3}, {"", 1}, {"lo", 0}, {"lo", -1}, {"lo\0x", 4}};
    printf("%s\n", who);
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        int done = setsockopt(fd, SOL_SOCKET, BINDTODEVICE, names[i].name, names[i].length);
        printf("device '%s' of %d: %s\n", names[i].name, names[i].length, result(done));
        socklen_t length = 20;
        memset(name, 0, sizeof name);
        int got = getsockopt(fd, SOL_SOCKET, BINDTODEVICE, name, &length);
        printf("  %s, %u '%s'\n", result(got), length, name);
        get("BINDTODEVICE", fd, BINDTODEVICE, 15);
        get("BINDTOIFINDEX", fd, BINDTOIFINDEX, 4);
    }
    set("BINDTOIFINDEX", fd, BINDTOIFINDEX, 77, 0, 4);
    get("BINDTODEVICE", fd, BINDTODEVICE, 16);
    close(fd);
    if (!first) return;
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    set("PREFER_BUSY_POLL", fd, PREFER_BUSY_POLL, 1, 0, 4);
    set("BUSY_POLL_BUDGET", fd, BUSY_POLL_BUDGET, 1, 0, 4);
    set("TXTIME", fd, TXTIME, 0, 0, 8);
    set("TXTIME", fd, TXTIME, 1, 0, 8);
    close(fd);
}

static void name_of_peer(const char *what, int fd) {
    static const int rooms[] = {0, 2, 3, 5, 6, 110};
    for (int i = 0; i < 6; i++) {
        struct sockaddr_un address;
        memset(&address, 0, sizeof address);
        socklen_t length = rooms[i];
        int got = getsockopt(fd, SOL_SOCKET, PEERNAME, &address, &length);
        printf("%s's peer in %d: %s, %u, %d '%s'\n", what, rooms[i], result(got), length, address.sun_family,
               address.sun_path + 1);
    }
}

static void groups_of_peer(const char *what, int fd) {
    for (int room = 0; room < 20; room += 6) {
        unsigned list[6] = {0};
        socklen_t length = room;
        int got = getsockopt(fd, SOL_SOCKET, PEERGROUPS, list, &length);
        printf("%s's groups in %d: %s, %u, %u %u %u\n", what, room, result(got), length, list[0], list[1], list[2]);
    }
}

static void peers(void) {
    int listener = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "\0abc"};
    socklen_t size = offsetof(struct sockaddr_un, sun_path) + 4;
    name_of_peer("an unconnected socket", client);
    groups_of_peer("an unconnected socket", client);
    gid_t some[] = {30, 10, 20};
    setgroups(3, some);
    printf("bind: %s\n", result(bind(listener, (struct sockaddr *)&address, size)));
    printf("listen: %s\n", result(listen(listener, 1)));
    setgroups(1, some);
    printf("connect: %s\n", result(connect(client, (struct sockaddr *)&address, size)));
    int server = accept(listener, NULL, NULL);
    name_of_peer("the client", client);
    name_of_peer("the server", server);
    groups_of_peer("the client", client);
    groups_of_peer("the server", server);
    groups_of_peer("the listener", listener);
    setgroups(0, some);
    int pair[2];
    socketpair(AF_UNIX, SOCK_DGRAM, 0, pair);
    name_of_peer("a pair", pair[0]);
    groups_of_peer("a pair", pair[0]);
}

static void memory(int fd) {
    unsigned words[10] = {0};
    socklen_t length = sizeof words;
    int got = getsockopt(fd, SOL_SOCKET, MEMINFO, words, &length);
    printf("memory: %s, %u, %u received, %u sent\n", result(got), length, words[0], words[2]);
}

/* An error that waits, as poll shows it, and what a send and a receive of a
 * socket that is not connected refuse first. */
static void errors(int type) {
    int pair[2];
    for (int urgent = 0; urgent < 2; urgent++) {
        socketpair(AF_UNIX, type, 0, pair);
        setsockopt(pair[0], SOL_SOCKET, SELECT_ERR_QUEUE, &urgent, sizeof urgent);
        memory(pair[0]);
        int sent = send(pair[0], "x", 1, 0);
        memory(pair[0]);
        close(pair[1]);
        struct pollfd file = {pair[0], POLLPRI | POLLERR | POLLIN, 0};
        int ready = poll(&file, 1, 0);
        printf("type %d, %d sent, urgent %d: %d %#x\n", type, sent, urgent, ready, file.revents);
        close(pair[0]);
    }
    int fd = socket(AF_UNIX, type, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX, .sun_path = "\0none"};
    int sent = sendto(fd, "x", 1, 0, (struct sockaddr *)&address, 7);
    printf("type %d to an address: %s\n", type, result(sent));
    printf("out of band: %s\n", result(send(fd, "x", 1, MSG_OOB)));
    char byte;
    printf("receive out of band: %s\n", result(recv(fd, &byte, 1, MSG_OOB | MSG_DONTWAIT)));
    close(fd);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (unshare(CLONE_NEWNET) != 0) {
        printf("unshare: %s\n", strerror(errno));
        return 1;
    }
    each(SOCK_STREAM, 7);
    each(SOCK_DGRAM, 1);
    more();
    devices("root", 0);
    peers();
    errors(SOCK_STREAM);
    errors(SOCK_DGRAM);
    errors(SOCK_SEQPACKET);
    if (fork() == 0) {
        if (setgid(1000) != 0 || setuid(1000) != 0) return 1;
        devices("another user", 1);
        /* Root in namespaces of its own, which is not enough for some. */
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
            printf("unshare: %s\n", strerror(errno));
            return 1;
        }
        devices("its own root", 1);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        set("inet PREFER_BUSY_POLL", fd, PREFER_BUSY_POLL, 1, 0, 4);
        set("inet BUSY_POLL_BUDGET", fd, BUSY_POLL_BUDGET, 1, 0, 4);
        set("inet DEBUG", fd, SO_DEBUG, 1, 0, 4);
        return 0;
    }
    wait(NULL);
    return 0;
}
