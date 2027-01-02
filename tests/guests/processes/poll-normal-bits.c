// The bits that poll and epoll give beside POLLIN and POLLOUT: a pipe and TCP POLLRDNORM and POLLWRNORM, a datagram socket
// and AF_UNIX POLLWRBAND too (pipe_poll, tcp_poll, unix_poll, datagram_poll), and the normal ones of inotify, fanotify, an
// epoll and a POSIX message queue. Then a wait for one of those alone, which what makes the file ready must wake.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

enum { ALL = 0x3fdf };

static void row(const char *what, int fd) {
    if (fd < 0) {
        printf("%s: none, %s\n", what, strerror(errno));
        return;
    }
    struct pollfd polled = {.fd = fd, .events = (short)ALL};
    poll(&polled, 1, 0);
    printf("%s: %#x", what, (unsigned)polled.revents & 0xffff);
    // Each bit asked for alone.
    for (int bit = 0; bit < 10; bit++) {
        struct pollfd one = {.fd = fd, .events = (short)(1 << bit)};
        if (bit == 5) continue;
        int found = poll(&one, 1, 0);
        printf(" %x", found > 0 ? (unsigned)one.revents & 0xffff : 0);
    }
    int epoll = epoll_create1(0);
    struct epoll_event event = {.events = ALL}, got = {0};
    epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event);
    epoll_wait(epoll, &got, 1, 0);
    printf(", epoll %#x", got.events);
    close(epoll);
    fd_set in, out, other;
    FD_ZERO(&in);
    FD_ZERO(&out);
    FD_ZERO(&other);
    FD_SET(fd, &in);
    FD_SET(fd, &out);
    FD_SET(fd, &other);
    struct timeval none = {0};
    select(fd + 1, &in, &out, &other, &none);
    int reads = FD_ISSET(fd, &in) != 0, writes = FD_ISSET(fd, &out) != 0, urgent = FD_ISSET(fd, &other) != 0;
    printf(", select %d%d%d\n", reads, writes, urgent);
}

static char much[4096];
static void fill(int fd) {
    int flags = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    while (write(fd, much, sizeof much) > 0) continue;
    while (write(fd, much, 1) > 0) continue;
    fcntl(fd, F_SETFL, flags);
}

static void pipes(void) {
    int both[2];
    if (pipe(both) != 0) return;
    row("an empty pipe's reader", both[0]);
    row("an empty pipe's writer", both[1]);
    if (write(both[1], "x", 1) != 1) return;
    row("a pipe's reader", both[0]);
    row("a pipe's writer", both[1]);
    fill(both[1]);
    row("a full pipe's reader", both[0]);
    row("a full pipe's writer", both[1]);
    char name[40];
    snprintf(name, sizeof name, "/proc/self/fd/%d", both[0]);
    int whole = open(name, O_RDWR);
    row("a full pipe's both", whole);
    char byte[sizeof much];
    if (read(whole, byte, sizeof byte) < 0) return;
    row("a pipe's both", whole);
    close(whole);
    close(both[1]);
    row("an ended pipe with bytes", both[0]);
    while (read(both[0], byte, sizeof byte) > 0) continue;
    row("an ended pipe", both[0]);
    close(both[0]);
    if (pipe(both) != 0) return;
    close(both[0]);
    row("a pipe nobody reads", both[1]);
    close(both[1]);
}

static void pairs(int type, const char *name) {
    char what[80];
    int both[2];
    if (socketpair(AF_UNIX, type, 0, both) != 0) return;
#define ROW(text, fd) (snprintf(what, sizeof what, "%s%s", name, text), row(what, fd))
    ROW("", both[0]);
    if (write(both[1], "x", 1) != 1) return;
    ROW(" with a byte", both[0]);
    ROW(" that sent a byte", both[1]);
    fill(both[1]);
    ROW(" with much", both[0]);
    ROW(" that sent much", both[1]);
    if (type == SOCK_STREAM && send(both[0], "u", 1, MSG_OOB) == 1) ROW(" with an urgent byte", both[1]);
    shutdown(both[0], SHUT_WR);
    ROW(" shut for writing", both[0]);
    ROW(" whose peer is shut for writing", both[1]);
    shutdown(both[0], SHUT_RD);
    ROW(" shut both ways", both[0]);
    ROW(" whose peer is shut both ways", both[1]);
    close(both[0]);
    ROW(" whose peer is gone", both[1]);
    close(both[1]);
    if (socketpair(AF_UNIX, type, 0, both) != 0) return;
    shutdown(both[0], SHUT_RD);
    ROW(" shut for reading", both[0]);
    ROW(" whose peer is shut for reading", both[1]);
    close(both[0]);
    close(both[1]);
    int alone = socket(AF_UNIX, type, 0);
    ROW(" alone", alone);
    struct sockaddr_un at = {.sun_family = AF_UNIX};
    bind(alone, (void *)&at, sizeof(sa_family_t));
    if (listen(alone, 4) == 0) {
        ROW(" listening", alone);
        socklen_t length = sizeof at;
        getsockname(alone, (void *)&at, &length);
        int to = socket(AF_UNIX, type, 0);
        connect(to, (void *)&at, length);
        ROW(" with one to accept", alone);
        ROW(" to be accepted", to);
        close(to);
    }
    close(alone);
}

static void inet(int family, const char *name) {
    char what[80];
    union {
        struct sockaddr any;
        struct sockaddr_in four;
        struct sockaddr_in6 six;
    } at = {.any.sa_family = (sa_family_t)family};
    socklen_t length = family == AF_INET ? sizeof at.four : sizeof at.six;
    if (family == AF_INET)
        at.four.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else
        at.six.sin6_addr = in6addr_loopback;
    int listener = socket(family, SOCK_STREAM, 0), to = socket(family, SOCK_STREAM, 0);
    ROW(" TCP alone", listener);
    if (bind(listener, &at.any, length) != 0 || listen(listener, 4) != 0) {
        printf("%s: %s\n", name, strerror(errno));
        return;
    }
    ROW(" TCP listening", listener);
    getsockname(listener, &at.any, &length);
    connect(to, &at.any, length);
    usleep(20000);
    ROW(" TCP with one to accept", listener);
    int from = accept(listener, NULL, NULL);
    ROW(" TCP", to);
    if (write(to, "x", 1) != 1) return;
    usleep(20000);
    ROW(" TCP with a byte", from);
    send(to, "u", 1, MSG_OOB);
    usleep(20000);
    ROW(" TCP with an urgent byte", from);
    shutdown(to, SHUT_WR);
    usleep(20000);
    ROW(" TCP shut for writing", to);
    ROW(" TCP whose peer is shut for writing", from);
    fill(from);
    usleep(20000);
    ROW(" TCP that sent much", from);
    close(from);
    usleep(20000);
    ROW(" TCP whose peer is gone", to);
    close(to);
    close(listener);
    int udp = socket(family, SOCK_DGRAM, 0);
    ROW(" UDP", udp);
    if (family == AF_INET)
        at.four.sin_port = 0;
    else
        at.six.sin6_port = 0;
    bind(udp, &at.any, length);
    getsockname(udp, &at.any, &length);
    connect(udp, &at.any, length);
    if (write(udp, "x", 1) != 1) return;
    usleep(20000);
    ROW(" UDP with a byte", udp);
    shutdown(udp, SHUT_WR);
    ROW(" UDP shut for writing", udp);
    shutdown(udp, SHUT_RDWR);
    ROW(" UDP shut both ways", udp);
    close(udp);
}

struct wait {
    int fd;
    short events;
    int by_epoll;
};
static void *waits(void *argument) {
    struct wait *wait = argument;
    unsigned got = 0;
    if (wait->by_epoll) {
        int epoll = epoll_create1(0);
        struct epoll_event event = {.events = (unsigned)wait->events}, found = {0};
        epoll_ctl(epoll, EPOLL_CTL_ADD, wait->fd, &event);
        if (epoll_wait(epoll, &found, 1, 1500) == 1) got = found.events;
        close(epoll);
    } else {
        struct pollfd polled = {.fd = wait->fd, .events = wait->events};
        if (poll(&polled, 1, 1500) == 1) got = (unsigned)polled.revents;
    }
    return (void *)(uintptr_t)got;
}
// Two ends of a TCP connection to this machine, or a UDP socket sending to itself.
static int joined(int type, int both[2]) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof at;
    int first = socket(AF_INET, type, 0);
    if (bind(first, (void *)&at, sizeof at) != 0 || getsockname(first, (void *)&at, &length) != 0) return -1;
    if (type == SOCK_DGRAM) {
        both[0] = first;
        both[1] = dup(first);
        return connect(first, (void *)&at, sizeof at);
    }
    both[1] = socket(AF_INET, type, 0);
    if (listen(first, 1) != 0 || connect(both[1], (void *)&at, sizeof at) != 0) return -1;
    both[0] = accept(first, NULL, NULL);
    close(first);
    return both[0] < 0 ? -1 : 0;
}
static void waited(const char *what, int family, int kind) {
    static const short alone[] = {POLLRDNORM, POLLRDBAND, POLLPRI, POLLWRNORM, POLLWRBAND};
    enum { EACH = 5, COUNT = 2 * EACH };
    int ends[COUNT][2];
    struct wait wait[COUNT];
    pthread_t threads[COUNT];
    for (int i = 0; i < COUNT; i++) {
        int *both = ends[i], output = i % EACH > 2;
        int failed = kind < 0            ? pipe(both)
                     : family == AF_UNIX ? socketpair(AF_UNIX, kind, 0, both)
                                         : joined(kind, both);
        if (failed) return;
        // A UDP socket always has room.
        if (output && (family == AF_UNIX || kind == SOCK_STREAM)) fill(both[1]);
        wait[i] = (struct wait){both[output], alone[i % EACH], i >= EACH};
        pthread_create(&threads[i], NULL, waits, &wait[i]);
    }
    usleep(50000);
    for (int i = 0; i < COUNT; i++) {
        int *both = ends[i];
        char bytes[sizeof much];
        if (i % EACH > 2) {
            fcntl(both[0], F_SETFL, fcntl(both[0], F_GETFL) | O_NONBLOCK);
            do {
                while (read(both[0], bytes, sizeof bytes) > 0) continue;
            } while (poll(&(struct pollfd){.fd = both[0], .events = POLLIN}, 1, 50) > 0);
        } else if (write(both[1], "x", 1) != 1)
            return;
    }
    printf("%s wakes:", what);
    for (int i = 0; i < COUNT; i++) {
        void *got;
        pthread_join(threads[i], &got);
        printf(" %x", (unsigned)(uintptr_t)got);
        close(ends[i][0]);
        close(ends[i][1]);
    }
    printf("\n");
}

// Files that are no pipes and no sockets, with nothing in them and with something.
static void others(void) {
    static const char NAME[] = "poll-normal-bits-file";
    int events = inotify_init1(IN_NONBLOCK), group = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, O_RDONLY);
    close(open(NAME, O_RDWR | O_CREAT, 0600));
    inotify_add_watch(events, NAME, IN_OPEN);
    fanotify_mark(group, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, NAME);
    row("an inotify instance", events);
    row("a fanotify group", group);
    close(open(NAME, O_RDONLY));
    row("an inotify instance with an event", events);
    row("a fanotify group with an event", group);
    unlink(NAME);
    int epoll = epoll_create1(0), count = eventfd(0, 0);
    struct epoll_event event = {.events = EPOLLIN};
    epoll_ctl(epoll, EPOLL_CTL_ADD, count, &event);
    row("an epoll", epoll);
    eventfd_write(count, 1);
    row("an epoll with an event", epoll);
    if (unshare(CLONE_NEWIPC) != 0) return;
    struct mq_attr size = {.mq_maxmsg = 2, .mq_msgsize = 8};
    int queue = (int)syscall(SYS_mq_open, "queue", O_RDWR | O_CREAT, 0600, &size);
    for (int sent = 0; sent < 3; sent++) {
        row(sent == 0 ? "an empty queue" : sent == 1 ? "a queue with a message" : "a full queue", queue);
        if (sent < 2) syscall(SYS_mq_timedsend, queue, "a", 1, 0, NULL);
    }
}
int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    pipes();
    pairs(SOCK_STREAM, "a stream");
    pairs(SOCK_DGRAM, "a datagram socket");
    pairs(SOCK_SEQPACKET, "a SEQPACKET socket");
    waited("a pipe", AF_UNIX, -1);
    waited("a stream", AF_UNIX, SOCK_STREAM);
    waited("a datagram socket", AF_UNIX, SOCK_DGRAM);
    waited("a SEQPACKET socket", AF_UNIX, SOCK_SEQPACKET);
    if (unshare(CLONE_NEWNET) != 0) return 0;
    struct ifreq loopback = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &loopback);
    row("a netlink socket", socket(AF_NETLINK, SOCK_RAW, 0));
    waited("TCP", AF_INET, SOCK_STREAM);
    waited("UDP", AF_INET, SOCK_DGRAM);
    inet(AF_INET, "IPv4");
    inet(AF_INET6, "IPv6");
    others();
    return 0;
}
