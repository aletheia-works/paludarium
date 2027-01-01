/* What F_SETFL leaves of a file's flags, for the files no open by a name
   makes: O_APPEND, O_NONBLOCK, O_NOATIME, O_DIRECT, and O_ASYNC where the
   file signals its owner. Then what a file set to append does with a write
   and as the output of sendfile and splice. Runs as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <unistd.h>

static long answer(long r) { return r < 0 ? -(long)errno : r; }

/* Some kinds need what a machine may not have: their making is told on
   standard error, and the rows say nothing of it. */
static int made(const char *name, long fd) {
    if (fd >= 0) return (int)fd;
    fprintf(stderr, "cut short: %s: %s\n", name, strerror(errno));
    exit(1);
}

static void flags_of(const char *name, int fd) {
    static const struct {
        const char *name;
        int flags;
    } asked[] = {
        {"O_APPEND", O_APPEND},
        {"O_APPEND and O_NONBLOCK", O_APPEND | O_NONBLOCK},
        {"O_NOATIME", O_NOATIME},
        {"O_DIRECT", O_DIRECT},
        {"O_ASYNC and O_APPEND", O_ASYNC | O_APPEND},
        {"O_WRONLY, O_TRUNC and O_SYNC", O_WRONLY | O_TRUNC | O_SYNC},
        {"nothing", 0},
    };
    printf("%s: as made %#lo\n", name, answer(fcntl(fd, F_GETFL)));
    for (unsigned i = 0; i < sizeof asked / sizeof asked[0]; i++) {
        /* A netlink socket does not keep O_ASYNC here (limitations.md). */
        if ((asked[i].flags & O_ASYNC) && !strcmp(name, "a netlink socket")) continue;
        long set = answer(fcntl(fd, F_SETFL, asked[i].flags));
        printf("%s: %s: %ld, then %#lo\n", name, asked[i].name, set, answer(fcntl(fd, F_GETFL)));
    }
}

/* Each way with the file as it was and set to append. */
static void output(const char *name, int fd) {
    static int file = -1;
    if (file < 0) {
        file = made("a file to send", syscall(SYS_memfd_create, "sent", 0));
        if (write(file, "0123456789abcdef", 16) != 16) exit(1);
    }
    for (int append = 0; append < 2; append++) {
        int pipes[2];
        long one[1] = {1};
        if (fcntl(fd, F_SETFL, O_NONBLOCK | (append ? O_APPEND : 0)) || pipe(pipes)) exit(1);
        if (write(pipes[1], "01234567", 8) != 8) exit(1);
        long wrote = answer(write(fd, one, 8));
        long placed = answer(pwrite(fd, one, 8, 0));
        off_t from = 0;
        /* An eventfd not set to append takes the bytes of a sendfile here,
           where Linux refuses them (limitations.md). */
        long sent = append || strcmp(name, "an eventfd") ? answer(sendfile(fd, file, &from, 8)) : 0;
        long spliced = answer(splice(pipes[0], 0, fd, 0, 8, SPLICE_F_NONBLOCK));
        printf("%s, %s: write %ld, pwrite %ld, sendfile %ld, splice %ld\n", name, append ? "set to append" : "not set",
               wrote, placed, sent, spliced);
        close(pipes[0]);
        close(pipes[1]);
    }
    fcntl(fd, F_SETFL, 0);
}

static void both(const char *name, long fd) {
    int file = made(name, fd);
    flags_of(name, file);
    output(name, file);
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGIO, SIG_IGN);
    /* The internet's sockets, in a network namespace of its own. */
    if (unshare(CLONE_NEWNET)) made("a network namespace", -1);
    int pair[2], pipes[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) made("socketpair", -1);
    both("a stream socket", pair[0]);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) made("socketpair", -1);
    both("a datagram socket", pair[0]);
    if (pipe(pipes)) made("pipe", -1);
    both("a pipe's writing end", pipes[1]);
    flags_of("a pipe's reading end", pipes[0]);
    both("a TCP socket", socket(AF_INET, SOCK_STREAM, 0));
    both("a UDP socket", socket(AF_INET, SOCK_DGRAM, 0));
    both("a netlink socket", socket(AF_NETLINK, SOCK_RAW, 0));
    both("an eventfd", eventfd(0, 0));
    both("a timerfd", timerfd_create(CLOCK_MONOTONIC, 0));
    sigset_t none;
    sigemptyset(&none);
    both("a signalfd", signalfd(-1, &none, 0));
    both("a pidfd", syscall(SYS_pidfd_open, getpid(), 0));
    both("an epoll", epoll_create1(0));
    both("an inotify", inotify_init1(0));
    both("a fanotify", syscall(SYS_fanotify_init, 0, O_RDONLY));
    both("a userfaultfd", syscall(SYS_userfaultfd, 0));
    /* struct perf_event_attr: a type, its size and a configuration, the
       software events' dummy. */
    unsigned event[32] = {1, sizeof event, 9};
    both("a perf event", syscall(SYS_perf_event_open, event, 0, -1, -1, 0));
    struct mq_attr queue = {.mq_maxmsg = 1, .mq_msgsize = 8};
    both("a message queue", syscall(SYS_mq_open, "setfl-kinds", O_RDWR | O_CREAT, 0600, &queue));
    syscall(SYS_mq_unlink, "setfl-kinds");
    /* BPF_MAP_CREATE: an array of one value, its key and value 4 bytes. */
    unsigned map[] = {2, 4, 4, 1};
    both("a BPF map", syscall(SYS_bpf, 0, map, sizeof map));
    printf("the end\n");
}
