/* What ends a sleeping `poll`, `select` or `epoll_wait` of a terminal, its
   master or in some rows its slave, by what it waits for: each change of the
   terminal ends some waits as it comes, and is found by others only once
   their time is out. A line for each, with the terminal, the waiter and what
   changes it of its own, all at once. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
#define TIME 3000
#ifndef TIOCVHANGUP
#define TIOCVHANGUP 0x5437
#endif

/* Those after NOTHING are heard by the slave, the others by the master. A
   hang-up of the slave has no row for the master: Linux tells it of a flush
   and forgets that at once, so what a wait finds depends on how soon it
   looks. */
enum { STOP, TYPED_STOP, START, FLUSH, FLOW, BYTES, ROOM, CLOSE, HANG_UP, NOTHING,
       SLAVE_START, SLAVE_BYTES, SLAVE_TERMIOS, SLAVE_HANG_UP, CHANGES };
static const char *const changes[] = {
    "stop", "typed-stop", "start", "flush", "flow", "bytes", "room", "close", "hang-up", "nothing",
    "slave-start", "slave-bytes", "slave-termios", "slave-hang-up"};
/* `set` is which of select's three to wait in, -1 for poll or -2 for epoll. */
static const struct { const char *name; short events; int set; } waits[] = {
    {"poll-none", 0, -1}, {"poll-in", POLLIN, -1}, {"poll-pri", POLLPRI, -1},
    {"poll-rdnorm", POLLRDNORM, -1}, {"poll-rdband", POLLRDBAND, -1}, {"select-in", 0, 0},
    {"select-except", 0, 2}, {"epoll-in", EPOLLIN, -2}, {"epoll-pri", EPOLLPRI, -2},
    {"epoll-rdnorm", EPOLLRDNORM, -2},
    {"poll-out", POLLOUT, -1}, {"poll-wrnorm", POLLWRNORM, -1},
    {"poll-pri-wrnorm", POLLPRI | POLLWRNORM, -1},
    {"select-out", 0, 1}, {"epoll-out", EPOLLOUT, -2}, {"epoll-wrnorm", EPOLLWRNORM, -2},
};
/* The first that waits for room to write. */
#define WRITES 10
static char big[4096];

static void nap(int ms) { usleep((useconds_t)ms * 1000); }
static long now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int held(int fd) {
    int n = 0;
    ioctl(fd, FIONREAD, &n);
    return n;
}
static void raw(int fd) {
    struct termios t;
    tcgetattr(fd, &t);
    cfmakeraw(&t);
    t.c_iflag |= IXON;
    tcsetattr(fd, TCSANOW, &t);
}
/* Until the slave holds all it takes and what waits for that takes no more. */
static void fill(int master, int slave) {
    for (int still = 0, i = 0; still < 3 && i < 2000; i++) {
        long n = 0, r;
        while ((r = write(master, big, sizeof big)) > 0) n += r;
        still = n || held(slave) < 4095 ? 0 : still + 1;
        nap(3);
    }
}
static void change(int what, int master, int slave) {
    struct termios t;
    switch (what) {
    case STOP: tcflow(slave, TCOOFF); break;
    case TYPED_STOP: write(master, "\023", 1); break;
    case SLAVE_START:
    case START: tcflow(slave, TCOON); break;
    case FLUSH: tcflush(slave, TCIFLUSH); break;
    case SLAVE_BYTES: write(master, "b", 1); break;
    case SLAVE_HANG_UP: /* the master's, as the slave hears it */
    case HANG_UP: ioctl(master, TIOCVHANGUP); break;
    case SLAVE_TERMIOS:
    case FLOW:
        tcgetattr(slave, &t);
        t.c_iflag &= ~(tcflag_t)IXON;
        tcsetattr(slave, TCSANOW, &t);
        break;
    case BYTES: write(slave, "b", 1); break;
    case ROOM: while (read(slave, big, sizeof big) > 0) nap(5); break;
    case CLOSE: close(slave); break;
    }
}
static void one(int what, int w, char *line, size_t size) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK), on = 1, slave;
    char byte[8];
    unlockpt(master);
    slave = open(ptsname(master), O_RDWR | O_NOCTTY | O_NONBLOCK);
    raw(slave);
    ioctl(master, TIOCPKT, &on);
    if (what == START || what == SLAVE_START) tcflow(slave, TCOOFF);
    if (what == ROOM) fill(master, slave);
    nap(20);
    while (read(master, byte, sizeof byte) > 0) {}
    int fd = what > NOTHING ? slave : master;
    struct pollfd p = {fd, waits[w].events, 0};
    int pid = fork();
    if (!pid) {
        if (what == CLOSE) close(master);
        nap(500);
        change(what, master, slave);
        /* Its end would close the slave, a change too. */
        for (;;) pause();
    }
    if (what == CLOSE) close(slave);
    long from = now();
    int n;
    char gave[32];
    if (waits[w].set == -2) {
        struct epoll_event e = {(unsigned)waits[w].events, {0}}, got = {0, {0}};
        int ep = epoll_create1(0);
        epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
        n = epoll_wait(ep, &got, 1, TIME);
        snprintf(gave, sizeof gave, "%x", got.events);
    } else if (waits[w].set < 0) {
        n = poll(&p, 1, TIME);
        snprintf(gave, sizeof gave, "%x", (unsigned)p.revents);
    } else {
        fd_set sets[3];
        struct timeval time = {TIME / 1000, 0};
        for (int i = 0; i < 3; i++) FD_ZERO(&sets[i]);
        FD_SET(fd, &sets[waits[w].set]);
        n = select(fd + 1, &sets[0], &sets[1], &sets[2], &time);
        snprintf(gave, sizeof gave, "%d", FD_ISSET(fd, &sets[waits[w].set]) != 0);
    }
    long took = now() - from;
    snprintf(line, size, "%s %s: %d %s %s\n", changes[what], waits[w].name, n, gave,
             took < 300 ? "at once" : took < TIME - 500 ? "as it came" : "at the end");
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}
int main(void) {
    char(*lines)[CHANGES][COUNT(waits)][80] =
        mmap(NULL, sizeof *lines, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int what = 0; what < CHANGES; what++) {
        for (int w = 0; w < COUNT(waits); w++) {
            /* A side can be written to unless the other is full or stopped. */
            if (w >= WRITES && what != ROOM && what != SLAVE_START) continue;
            if (!fork()) {
                one(what, w, (*lines)[what][w], 80);
                _exit(0);
            }
        }
    }
    while (wait(NULL) > 0) {}
    for (int what = 0; what < CHANGES; what++)
        for (int w = 0; w < COUNT(waits); w++) fputs((*lines)[what][w], stdout);
    return 0;
}
