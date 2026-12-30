/* What ends a sleeping `poll`, `select` or `epoll_wait` of a terminal, by what
   it waits for: some changes of the terminal end it, and others pass it by,
   though it would find them. A line for each wait, with a terminal and two
   processes of its own: one waits with no timeout, and the other changes the
   terminal, or what else is waited for, once the first sleeps, a step at a
   time, and looks whether it sleeps on, or has answered. What slept through
   them all gets a signal, and answers what it finds then. In some rows a
   timer's signal comes instead. No time is compared. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
#ifndef TIOCVHANGUP
#define TIOCVHANGUP 0x5437
#endif

/* `set` is which of select's three to wait in, -1 for poll or -2 for epoll. */
static const struct { const char *name; short events; int set; } waits[] = {
    {"poll-none", 0, -1}, {"poll-in", POLLIN, -1}, {"poll-pri", POLLPRI, -1},
    {"poll-rdnorm", POLLRDNORM, -1}, {"poll-rdband", POLLRDBAND, -1}, {"select-in", 0, 0},
    {"select-except", 0, 2}, {"epoll-in", EPOLLIN, -2}, {"epoll-pri", EPOLLPRI, -2},
    {"epoll-rdnorm", EPOLLRDNORM, -2},
    /* From here on they wait for room to write. */
    {"poll-out", POLLOUT, -1}, {"poll-wrnorm", POLLWRNORM, -1},
    {"poll-pri-wrnorm", POLLPRI | POLLWRNORM, -1}, {"select-out", 0, 1},
    {"epoll-out", EPOLLOUT, -2}, {"epoll-wrnorm", EPOLLWRNORM, -2},
};
#define INPUT 0x3ff
#define OUTPUT 0xfc00
#define PRI (1 << 2)
#define RDNORM (1 << 3)
#define EXCEPT (1 << 6)
#define PRI_WRNORM (1 << 12)
#define POLLS 0x1f
#define SELECTS (1 << 5 | EXCEPT)
/* Which file is waited for with the terminal: none, a pipe, an epoll of
   another terminal's slave for output, or one of another master for its
   packet mode's events, both edge-triggered and told of one already, one of
   a pipe with `EPOLLONESHOT`, the list of mounts, for `POLLPRI`, which tells
   of a change once, or an epoll of that. */
enum { ALONE, PIPE, EPOLL_OUT, EPOLL_PRI, EPOLL_ONCE, MOUNTS, EPOLL_MOUNTS };
/* What happens, a letter a step (`change`); `slave` is the side waited for,
   `T` first that a timer ends the process, whose signal only the mask of a
   `ppoll` or a `pselect6` lets in, and `U` that it is caught, `K` that what
   sleeps through the steps is killed, and `I` that a tracer interrupts it and
   the signal comes while it is stopped for that, `plain` leaves packet mode
   off, `full` fills what the master writes to, and `stopped` stops the slave's
   output first. */
static const struct { const char *name, *steps; int which, slave, plain, full, stopped, with; } changes[] = {
    {"stop", "s", INPUT, 0, 0, 0, 0, ALONE},
    {"typed-stop", "S", INPUT, 0, 0, 0, 0, ALONE},
    {"start", "r", INPUT, 0, 0, 0, 1, ALONE},
    {"stop-flush", "sf", INPUT, 0, 0, 0, 0, ALONE},
    {"flush", "f", INPUT, 0, 0, 0, 0, ALONE},
    {"flow", "i", INPUT, 0, 0, 0, 0, ALONE},
    {"bytes", "b", INPUT, 0, 0, 0, 0, ALONE},
    {"room", "R", INPUT | OUTPUT, 0, 0, 1, 0, ALONE},
    {"close", "c", INPUT, 0, 0, 0, 0, ALONE},
    {"hang-up", "H", INPUT, 0, 0, 0, 0, ALONE},
    /* A hang-up of the slave tells a master in packet mode of a flush and
       forgets that at once, so what a wait for `POLLPRI` or input finds of
       it depends on how soon it looks: it is compared by the room there is. */
    {"room-hang-up", "Rh", OUTPUT & ~PRI_WRNORM, 0, 0, 1, 0, ALONE},
    {"plain-room-hang-up", "Rh", OUTPUT, 0, 1, 1, 0, ALONE},
    {"nothing", "", INPUT, 0, 0, 0, 0, ALONE},
    {"slave-start", "r", INPUT | OUTPUT, 1, 0, 0, 1, ALONE},
    {"slave-bytes", "B", INPUT, 1, 0, 0, 0, ALONE},
    {"slave-termios", "i", INPUT, 1, 0, 0, 0, ALONE},
    {"slave-hang-up", "H", INPUT, 1, 0, 0, 0, ALONE},
    {"with-pipe", "sp", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, PIPE},
    {"with-epoll-out", "t", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_OUT},
    {"with-epoll-out-stopped", "st", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_OUT},
    {"with-epoll-pri", "F", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_PRI},
    {"with-epoll-once", "sp", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_ONCE},
    {"with-mounts", "m", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, MOUNTS},
    {"with-mounts-stopped", "sm", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, MOUNTS},
    {"with-epoll-mounts", "m", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_MOUNTS},
    {"with-epoll-mounts-stopped", "sm", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, EPOLL_MOUNTS},
    /* The pipe's byte, and a signal right after it, which may come before the
       wait has answered. */
    {"pipe-and-signal", "q", POLLS | SELECTS, 0, 0, 0, 0, PIPE},
    /* The array of a `poll` is written while it sleeps. One that cannot be
       written is not compared: paludarium finds that at its first look and not as
       the call ends, and what `revents` holds as a timer ends the process is
       that of its first look (the guide's limitations). */
    {"array-off", "xs", POLLS, 0, 0, 0, 0, ALONE},
    {"array-off-bytes", "xb", POLLS, 0, 0, 0, 0, ALONE},
    {"array-off-mounts", "xm", POLLS, 0, 0, 0, 0, MOUNTS},
    {"array-off-pipe", "xp", POLLS, 0, 0, 0, 0, PIPE},
    /* Another call's answer in the array stays there while this one sleeps. */
    {"array-answer", "v", POLLS, 0, 0, 0, 0, ALONE},
    {"array-answer-pipe", "vp", POLLS, 0, 0, 0, 0, PIPE},
    /* What the array holds once the process is dead. */
    {"killed", "Ks", POLLS, 0, 0, 0, 0, ALONE},
    {"killed-nothing", "K", POLLS, 0, 0, 0, 0, ALONE},
    {"interrupted", "Is", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, ALONE},
    {"interrupted-nothing", "I", PRI | RDNORM | EXCEPT, 0, 0, 0, 0, ALONE},
    /* The timer runs out once the terminal has what the wait slept through. A
       traced process is not compared: there Linux returns the terminal, and
       paludarium tells the tracer of the signal (the guide's limitations). */
    {"timer", "Ts", PRI | EXCEPT, 0, 0, 0, 0, ALONE},
    {"timer-nothing", "T", PRI | EXCEPT, 0, 0, 0, 0, ALONE},
    {"timer-caught", "Us", PRI | EXCEPT, 0, 0, 0, 0, ALONE},
    {"timer-caught-nothing", "U", PRI | EXCEPT, 0, 0, 0, 0, ALONE},
};
static char big[4096];

static void nap(int ms) { usleep((useconds_t)ms * 1000); }
/* The row cannot be told: nothing is compared with it. */
static void fail(const char *what) {
    dprintf(2, "cut short: %s: %s\n", what, strerror(errno));
    _exit(1);
}
static int check(int result, const char *what) {
    if (result < 0) fail(what);
    return result;
}
static int held(int fd) {
    int n = 0;
    ioctl(fd, FIONREAD, &n);
    return n;
}
static void open_terminal(int *master, int *slave, int packet) {
    struct termios t;
    *master = check(open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK), "ptmx");
    check(unlockpt(*master), "unlockpt");
    *slave = check(open(ptsname(*master), O_RDWR | O_NOCTTY | O_NONBLOCK), "slave");
    check(tcgetattr(*slave, &t), "tcgetattr");
    cfmakeraw(&t);
    t.c_iflag |= IXON;
    check(tcsetattr(*slave, TCSANOW, &t), "tcsetattr");
    check(ioctl(*master, TIOCPKT, &packet), "TIOCPKT");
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
static int watch(int fd, unsigned events) {
    struct epoll_event e = {events, {0}};
    int ep = check(epoll_create1(0), "epoll_create1");
    check(epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e), "epoll_ctl");
    return ep;
}

static int master, slave, other_master, other_slave, ends[2], waiting, kept = -1;
/* What `poll` waits for, which both processes see. */
static struct pollfd *array;

static void change(char step) {
    struct termios t;
    switch (step) {
    case 's': check(tcflow(slave, TCOOFF), "TCOOFF"); break;
    case 'S': check((int)write(master, "\023", 1), "stop"); break;
    case 'r': check(tcflow(slave, TCOON), "TCOON"); break;
    case 'f': check(tcflush(slave, TCIFLUSH), "TCIFLUSH"); break;
    case 'F': check(tcflush(other_slave, TCIFLUSH), "other TCIFLUSH"); break;
    case 'i':
        check(tcgetattr(slave, &t), "tcgetattr");
        t.c_iflag &= ~(tcflag_t)IXON;
        check(tcsetattr(slave, TCSANOW, &t), "tcsetattr");
        break;
    case 't':
        check(tcgetattr(other_slave, &t), "other tcgetattr");
        check(tcsetattr(other_slave, TCSANOW, &t), "other tcsetattr");
        break;
    case 'b': check((int)write(slave, "b", 1), "bytes"); break;
    case 'B': check((int)write(master, "b", 1), "slave's bytes"); break;
    case 'p': check((int)write(ends[1], "b", 1), "pipe"); break;
    case 'R': while (read(slave, big, sizeof big) > 0) nap(5); break;
    case 'c': close(slave); break;
    case 'q': change('p'); check(kill(waiting, SIGUSR1), "kill"); break;
    case 'x':
        array[0].fd = array[1].fd = -1;
        array[0].events = array[1].events = 0;
        break;
    case 'v':
        array[0].revents = 0x55;
        nap(50);
        kept = array[0].revents;
        break;
    case 'm': check(mount("none", "/tmp", "tmpfs", 0, NULL), "mount"); break;
    case 'H': check(ioctl(master, TIOCVHANGUP), "TIOCVHANGUP"); break;
    case 'h': check(ioctl(slave, TIOCVHANGUP), "slave's TIOCVHANGUP"); break;
    }
}
static volatile sig_atomic_t alarms;
static int is_timed(char first) { return first && strchr("TU", first); }
static void caught(int number) { alarms += number == SIGALRM; }
/* The process that waits: what the call gives, to `result`. */
static void waiter(int w, int fd, int with, int once, char first, int ready, int result) {
    int timed = is_timed(first);
    sigset_t none;
    struct sigaction action = {.sa_handler = caught};
    char line[80];
    int n;
    /* It would wait on for ever after a row that is cut short. */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    sigaction(SIGUSR1, &action, NULL);
    sigemptyset(&none);
    if (timed) {
        /* Long after the last step, on a machine with time for them. */
        struct itimerval after = {{0, 0}, {4, 0}};
        sigset_t alarm;
        sigemptyset(&alarm);
        sigaddset(&alarm, SIGALRM);
        sigprocmask(SIG_BLOCK, &alarm, NULL);
        if (first == 'U') sigaction(SIGALRM, &action, NULL);
        check(setitimer(ITIMER_REAL, &after, NULL), "setitimer");
    }
    if (waits[w].set == -2) {
        struct epoll_event got = {0, {0}};
        int ep = watch(fd, (unsigned)waits[w].events);
        check((int)write(ready, "r", 1), "ready");
        n = epoll_wait(ep, &got, 1, -1);
        snprintf(line, sizeof line, "%d %x", n < 0 ? -errno : n, n > 0 ? got.events : 0);
    } else if (waits[w].set < 0) {
        struct pollfd *p = array;
        p[0] = (struct pollfd){fd, waits[w].events, 0x7777};
        p[1] = (struct pollfd){with, once ? POLLPRI : POLLIN, 0x7777};
        check((int)write(ready, "r", 1), "ready");
        n = timed ? ppoll(p, 2, NULL, &none) : poll(p, 2, -1);
        snprintf(line, sizeof line, "%d %x %x", n < 0 ? -errno : n, (unsigned)p[0].revents,
                 (unsigned)p[1].revents);
    } else {
        fd_set sets[3];
        for (int i = 0; i < 3; i++) FD_ZERO(&sets[i]);
        FD_SET(fd, &sets[waits[w].set]);
        fd_set *others = &sets[once ? 2 : 0];
        if (with >= 0) FD_SET(with, others);
        check((int)write(ready, "r", 1), "ready");
        int most = (fd > with ? fd : with) + 1;
        n = timed ? pselect(most, &sets[0], &sets[1], &sets[2], NULL, &none)
                  : select(most, &sets[0], &sets[1], &sets[2], NULL);
        if (n < 0) n = -errno;
        int found = n > 0 && FD_ISSET(fd, &sets[waits[w].set]);
        int other = n > 0 && with >= 0 && FD_ISSET(with, others);
        snprintf(line, sizeof line, "%d %d %d", n, found, other);
    }
    if (timed) snprintf(line + strlen(line), 20, ", caught %d", (int)alarms);
    check((int)write(result, line, strlen(line)), "result");
    _exit(0);
}
/* Waits until the one that is traced stops, and tells by what. */
static int stopped(int pid) {
    int status = 0;
    check(waitpid(pid, &status, 0), "waitpid");
    errno = 0;
    if (!WIFSTOPPED(status)) fail("the one that is traced did not stop");
    return status >> 8;
}
static char state_of(int pid) {
    char path[40], text[200];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) fail(path);
    long n = read(fd, text, sizeof text - 1);
    close(fd);
    if (n <= 0) fail(path);
    text[n] = 0;
    const char *end = strrchr(text, ')');
    return end ? end[2] : '?';
}
/* Until the one that waits has answered, or sleeps with every chance to: one
   that was woken may show as asleep until its call ends, so it is given a few
   times to answer in. */
static int answered(int pid, int result) {
    for (int i = 0, asleep = 0; asleep < 5; i++) {
        struct pollfd p = {result, POLLIN, 0};
        if (check(poll(&p, 1, 40), "poll") > 0) return 1;
        if (state_of(pid) == 'S') asleep++;
        if (i < 500) continue;
        errno = ETIMEDOUT;
        fail("the one that waits neither sleeps nor answers");
    }
    return 0;
}
static void one(int what, int w) {
    int ready[2], result[2], with = -1;
    char byte[8], line[80] = "", said[80];
    open_terminal(&master, &slave, !changes[what].plain);
    check(pipe(ready), "pipe");
    check(pipe(result), "pipe");
    check(pipe(ends), "pipe");
    array = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (array == MAP_FAILED) fail("mmap");
    if (changes[what].stopped) check(tcflow(slave, TCOOFF), "TCOOFF");
    if (changes[what].full) fill(master, slave);
    if (changes[what].with == EPOLL_OUT || changes[what].with == EPOLL_PRI) {
        struct epoll_event got;
        open_terminal(&other_master, &other_slave, 1);
        if (changes[what].with == EPOLL_OUT) {
            with = watch(other_slave, EPOLLOUT | EPOLLET);
        } else {
            with = watch(other_master, EPOLLPRI | EPOLLET);
            change('F');
        }
        if (epoll_wait(with, &got, 1, 0) != 1) fail("the other's first event");
    } else if (changes[what].with == PIPE) {
        with = ends[0];
    } else if (changes[what].with == EPOLL_ONCE) {
        with = watch(ends[0], EPOLLIN | EPOLLONESHOT);
    } else if (changes[what].with >= MOUNTS) {
        /* Mounts of its own, that no other row changes. */
        check(unshare(CLONE_NEWNS), "unshare");
        check(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
        with = check(open("/proc/self/mountinfo", O_RDONLY), "mountinfo");
        if (changes[what].with == EPOLL_MOUNTS) with = watch(with, EPOLLPRI);
    }
    nap(20);
    while (read(master, byte, sizeof byte) > 0) {}
    char first = *changes[what].steps;
    int pid = waiting = fork();
    check(pid, "fork");
    if (!pid) {
        int fd = changes[what].slave ? slave : master;
        if (!changes[what].slave) close(slave);
        waiter(w, fd, with, changes[what].with == MOUNTS, first, ready[1], result[1]);
    }
    /* A waiter that is cut short then ends these reads. */
    close(ready[1]);
    close(result[1]);
    struct pollfd begun = {ready[0], POLLIN, 0};
    errno = ETIMEDOUT;
    if (check(poll(&begun, 1, 20000), "poll") != 1) fail("ready");
    errno = 0;
    if (read(ready[0], byte, 1) != 1) fail("the one that waits ended");
    if (first == 'I') check((int)ptrace(PTRACE_SEIZE, pid, 0, 0), "PTRACE_SEIZE");
    int over = answered(pid, result[0]), at = 0;
    for (; !over && changes[what].steps[at]; at++) {
        change(changes[what].steps[at]);
        over = answered(pid, result[0]);
    }
    if (is_timed(first)) {
        int status = 0;
        if (changes[what].steps[at]) {
            errno = ETIMEDOUT;
            fail("the timer came before the last step");
        }
        struct pollfd end = {result[0], POLLIN, 0};
        errno = ETIMEDOUT;
        if (check(poll(&end, 1, 20000), "poll") != 1) fail("neither answered nor ended");
        long n = read(result[0], line, sizeof line - 1);
        check(waitpid(pid, &status, 0), "waitpid");
        if (n <= 0) snprintf(line, sizeof line, "ended by %d", WTERMSIG(status));
        printf("%s %s: %s\n", changes[what].name, waits[w].name, line);
        return;
    }
    if (over) {
        snprintf(said, sizeof said, at ? "step %d" : "at once", at);
    } else if (first == 'K') {
        int status = 0;
        check(kill(pid, SIGTERM), "kill");
        check(waitpid(pid, &status, 0), "waitpid");
        printf("%s %s: ended by %d, %x\n", changes[what].name, waits[w].name, WTERMSIG(status),
               (unsigned)array[0].revents);
        return;
    } else if (first == 'I') {
        check((int)ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
        int by = stopped(pid);
        check(kill(pid, SIGUSR1), "kill");
        check((int)ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        snprintf(said, sizeof said, "stops %x and %x", (unsigned)by, (unsigned)stopped(pid));
        check((int)ptrace(PTRACE_CONT, pid, 0, SIGUSR1), "PTRACE_CONT");
    } else {
        snprintf(said, sizeof said, "the signal");
        check(kill(pid, SIGUSR1), "kill");
    }
    if (kept >= 0) snprintf(said + strlen(said), 20, ", kept %x", (unsigned)kept);
    if (read(result[0], line, sizeof line - 1) <= 0) fail("result");
    printf("%s %s: %s, by %s\n", changes[what].name, waits[w].name, line, said);
    fflush(stdout);
    waitpid(pid, NULL, 0);
}
int main(void) {
    static struct { int pid, from; } rows[COUNT(changes) * COUNT(waits)];
    static char text[4096];
    int started = 0, ended = 0, failed = 0;
    for (int what = 0; what < COUNT(changes); what++) {
        for (int w = 0; w < COUNT(waits); w++) {
            if (!(changes[what].which >> w & 1)) continue;
            /* At most 40 at a time. */
            for (; started - ended >= 40; ended++) {
                long n = read(rows[ended].from, text, sizeof text);
                if (n <= 0) failed = 1;
                else fwrite(text, 1, (size_t)n, stdout);
                close(rows[ended].from);
                waitpid(rows[ended].pid, NULL, 0);
            }
            int to[2];
            check(pipe(to), "pipe");
            fflush(stdout);
            int pid = fork();
            if (pid < 0) fail("fork");
            if (!pid) {
                dup2(to[1], 1);
                one(what, w);
                exit(0);
            }
            close(to[1]);
            rows[started].pid = pid;
            rows[started++].from = to[0];
        }
    }
    for (; ended < started; ended++) {
        long n = read(rows[ended].from, text, sizeof text);
        if (n <= 0) failed = 1;
        else fwrite(text, 1, (size_t)n, stdout);
        waitpid(rows[ended].pid, NULL, 0);
    }
    return failed;
}
