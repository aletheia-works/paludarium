/* What completes an io_uring poll of a terminal that waits, by what it asks
   for: some changes of the terminal complete it, and others pass it by, though
   it would find them. A line for each request, one-shot or multishot, with a
   terminal and two processes of its own: one submits the request and waits for
   a completion with no timeout, and the other changes the terminal once the
   first sleeps, a step at a time, and looks whether it sleeps on, or has
   answered. What slept through them all gets a signal, and tells that no
   completion came. Of a multishot request the first completion is told. No
   time is compared. `poll-keys.c` tells the same of poll, select and epoll. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
#ifndef TIOCVHANGUP
#define TIOCVHANGUP 0x5437
#endif

/* <linux/io_uring.h>, which musl has not. */
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    struct {
        uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
        uint64_t user_addr;
    } sq_off;
    struct {
        uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
        uint64_t user_addr;
    } cq_off;
};
struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, op_flags;
    uint64_t user_data;
    uint16_t buf_index, personality;
    uint32_t file_index;
    uint64_t addr3, pad;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IORING_OP_POLL_ADD 6
#define IORING_POLL_ADD_MULTI 1
#define IORING_ENTER_GETEVENTS 1

static const struct { const char *name; unsigned events; } waits[] = {
    {"none", 0}, {"in", POLLIN}, {"pri", POLLPRI}, {"rdnorm", POLLRDNORM},
    {"rdband", POLLRDBAND}, {"pri-rdnorm", POLLPRI | POLLRDNORM},
    /* From here on they wait for room to write. */
    {"out", POLLOUT}, {"wrnorm", POLLWRNORM}, {"pri-wrnorm", POLLPRI | POLLWRNORM},
    /* For input, and for room that a wake-up for it does not tell of. */
    {"in-wrnorm", POLLIN | POLLWRNORM},
};
#define INPUT 0x3f
#define OUTPUT 0x1c0
#define IN_WRNORM (1 << 9)
/* What happens, a letter a step (`change`); `slave` is the side polled,
   `plain` leaves packet mode off, `full` fills what the master writes to, and
   `stopped` stops the slave's output first. */
static const struct { const char *name, *steps; int which, slave, plain, full, stopped; } changes[] = {
    {"stop", "s", INPUT, 0, 0, 0, 0},
    {"typed-stop", "S", INPUT, 0, 0, 0, 0},
    {"start", "r", INPUT, 0, 0, 0, 1},
    {"stop-flush", "sf", INPUT, 0, 0, 0, 0},
    {"flush", "f", INPUT, 0, 0, 0, 0},
    {"flow", "i", INPUT, 0, 0, 0, 0},
    {"bytes", "b", INPUT, 0, 0, 0, 0},
    {"plain-bytes", "b", INPUT, 0, 1, 0, 0},
    {"room", "R", INPUT | OUTPUT, 0, 0, 1, 0},
    {"plain-room", "R", OUTPUT, 0, 1, 1, 0},
    {"close", "c", INPUT, 0, 0, 0, 0},
    {"hang-up", "H", INPUT, 0, 0, 0, 0},
    {"nothing", "", INPUT, 0, 0, 0, 0},
    /* What passed a poll by is there at the wake-up it hears next. */
    /* Not a start of the output and then bytes for POLLPRI|POLLRDNORM: the
     * emulator adds the POLLPRI that is still there, which Linux leaves out
     * (limitations.md). */
    {"room-bytes", "Rb", IN_WRNORM, 0, 0, 1, 0},
    {"slave-start", "r", INPUT | OUTPUT, 1, 0, 0, 1},
    {"slave-bytes", "B", INPUT, 1, 0, 0, 0},
    {"slave-termios", "i", INPUT, 1, 0, 0, 0},
    {"slave-hang-up", "H", INPUT, 1, 0, 0, 0},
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

static int master, slave;

static void change(char step) {
    struct termios t;
    switch (step) {
    case 's': check(tcflow(slave, TCOOFF), "TCOOFF"); break;
    case 'S': check((int)write(master, "\023", 1), "stop"); break;
    case 'r': check(tcflow(slave, TCOON), "TCOON"); break;
    case 'f': check(tcflush(slave, TCIFLUSH), "TCIFLUSH"); break;
    case 'i':
        check(tcgetattr(slave, &t), "tcgetattr");
        t.c_iflag &= ~(tcflag_t)IXON;
        check(tcsetattr(slave, TCSANOW, &t), "tcsetattr");
        break;
    case 'b': check((int)write(slave, "b", 1), "bytes"); break;
    case 'B': check((int)write(master, "b", 1), "slave's bytes"); break;
    case 'R': while (read(slave, big, sizeof big) > 0) nap(5); break;
    case 'c': close(slave); break;
    case 'H': check(ioctl(master, TIOCVHANGUP), "TIOCVHANGUP"); break;
    }
}
static void caught(int number) { (void)number; }
/* The process that waits: the request's completion, to `result`. */
static void waiter(int w, int multi, int fd, int ready, int result) {
    struct sigaction action = {.sa_handler = caught};
    struct io_uring_params p = {0};
    char line[80];
    /* It would wait on for ever after a row that is cut short. */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    sigaction(SIGUSR1, &action, NULL);
    int ring = check((int)syscall(SYS_io_uring_setup, 4L, &p), "io_uring_setup");
    size_t sq_len = p.sq_off.array + p.sq_entries * 4;
    size_t cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct cqe);
    char *rings = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED,
                       ring, 0);
    struct sqe *sqes = mmap(NULL, p.sq_entries * sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED,
                            ring, 0x10000000);
    if (rings == MAP_FAILED || sqes == MAP_FAILED) fail("mmap");
    sqes[0] = (struct sqe){.opcode = IORING_OP_POLL_ADD, .fd = fd, .op_flags = waits[w].events,
                           .len = multi ? IORING_POLL_ADD_MULTI : 0, .user_data = 7};
    *(uint32_t *)(rings + p.sq_off.array) = 0;
    __atomic_store_n((uint32_t *)(rings + p.sq_off.tail), 1, __ATOMIC_RELEASE);
    /* Submitted alone: a wait that a signal ends would tell of it instead. */
    if (syscall(SYS_io_uring_enter, ring, 1, 0, 0L, NULL, 0L) != 1) fail("submit");
    check((int)write(ready, "r", 1), "ready");
    long n = syscall(SYS_io_uring_enter, ring, 0, 1, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    if (n < 0) n = -errno;
    uint32_t tail = __atomic_load_n((uint32_t *)(rings + p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *c = (struct cqe *)(rings + p.cq_off.cqes);
    /* The first alone: how many a multishot poll has by now is a matter of time. */
    if (tail) snprintf(line, sizeof line, "%ld, %x/%x", n, (unsigned)c->res, c->flags);
    else snprintf(line, sizeof line, "%ld, none", n);
    check((int)write(result, line, strlen(line)), "result");
    _exit(0);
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
static void one(int what, int w, int multi) {
    int ready[2], result[2];
    char byte[8], line[80] = "", said[40];
    open_terminal(&master, &slave, !changes[what].plain);
    check(pipe(ready), "pipe");
    check(pipe(result), "pipe");
    if (changes[what].stopped) check(tcflow(slave, TCOOFF), "TCOOFF");
    if (changes[what].full) fill(master, slave);
    nap(20);
    while (read(master, byte, sizeof byte) > 0) {}
    int pid = fork();
    check(pid, "fork");
    if (!pid) {
        int fd = changes[what].slave ? slave : master;
        if (!changes[what].slave) close(slave);
        waiter(w, multi, fd, ready[1], result[1]);
    }
    /* A waiter that is cut short then ends these reads. */
    close(ready[1]);
    close(result[1]);
    struct pollfd begun = {ready[0], POLLIN, 0};
    errno = ETIMEDOUT;
    if (check(poll(&begun, 1, 20000), "poll") != 1) fail("ready");
    errno = 0;
    if (read(ready[0], byte, 1) != 1) fail("the one that waits ended");
    int over = answered(pid, result[0]), at = 0;
    for (; !over && changes[what].steps[at]; at++) {
        change(changes[what].steps[at]);
        over = answered(pid, result[0]);
    }
    if (over) {
        snprintf(said, sizeof said, at ? "step %d" : "at once", at);
    } else {
        snprintf(said, sizeof said, "the signal");
        check(kill(pid, SIGUSR1), "kill");
    }
    if (read(result[0], line, sizeof line - 1) <= 0) fail("result");
    printf("%s %s%s: %s, by %s\n", changes[what].name, multi ? "multi-" : "", waits[w].name, line,
           said);
    fflush(stdout);
    waitpid(pid, NULL, 0);
}
int main(void) {
    static struct { int pid, from; } rows[COUNT(changes) * COUNT(waits) * 2];
    static char text[4096];
    int started = 0, ended = 0, failed = 0;
    for (int what = 0; what < COUNT(changes); what++) {
        for (int row = 0; row < COUNT(waits) * 2; row++) {
            int w = row / 2;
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
                one(what, w, row % 2);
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
