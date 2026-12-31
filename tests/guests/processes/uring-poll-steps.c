/* What an io_uring poll of a terminal completes with, change after change: a
   line for each request, one-shot or multishot, with a terminal and a process
   of its own, which submits the request, then changes the terminal a step at a
   time and, once the step has settled, tells the completions that came with
   it: their events together and the flags of the last, or that none came. How
   many came with one step is a matter of time, and is not told.
   `uring-poll-keys.c` tells what completes a poll that sleeps. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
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
    {"in", POLLIN}, {"pri", POLLPRI}, {"rdnorm", POLLRDNORM}, {"pri-rdnorm", POLLPRI | POLLRDNORM},
    {"in-pri", POLLIN | POLLPRI},
    /* From here on they wait for room to write too. */
    {"out", POLLOUT}, {"wrnorm", POLLWRNORM}, {"in-wrnorm", POLLIN | POLLWRNORM},
    {"in-out", POLLIN | POLLOUT}, {"pri-wrnorm", POLLPRI | POLLWRNORM},
};
#define INPUT 0x1f
#define OUTPUT 0x3e0
/* What happens, a letter a step (`change`); `slave` is the side polled,
   `plain` leaves packet mode off, `full` fills what the master writes to, and
   `stopped` stops the slave's output first. */
static const struct { const char *name, *steps; int which, slave, plain, full, stopped; } changes[] = {
    {"stop-start", "sr", INPUT, 0, 0, 0, 0},
    {"stop-taken-start", "sdr", INPUT, 0, 0, 0, 0},
    {"bytes-bytes", "bb", INPUT, 0, 0, 0, 0},
    {"bytes-taken-bytes", "bdb", INPUT, 0, 0, 0, 0},
    {"bytes-stop", "bs", INPUT, 0, 0, 0, 0},
    {"start-bytes", "rb", INPUT, 0, 0, 0, 1},
    {"flush-bytes", "fb", INPUT, 0, 0, 0, 0},
    {"flush-two-bytes", "fw", INPUT, 0, 0, 0, 0},
    {"two-bytes-two-bytes", "ww", INPUT, 0, 0, 0, 0},
    {"flow-bytes", "ib", INPUT, 0, 0, 0, 0},
    {"plain-bytes-bytes", "bb", INPUT, 0, 1, 0, 0},
    {"plain-bytes-taken-bytes", "bdb", INPUT, 0, 1, 0, 0},
    {"room-bytes", "Rb", INPUT | OUTPUT, 0, 0, 1, 0},
    {"bytes-room", "bR", INPUT | OUTPUT, 0, 0, 1, 0},
    {"stop-room", "sR", INPUT | OUTPUT, 0, 0, 1, 0},
    {"plain-room-bytes", "Rb", INPUT | OUTPUT, 0, 1, 1, 0},
    {"bytes-close", "bc", INPUT, 0, 0, 0, 0},
    {"stop-hang-up", "sH", INPUT, 0, 0, 0, 0},
    {"slave-bytes-bytes", "BB", INPUT, 1, 0, 0, 0},
    {"slave-two-bytes", "W", INPUT | OUTPUT, 1, 0, 0, 0},
    {"slave-start-bytes", "rB", INPUT | OUTPUT, 1, 0, 0, 1},
    {"slave-bytes-hang-up", "BH", INPUT, 1, 0, 0, 0},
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
    char taken[64];
    switch (step) {
    case 's': check(tcflow(slave, TCOOFF), "TCOOFF"); break;
    case 'r': check(tcflow(slave, TCOON), "TCOON"); break;
    case 'f': check(tcflush(slave, TCIFLUSH), "TCIFLUSH"); break;
    case 'i':
        check(tcgetattr(slave, &t), "tcgetattr");
        t.c_iflag &= ~(tcflag_t)IXON;
        check(tcsetattr(slave, TCSANOW, &t), "tcsetattr");
        break;
    case 'b': check((int)write(slave, "b", 1), "bytes"); break;
    case 'B': check((int)write(master, "b", 1), "slave's bytes"); break;
    case 'w': check((int)write(slave, "ab", 2), "two bytes"); break;
    case 'W': check((int)write(master, "ab", 2), "slave's two bytes"); break;
    case 'd': while (read(master, taken, sizeof taken) > 0) {} break;
    case 'R': while (read(slave, big, sizeof big) > 0) nap(5); break;
    case 'c': close(slave); break;
    case 'H': check(ioctl(master, TIOCVHANGUP), "TIOCVHANGUP"); break;
    }
}
static void one(int what, int w, int multi) {
    struct io_uring_params p = {0};
    char byte[8];
    open_terminal(&master, &slave, !changes[what].plain);
    if (changes[what].stopped) check(tcflow(slave, TCOOFF), "TCOOFF");
    if (changes[what].full) fill(master, slave);
    nap(20);
    while (read(master, byte, sizeof byte) > 0) {}
    /* Room for all the completions that the room to write may give. */
    int ring = check((int)syscall(SYS_io_uring_setup, 128L, &p), "io_uring_setup");
    size_t sq_len = p.sq_off.array + p.sq_entries * 4;
    size_t cq_len = p.cq_off.cqes + p.cq_entries * sizeof(struct cqe);
    char *rings = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED,
                       ring, 0);
    struct sqe *sqes = mmap(NULL, p.sq_entries * sizeof *sqes, PROT_READ | PROT_WRITE, MAP_SHARED,
                            ring, 0x10000000);
    if (rings == MAP_FAILED || sqes == MAP_FAILED) fail("mmap");
    sqes[0] = (struct sqe){.opcode = IORING_OP_POLL_ADD, .fd = changes[what].slave ? slave : master,
                           .op_flags = waits[w].events,
                           .len = multi ? IORING_POLL_ADD_MULTI : 0, .user_data = 7};
    *(uint32_t *)(rings + p.sq_off.array) = 0;
    __atomic_store_n((uint32_t *)(rings + p.sq_off.tail), 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring, 1, 0, 0L, NULL, 0L) != 1) fail("submit");
    printf("%s %s%s:", changes[what].name, multi ? "multi-" : "", waits[w].name);
    uint32_t mask = *(uint32_t *)(rings + p.cq_off.ring_mask), head = 0;
    struct cqe *cqes = (struct cqe *)(rings + p.cq_off.cqes);
    for (int at = -1; at < 0 || changes[what].steps[at]; at++) {
        if (at >= 0) change(changes[what].steps[at]);
        /* A terminal passes bytes on, and wakes, a moment after the call. */
        nap(60);
        check((int)syscall(SYS_io_uring_enter, ring, 0, 0, (long)IORING_ENTER_GETEVENTS, NULL, 0L),
              "io_uring_enter");
        uint32_t tail = __atomic_load_n((uint32_t *)(rings + p.cq_off.tail), __ATOMIC_ACQUIRE);
        unsigned events = 0, flags = 0, any = tail != head;
        for (; head != tail; head++) {
            events |= (unsigned)cqes[head & mask].res;
            flags = cqes[head & mask].flags;
        }
        __atomic_store_n((uint32_t *)(rings + p.cq_off.head), head, __ATOMIC_RELEASE);
        if (any) printf(" %x/%x", events, flags);
        else printf(" none");
    }
    printf("\n");
    fflush(stdout);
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
