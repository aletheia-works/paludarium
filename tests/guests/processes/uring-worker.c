/* Requests that Linux hands to an io-wq worker (IOSQE_ASYNC, IOSQE_IO_DRAIN,
 * an operation that may wait, a link left open): which of their completions
 * an eventfd registered with IORING_REGISTER_EVENTFD_ASYNC counts. A
 * filesystem that cannot try a read or a write without waiting has a worker
 * do it too, so every read of a file here is a worker's for another reason. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* <linux/io_uring.h>, which musl has not. */
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd, resv[3];
    struct { uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1; uint64_t user_addr; } sq_off;
    struct { uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1; uint64_t user_addr; } cq_off;
};
struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, op_flags;
    uint64_t user_data;
    uint16_t buf, personality;
    int32_t fd_in;
    uint64_t pad[2];
};
struct cqe { uint64_t user_data; int32_t res; uint32_t flags; };
enum { NOP = 0, FSYNC = 3, POLL_REMOVE = 7, TIMEOUT = 11, CANCEL = 14, OPENAT = 18, READ = 22, SEND = 26 };
enum { ACCEPT = 13, CONNECT = 16, PROVIDE = 31, MSG_RING = 40, COMMAND = 46, READ_MULTISHOT = 49 };
enum { DRAIN = 2, LINK = 4, ASYNC = 16, SELECT = 32 };
struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};
static long result(long r) { return r < 0 ? -errno : r; }
static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }
static void check(const char *what, int failed) {
    if (!failed) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
static void setup(struct ring *r, unsigned flags) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    r->fd = (int)syscall(SYS_io_uring_setup, 8L, &r->p);
    check("setup", r->fd < 0);
    size_t a = r->p.sq_off.array + r->p.sq_entries * 4, b = r->p.cq_off.cqes + r->p.cq_entries * 16;
    r->sq = mmap(NULL, a > b ? a : b, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0x10000000);
    check("map", r->sq == MAP_FAILED || r->sqes == MAP_FAILED);
}
static void push(struct ring *r, struct sqe e) {
    uint32_t tail = *at(r, r->p.sq_off.tail), slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}
static long enter(struct ring *r, unsigned submit, unsigned wait) {
    return result(syscall(SYS_io_uring_enter, r->fd, submit, wait, wait ? 1 : 0, NULL, 0L));
}
static unsigned ready(struct ring *r) {
    return __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE) - *at(r, r->p.cq_off.head);
}
static int reap(struct ring *r) {
    uint32_t head = *at(r, r->p.cq_off.head);
    check("no completion", !ready(r));
    struct cqe *c = (struct cqe *)(r->sq + r->p.cq_off.cqes) + (head & *at(r, r->p.cq_off.ring_mask));
    int res = c->res;
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return res;
}
static void pause_for(int ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    nanosleep(&t, NULL);
}
#define DEFER (1U << 12 | 1U << 13)
/* What the eventfd counted, which a worker may tell after it completes: waited
 * for up to 2 s until it is `want`, and a moment longer for one too many. With
 * DEFER, Linux counts one request of a worker once or twice from run to run,
 * so only whether it counted is told. */
static long counted(int efd, unsigned how, long want) {
    long n = 0;
    for (int tries = 0;; tries++) {
        uint64_t v;
        int last = n >= want || tries == 400;
        if (last) pause_for(5);
        if (read(efd, &v, 8) == 8) n += (long)v;
        if (last) return how ? n > 0 : n;
        if (n < want) pause_for(5);
    }
}

static char buffer[64];
static int in, ends[2];

/* The requests with these flags, submitted at once. */
static void counts(const char *name, int code, int n, const uint8_t *flags, unsigned how, long want) {
    struct ring r;
    setup(&r, how);
    int efd = eventfd(0, EFD_NONBLOCK);
    long registered = result(syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L));
    for (int i = 0; i < n; i++) {
        struct sqe e = {.opcode = (uint8_t)code, .flags = flags[i], .fd = -1, .user_data = 1};
        if (code == READ) {
            e.fd = in;
            e.addr = (uintptr_t)buffer;
            e.len = 8;
        }
        push(&r, e);
    }
    long gave = enter(&r, (unsigned)n, (unsigned)n);
    int good = 0;
    for (int i = 0; i < n; i++) good += reap(&r) == (code == READ ? 8 : 0);
    printf("%s%s: registered %ld, gave %ld, good %d, counted %ld\n", name, how ? " (defer)" : "", registered, gave,
           good, counted(efd, how, want));
    close(efd);
    close(r.fd);
}

/* NOPs submitted a call at a time, a letter each: a link that a submission
 * leaves open (l) is a worker's, and a drain (d) that is over sends nothing
 * of a later submission to one. `want` has a digit for each call. */
static void apart(const char *what, const char *want, unsigned how) {
    struct ring r;
    setup(&r, how);
    int efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
    printf("%s%s:", what, how ? " (defer)" : "");
    unsigned n = 0;
    for (const char *p = what; *p; p++) {
        if (*p != ' ') {
            uint8_t flags = *p == 'a' ? ASYNC : *p == 'd' ? DRAIN : *p == 'l' ? LINK : 0;
            push(&r, (struct sqe){.opcode = NOP, .flags = flags, .fd = -1, .user_data = 1});
            n++;
            continue;
        }
        check("enter", enter(&r, n, n) != (long)n);
        for (; n; n--) check("nop", reap(&r) != 0);
        printf(" %ld", counted(efd, how, *want++ - '0'));
    }
    printf("\n");
    close(efd);
    close(r.fd);
}

/* A request that fails: some a worker leaves to the thread to complete. */
static void fails(const char *name, struct sqe e, unsigned how, long want) {
    struct ring r;
    setup(&r, how);
    int efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
    e.flags = ASYNC;
    e.user_data = 1;
    push(&r, e);
    long gave = enter(&r, 1, 1);
    int res = reap(&r);
    printf("%s%s: gave %ld, result %d, counted %ld\n", name, how ? " (defer)" : "", gave, res,
           counted(efd, how, want));
    close(efd);
    close(r.fd);
}

/* Three of a worker's into a queue with room for `room`: those that find none
 * do not count, nor as they go in later. */
static void full(unsigned room, unsigned how) {
    struct ring r;
    setup(&r, how);
    for (unsigned left = r.p.cq_entries - room, n; left; left -= n) {
        n = left < 8 ? left : 8;
        for (unsigned i = 0; i < n; i++) push(&r, (struct sqe){.opcode = NOP, .fd = -1});
        check("fill", enter(&r, n, 0) != (long)n);
    }
    int efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
    for (int i = 0; i < 3; i++) push(&r, (struct sqe){.opcode = NOP, .flags = ASYNC, .fd = -1});
    long gave = enter(&r, 3, 0);
    /* The workers', then the thread's part of them. */
    pause_for(20);
    long got = result(syscall(SYS_io_uring_enter, r.fd, 0L, 0L, 1L, NULL, 0L));
    long first = counted(efd, how, how ? 1 : room);
    unsigned was = ready(&r);
    while (ready(&r)) reap(&r);
    long flushed = result(syscall(SYS_io_uring_enter, r.fd, 0L, 0L, 1L, NULL, 0L));
    long later = counted(efd, how, 0);
    unsigned left = ready(&r);
    printf("room for %u%s: gave %ld, %ld, counted %ld, ready %u, then %ld, counted %ld, ready %u\n", room,
           how ? " (defer)" : "", gave, got, first, was, flushed, later, left);
    close(efd);
    close(r.fd);
}

/* A message to another ring, whose eventfd counts a worker's too. */
static void message(unsigned from, unsigned to, int flags) {
    struct ring a, b;
    int efds[2] = {eventfd(0, EFD_NONBLOCK), eventfd(0, EFD_NONBLOCK)};
    setup(&a, from);
    setup(&b, to);
    check("register", syscall(SYS_io_uring_register, a.fd, 7L, &efds[0], 1L) != 0 ||
                          syscall(SYS_io_uring_register, b.fd, 7L, &efds[1], 1L) != 0);
    push(&a, (struct sqe){.opcode = MSG_RING, .flags = (uint8_t)flags, .fd = b.fd, .off = 9, .len = 7});
    long gave = enter(&a, 1, 1), there = enter(&b, 0, 1);
    int res = reap(&a), sent = reap(&b);
    long own = counted(efds[0], from, flags != 0), its = counted(efds[1], to, flags != 0);
    printf("message%s to a ring%s, %d: gave %ld, %ld, result %d, sent %d, counted %ld, %ld\n", from ? " (defer)" : "",
           to ? " (defer)" : "", flags, gave, there, res, sent, own, its);
    close(efds[0]), close(efds[1]), close(a.fd), close(b.fd);
}

/* A read of a pipe that waits for its bytes, as a worker's and not. */
static void pipes(int flags) {
    struct ring r;
    setup(&r, 0);
    int efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
    push(&r, (struct sqe){.opcode = READ, .flags = (uint8_t)flags, .fd = ends[0], .addr = (uintptr_t)buffer, .len = 8});
    enter(&r, 1, 0);
    long armed = counted(efd, 0, 0);
    check("write", write(ends[1], "12345678", 8) != 8);
    enter(&r, 0, 1);
    int res = reap(&r);
    printf("pipe read %d: armed %ld, result %d, counted %ld\n", flags, armed, res, counted(efd, 0, flags == ASYNC));
    close(efd);
    close(r.fd);
}

/* A multishot read of a worker's, which the thread goes on with. */
static void shots(unsigned how) {
    struct ring r;
    int own[2];
    setup(&r, how);
    push(&r, (struct sqe){.opcode = PROVIDE, .fd = 4, .addr = (uintptr_t)buffer, .len = 16, .buf = 3});
    check("buffers", pipe(own) || enter(&r, 1, 1) != 1 || reap(&r) < 0);
    int efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
    push(&r, (struct sqe){.opcode = READ_MULTISHOT, .flags = ASYNC | SELECT, .fd = own[0], .buf = 3});
    printf("multishot read%s:", how ? " (defer)" : "");
    for (int i = 0; i < 2; i++) {
        check("write", write(own[1], "abcd", 4) != 4);
        long gave = enter(&r, !i, 1);
        int res = reap(&r);
        printf(" gave %ld, result %d, counted %ld", gave, res, counted(efd, how, how && !i));
    }
    printf("\n");
    close(efd), close(r.fd), close(own[0]), close(own[1]);
}

int main(void) {
    static const struct {
        const char *name;
        int code, n;
        uint8_t flags[3];
        /* What it counts, and with DEFER whether it does. */
        long want[2];
    } rows[] = {
        {"nop", NOP, 1, {0}, {0, 0}},
        {"async", NOP, 1, {ASYNC}, {1, 1}},
        {"drain", NOP, 1, {DRAIN}, {0, 1}},
        {"drain, nop", NOP, 2, {DRAIN, 0}, {1, 1}},
        {"drain, async", NOP, 2, {DRAIN, ASYNC}, {1, 1}},
        {"nop, drain", NOP, 2, {0, DRAIN}, {0, 1}},
        {"drain, drain", NOP, 2, {DRAIN, DRAIN}, {0, 1}},
        {"drain linked to nop", NOP, 2, {DRAIN | LINK, 0}, {1, 1}},
        {"nop linked to drain", NOP, 2, {LINK, DRAIN}, {0, 1}},
        {"nop, nop linked to drain", NOP, 3, {LINK, LINK, DRAIN}, {0, 1}},
        {"drain linked to async", NOP, 2, {DRAIN | LINK, ASYNC}, {1, 1}},
        {"async linked to nop", NOP, 2, {ASYNC | LINK, 0}, {2, 1}},
        {"async linked to nop, nop", NOP, 3, {ASYNC | LINK, LINK, 0}, {3, 1}},
        {"nop linked to async", NOP, 2, {LINK, ASYNC}, {1, 1}},
        {"read async", READ, 1, {ASYNC}, {1, 1}},
        {"read drain", READ, 1, {DRAIN}, {0, 1}},
        {"read async linked to read", READ, 2, {ASYNC | LINK, 0}, {2, 1}},
        {"read drain, read", READ, 2, {DRAIN, 0}, {1, 1}},
    };
    char dir[] = "/tmp/uring-worker-XXXXXX";
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    check("directory", !mkdtemp(dir) || chdir(dir));
    in = open("in", O_RDWR | O_CREAT, 0600);
    check("files", in < 0 || pipe(ends) || pwrite(in, "0123456789abcdef", 16, 0) != 16);
    for (int defer = 0; defer < 2; defer++)
        for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++)
            counts(rows[i].name, rows[i].code, rows[i].n, rows[i].flags, defer ? DEFER : 0, rows[i].want[defer]);
    static const struct {
        const char *what, *want;
        int both;
    } calls[] = {
        {"l ", "1", 1}, {"n l ", "01", 1}, {"nl ", "1", 1}, {"l l ", "11", 1}, {"lln ", "0", 1}, {"a l ", "11", 1},
        {"l n ", "10", 0}, {"ll ", "2", 0}, {"d n ", "00", 0}, {"d d ", "00", 0}, {"dd n ", "00", 0}, {"dn n ", "10", 0},
        {"dnn n ", "20", 0}, {"ld n ", "00", 0}, {"ldn n ", "00", 0}, {"l d n ", "100", 0}, {"dl n ", "10", 0},
    };
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        apart(calls[i].what, calls[i].want, 0);
        if (calls[i].both) apart(calls[i].what, calls[i].want, DEFER);
    }
    for (int defer = 0; defer < 2; defer++) {
        const unsigned how = defer ? DEFER : 0;
        fails("read of no file", (struct sqe){.opcode = READ, .fd = 99, .addr = (uintptr_t)buffer, .len = 8}, how,
              defer);
        fails("read to a bad address", (struct sqe){.opcode = READ, .fd = in, .addr = 8, .len = 8}, how, defer);
        fails("fsync of no file", (struct sqe){.opcode = FSYNC, .fd = 99}, how, defer);
        fails("send to no file", (struct sqe){.opcode = SEND, .fd = 99, .addr = (uintptr_t)buffer, .len = 8}, how,
              defer);
        fails("send to no socket", (struct sqe){.opcode = SEND, .fd = in, .addr = (uintptr_t)buffer, .len = 8}, how,
              defer);
        fails("accept on no socket", (struct sqe){.opcode = ACCEPT, .fd = in}, how, 1);
        fails("connect on no socket", (struct sqe){.opcode = CONNECT, .fd = in, .addr = (uintptr_t)buffer, .off = 16},
              how, 1);
        fails("command to a file", (struct sqe){.opcode = COMMAND, .fd = in}, how, defer);
        fails("open of no name", (struct sqe){.opcode = OPENAT, .fd = AT_FDCWD, .addr = (uintptr_t)"none"}, how, 1);
        fails("cancel of none", (struct sqe){.opcode = CANCEL, .fd = -1, .addr = 5}, how, 1);
        fails("poll remove of none", (struct sqe){.opcode = POLL_REMOVE, .fd = -1, .addr = 5}, how, defer);
        fails("timeout with no time", (struct sqe){.opcode = TIMEOUT, .fd = -1, .len = 1}, how, 0);
    }
    for (unsigned room = 0; room < 4; room++) full(room, 0);
    full(0, DEFER);
    for (int i = 0; i < 8; i++) message(i & 1 ? DEFER : 0, i & 2 ? DEFER : 0, i & 4 ? ASYNC : 0);
    shots(0);
    shots(DEFER);
    pipes(0);
    pipes(ASYNC);
    close(in);
    check("unlink", unlink("in") || rmdir(dir));
    return 0;
}
