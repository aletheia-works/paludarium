/* The completions an eventfd registered with IORING_REGISTER_EVENTFD_ASYNC
 * counts: those of single requests that an io-wq worker runs to their end.
 * A row waits for the count it is to have, however late the worker is. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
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
enum { NOP = 0, FSYNC = 3, OPENAT = 18, READ = 22, WRITE = 23, SEND = 26, RECV = 27, SPLICE = 30, SHUTDOWN = 34, MKDIRAT = 37 };
enum { ASYNC = 16 };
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
static int reap(struct ring *r) {
    uint32_t head = *at(r, r->p.cq_off.head);
    struct cqe *c = (struct cqe *)(r->sq + r->p.cq_off.cqes) + (head & *at(r, r->p.cq_off.ring_mask));
    int res = c->res;
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return res;
}

static char buffer[64];
static struct ring r;
static int efd, in, ends[2], pair[2];

/* The eventfd's count once it is at least `want`, for which it waits. */
static long counted(long want) {
    uint64_t v;
    long all = 0;
    do {
        if (read(efd, &v, 8) == 8) all += (long)v;
        else if (all >= want) return all;
        else usleep(1000);
    } while (1);
}
static void begin(unsigned flags) {
    setup(&r, flags);
    efd = eventfd(0, EFD_NONBLOCK);
    check("register", syscall(SYS_io_uring_register, r.fd, 7L, &efd, 1L) != 0);
}
static void end(void) {
    close(efd);
    close(r.fd);
}
/* `times` times one request, each only once the one before it was counted,
 * as Linux may count workers that complete together once. */
static void ask(const char *name, unsigned setup, struct sqe e, int times, long want) {
    long all = 0;
    begin(setup);
    printf("%s:", name);
    for (int i = 0; i < times; i++) {
        push(&r, e);
        long gave = enter(&r, 1, 1);
        int res = reap(&r);
        int opened = e.opcode == OPENAT && res >= 0;
        all += counted(want);
        printf(" gave %ld, result %d,", gave, opened ? 0 : res);
        if (opened) close(res);
    }
    printf(" counted %ld\n", all);
    end();
}
static void one(const char *name, struct sqe e, long want) { ask(name, 0, e, 1, want); }

int main(void) {
    char dir[] = "/tmp/uring-worker-XXXXXX";
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    check("directory", !mkdtemp(dir) || chdir(dir));
    in = open("in", O_RDWR | O_CREAT, 0600);
    check("files", in < 0 || pipe(ends) || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) || write(in, "0123456789abcdef", 16) != 16);
    const struct sqe read_in = {.opcode = READ, .fd = in, .addr = (uintptr_t)buffer, .len = 8};
    struct sqe e = read_in;
    e.flags = ASYNC;
    one("nop", (struct sqe){.opcode = NOP, .fd = -1}, 0);
    one("nop async", (struct sqe){.opcode = NOP, .flags = ASYNC, .fd = -1}, 1);
    one("read async", e, 1);
    e.opcode = WRITE;
    one("write async", e, 1);
    one("fsync", (struct sqe){.opcode = FSYNC, .fd = in}, 1);
    one("open async", (struct sqe){.opcode = OPENAT, .flags = ASYNC, .fd = AT_FDCWD, .addr = (uintptr_t)"in"}, 1);
    one("mkdir", (struct sqe){.opcode = MKDIRAT, .fd = AT_FDCWD, .addr = (uintptr_t)"new", .len = 0700}, 1);
    one("splice", (struct sqe){.opcode = SPLICE, .fd = ends[1], .off = (uint64_t)-1, .len = 8, .fd_in = in}, 1);
    one("send async", (struct sqe){.opcode = SEND, .flags = ASYNC, .fd = pair[0], .addr = (uintptr_t)buffer, .len = 8}, 1);
    one("receive async", (struct sqe){.opcode = RECV, .flags = ASYNC, .fd = pair[1], .addr = (uintptr_t)buffer, .len = 8}, 1);
    one("shutdown", (struct sqe){.opcode = SHUTDOWN, .fd = pair[0], .len = SHUT_WR}, 1);
    const struct sqe nop = {.opcode = NOP, .flags = ASYNC, .fd = -1};
    ask("nops async", 0, nop, 3, 1);
    /* IORING_SETUP_COOP_TASKRUN and _SINGLE_ISSUER. */
    ask("nop async, cooperative", 1 << 8, nop, 1, 1);
    ask("nop async, single issuer", 1 << 12, nop, 1, 1);
    check("remove", unlink("in") || rmdir("new") || rmdir(dir));
    return 0;
}
