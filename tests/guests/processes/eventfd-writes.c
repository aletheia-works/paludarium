/* Writes to an eventfd: a write takes 8 bytes and no others, each part of a
 * vector is a write of its own, and the calls that need more of a file than a
 * plain write (sendfile, splice, aio, flags of pwritev2) are refused. The
 * same of a ring's writes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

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
    uint64_t pad[3];
};
#define IORING_OP_WRITEV 2
#define IORING_OP_WRITE 23
#define IORING_ENTER_GETEVENTS 1
#define IORING_OFF_SQ_RING 0ULL
#define IORING_OFF_SQES 0x10000000ULL

struct ring {
    int fd;
    char *sq, *cq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static long result(long r) { return r < 0 ? -errno : r; }

static int setup(struct ring *r, unsigned flags) {
    memset(&r->p, 0, sizeof r->p);
    r->p.flags = flags;
    r->fd = (int)syscall(SYS_io_uring_setup, 4L, &r->p);
    if (r->fd < 0) return -1;
    size_t sq_len = r->p.sq_off.array + r->p.sq_entries * 4;
    size_t cq_len = r->p.cq_off.cqes + r->p.cq_entries * 16;
    size_t len = sq_len > cq_len ? sq_len : cq_len;
    r->sq = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQ_RING);
    r->cq = r->sq;
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, IORING_OFF_SQES);
    return r->sq == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

static uint32_t *at(char *base, uint32_t off) { return (uint32_t *)(base + off); }

static void push(struct ring *r, const struct sqe *e) {
    uint32_t tail = *at(r->sq, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r->sq, r->p.sq_off.ring_mask);
    r->sqes[slot] = *e;
    at(r->sq, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r->sq, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

static long enter(struct ring *r, unsigned submit, unsigned wait) {
    return result(syscall(SYS_io_uring_enter, r->fd, submit, wait,
                          wait ? IORING_ENTER_GETEVENTS : 0, NULL, 0L));
}

static int event;
static uint64_t values[4] = {1, 2, 3, 4};

/* What a call gave, and what the eventfd counted since the row before. */
static void row(const char *name, long gave) {
    long got = result(gave);
    uint64_t counted = 0;
    long left = result(read(event, &counted, 8));
    printf("%s: %ld, and %s %llu\n", name, got, left == 8 ? "counted" : "nothing,", (unsigned long long)counted);
}

enum { SHAPES = 9 };
static const char *const shapes[SHAPES] = {"8",      "8 and 8", "8, 8 and 8", "4 and 4", "8 and 4",
                                           "0 and 8", "8, 0 and 8", "16",         "0"};
static int shape(int which, struct iovec *v) {
    static const unsigned char sizes[SHAPES][3] = {{8}, {8, 8}, {8, 8, 8}, {4, 4}, {8, 4}, {0, 8}, {8, 0, 8}, {16}, {0}};
    static const unsigned char parts[SHAPES] = {1, 2, 3, 2, 2, 2, 3, 1, 1};
    for (int i = 0; i < parts[which]; i++) v[i] = (struct iovec){&values[i], sizes[which][i]};
    return parts[which];
}

static void vectors(void) {
    char name[80];
    for (int i = 0; i < SHAPES; i++) {
        struct iovec v[3];
        int n = shape(i, v);
        snprintf(name, sizeof name, "writev of %s", shapes[i]);
        row(name, writev(event, v, n));
        snprintf(name, sizeof name, "pwritev2 of %s, no flags", shapes[i]);
        row(name, syscall(SYS_pwritev2, event, v, (long)n, -1L, -1L, 0L));
    }
    struct iovec v[2];
    shape(1, v);
    /* RWF_HIPRI, RWF_DSYNC, RWF_NOWAIT, RWF_APPEND */
    for (long flag = 1; flag <= 16; flag *= 2) {
        if (flag == 4) continue;
        snprintf(name, sizeof name, "pwritev2 of 8 and 8, flag %ld", flag);
        row(name, syscall(SYS_pwritev2, event, v, 2L, -1L, -1L, flag));
    }
    row("pwritev", pwritev(event, v, 2, 0));
    v[1].iov_base = (void *)8;
    row("writev of 8 and a bad address", writev(event, v, 2));
    v[0].iov_base = (void *)8;
    row("writev of a bad address and another", writev(event, v, 2));
}

static void singles(void) {
    char name[80];
    static const size_t sizes[] = {0, 1, 4, 7, 8, 9, 16, 32};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        snprintf(name, sizeof name, "write of %zu", sizes[i]);
        row(name, write(event, values, sizes[i]));
    }
    row("write of 8 from a bad address", write(event, (void *)8, 8));
    row("write of 16 from a bad address", syscall(SYS_write, event, 8L, 16L));
    uint64_t most = UINT64_MAX;
    row("write of the value that is none", write(event, &most, 8));
    row("pwrite", pwrite(event, values, 8, 0));
}

static void copies(void) {
    char name[80];
    int file = memfd_create("values", 0), zero = open("/dev/zero", O_RDONLY), version = open("/proc/version", O_RDONLY);
    if (file < 0 || zero < 0 || version < 0 || write(file, values, 32) != 32) return;
    static const size_t sizes[] = {0, 4, 8, 16, 32};
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        off_t from = 0;
        snprintf(name, sizeof name, "sendfile of %zu", sizes[i]);
        row(name, sendfile(event, file, &from, sizes[i]));
        printf("  from %lld on\n", (long long)from);
    }
    off_t end = 32;
    row("sendfile at the end of its file", sendfile(event, file, &end, 8));
    row("sendfile of /dev/zero", sendfile(event, zero, NULL, 8));
    row("sendfile of /proc/version", sendfile(event, version, NULL, 8));
    off_t start = 0;
    row("copy_file_range", syscall(SYS_copy_file_range, file, &start, event, NULL, 8L, 0L));
    int pipes[2];
    if (pipe(pipes) || write(pipes[1], values, 8) != 8) return;
    row("splice", splice(pipes[0], NULL, event, NULL, 8, SPLICE_F_NONBLOCK));
}

static void ring(void) {
    struct ring r;
    if (setup(&r, 0) < 0) return;
    char name[80];
    struct iovec v[3];
    for (int i = 0; i < SHAPES + 4; i++) {
        static const uint32_t sizes[] = {0, 4, 8, 16};
        struct sqe e = {.opcode = IORING_OP_WRITE, .fd = event, .off = -1ULL, .addr = (uintptr_t)values, .user_data = 1};
        if (i < SHAPES) {
            e.opcode = IORING_OP_WRITEV, e.addr = (uintptr_t)v, e.len = (uint32_t)shape(i, v);
            snprintf(name, sizeof name, "a ring's writev of %s", shapes[i]);
        } else {
            e.len = sizes[i - SHAPES];
            snprintf(name, sizeof name, "a ring's write of %u", e.len);
        }
        push(&r, &e);
        long entered = enter(&r, 1, 1);
        uint32_t head = *at(r.cq, r.p.cq_off.head);
        int32_t gave = 0;
        memcpy(&gave, r.cq + r.p.cq_off.cqes + (head & *at(r.cq, r.p.cq_off.ring_mask)) * 16 + 8, 4);
        __atomic_store_n(at(r.cq, r.p.cq_off.head), head + 1, __ATOMIC_RELEASE);
        errno = gave < 0 ? -gave : 0;
        row(name, entered != 1 ? entered : gave < 0 ? -1 : gave);
    }
}

int main(void) {
    for (int append = 0; append < 2; append++) {
        event = eventfd(0, EFD_NONBLOCK);
        if (event < 0) return 1;
        printf("%s\n", append ? "set to append" : "as made");
        if (append) fcntl(event, F_SETFL, O_NONBLOCK | O_APPEND);
        singles();
        vectors();
        copies();
        ring();
    }
    puts("the end");
    return 0;
}
