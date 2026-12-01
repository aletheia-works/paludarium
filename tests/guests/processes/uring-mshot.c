/* IORING_OP_READ_MULTISHOT: its checks, a completion with IORING_CQE_F_MORE
 * and a provided buffer for each read, waiting for its file in between,
 * ENOBUFS with no buffer left, 0 at the end of the file, and a cancel. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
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
    uint16_t buf_index, personality;
    uint32_t file_index;
    uint64_t addr3, pad;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IOSQE_BUFFER_SELECT (1 << 5)
#define IORING_OP_ASYNC_CANCEL 14
#define IORING_OP_PROVIDE_BUFFERS 31
#define IORING_OP_READ_MULTISHOT 49
#define IORING_ENTER_GETEVENTS 1

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static int setup(struct ring *r) {
    memset(&r->p, 0, sizeof r->p);
    r->fd = (int)syscall(SYS_io_uring_setup, 8L, &r->p);
    if (r->fd < 0) return -1;
    size_t sq_len = r->p.sq_off.array + r->p.sq_entries * 4;
    size_t cq_len = r->p.cq_off.cqes + r->p.cq_entries * sizeof(struct cqe);
    r->sq = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
                 0);
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, 0x10000000);
    return r->sq == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

static void push(struct ring *r, const struct sqe *e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = *e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

static long enter(struct ring *r, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, wait, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    return n < 0 ? -errno : n;
}

/* The completions waiting, in order: "user_data:res", "+more" and "b<id>". */
static void reap(struct ring *r, const char *label) {
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    printf("%s", label);
    if (head == tail) printf(" -");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        printf(" %llu:%d", (unsigned long long)c->user_data, c->res);
        if (c->flags & 2) printf("+more");
        if (c->flags & 1) printf("b%u", c->flags >> 16);
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

static int one(struct ring *r, const struct sqe *e) {
    push(r, e);
    if (enter(r, 1, 1) != 1) return -1000;
    uint32_t head = *at(r, r->p.cq_off.head);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    int res = cqes[head & *at(r, r->p.cq_off.ring_mask)].res;
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return res;
}

static char buffers[8][8];

static int provide(struct ring *r, int count, int bid) {
    struct sqe e = {.opcode = IORING_OP_PROVIDE_BUFFERS, .fd = count, .off = (uint64_t)bid,
                    .addr = (uintptr_t)buffers[bid], .len = 8, .buf_index = 3, .user_data = 9};
    return one(r, &e);
}

static struct sqe mshot(int fd, uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_READ_MULTISHOT, .flags = IOSQE_BUFFER_SELECT, .fd = fd,
                    .buf_index = 3, .user_data = user_data};
    return e;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-read-multishot")) return 99;
    alarm(20);
    struct ring r;
    if (setup(&r)) return 82;
    int p[2];
    if (pipe(p)) return 83;
    /* Provided buffers only, no addr or len, a file that can be polled. */
    struct sqe e = mshot(p[0], 1);
    e.flags = 0;
    int no_select = one(&r, &e);
    e = mshot(p[0], 1);
    e.addr = (uintptr_t)buffers[0];
    int addressed = one(&r, &e);
    e = mshot(p[0], 1);
    e.len = 8;
    int sized = one(&r, &e);
    char path[] = "/tmp/uring-mshot-XXXXXX";
    int regular = mkstemp(path);
    unlink(path);
    e = mshot(regular, 1);
    int not_pollable = one(&r, &e);
    printf("checks no-select=%d addr=%d len=%d regular=%d\n", no_select, addressed, sized,
           not_pollable);
    /* Two buffers: the first read inline, then it waits; woken, it reads
     * again at once and finds no buffer. */
    printf("provide=%d\n", provide(&r, 2, 0));
    if (write(p[1], "abc", 3) != 3) return 84;
    e = mshot(p[0], 2);
    push(&r, &e);
    printf("entered=%ld\n", enter(&r, 1, 1));
    reap(&r, "inline");
    if (write(p[1], "de", 2) != 2) return 85;
    printf("waited=%ld\n", enter(&r, 0, 1));
    reap(&r, "woken");
    printf("contents=%.3s,%.2s\n", buffers[0], buffers[1]);
    /* At the end of the file: the read, then 0. */
    printf("provide=%d\n", provide(&r, 2, 4));
    if (write(p[1], "f", 1) != 1) return 86;
    close(p[1]);
    e = mshot(p[0], 3);
    push(&r, &e);
    printf("entered=%ld\n", enter(&r, 1, 2));
    reap(&r, "end");
    /* A cancel ends one that waits, with ECANCELED. */
    int q[2];
    if (pipe(q)) return 87;
    printf("provide=%d\n", provide(&r, 1, 6));
    e = mshot(q[0], 4);
    push(&r, &e);
    printf("armed=%ld\n", enter(&r, 1, 0));
    struct sqe cancel = {.opcode = IORING_OP_ASYNC_CANCEL, .fd = -1, .addr = 4, .user_data = 5};
    push(&r, &cancel);
    printf("cancelled=%ld\n", enter(&r, 1, 2));
    reap(&r, "cancel");
    return 0;
}
