/* IORING_OP_FUTEX_WAIT, _FUTEX_WAKE and _FUTEX_WAITV: a wait completes
 * once a wake, of the ring or of the futex call, takes it; a vector gives
 * the index of the word woken; the checks of each; a cancellation; and the
 * private waits of a thread that exits. Where Linux master and 7.0 differ,
 * the unit tests pin 7.0's behaviour: a cancelled wait's link, a second wake
 * of a woken vector, and a lone thread's exit with a shared wait. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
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
    uint64_t addr3, pad2;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
struct futex_waitv {
    uint64_t val, uaddr;
    uint32_t flags, reserved;
};
#define IOSQE_IO_LINK (1 << 2)
#define IOSQE_CQE_SKIP_SUCCESS (1 << 6)
#define IOSQE_BUFFER_SELECT (1 << 5)
#define IORING_OP_NOP 0
#define IORING_OP_ASYNC_CANCEL 14
#define IORING_OP_FUTEX_WAIT 51
#define IORING_OP_FUTEX_WAKE 52
#define IORING_OP_FUTEX_WAITV 53
#define IORING_ENTER_GETEVENTS 1
#define FUTEX2_SIZE_U32 2
#define FUTEX2_PRIVATE 128
#define FUTEX_WAKE_PRIVATE (1 | 128)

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

/* Submits what was pushed and waits for `wait` completions, then prints
 * those waiting, in order, as "user_data:res" ("-" for none). */
static void run(struct ring *r, const char *label, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, wait, (long)IORING_ENTER_GETEVENTS, NULL,
                     0L);
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    printf("%s submitted=%ld", label, n < 0 ? -errno : n);
    if (head == tail) printf(" -");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        printf(" %llu:%d", (unsigned long long)c->user_data, c->res);
        if (c->flags) printf("+%#x", c->flags);
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

static uint32_t word = 7, other = 3;
static struct futex_waitv list[2];

static struct sqe futex(uint8_t opcode, uint64_t user_data, uint32_t *addr, uint64_t value,
                        uint64_t mask) {
    struct sqe e = {.opcode = opcode, .fd = FUTEX2_SIZE_U32 | FUTEX2_PRIVATE,
                    .off = value, .addr = (uintptr_t)addr, .user_data = user_data,
                    .addr3 = mask};
    return e;
}

static struct sqe waitv(uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_FUTEX_WAITV, .addr = (uintptr_t)list, .len = 2,
                    .user_data = user_data};
    return e;
}

static struct sqe cancel(uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_ASYNC_CANCEL, .addr = user_data, .user_data = 6};
    return e;
}

/* The futex call's wake of `count` waiters of `addr`. */
static void wake(const char *label, uint32_t *addr, int count) {
    long n = syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
    printf("%s woke=%ld\n", label, n < 0 ? -errno : n);
}

static struct ring r;

static void *nothing(void *arg) { return arg; }

static void *waker(void *arg) {
    (void)arg;
    wake("thread-wake", &word, 1);
    return NULL;
}

/* Submits a wait, then exits with it waiting. */
static void *waits_and_exits(void *arg) {
    (void)arg;
    struct sqe e = futex(IORING_OP_FUTEX_WAIT, 7, &word, 7, ~0u);
    push(&r, &e);
    run(&r, "thread-wait", 1, 0);
    return NULL;
}

/* Pushes one entry and runs it. */
static void one(const char *label, struct sqe e, unsigned wait) {
    push(&r, &e);
    run(&r, label, 1, wait);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-futex")) return 99;
    alarm(20);
    /* Unbuffered, so a wait that never ends shows where. */
    setvbuf(stdout, NULL, _IONBF, 0);
    /* A thread first: Linux 7.0 gives the process its private futex hash
     * as its first thread starts, and a wake then misses a private wait
     * queued before (fixed in master's 3eff68bce255). */
    pthread_t t;
    if (pthread_create(&t, NULL, nothing, NULL) || pthread_join(t, NULL)) return 81;
    if (setup(&r)) return 82;
    struct sqe wait = futex(IORING_OP_FUTEX_WAIT, 1, &word, 7, ~0u);
    struct sqe wake_one = futex(IORING_OP_FUTEX_WAKE, 2, &word, 1, ~0u);
    /* A wait, then a wake of the ring; in one submission; of the call. */
    one("wait", wait, 0);
    one("wake", wake_one, 2);
    push(&r, &wait);
    push(&r, &wake_one);
    run(&r, "wait-wake", 2, 2);
    one("wait", wait, 0);
    wake("call-wake", &word, 1);
    run(&r, "after-call", 0, 1);
    /* A wake of none, of a count of 0, and with no bits. */
    one("wake-none", wake_one, 1);
    one("wait", wait, 0);
    one("wake-zero", futex(IORING_OP_FUTEX_WAKE, 2, &word, 0, 1), 1);
    one("wake-no-bits", futex(IORING_OP_FUTEX_WAKE, 2, &word, 1, 0), 1);
    /* Bits: a wake passes over a wait whose bits it misses. */
    struct sqe wait_bit = futex(IORING_OP_FUTEX_WAIT, 3, &word, 7, 1);
    struct sqe wake_bit = futex(IORING_OP_FUTEX_WAKE, 2, &word, 1, 2);
    push(&r, &wait_bit);
    push(&r, &wake_bit);
    run(&r, "bits", 2, 2);
    one("bits-again", futex(IORING_OP_FUTEX_WAKE, 2, &word, 1, 2), 1);
    wake("bits-call", &word, 9);
    run(&r, "bits-after", 0, 1);
    /* The checks. */
    one("differs", futex(IORING_OP_FUTEX_WAIT, 1, &word, 8, 1), 1);
    one("no-bits", futex(IORING_OP_FUTEX_WAIT, 1, &word, 7, 0), 1);
    one("unaligned", futex(IORING_OP_FUTEX_WAIT, 1, (uint32_t *)((char *)&word + 1), 7, 1), 1);
    one("fault", futex(IORING_OP_FUTEX_WAIT, 1, (uint32_t *)8, 7, 1), 1);
    one("big-value", futex(IORING_OP_FUTEX_WAIT, 1, &word, 1ull << 32, 1), 1);
    one("big-mask", futex(IORING_OP_FUTEX_WAIT, 1, &word, 7, 1ull << 32), 1);
    struct sqe e = wait;
    e.fd = 3;
    one("size-u64", e, 1);
    e.fd = FUTEX2_SIZE_U32 | FUTEX2_PRIVATE | 16;
    one("unknown-flag", e, 1);
    e = wait;
    e.len = 1;
    one("len", e, 1);
    e = wait;
    e.op_flags = 1;
    one("futex-flags", e, 1);
    e = wait;
    e.buf_index = 1;
    one("buf-index", e, 1);
    e = wait;
    e.file_index = 1;
    one("file-index", e, 1);
    e = wait;
    e.ioprio = 1;
    one("ioprio", e, 1);
    e = wait;
    e.flags = IOSQE_BUFFER_SELECT;
    one("select", e, 1);
    e = wake_one;
    e.len = 1;
    one("wake-len", e, 1);
    /* A vector: the index of the word woken, its other word left its
     * queue. */
    list[0] = (struct futex_waitv){3, (uintptr_t)&other, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE, 0};
    list[1] = (struct futex_waitv){7, (uintptr_t)&word, FUTEX2_SIZE_U32 | FUTEX2_PRIVATE, 0};
    one("waitv", waitv(4), 0);
    one("waitv-wake", wake_one, 2);
    wake("waitv-other", &other, 1);
    one("waitv", waitv(4), 0);
    wake("waitv-call", &other, 1);
    run(&r, "waitv-after", 0, 1);
    wake("waitv-word", &word, 1);
    e = waitv(4);
    e.len = 0;
    one("waitv-none", e, 1);
    e.len = 129;
    one("waitv-many", e, 1);
    e = waitv(4);
    e.fd = 1;
    one("waitv-fd", e, 1);
    e = waitv(4);
    e.off = 1;
    one("waitv-addr2", e, 1);
    e = waitv(4);
    e.op_flags = 1;
    one("waitv-flags", e, 1);
    e = waitv(4);
    e.addr3 = 1;
    one("waitv-addr3", e, 1);
    e = waitv(4);
    e.addr = 8;
    one("waitv-fault", e, 1);
    list[1].reserved = 1;
    one("waitv-reserved", waitv(4), 1);
    list[1].reserved = 0;
    list[0].val = 4;
    one("waitv-differs", waitv(4), 1);
    list[0].val = 3;
    /* A cancellation: ECANCELED, and no wake finds the wait after. */
    one("wait", wait, 0);
    one("cancel", cancel(1), 2);
    wake("cancel-call", &word, 1);
    one("cancel-none", cancel(1), 1);
    one("waitv", waitv(4), 0);
    one("cancel-waitv", cancel(4), 2);
    wake("cancel-waitv-call", &other, 1);
    /* IORING_ASYNC_CANCEL_ALL: the cancellation's own completion is skipped,
     * as its count is 2 on Linux master (21ddbb14f7c3) and 1 on 7.0, which
     * the unit tests have. */
    struct sqe cancel_all = cancel(1);
    cancel_all.op_flags = 1;
    cancel_all.flags = IOSQE_CQE_SKIP_SUCCESS;
    one("wait", wait, 0);
    one("wait", wait, 0);
    one("cancel-all", cancel_all, 2);
    wake("cancel-all-call", &word, 2);
    /* One a wake took is not cancelled, and completes as it would. */
    struct sqe cancel_waitv = cancel(4), cancel_wait = cancel(1);
    one("waitv", waitv(4), 0);
    push(&r, &wake_one);
    push(&r, &cancel_waitv);
    run(&r, "woken-cancel-waitv", 2, 3);
    one("wait", wait, 0);
    push(&r, &wake_one);
    push(&r, &cancel_wait);
    run(&r, "woken-cancel-wait", 2, 3);
    /* A link goes on once its wait is woken; a failure fails it. */
    struct sqe linked = wait;
    linked.flags = IOSQE_IO_LINK;
    struct sqe nop = {.opcode = IORING_OP_NOP, .user_data = 5};
    push(&r, &linked);
    push(&r, &nop);
    run(&r, "linked", 2, 0);
    one("linked-wake", wake_one, 3);
    e = futex(IORING_OP_FUTEX_WAIT, 1, &word, 8, 1);
    e.flags = IOSQE_IO_LINK;
    push(&r, &e);
    push(&r, &nop);
    run(&r, "linked-differs", 2, 2);
    /* Another thread's wake. */
    one("wait", wait, 0);
    if (pthread_create(&t, NULL, waker, NULL) || pthread_join(t, NULL)) return 83;
    run(&r, "thread-after", 0, 1);
    /* A thread that exits with a wait cancels it. */
    if (pthread_create(&t, NULL, waits_and_exits, NULL) || pthread_join(t, NULL)) return 84;
    run(&r, "exited", 0, 1);
    wake("exited-call", &word, 1);
    return 0;
}
