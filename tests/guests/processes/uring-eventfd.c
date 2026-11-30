/* An eventfd registered with a ring (IORING_REGISTER_EVENTFD): its checks,
 * one count for each batch of new completions, IORING_CQ_EVENTFD_DISABLED,
 * _ASYNC, which counts only an io-wq worker's completions, and with
 * IORING_SETUP_DEFER_TASKRUN a count as task work starts the ring's list. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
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
    uint64_t pad[3];
};
#define IORING_OP_NOP 0
#define IORING_OP_READ 22
#define IORING_ENTER_GETEVENTS 1
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)
#define IORING_REGISTER_EVENTFD 4
#define IORING_UNREGISTER_EVENTFD 5
#define IORING_REGISTER_EVENTFD_ASYNC 7
#define IORING_CQ_EVENTFD_DISABLED 1U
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

static void reap(struct ring *r) {
    uint32_t tail = __atomic_load_n(at(r->cq, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    __atomic_store_n(at(r->cq, r->p.cq_off.head), tail, __ATOMIC_RELEASE);
}

static long nops(struct ring *r, unsigned n) {
    struct sqe e = {.opcode = IORING_OP_NOP, .user_data = 1};
    for (unsigned i = 0; i < n; i++) push(r, &e);
    long done = enter(r, n, 0);
    reap(r);
    return done;
}

/* What the eventfd counted since the last look, or -EAGAIN. */
static long counted(int efd) {
    uint64_t v;
    return read(efd, &v, 8) == 8 ? (long)v : -errno;
}

static long reg(struct ring *r, unsigned op, int fd, unsigned n) {
    return result(syscall(SYS_io_uring_register, r->fd, op, &fd, (long)n));
}

static int case_counts(void) {
    struct ring r;
    if (setup(&r, 0)) return 82;
    int efd = eventfd(0, EFD_NONBLOCK);
    /* In order: an argument's evaluation order is not. */
    long two = reg(&r, IORING_REGISTER_EVENTFD, efd, 2);
    long none = result(syscall(SYS_io_uring_register, r.fd, IORING_UNREGISTER_EVENTFD, NULL, 0L));
    long unregister_arg =
        result(syscall(SYS_io_uring_register, r.fd, IORING_UNREGISTER_EVENTFD, &efd, 0L));
    long bad = reg(&r, IORING_REGISTER_EVENTFD, 999, 1);
    long not_eventfd = reg(&r, IORING_REGISTER_EVENTFD, r.fd, 1);
    long ok = reg(&r, IORING_REGISTER_EVENTFD, efd, 1);
    long again = reg(&r, IORING_REGISTER_EVENTFD_ASYNC, efd, 1);
    printf("checks two=%ld none=%ld unregister-arg=%ld bad=%ld not-eventfd=%ld ok=%ld again=%ld\n",
           two, none, unregister_arg, bad, not_eventfd, ok, again);
    long before = counted(efd);
    long submitted = nops(&r, 2);
    long batch = counted(efd);
    nops(&r, 1);
    long one = counted(efd);
    uint32_t *flags = at(r.cq, r.p.cq_off.flags);
    *flags |= IORING_CQ_EVENTFD_DISABLED;
    nops(&r, 1);
    long disabled = counted(efd);
    *flags &= ~IORING_CQ_EVENTFD_DISABLED;
    nops(&r, 1);
    long enabled = counted(efd);
    printf("counts before=%ld submitted=%ld batch=%ld one=%ld disabled=%ld enabled=%ld\n", before,
           submitted, batch, one, disabled, enabled);
    /* A read that waits for its pipe completes in task work, which counts;
     * with _ASYNC it does not, nor does a NOP. */
    int fds[2];
    if (pipe(fds)) return 83;
    char byte;
    struct sqe rd = {.opcode = IORING_OP_READ, .fd = fds[0], .addr = (uintptr_t)&byte, .len = 1,
                     .user_data = 2};
    push(&r, &rd);
    enter(&r, 1, 0);
    long armed = counted(efd);
    if (write(fds[1], "x", 1) != 1) return 84;
    enter(&r, 0, 1);
    reap(&r);
    long read_done = counted(efd);
    long unregistered = result(syscall(SYS_io_uring_register, r.fd, IORING_UNREGISTER_EVENTFD, NULL, 0L));
    long async = reg(&r, IORING_REGISTER_EVENTFD_ASYNC, efd, 1);
    nops(&r, 1);
    long async_nop = counted(efd);
    push(&r, &rd);
    enter(&r, 1, 0);
    if (write(fds[1], "y", 1) != 1) return 85;
    enter(&r, 0, 1);
    reap(&r);
    long async_read = counted(efd);
    printf("task-work armed=%ld read=%ld unregistered=%ld async=%ld async-nop=%ld async-read=%ld\n",
           armed, read_done, unregistered, async, async_nop, async_read);
    return 0;
}

static int case_defer(void) {
    struct ring r;
    if (setup(&r, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)) return 82;
    int efd = eventfd(0, EFD_NONBLOCK);
    if (reg(&r, IORING_REGISTER_EVENTFD, efd, 1)) return 83;
    int fds[2];
    if (pipe(fds)) return 84;
    char byte;
    struct sqe rd = {.opcode = IORING_OP_READ, .fd = fds[0], .addr = (uintptr_t)&byte, .len = 1,
                     .user_data = 2};
    push(&r, &rd);
    enter(&r, 1, 0);
    long armed = counted(efd);
    /* The read's task work goes on the ring's own list, which counts one;
     * posting its completion counts another. A wake-up's count comes after
     * an RCU grace period on the runners' kernel (master's
     * IOU_F_TWQ_IN_WAKE), so only the total is looked at, once both came
     * or 2 seconds passed. */
    if (write(fds[1], "x", 1) != 1) return 85;
    long got = enter(&r, 0, 1);
    reap(&r);
    long total = 0;
    for (int i = 0; i < 200 && total < 2; i++) {
        long n = counted(efd);
        if (n > 0) total += n;
        else usleep(10000);
    }
    long after = counted(efd);
    printf("defer armed=%ld got=%ld total=%ld after=%ld\n", armed, got, total, after);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "uring-eventfd")) return case_counts();
    if (!strcmp(mode, "uring-eventfd-defer")) return case_defer();
    return 99;
}
