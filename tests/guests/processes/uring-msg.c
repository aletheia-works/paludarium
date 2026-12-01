/* IORING_OP_MSG_RING: data to another ring and to its own, the flags, a
 * target with IORING_SETUP_DEFER_TASKRUN, registered files sent between
 * rings, and IORING_REGISTER_SEND_MSG_RING without a ring of its own. */
#define _GNU_SOURCE
#include <errno.h>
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
    uint16_t buf_index, personality;
    uint32_t file_index;
    uint64_t addr3, pad;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IORING_OP_MSG_RING 40
#define IORING_MSG_DATA 0
#define IORING_MSG_SEND_FD 1
#define IORING_MSG_RING_CQE_SKIP 1
#define IORING_MSG_RING_FLAGS_PASS 2
#define IORING_FILE_INDEX_ALLOC 0xffffffffU
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_FILES 2
#define IORING_REGISTER_SEND_MSG_RING 31
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static int setup(struct ring *r, unsigned flags) {
    memset(&r->p, 0, sizeof r->p);
    r->p.flags = flags;
    r->fd = (int)syscall(SYS_io_uring_setup, 4L, &r->p);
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

/* The completions waiting, taken in order: "user_data:res[/flags]". */
static void reap(struct ring *r, char *out, size_t size) {
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    size_t used = 0;
    out[0] = 0;
    if (head == tail) snprintf(out, size, "-");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        used += (size_t)snprintf(out + used, size - used, c->flags ? "%s%llu:%d/%u" : "%s%llu:%d",
                                 used ? "," : "", (unsigned long long)c->user_data, c->res, c->flags);
    }
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

/* Submits one entry, waits for it and gives its result. */
static int one(struct ring *r, const struct sqe *e) {
    push(r, e);
    if (syscall(SYS_io_uring_enter, r->fd, 1L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L) != 1)
        return -1000 - errno;
    char got[256];
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    int res = cqes[*at(r, r->p.cq_off.head) & *at(r, r->p.cq_off.ring_mask)].res;
    reap(r, got, sizeof got);
    return res;
}

static struct sqe msg(int target, uint64_t cmd, uint64_t user_data, uint32_t len, uint32_t flags,
                      uint32_t dst, uint64_t src) {
    struct sqe e = {.opcode = IORING_OP_MSG_RING, .fd = target, .off = user_data, .addr = cmd,
                    .len = len, .op_flags = flags, .user_data = 1, .file_index = dst,
                    .addr3 = src};
    return e;
}

static int case_data(void) {
    struct ring a, b, d;
    if (setup(&a, 0) || setup(&b, 0)) return 82;
    if (setup(&d, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)) return 83;
    int efd = eventfd(0, 0);
    char got[256];
    struct sqe e = msg(b.fd, IORING_MSG_DATA, 7, 42, 0, 0, 0);
    int sent = one(&a, &e);
    reap(&b, got, sizeof got);
    printf("data sent=%d target=%s\n", sent, got);
    struct sqe checks[] = {msg(efd, IORING_MSG_DATA, 7, 42, 0, 0, 0),
                           msg(b.fd, IORING_MSG_DATA, 7, 42, IORING_MSG_RING_CQE_SKIP, 0, 0),
                           msg(b.fd, IORING_MSG_DATA, 7, 42, 0, 0, 1),
                           msg(b.fd, IORING_MSG_DATA, 7, 42, 0, 3, 0),
                           msg(b.fd, 2, 7, 42, 0, 0, 0),
                           msg(b.fd, IORING_MSG_DATA, 7, 42, 4, 0, 0)};
    printf("checks");
    for (unsigned i = 0; i < sizeof checks / sizeof checks[0]; i++) printf(" %d", one(&a, &checks[i]));
    e = msg(b.fd, IORING_MSG_DATA, 7, 42, 0, 0, 0);
    e.buf_index = 1;
    printf(" buf-index=%d", one(&a, &e));
    reap(&b, got, sizeof got);
    printf(" target=%s\n", got);
    e = msg(b.fd, IORING_MSG_DATA, 8, 1, IORING_MSG_RING_FLAGS_PASS, 5, 0);
    sent = one(&a, &e);
    reap(&b, got, sizeof got);
    printf("flags-pass sent=%d target=%s\n", sent, got);
    /* To its own ring: both completions, the message's first. */
    e = msg(a.fd, IORING_MSG_DATA, 9, 3, 0, 0, 0);
    push(&a, &e);
    long entered = syscall(SYS_io_uring_enter, a.fd, 1L, 2L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    reap(&a, got, sizeof got);
    printf("self entered=%ld got=%s\n", entered, got);
    /* A full target: the completion waits in its overflow. */
    for (int i = 0; i < 8; i++) {
        e = msg(b.fd, IORING_MSG_DATA, 20 + i, i, 0, 0, 0);
        one(&a, &e);
    }
    e = msg(b.fd, IORING_MSG_DATA, 30, 9, 0, 0, 0);
    int overflowing = one(&a, &e);
    uint32_t sq_flags = *at(&b, b.p.sq_off.flags);
    reap(&b, got, sizeof got);
    char later[256];
    syscall(SYS_io_uring_enter, b.fd, 0L, 0L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    reap(&b, later, sizeof later);
    printf("full sent=%d overflow-flag=%d first=%s later=%s\n", overflowing, !!(sq_flags & (1 << 1)) /* IORING_SQ_CQ_OVERFLOW */,
           got, later);
    /* A DEFER_TASKRUN target posts it as its task work runs. */
    e = msg(d.fd, IORING_MSG_DATA, 10, 4, 0, 0, 0);
    sent = one(&a, &e);
    uint32_t before = __atomic_load_n(at(&d, d.p.cq_off.tail), __ATOMIC_ACQUIRE);
    long ran = syscall(SYS_io_uring_enter, d.fd, 0L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    reap(&d, got, sizeof got);
    printf("defer sent=%d before=%u entered=%ld got=%s\n", sent, before, ran, got);
    /* Without a ring: data only. */
    e = msg(b.fd, IORING_MSG_DATA, 15, 6, 0, 0, 0);
    long blind = syscall(SYS_io_uring_register, -1, IORING_REGISTER_SEND_MSG_RING, &e, 1L);
    reap(&b, got, sizeof got);
    long two = syscall(SYS_io_uring_register, -1, IORING_REGISTER_SEND_MSG_RING, &e, 2L);
    int two_errno = errno;
    e = msg(b.fd, IORING_MSG_SEND_FD, 15, 0, 0, 1, 0);
    long fd_send = syscall(SYS_io_uring_register, -1, IORING_REGISTER_SEND_MSG_RING, &e, 1L);
    int fd_errno = errno;
    e = msg(efd, IORING_MSG_DATA, 15, 6, 0, 0, 0);
    long not_ring = syscall(SYS_io_uring_register, -1, IORING_REGISTER_SEND_MSG_RING, &e, 1L);
    int not_ring_errno = errno;
    e = msg(b.fd, IORING_MSG_DATA, 15, 6, 0, 0, 0);
    e.flags = 1;
    long flagged = syscall(SYS_io_uring_register, -1, IORING_REGISTER_SEND_MSG_RING, &e, 1L);
    int flagged_errno = errno;
    printf("blind sent=%ld target=%s two=%ld/%d send-fd=%ld/%d not-ring=%ld/%d flags=%ld/%d\n",
           blind, got, two, two_errno, fd_send, fd_errno, not_ring, not_ring_errno, flagged,
           flagged_errno);
    return 0;
}

static int case_fd(void) {
    struct ring a, b;
    if (setup(&a, 0) || setup(&b, 0)) return 82;
    int efd = eventfd(0, 0);
    int slots[2] = {efd, -1};
    if (syscall(SYS_io_uring_register, a.fd, IORING_REGISTER_FILES, slots, 2L)) return 83;
    int empty[3] = {-1, -1, -1};
    if (syscall(SYS_io_uring_register, b.fd, IORING_REGISTER_FILES, empty, 3L)) return 84;
    char got[256];
    struct sqe e = msg(b.fd, IORING_MSG_SEND_FD, 11, 0, 0, 2, 0);
    int to_slot = one(&a, &e);
    reap(&b, got, sizeof got);
    printf("send-fd slot=%d target=%s", to_slot, got);
    e = msg(b.fd, IORING_MSG_SEND_FD, 12, 0, 0, IORING_FILE_INDEX_ALLOC, 0);
    int alloc = one(&a, &e);
    reap(&b, got, sizeof got);
    printf(" alloc=%d target=%s", alloc, got);
    e = msg(b.fd, IORING_MSG_SEND_FD, 13, 0, IORING_MSG_RING_CQE_SKIP, IORING_FILE_INDEX_ALLOC, 0);
    int skipped = one(&a, &e);
    reap(&b, got, sizeof got);
    printf(" skipped=%d target=%s\n", skipped, got);
    struct sqe checks[] = {msg(b.fd, IORING_MSG_SEND_FD, 14, 0, 0, IORING_FILE_INDEX_ALLOC, 0),
                           msg(a.fd, IORING_MSG_SEND_FD, 14, 0, 0, 1, 0),
                           msg(b.fd, IORING_MSG_SEND_FD, 14, 1, 0, 1, 0),
                           msg(b.fd, IORING_MSG_SEND_FD, 14, 0, 0, 1, 1),
                           msg(b.fd, IORING_MSG_SEND_FD, 14, 0, 0, 9, 0)};
    printf("send-fd checks");
    for (unsigned i = 0; i < sizeof checks / sizeof checks[0]; i++) printf(" %d", one(&a, &checks[i]));
    /* The target's slot holds the same open file. */
    /* IORING_NOP_FILE | IORING_NOP_FIXED_FILE: the NOP finds registered slot 1. */
    struct sqe nop = {.opcode = 0, .fd = 1, .op_flags = 2 | 4, .user_data = 2};
    printf(" target-slot-1=%d\n", one(&b, &nop));
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "uring-msg-data")) return case_data();
    if (!strcmp(mode, "uring-msg-fd")) return case_fd();
    return 99;
}
