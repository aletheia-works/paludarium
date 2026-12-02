/* io_uring's large entries: IORING_SETUP_SQE128, _CQE32, _SQE_MIXED and
 * _CQE_MIXED. The setup's checks and sizes, IORING_OP_NOP128 in each kind
 * of submission queue, IORING_NOP_CQE32 in each kind of completion queue,
 * the empty IORING_CQE_F_SKIP entry before a 32-byte completion that would
 * wrap, a 32-byte completion kept while the queue is full, and a message
 * (IORING_OP_MSG_RING) that passes IORING_CQE_F_32 to a mixed queue. */
#define _GNU_SOURCE
#include <errno.h>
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
    uint64_t addr3, pad;
};
#define IORING_SETUP_CQSIZE (1U << 3)
#define IORING_SETUP_SQE128 (1U << 10)
#define IORING_SETUP_CQE32 (1U << 11)
#define IORING_SETUP_CQE_MIXED (1U << 18)
#define IORING_SETUP_SQE_MIXED (1U << 19)
#define IORING_OP_NOP 0
#define IORING_OP_MSG_RING 40
#define IORING_OP_NOP128 63
#define IORING_NOP_CQE32 (1U << 5)
#define IORING_MSG_RING_FLAGS_PASS (1U << 1)
#define IORING_CQE_F_SKIP (1U << 5)
#define IORING_CQE_F_32 (1U << 15)
#define IORING_SQ_CQ_OVERFLOW (1U << 1)
#define IORING_ENTER_GETEVENTS 1

struct ring {
    int fd;
    unsigned flags, sqe_size, cqe_size;
    char *rings;
    char *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->rings + off); }

static long setup(struct ring *r, unsigned entries, unsigned flags, unsigned cq) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    r->p.cq_entries = cq;
    long fd = syscall(SYS_io_uring_setup, (long)entries, &r->p);
    if (fd < 0) return -errno;
    r->fd = (int)fd;
    r->flags = flags;
    r->sqe_size = flags & IORING_SETUP_SQE128 ? 128 : 64;
    r->cqe_size = flags & IORING_SETUP_CQE32 ? 32 : 16;
    r->rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0x10000000);
    return r->rings == MAP_FAILED || r->sqes == MAP_FAILED ? -1000 : 0;
}

static void done(struct ring *r) {
    munmap(r->rings, 4096);
    munmap(r->sqes, 4096);
    close(r->fd);
}

/* Puts `e` at entry `index` and names it in the next `slots` slots of the
 * array, the second the entry after it. */
static void push_at(struct ring *r, unsigned index, const struct sqe *e, unsigned slots) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t mask = *at(r, r->p.sq_off.ring_mask);
    memcpy(r->sqes + (size_t)r->sqe_size * index, e, sizeof *e);
    for (unsigned i = 0; i < slots; i++)
        ((uint32_t *)(r->rings + r->p.sq_off.array))[(tail + i) & mask] = index + i;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + slots, __ATOMIC_RELEASE);
}

static long enter(struct ring *r, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, wait, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    return n < 0 ? -errno : n;
}

static struct sqe nop(uint8_t opcode, uint64_t user_data) {
    struct sqe e = {.opcode = opcode, .user_data = user_data};
    return e;
}

static struct sqe nop32(uint8_t opcode, uint64_t user_data, uint64_t extra1, uint64_t extra2) {
    struct sqe e = {.opcode = opcode, .user_data = user_data, .op_flags = IORING_NOP_CQE32,
                    .off = extra1, .addr = extra2};
    return e;
}

/* Entry `index` of the completion queue, `cqe_size` bytes each, as
 * "user_data:res", its flags, and the 16 bytes after them with `big`. */
static void show(struct ring *r, uint32_t index, int big) {
    const char *c = r->rings + r->p.cq_off.cqes + (size_t)r->cqe_size * index;
    uint64_t user_data, extra[2];
    int32_t res;
    uint32_t flags;
    memcpy(&user_data, c, 8);
    memcpy(&res, c + 8, 4);
    memcpy(&flags, c + 12, 4);
    printf(" %llu:%d", (unsigned long long)user_data, res);
    if (flags) printf("/%#x", flags);
    if (big) {
        memcpy(extra, c + 16, 16);
        printf("[%#llx,%#llx]", (unsigned long long)extra[0], (unsigned long long)extra[1]);
    }
}

/* The completions waiting: each 16-byte entry of the queue, or 32-byte one
 * of an IORING_SETUP_CQE32 queue, from the head to the tail, which it
 * consumes. A mixed queue's entry marked IORING_CQE_F_32 shows the next as
 * its other 16 bytes, which it skips. */
static void reap(struct ring *r, const char *label) {
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    uint32_t mask = *at(r, r->p.cq_off.ring_mask);
    printf("%s tail=%u", label, tail);
    if (head == tail) printf(" -");
    while (head != tail) {
        uint32_t flags;
        memcpy(&flags, r->rings + r->p.cq_off.cqes + (size_t)r->cqe_size * (head & mask) + 12, 4);
        int big = r->flags & IORING_SETUP_CQE32 || flags & IORING_CQE_F_32;
        show(r, head & mask, big);
        head += r->flags & IORING_SETUP_CQE_MIXED && flags & IORING_CQE_F_32 ? 2 : 1;
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), tail, __ATOMIC_RELEASE);
}

static void setups(void) {
    struct ring r;
    /* A queue of large entries does not also mix sizes. */
    printf("sqe128-mixed %ld\n", setup(&r, 4, IORING_SETUP_SQE128 | IORING_SETUP_SQE_MIXED, 0));
    printf("cqe32-mixed %ld\n", setup(&r, 4, IORING_SETUP_CQE32 | IORING_SETUP_CQE_MIXED, 0));
    /* A mixed queue of one entry has no room for two. */
    printf("sq-mixed-one %ld\n", setup(&r, 1, IORING_SETUP_SQE_MIXED, 0));
    printf("cq-mixed-one %ld\n", setup(&r, 1, IORING_SETUP_CQE_MIXED | IORING_SETUP_CQSIZE, 1));
    /* Where the array goes: after the completions, which a 32-byte queue
     * doubles with the head of the rings. */
    const unsigned kinds[] = {IORING_SETUP_SQE128, IORING_SETUP_CQE32, IORING_SETUP_SQE_MIXED,
                              IORING_SETUP_CQE_MIXED, IORING_SETUP_SQE128 | IORING_SETUP_CQE32};
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        long rc = setup(&r, 4, kinds[i], 0);
        printf("sizes %#x %ld sq=%u cq=%u cqes=%u array=%u\n", kinds[i], rc, r.p.sq_entries,
               r.p.cq_entries, r.p.cq_off.cqes, r.p.sq_off.array);
        if (rc == 0) done(&r);
    }
}

static void submissions(void) {
    struct ring r;
    struct sqe e;
    /* 64-byte entries: no 128-byte operation, and no 32-byte completion. */
    if (setup(&r, 4, 0, 0)) return;
    e = nop(IORING_OP_NOP128, 1);
    push_at(&r, 0, &e, 1);
    e = nop(IORING_OP_NOP, 2);
    push_at(&r, 1, &e, 1);
    printf("plain-nop128 submitted=%ld", enter(&r, 2, 0));
    reap(&r, "");
    e = nop32(IORING_OP_NOP, 3, 5, 6);
    push_at(&r, 2, &e, 1);
    printf("plain-cqe32 submitted=%ld", enter(&r, 2, 0));
    reap(&r, "");
    done(&r);

    /* 128-byte entries take it as any other operation. */
    if (setup(&r, 4, IORING_SETUP_SQE128, 0)) return;
    e = nop(IORING_OP_NOP, 1);
    push_at(&r, 0, &e, 1);
    e = nop(IORING_OP_NOP128, 2);
    push_at(&r, 1, &e, 1);
    printf("sqe128 submitted=%ld", enter(&r, 2, 2));
    reap(&r, "");
    done(&r);

    /* A mixed queue gives it the entry after it too. */
    if (setup(&r, 4, IORING_SETUP_SQE_MIXED, 0)) return;
    e = nop(IORING_OP_NOP128, 1);
    push_at(&r, 0, &e, 2);
    e = nop(IORING_OP_NOP, 2);
    push_at(&r, 2, &e, 1);
    printf("mixed submitted=%ld", enter(&r, 3, 2));
    printf(" head=%u", *at(&r, r.p.sq_off.head));
    reap(&r, "");
    /* Not when the submission has only it left. */
    e = nop(IORING_OP_NOP128, 3);
    push_at(&r, 0, &e, 1);
    printf("mixed-alone submitted=%ld", enter(&r, 1, 0));
    reap(&r, "");
    /* Nor in the last entry, which the next would wrap from: the
     * submission ends there, and the next slot goes on its own. */
    e = nop(IORING_OP_NOP128, 4);
    push_at(&r, 3, &e, 1);
    e = nop(IORING_OP_NOP, 5);
    push_at(&r, 0, &e, 1);
    printf("mixed-last submitted=%ld", enter(&r, 2, 0));
    printf(" then=%ld", enter(&r, 1, 0));
    reap(&r, "");
    done(&r);

    /* The array names the operation's first entry, and the next slot of the
     * array goes with it, whichever entry that slot names: the NOP of entry
     * 0 never runs. */
    if (setup(&r, 4, IORING_SETUP_SQE_MIXED, 0)) return;
    e = nop(IORING_OP_NOP128, 6);
    memcpy(r.sqes + 128, &e, sizeof e);
    e = nop(IORING_OP_NOP, 7);
    memcpy(r.sqes, &e, sizeof e);
    e = nop(IORING_OP_NOP, 8);
    memcpy(r.sqes + 64, &e, sizeof e);
    {
        uint32_t *array = (uint32_t *)(r.rings + r.p.sq_off.array);
        array[0] = 2;
        array[1] = 0;
        array[2] = 1;
    }
    __atomic_store_n(at(&r, r.p.sq_off.tail), 3, __ATOMIC_RELEASE);
    printf("mixed-array submitted=%ld", enter(&r, 3, 2));
    printf(" head=%u", *at(&r, r.p.sq_off.head));
    reap(&r, "");
    done(&r);
}

static void completions(void) {
    struct ring r;
    struct sqe e;
    /* 32-byte entries: the NOP's other 16 bytes, zeros for another. */
    if (setup(&r, 4, IORING_SETUP_CQE32, 0)) return;
    e = nop32(IORING_OP_NOP, 1, 0x1111, 0x2222);
    push_at(&r, 0, &e, 1);
    e = nop(IORING_OP_NOP, 2);
    push_at(&r, 1, &e, 1);
    printf("cqe32 submitted=%ld", enter(&r, 2, 2));
    reap(&r, "");
    /* A completion that is no request's leaves the other 16 bytes as they
     * were in Linux 7.0, where master's f11a16c82001 zeroes them: a unit
     * test keeps that. */
    done(&r);

    /* A mixed queue: IORING_CQE_F_32 and two entries. */
    if (setup(&r, 4, IORING_SETUP_CQE_MIXED, 0)) return;
    e = nop32(IORING_OP_NOP, 1, 0x1111, 0x2222);
    push_at(&r, 0, &e, 1);
    e = nop(IORING_OP_NOP, 2);
    push_at(&r, 1, &e, 1);
    printf("mixed submitted=%ld", enter(&r, 2, 2));
    reap(&r, "");
    /* Four more leave one entry before the end: an IORING_CQE_F_SKIP one
     * fills it, and the 32-byte completion goes at the start. */
    for (unsigned i = 0; i < 4; i++) {
        e = nop(IORING_OP_NOP, 10 + i);
        push_at(&r, i, &e, 1);
    }
    printf("mixed-four submitted=%ld", enter(&r, 4, 4));
    reap(&r, "");
    e = nop32(IORING_OP_NOP, 3, 0x3333, 0x4444);
    push_at(&r, 0, &e, 1);
    printf("mixed-wrap submitted=%ld", enter(&r, 1, 1));
    {
        uint32_t head = *at(&r, r.p.cq_off.head);
        printf(" at%u", head & 7);
        show(&r, head & 7, 0);
        __atomic_store_n(at(&r, r.p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    }
    reap(&r, "");
    /* A full queue keeps one, whole, until there is room. */
    for (unsigned round = 0; round < 2; round++) {
        for (unsigned i = 0; i < 4; i++) {
            e = round && i == 3 ? nop32(IORING_OP_NOP, 4, 0x5555, 0x6666)
                                : nop(IORING_OP_NOP, 20 + 4 * round + i);
            push_at(&r, i, &e, 1);
        }
        printf("mixed-full%u submitted=%ld", round, enter(&r, 4, 0));
        printf(" tail=%u overflow=%u\n", *at(&r, r.p.cq_off.tail),
               !!(*at(&r, r.p.sq_off.flags) & IORING_SQ_CQ_OVERFLOW));
    }
    reap(&r, "mixed-full-reaped");
    printf("mixed-flush %ld", enter(&r, 0, 0));
    printf(" overflow=%u", !!(*at(&r, r.p.sq_off.flags) & IORING_SQ_CQ_OVERFLOW));
    reap(&r, "");
    /* A message that passes IORING_CQE_F_32 takes two entries too, the
     * other 16 bytes zeros. */
    uint32_t tail = *at(&r, r.p.cq_off.tail);
    for (uint32_t i = 0; i < 2; i++)
        memset(r.rings + r.p.cq_off.cqes + 16 * ((tail + i) & 7), 0xab, 16);
    e = (struct sqe){.opcode = IORING_OP_MSG_RING, .fd = r.fd, .off = 7, .len = 9, .user_data = 5,
                     .op_flags = IORING_MSG_RING_FLAGS_PASS, .file_index = IORING_CQE_F_32};
    push_at(&r, 0, &e, 1);
    printf("mixed-msg submitted=%ld", enter(&r, 1, 2));
    reap(&r, "");
    done(&r);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-large-entries")) return 99;
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct ring r;
    if (setup(&r, 4, 0, 0)) return 82;
    done(&r);
    setups();
    submissions();
    completions();
    return 0;
}
