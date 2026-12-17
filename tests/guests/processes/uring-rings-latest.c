/* What io_uring's rings and registrations do on Linux master and not on 7.0,
 * for cases marked `latest`.
 *
 * uring-wide-latest: 32-byte completions: the other 16 bytes of one that is
 * no request's, IORING_CQE_F_32 passed to a ring without them, the one
 * free entry of an IORING_SETUP_CQE32 queue, and the room a mixed queue needs
 * before it skips its last entry.
 *
 * uring-query-latest: the subjects IORING_REGISTER_QUERY knows and its
 * answers.
 *
 * Every row differs on 7.0. What the fixes to IORING_REGISTER_RESIZE_RINGS
 * change is not here: some of the CI runners' 7.0 kernels have them and
 * others have not, so only unit tests hold it.
 *
 * Nothing here waits: every request completes as it is submitted. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* <linux/io_uring.h>, which musl has not. */
struct params {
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
    uint32_t buf, file_index;
    uint64_t addr3, pad2;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
enum { NOP = 0, MSG_RING = 40 };
enum { CQE32 = 1 << 11, DEFERRED = 1 << 12 | 1 << 13, CQE_MIXED = 1 << 18 };
enum { NOP_CQE32 = 1 << 5, FLAGS_PASS = 1 << 1, SKIP_SUCCESS = 1 << 6 };
#define CQE_F_32 (1u << 15)
enum { REGISTER_QUERY = 35 };

struct ring {
    int fd;
    char *rings;
    struct sqe *sqes;
    struct params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->rings + off); }

static void map(struct ring *r) {
    r->rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0x10000000);
    if (r->rings == MAP_FAILED || r->sqes == MAP_FAILED) _exit(81);
}

/* A ring of `entries` submissions and twice as many completions. */
static struct ring setup(unsigned entries, uint32_t flags) {
    struct ring r;
    memset(&r, 0, sizeof r);
    r.p.flags = flags;
    r.fd = (int)syscall(SYS_io_uring_setup, (long)entries, &r.p);
    if (r.fd < 0) _exit(82);
    map(&r);
    return r;
}

static void drop(struct ring *r) {
    munmap(r->rings, 4096);
    munmap(r->sqes, 4096);
    close(r->fd);
}

/* Puts `e` at entry `index`, and names it in the next slot of the array. */
static void push(struct ring *r, uint32_t index, struct sqe e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    r->sqes[index] = e;
    at(r, r->p.sq_off.array)[tail & *at(r, r->p.sq_off.ring_mask)] = index;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

/* Submits `n` and runs the ring's task work, without a wait. */
static long enter(struct ring *r, unsigned n) {
    long done = syscall(SYS_io_uring_enter, r->fd, n, 0, 1, NULL, 0L);
    return done < 0 ? -errno : done;
}

/* Submits `e` from the next slot's own entry. */
static void submit(struct ring *r, struct sqe e) {
    push(r, *at(r, r->p.sq_off.tail) & *at(r, r->p.sq_off.ring_mask), e);
    if (enter(r, 1) != 1) _exit(83);
}

static void nops(struct ring *r, int n) {
    for (int i = 0; i < n; i++) submit(r, (struct sqe){.user_data = 10 + i});
}

/* A NOP whose completion has 32 bytes. */
static struct sqe wide(uint64_t user_data) {
    return (struct sqe){.op_flags = NOP_CQE32, .off = 5, .addr = 6, .user_data = user_data};
}

/* A message to `r` itself, whose completion has the result 9 and `flags`. */
static struct sqe message(struct ring *r, uint32_t flags) {
    return (struct sqe){.opcode = MSG_RING, .fd = r->fd, .off = 7, .len = 9, .user_data = 1,
                        .op_flags = flags ? FLAGS_PASS : 0, .file_index = flags};
}

/* Entry `index` of the completion queue, as 16 or 32 bytes. */
static void show(struct ring *r, const char *label, uint32_t index, int size, int bytes) {
    struct cqe c;
    uint64_t extra[2];
    char *entry = r->rings + r->p.cq_off.cqes + (size_t)index * size;
    memcpy(&c, entry, sizeof c);
    memcpy(extra, entry + 16, sizeof extra);
    printf("%s: %llu:%d/%#x", label, (unsigned long long)c.user_data, c.res, c.flags);
    if (bytes == 32)
        printf(" [%#llx,%#llx]", (unsigned long long)extra[0], (unsigned long long)extra[1]);
    printf("\n");
}

static void queue(struct ring *r, const char *label) {
    uint32_t tail = *at(r, r->p.cq_off.tail);
    int overflow = (*at(r, r->p.sq_off.flags) & 2) != 0;
    printf("%s: tail=%u overflow=%d\n", label, tail, overflow);
}

static void completions(void) {
    /* A message's completion in a queue of 32-byte ones. */
    struct ring r = setup(4, CQE32);
    memset(r.rings + r.p.cq_off.cqes, 0xab, 32);
    submit(&r, message(&r, 0));
    show(&r, "message cqe32", 0, 32, 32);
    /* Full but for one entry, it takes one marked IORING_CQE_F_32 there. The
     * queue is full first, as 7.0 looks for room only once the entries that
     * it found free before are used up, and the submission does not ask for
     * events, as that would move 7.0's overflowed one there at once. */
    nops(&r, 6);
    *at(&r, r.p.cq_off.head) = 1;
    struct sqe e = message(&r, CQE_F_32);
    e.flags = SKIP_SUCCESS;
    push(&r, 0, e);
    if (syscall(SYS_io_uring_enter, r.fd, 1, 0, 0, NULL, 0L) != 1) _exit(84);
    queue(&r, "cqe32 one free");
    show(&r, "cqe32 one free entry", 0, 32, 32);
    drop(&r);

    /* The flag passed to a queue of 16-byte ones. */
    for (int i = 0; i < 2; i++) {
        r = setup(4, i ? DEFERRED : 0);
        memset(r.rings + r.p.cq_off.cqes, 0xab, 32);
        submit(&r, message(&r, CQE_F_32));
        queue(&r, i ? "message plain deferred" : "message plain");
        show(&r, "message plain entry", 0, 16, 32);
        drop(&r);
    }

    /* A mixed queue's last entry and one more free: too few for the empty
     * entry and a 32-byte completion. */
    r = setup(4, CQE_MIXED);
    nops(&r, 7);
    *at(&r, r.p.cq_off.head) = 1;
    submit(&r, wide(3));
    queue(&r, "mixed two free");
    nops(&r, 1);
    queue(&r, "mixed then");
    drop(&r);
}

/* <linux/io_uring/query.h>, which musl has not. */
struct hdr {
    uint64_t next_entry, query_data;
    uint32_t query_op, size;
    int32_t result;
    uint32_t resv[3];
};

static void ask(const char *label, uint32_t op, uint32_t size, int words) {
    static uint32_t data[2048];
    struct hdr h = {.query_data = (uintptr_t)data, .query_op = op, .size = size};
    memset(data, 0xaa, sizeof data);
    long n = syscall(SYS_io_uring_register, -1L, REGISTER_QUERY, &h, 0L);
    n = n < 0 ? -errno : n;
    printf("%s: %ld result=%d size=%u", label, n, h.result, h.size);
    for (int i = 0; i < words; i++) printf(" %#x", data[i]);
    printf("\n");
}

static void queries(void) {
    ask("query opcodes", 0, 48, 12);
    ask("query zcrx", 1, 40, 10);
    ask("query events", 3, 48, 12);
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    if (!strcmp(argv[1], "uring-wide-latest")) completions();
    else if (!strcmp(argv[1], "uring-query-latest")) queries();
    else return 99;
    return 0;
}
