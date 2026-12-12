/* IOSQE_IO_DRAIN: a request that drains starts once every request before it
 * completed, and the requests after it once it completed; one in the middle
 * of a link drains the link as a whole; with nothing before it, it runs at
 * once; and after IOSQE_CQE_SKIP_SUCCESS it is EOPNOTSUPP. Only orders Linux
 * guarantees are printed: what waits on a pipe has not completed before the
 * pipe is written. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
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
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IOSQE_IO_DRAIN (1 << 1)
#define IOSQE_IO_LINK (1 << 2)
#define IOSQE_CQE_SKIP_SUCCESS (1 << 6)
#define IORING_OP_NOP 0
#define IORING_OP_POLL_ADD 6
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

static void push(struct ring *r, struct sqe e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

static long enter(struct ring *r, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, wait, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    return n < 0 ? -errno : n;
}

/* The completions waiting, in order, as "user_data:res". */
static void reap(struct ring *r, const char *label) {
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    printf("%s", label);
    if (head == tail) printf(" -");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        printf(" %llu:%d", (unsigned long long)c->user_data, c->res);
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

static struct sqe nop(uint64_t user_data, uint8_t flags) {
    struct sqe e = {.opcode = IORING_OP_NOP, .flags = flags, .user_data = user_data};
    return e;
}

static struct sqe poll_in(int fd, uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_POLL_ADD, .fd = fd, .op_flags = POLLIN,
                    .user_data = user_data};
    return e;
}

/* A poll on an empty pipe, then `entries`: nothing completes until the pipe
 * is written, then all of them do, in the order printed. */
static int behind_a_poll(const char *label, const struct sqe *entries, unsigned n) {
    struct ring r;
    if (setup(&r)) return -1;
    int p[2];
    if (pipe(p)) return -1;
    push(&r, poll_in(p[0], 1));
    for (unsigned i = 0; i < n; i++) push(&r, entries[i]);
    printf("%s submitted=%ld\n", label, enter(&r, n + 1, 0));
    reap(&r, "  before");
    if (write(p[1], "x", 1) != 1) return -1;
    printf("  waited=%ld\n", enter(&r, 0, n + 1));
    reap(&r, "  after");
    close(p[0]);
    close(p[1]);
    close(r.fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-drain")) return 99;
    alarm(20);
    /* A drain, and a request after it. */
    struct sqe drained[] = {nop(2, IOSQE_IO_DRAIN), nop(3, 0)};
    if (behind_a_poll("drain", drained, 2)) return 82;
    /* A drain in the middle of a link. */
    struct sqe link[] = {nop(2, IOSQE_IO_LINK), nop(3, IOSQE_IO_DRAIN)};
    if (behind_a_poll("link", link, 2)) return 83;
    /* Two drains in a row. */
    struct sqe twice[] = {nop(2, IOSQE_IO_DRAIN), nop(3, IOSQE_IO_DRAIN), nop(4, 0)};
    if (behind_a_poll("twice", twice, 3)) return 84;
    /* Nothing before it. */
    struct ring r;
    if (setup(&r)) return 85;
    push(&r, nop(1, IOSQE_IO_DRAIN));
    printf("alone submitted=%ld\n", enter(&r, 1, 1));
    reap(&r, "  after");
    /* After a request that skips its completion. */
    push(&r, nop(2, IOSQE_CQE_SKIP_SUCCESS));
    push(&r, nop(3, IOSQE_IO_DRAIN));
    printf("skip submitted=%ld\n", enter(&r, 2, 1));
    reap(&r, "  after");
    return 0;
}
