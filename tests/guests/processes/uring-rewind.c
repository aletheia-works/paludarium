/* IORING_SETUP_SQ_REWIND: every io_uring_enter takes its entries from the
 * first one again, at most the queue's size, whatever the tail says, and
 * leaves the head in the shared memory at 0 (io_submit_sqes,
 * io_commit_sqring). It needs IORING_SETUP_NO_SQARRAY and no
 * IORING_SETUP_SQPOLL (io_uring_sanitise_params). */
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
#define IORING_OP_NOP 0
#define IOSQE_IO_LINK 4
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_RESIZE_RINGS 33
#define SQPOLL (1U << 1)
#define SUBMIT_ALL (1U << 7)
#define SINGLE_ISSUER (1U << 12)
#define DEFER_TASKRUN (1U << 13)
#define NO_SQARRAY (1U << 16)
#define SQ_REWIND (1U << 20)

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static int map(struct ring *r) {
    r->sq = mmap(NULL, r->p.cq_off.cqes + r->p.cq_entries * sizeof(struct cqe),
                 PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, 0x10000000);
    return r->sq == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

static int setup(struct ring *r, uint32_t flags) {
    memset(&r->p, 0, sizeof r->p);
    r->p.flags = flags;
    r->fd = (int)syscall(SYS_io_uring_setup, 4L, &r->p);
    return r->fd < 0 ? -errno : map(r);
}

static void refused(const char *label, uint32_t flags) {
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.flags = flags;
    long fd = syscall(SYS_io_uring_setup, 4L, &p);
    int error = fd < 0 ? errno : 0;
    if (fd >= 0) close((int)fd);
    printf("%s: %d\n", label, error);
}

/* The completions waiting, in order, as "user_data:res/flags". */
static void reap(struct ring *r, const char *label) {
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    printf("%s", label);
    if (head == tail) printf(" -");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        printf(" %llu:%d/%u", (unsigned long long)c->user_data, c->res, c->flags);
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

/* Submits `submit` entries; prints the result, the completions, and the
 * submission queue's head and tail. */
static void enter(struct ring *r, unsigned submit, const char *label) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, 0, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    int error = n < 0 ? errno : 0;
    uint32_t head = *at(r, r->p.sq_off.head);
    uint32_t tail = *at(r, r->p.sq_off.tail);
    printf("%s: %ld errno=%d head=%u tail=%u\n", label, n, error, head, tail);
    reap(r, label);
}

static void fill(struct ring *r, uint64_t first) {
    for (unsigned i = 0; i < 4; i++)
        r->sqes[i] = (struct sqe){.opcode = IORING_OP_NOP, .user_data = first + i};
}

static void writable(struct ring *r, const char *label) {
    struct pollfd p = {.fd = r->fd, .events = POLLOUT};
    int n = poll(&p, 1, 0);
    printf("%s: %d %#x\n", label, n, (unsigned)p.revents);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-rewind")) return 99;
    refused("with-array", SQ_REWIND);
    refused("sqpoll", SQ_REWIND | NO_SQARRAY | SQPOLL);
    refused("sqpoll-array", SQ_REWIND | SQPOLL);
    refused("alone", SQ_REWIND | NO_SQARRAY);

    struct ring r;
    if (setup(&r, SQ_REWIND | NO_SQARRAY)) return 80;
    /* The tail stays 0: the entries are there all the same. */
    fill(&r, 1);
    enter(&r, 0, "none");
    enter(&r, 2, "two");
    enter(&r, 1, "again");
    enter(&r, 100, "all");
    fill(&r, 11);
    enter(&r, 3, "new");
    /* A tail the program moves changes only what poll says of room. */
    writable(&r, "room");
    *at(&r, r.p.sq_off.tail) = 4;
    writable(&r, "full");
    enter(&r, 3, "tail");
    *at(&r, r.p.sq_off.tail) = 0;
    /* A link, and an entry that fails, which ends the submission. */
    r.sqes[0].flags = IOSQE_IO_LINK;
    enter(&r, 2, "link");
    r.sqes[0].flags = 0;
    r.sqes[1].opcode = 200;
    enter(&r, 4, "fails");
    enter(&r, 4, "fails-again");
    close(r.fd);

    if (setup(&r, SQ_REWIND | NO_SQARRAY | SUBMIT_ALL)) return 81;
    fill(&r, 21);
    r.sqes[1].opcode = 200;
    enter(&r, 4, "submit-all");
    close(r.fd);

    /* New queues take the entries from the head to the tail, as any ring's
     * do, and the ring still rewinds. */
    if (setup(&r, SQ_REWIND | NO_SQARRAY | SINGLE_ISSUER | DEFER_TASKRUN)) return 82;
    fill(&r, 31);
    *at(&r, r.p.sq_off.tail) = 2;
    memset(&r.p, 0, sizeof r.p);
    r.p.sq_entries = 8;
    long n = syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_RESIZE_RINGS, &r.p, 1L);
    int error = n < 0 ? errno : 0;
    printf("resize: %ld errno=%d entries=%u\n", n, error, r.p.sq_entries);
    if (n || map(&r)) return 83;
    enter(&r, 3, "resized");
    enter(&r, 1, "resized-again");
    return 0;
}
