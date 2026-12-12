/* A thread that exits alone cancels the requests it submitted that wait for
 * a ring, which it took by its descriptor: a poll of a ring, one-shot or
 * multishot, completes with ECANCELED and no IORING_CQE_F_MORE. A poll of a
 * pipe waits on, and fails with ECANCELED once the pipe is written. The
 * thread is joined before the completions are read, so its exit, and with
 * it the cancellation, is over. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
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
    uint64_t addr3, pad;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IORING_POLL_ADD_MULTI 1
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

struct job {
    struct ring *r;
    struct sqe e;
    long submitted;
};

/* Submits the entry, then exits alone. */
static void *submit_and_exit(void *arg) {
    struct job *job = arg;
    push(job->r, job->e);
    job->submitted = enter(job->r, 1, 0);
    return NULL;
}

/* Has a thread submit a poll of `fd` and exit, joins it, and prints what
 * completed. */
static int thread_polls(const char *label, struct ring *r, int fd, uint64_t user_data,
                        uint32_t len) {
    struct job job = {.r = r,
                      .e = {.opcode = IORING_OP_POLL_ADD, .fd = fd, .len = len,
                            .op_flags = POLLIN, .user_data = user_data}};
    pthread_t t;
    if (pthread_create(&t, NULL, submit_and_exit, &job) || pthread_join(t, NULL)) return -1;
    printf("%s submitted=%ld\n", label, job.submitted);
    reap(r, "  joined");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-thread-exit")) return 99;
    alarm(20);
    struct ring r, other;
    if (setup(&r) || setup(&other)) return 82;
    /* A poll of another ring, which has no completion to read. */
    if (thread_polls("ring", &r, other.fd, 1, 0)) return 83;
    if (thread_polls("multishot", &r, other.fd, 2, IORING_POLL_ADD_MULTI)) return 84;
    /* A poll of a pipe waits on, until the pipe is written. */
    int p[2];
    if (pipe(p)) return 86;
    if (thread_polls("pipe", &r, p[0], 3, 0)) return 87;
    if (write(p[1], "x", 1) != 1) return 88;
    printf("  waited=%ld\n", enter(&r, 0, 1));
    reap(&r, "  after");
    return 0;
}
