/* An io_uring read or write of a file that has neither (an epoll instance,
 * a ring, a pidfd) is polled first, as the file has no FMODE_NOWAIT
 * (io_file_supports_nowait): it waits until the file is ready, then fails
 * with EINVAL. One that never becomes ready ends only when it is cancelled.
 * O_NONBLOCK makes any file REQ_F_SUPPORT_NOWAIT (io_file_get_flags), which
 * skips the poll, and a signalfd has FMODE_NOWAIT: both fail at once. An
 * inotify instance is opened read-only, so its write is EBADF. A request
 * still waiting is seen by reading the completion queue, which does not
 * wait; each one that comes is waited for with io_uring_enter. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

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
#define IORING_OP_READ 22
#define IORING_OP_WRITE 23
#define IORING_OP_ASYNC_CANCEL 14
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

static struct sqe transfer(uint8_t opcode, int fd, void *buf, uint32_t len, uint64_t user_data,
                           uint32_t rw_flags) {
    struct sqe e = {.opcode = opcode, .fd = fd, .off = (uint64_t)-1, .addr = (uint64_t)buf,
                    .len = len, .op_flags = rw_flags, .user_data = user_data};
    return e;
}

/* Submits the entry and prints what completed without waiting. */
static void submit(struct ring *r, const char *label, struct sqe e) {
    push(r, e);
    printf("%s submitted=%ld\n", label, enter(r, 1, 0));
    reap(r, "  at once");
}

/* Waits for one completion and prints it. */
static void wait_one(struct ring *r) {
    printf("  waited=%ld\n", enter(r, 0, 1));
    reap(r, "  then");
}

/* Cancels the request of `target` and waits for both completions. */
static void cancel(struct ring *r, uint64_t target) {
    struct sqe e = {.opcode = IORING_OP_ASYNC_CANCEL, .fd = -1, .addr = target, .user_data = 9};
    push(r, e);
    printf("  cancel=%ld\n", enter(r, 1, 2));
    reap(r, "  then");
}

/* A child that waits for a byte on `ends[0]`, then exits. */
static pid_t waiting_child(int ends[2]) {
    if (pipe(ends)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        _exit(read(ends[0], &c, 1) == 1 ? 0 : 1);
    }
    return pid;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-einval")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    struct ring r, other;
    if (setup(&r) || setup(&other)) return 82;
    char buf[16];

    /* An epoll instance's read waits for an event, then fails. */
    int ep = epoll_create1(0);
    if (ep < 0) return 83;
    submit(&r, "epoll-read", transfer(IORING_OP_READ, ep, buf, sizeof buf, 1, 0));
    int counter = eventfd(1, 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 7};
    if (counter < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, counter, &ev)) return 84;
    wait_one(&r);

    /* Its write is never ready, and waits until it is cancelled. */
    int idle = epoll_create1(0);
    if (idle < 0) return 85;
    submit(&r, "epoll-write", transfer(IORING_OP_WRITE, idle, buf, 1, 2, 0));
    cancel(&r, 2);

    /* With O_NONBLOCK the poll is skipped, and the read fails at once. */
    if (fcntl(idle, F_SETFL, O_NONBLOCK)) return 86;
    submit(&r, "epoll-nonblock", transfer(IORING_OP_READ, idle, buf, sizeof buf, 3, 0));

    /* A ring's read waits for one of its completions; its write has room. */
    submit(&r, "ring-read", transfer(IORING_OP_READ, other.fd, buf, sizeof buf, 4, 0));
    struct sqe nop = {.opcode = 0, .user_data = 40};
    push(&other, nop);
    if (enter(&other, 1, 1) != 1) return 87;
    wait_one(&r);
    submit(&r, "ring-write", transfer(IORING_OP_WRITE, other.fd, buf, 1, 5, 0));

    /* A pidfd's read waits for its process to exit. */
    int ends[2];
    pid_t child = waiting_child(ends);
    int pidfd = child > 0 ? (int)syscall(SYS_pidfd_open, child, 0) : -1;
    if (pidfd < 0) return 88;
    submit(&r, "pidfd-read", transfer(IORING_OP_READ, pidfd, buf, sizeof buf, 6, 0));
    if (write(ends[1], "x", 1) != 1) return 89;
    wait_one(&r);
    if (waitpid(child, NULL, 0) != child) return 90;

    /* Its write waits while the process lives, until it is cancelled. */
    int ends2[2];
    pid_t child2 = waiting_child(ends2);
    int pidfd2 = child2 > 0 ? (int)syscall(SYS_pidfd_open, child2, 0) : -1;
    if (pidfd2 < 0) return 91;
    submit(&r, "pidfd-write", transfer(IORING_OP_WRITE, pidfd2, buf, 1, 7, 0));
    cancel(&r, 7);
    if (write(ends2[1], "x", 1) != 1 || waitpid(child2, NULL, 0) != child2) return 92;

    /* A signalfd has FMODE_NOWAIT: its write fails at once. */
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    int sfd = signalfd(-1, &set, 0);
    if (sfd < 0) return 93;
    submit(&r, "signalfd-write", transfer(IORING_OP_WRITE, sfd, buf, 1, 8, 0));

    /* An inotify instance is read-only. */
    int ifd = inotify_init1(0);
    if (ifd < 0) return 94;
    submit(&r, "inotify-write", transfer(IORING_OP_WRITE, ifd, buf, 1, 10, 0));
    return 0;
}
