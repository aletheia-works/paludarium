/* IORING_OP_WAITID: a wait completes with 0 and the child's siginfo once
 * a child exits or stops, as a child of the process (another thread's or
 * named by a pidfd); the checks; WNOHANG; a siginfo that faults; a link;
 * and a cancellation. Where Linux master and 7.0 differ, the unit tests
 * pin 7.0's behaviour: a nonblocking pidfd, an _ALL cancellation's count,
 * and a lone thread's exit. A siginfo that reports no child is printed by
 * its signal and errno alone: 7.0 copies the rest from the request's
 * earlier storage. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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
#define IOSQE_IO_LINK (1 << 2)
#define IOSQE_BUFFER_SELECT (1 << 5)
#define IORING_OP_NOP 0
#define IORING_OP_ASYNC_CANCEL 14
#define IORING_OP_WAITID 50
#define IORING_ENTER_GETEVENTS 1
#ifndef P_PIDFD
#define P_PIDFD 3
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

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

static struct ring r;
static siginfo_t info;

static struct sqe waitid_sqe(uint64_t user_data, uint32_t which, int id, uint32_t options,
                             void *infop) {
    struct sqe e = {.opcode = IORING_OP_WAITID, .fd = id, .off = (uintptr_t)infop, .len = which,
                    .user_data = user_data, .file_index = options};
    return e;
}

static struct sqe cancel(uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_ASYNC_CANCEL, .addr = user_data, .user_data = 6};
    return e;
}

/* Pushes one entry and runs it. */
static void one(const char *label, struct sqe e, unsigned wait) {
    push(&r, &e);
    run(&r, label, 1, wait);
}

/* Fills the siginfo with a pattern that shows what is written. */
static void fill(void) { memset(&info, 0x7f, sizeof info); }

/* The siginfo of a child event: its fields, the child's PID and the uid
 * compared, as the test runs as different users natively and emulated. */
static void event(const char *label, pid_t pid) {
    printf("%s signo=%d errno=%d code=%d pid=%s uid=%s status=%d\n", label, info.si_signo,
           info.si_errno, info.si_code, info.si_pid == pid ? "child" : "other",
           info.si_uid == getuid() ? "own" : "other", info.si_status);
}

/* The siginfo of no child: the fields 7.0 writes from known values. */
static void none(const char *label) {
    printf("%s signo=%d errno=%d\n", label, info.si_signo, info.si_errno);
}

/* A child that exits with `code` once a byte comes down its pipe. */
static pid_t child(int code, int *release) {
    int p[2];
    if (pipe(p)) _exit(85);
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        close(p[1]);
        while (read(p[0], &c, 1) < 0 && errno == EINTR) {
        }
        _exit(code);
    }
    close(p[0]);
    *release = p[1];
    return pid;
}

static void release(int fd) {
    if (write(fd, "x", 1) != 1) _exit(86);
    close(fd);
}

static void *forks(void *arg) {
    int *fd = arg;
    pid_t pid = child(9, fd);
    return (void *)(intptr_t)pid;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-waitid")) return 99;
    alarm(20);
    /* Unbuffered, so a wait that never ends shows where. */
    setvbuf(stdout, NULL, _IONBF, 0);
    if (setup(&r)) return 82;
    int fd;
    /* No child: ECHILD, the siginfo of none written. */
    fill();
    struct sqe any = waitid_sqe(1, P_ALL, 0, WEXITED, &info);
    one("nochild", any, 1);
    none("nochild-info");
    /* The checks write no siginfo. */
    fill();
    one("options-none", waitid_sqe(1, P_ALL, 0, 0, &info), 1);
    one("options-unknown", waitid_sqe(1, P_ALL, 0, WEXITED | 0x10, &info), 1);
    one("which", waitid_sqe(1, 9, 0, WEXITED, &info), 1);
    one("pid-zero", waitid_sqe(1, P_PID, 0, WEXITED, &info), 1);
    one("pidfd-negative", waitid_sqe(1, P_PIDFD, -1, WEXITED, &info), 1);
    int p[2];
    if (pipe(p)) return 83;
    one("pidfd-pipe", waitid_sqe(1, P_PIDFD, p[0], WEXITED, &info), 1);
    struct sqe e = any;
    e.addr = 1;
    one("addr", e, 1);
    e = any;
    e.op_flags = 1;
    one("waitid-flags", e, 1);
    e = any;
    e.buf_index = 1;
    one("buf-index", e, 1);
    e = any;
    e.addr3 = 1;
    one("addr3", e, 1);
    e = any;
    e.ioprio = 1;
    one("ioprio", e, 1);
    e = any;
    e.flags = IOSQE_BUFFER_SELECT;
    one("select", e, 1);
    printf("checks-info signo=%#x\n", (unsigned)info.si_signo);
    /* WNOHANG with a child that runs gives 0 at once; a wait waits until it
     * exits, then gives 0 and its siginfo; after, ECHILD. */
    pid_t pid = child(3, &fd);
    fill();
    one("nohang", waitid_sqe(1, P_PID, pid, WEXITED | WNOHANG, &info), 1);
    none("nohang-info");
    struct sqe wait = waitid_sqe(1, P_PID, pid, WEXITED, &info);
    one("wait", wait, 0);
    release(fd);
    run(&r, "exited", 0, 1);
    event("exited-info", pid);
    one("reaped", wait, 1);
    /* With no siginfo; and by a pidfd. */
    pid = child(4, &fd);
    one("no-info", waitid_sqe(1, P_ALL, 0, WEXITED, NULL), 0);
    release(fd);
    run(&r, "no-info-exited", 0, 1);
    pid = child(5, &fd);
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) return 84;
    fill();
    one("pidfd", waitid_sqe(1, P_PIDFD, pidfd, WEXITED, &info), 0);
    release(fd);
    run(&r, "pidfd-exited", 0, 1);
    event("pidfd-info", pid);
    close(pidfd);
    /* A siginfo that faults gives EFAULT, and the child is reaped. */
    pid = child(6, &fd);
    release(fd);
    siginfo_t seen;
    if (waitid(P_PID, pid, &seen, WEXITED | WNOWAIT)) return 87;
    one("fault", waitid_sqe(1, P_PID, pid, WEXITED, (void *)8), 1);
    printf("fault-reaped %d\n", waitid(P_PID, pid, &seen, WEXITED | WNOHANG) ? -errno : 0);
    /* A stop, with WSTOPPED: CLD_STOPPED and the signal. */
    pid = child(7, &fd);
    fill();
    one("stop", waitid_sqe(1, P_PID, pid, WSTOPPED, &info), 0);
    kill(pid, SIGSTOP);
    run(&r, "stopped", 0, 1);
    event("stopped-info", pid);
    kill(pid, SIGCONT);
    release(fd);
    if (waitpid(pid, NULL, 0) != pid) return 88;
    /* A link goes on once the wait completes. */
    pid = child(8, &fd);
    struct sqe linked = waitid_sqe(1, P_PID, pid, WEXITED, &info);
    linked.flags = IOSQE_IO_LINK;
    struct sqe nop = {.opcode = IORING_OP_NOP, .user_data = 5};
    push(&r, &linked);
    push(&r, &nop);
    run(&r, "linked", 2, 0);
    release(fd);
    run(&r, "linked-exited", 0, 2);
    /* Another thread's child is the process's. */
    pthread_t t;
    void *ret;
    if (pthread_create(&t, NULL, forks, &fd) || pthread_join(t, &ret)) return 89;
    pid = (pid_t)(intptr_t)ret;
    fill();
    one("thread-child", waitid_sqe(1, P_ALL, 0, WEXITED, &info), 0);
    release(fd);
    run(&r, "thread-child-exited", 0, 1);
    event("thread-child-info", pid);
    /* A cancellation gives 1, and fails the wait and its link with
     * ECANCELED; the siginfo of none is written. */
    pid = child(10, &fd);
    wait = waitid_sqe(1, P_PID, pid, WEXITED, &info);
    one("wait", wait, 0);
    fill();
    one("cancel", cancel(1), 2);
    none("cancel-info");
    one("cancel-none", cancel(1), 1);
    linked.fd = pid;
    push(&r, &linked);
    push(&r, &nop);
    run(&r, "linked", 2, 0);
    one("cancel-linked", cancel(1), 3);
    release(fd);
    if (waitpid(pid, NULL, 0) != pid) return 90;
    return 0;
}
