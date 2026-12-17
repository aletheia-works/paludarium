/* io_uring's absolute times in a time namespace with offsets, as Linux master
 * takes them and 7.0 does not, for a case marked `latest`.
 *
 * uring-time-latest: a child in a time namespace 1000 s ahead on the
 * monotonic clock and 2000 s on the boot-time one waits for an
 * IORING_TIMEOUT_ABS timeout on each clock, for one on the boot-time clock
 * that IORING_TIMEOUT_UPDATE moves to an absolute time, and in
 * io_uring_enter with IORING_ENTER_ABS_TIMER. Each time is 50 ms from now on
 * the child's clock, and a SIGALRM after 3 s ends a wait that takes it on
 * another. Only whether each ended in time, and how, is printed.
 *
 * Every row differs on 7.0, which takes the times on the first namespace's
 * clocks, 1000 s or more ahead. What does not, a realtime timeout, is left
 * to unit tests. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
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
struct getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz, min_wait_usec;
    uint64_t ts;
};
enum { TIMEOUT = 11, TIMEOUT_REMOVE = 12 };
enum { ABS = 1, UPDATE = 1 << 1, BOOTTIME = 1 << 2 };
enum { GETEVENTS = 1, EXT_ARG = 1 << 3, ABS_TIMER = 1 << 5 };

struct ring {
    int fd;
    char *rings;
    struct sqe *sqes;
    struct params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->rings + off); }

static struct ring setup(void) {
    struct ring r;
    memset(&r, 0, sizeof r);
    r.fd = (int)syscall(SYS_io_uring_setup, 4L, &r.p);
    if (r.fd < 0) _exit(82);
    r.rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, 0);
    r.sqes = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, 0x10000000);
    if (r.rings == MAP_FAILED || r.sqes == MAP_FAILED) _exit(81);
    return r;
}

/* Closing the ring cancels what still waits. */
static void drop(struct ring *r) {
    munmap(r->rings, 4096);
    munmap(r->sqes, 4096);
    close(r->fd);
}

/* Submits `e` from the next slot's own entry, without a wait. */
static void submit(struct ring *r, struct sqe e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t index = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[index] = e;
    at(r, r->p.sq_off.array)[index] = index;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, r->fd, 1, 0, 0, NULL, 0L) != 1) _exit(83);
}

/* Waits for a completion and takes it into `c`: 1, or -errno for a wait
   that failed, or 0 for none. */
static long reap(struct ring *r, struct cqe *c) {
    if (syscall(SYS_io_uring_enter, r->fd, 0, 1, GETEVENTS, NULL, 0L) < 0) return -errno;
    uint32_t head = *at(r, r->p.cq_off.head);
    if (head == __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE)) return 0;
    uint32_t index = head & *at(r, r->p.cq_off.ring_mask);
    memcpy(c, r->rings + r->p.cq_off.cqes + (size_t)index * sizeof *c, sizeof *c);
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return 1;
}

static long long now(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

/* 50 ms from now on clock `id`, as the caller reads it. */
static struct timespec soon(clockid_t id) {
    long long at_ns = now(id) + 50000000LL;
    struct timespec ts = {at_ns / 1000000000LL, at_ns % 1000000000LL};
    return ts;
}

static void alarmed(int sig) { (void)sig; }

/* Arms the 3 s guard and gives the start. */
static long long start(void) {
    alarm(3);
    return now(CLOCK_MONOTONIC);
}

/* Whether the wait since `begun` ended in under 1.5 s. */
static int quick(long long begun) {
    int fast = now(CLOCK_MONOTONIC) - begun < 1500000000LL;
    alarm(0);
    return fast;
}

static struct sqe timeout(struct timespec *ts, uint32_t flags, uint64_t user_data) {
    return (struct sqe){.opcode = TIMEOUT, .addr = (uint64_t)(uintptr_t)ts, .len = 1,
                        .op_flags = flags, .user_data = user_data};
}

/* An absolute timeout 50 ms on, on `id`. */
static void absolute(const char *name, clockid_t id, uint32_t clock) {
    struct ring r = setup();
    struct timespec ts = soon(id);
    long long begun = start();
    submit(&r, timeout(&ts, ABS | clock, 1));
    struct cqe c = {0};
    long n = reap(&r, &c);
    int fast = quick(begun);
    printf("%s: reaped=%ld res=%d quick=%d\n", name, n, c.res, fast);
    drop(&r);
}

/* A boot-time timeout 10 s on, then moved to 50 ms on. */
static void updated(void) {
    struct ring r = setup();
    struct timespec later = {10, 0};
    submit(&r, timeout(&later, BOOTTIME, 1));
    struct timespec ts = soon(CLOCK_BOOTTIME);
    long long begun = start();
    submit(&r, (struct sqe){.opcode = TIMEOUT_REMOVE, .addr = 1,
                            .off = (uint64_t)(uintptr_t)&ts, .op_flags = UPDATE | ABS,
                            .user_data = 2});
    struct cqe first = {0}, second = {0};
    long n = reap(&r, &first);
    long m = n == 1 ? reap(&r, &second) : 0;
    int fast = quick(begun);
    printf("update-boottime: update=%llu:%d reaped=%ld res=%llu:%d quick=%d\n",
           (unsigned long long)first.user_data, first.res, m,
           (unsigned long long)second.user_data, second.res, fast);
    drop(&r);
}

/* A wait for a completion that never comes, until 50 ms on. */
static void wait_until(void) {
    struct ring r = setup();
    struct timespec ts = soon(CLOCK_MONOTONIC);
    struct getevents_arg arg = {.ts = (uint64_t)(uintptr_t)&ts};
    long long begun = start();
    long n = syscall(SYS_io_uring_enter, r.fd, 0, 1, GETEVENTS | EXT_ARG | ABS_TIMER, &arg,
                     sizeof arg);
    int e = n < 0 ? errno : 0;
    int fast = quick(begun);
    printf("enter-abs-timer: r=%ld errno=%d quick=%d\n", n, e, fast);
    drop(&r);
}

static long put_offsets(const char *text) {
    int fd = open("/proc/self/timens_offsets", O_WRONLY);
    if (fd < 0) return -errno;
    long n = write(fd, text, strlen(text));
    long r = n < 0 ? -errno : n;
    close(fd);
    return r;
}

static void times(void) {
    struct sigaction action = {0};
    action.sa_handler = alarmed;
    sigaction(SIGALRM, &action, NULL);
    long made = syscall(SYS_unshare, 0x80 /* CLONE_NEWTIME */);
    int made_errno = made < 0 ? errno : 0;
    long set = put_offsets("monotonic 1000 0\nboottime 2000 0\n");
    printf("unshare=%ld errno=%d set=%ld\n", made, made_errno, set);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        absolute("timeout-monotonic", CLOCK_MONOTONIC, 0);
        absolute("timeout-boottime", CLOCK_BOOTTIME, BOOTTIME);
        updated();
        wait_until();
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    printf("child: %#x\n", status);
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    if (!strcmp(argv[1], "uring-time-latest")) times();
    else return 98;
    return 0;
}
