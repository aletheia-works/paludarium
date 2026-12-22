/* io_uring's io-wq registrations and its clock: IORING_REGISTER_IOWQ_MAX_WORKERS,
 * IORING_REGISTER_IOWQ_AFF, IORING_UNREGISTER_IOWQ_AFF and IORING_REGISTER_CLOCK.
 * A thread's io-wq comes with its io_uring context (making a ring or
 * submitting to one): its limits start at the first ring's submission
 * entries (or four for each CPU) bound workers and RLIMIT_NPROC unbound
 * ones, every ring of the thread shares them, a ring's limits reach each
 * thread that used it, and execve takes the io-wq away. RLIMIT_NPROC is
 * set to 3000 first, so the limits are the same on every machine. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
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
struct getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz, min_wait_usec;
    uint64_t ts;
};
#define IORING_REGISTER_IOWQ_AFF 17
#define IORING_UNREGISTER_IOWQ_AFF 18
#define IORING_REGISTER_IOWQ_MAX_WORKERS 19
#define IORING_REGISTER_CLOCK 29
#define IORING_ENTER_GETEVENTS 1U
#define IORING_ENTER_EXT_ARG (1U << 3)
#define NPROC 3000

struct ring {
    int fd;
    char *rings, *sqes;
    struct io_uring_params p;
};

static int setup(struct ring *r, unsigned entries) {
    memset(r, 0, sizeof *r);
    long fd = syscall(SYS_io_uring_setup, (long)entries, &r->p);
    if (fd < 0) return -1;
    r->fd = (int)fd;
    /* The entries' mapping must hold them all. */
    size_t rings = r->p.cq_off.cqes + 16 * (size_t)r->p.cq_entries;
    size_t array = r->p.sq_off.array + 4 * (size_t)r->p.sq_entries;
    r->rings = mmap(NULL, rings > array ? rings : array, PROT_READ | PROT_WRITE, MAP_SHARED,
                    r->fd, 0);
    r->sqes = mmap(NULL, 64 * (size_t)r->p.sq_entries, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
                   0x10000000);
    return r->rings == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

static long reg(int fd, unsigned op, void *arg, unsigned n) {
    long r = syscall(SYS_io_uring_register, fd, op, arg, (long)n);
    return r < 0 ? -errno : r;
}

/* IORING_REGISTER_IOWQ_MAX_WORKERS with `bound` and `unbound`: the result
 * and the limits written back. */
static void max_workers(const char *label, int fd, unsigned bound, unsigned unbound) {
    unsigned counts[2] = {bound, unbound};
    long r = reg(fd, IORING_REGISTER_IOWQ_MAX_WORKERS, counts, 2);
    printf("%s %ld", label, r);
    if (r == 0) printf(" old=%u,%u", counts[0], counts[1]);
    printf("\n");
}

/* Submits a NOP, which gives the thread an io_uring context. */
static long nop(struct ring *r) {
    uint32_t *tail = (uint32_t *)(r->rings + r->p.sq_off.tail);
    uint32_t mask = *(uint32_t *)(r->rings + r->p.sq_off.ring_mask);
    uint32_t t = *tail;
    memset(r->sqes + 64 * (t & mask), 0, 64);
    ((uint32_t *)(r->rings + r->p.sq_off.array))[t & mask] = t & mask;
    __atomic_store_n(tail, t + 1, __ATOMIC_RELEASE);
    long n = syscall(SYS_io_uring_enter, r->fd, 1L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    uint32_t *head = (uint32_t *)(r->rings + r->p.cq_off.head);
    __atomic_store_n(head, *head + 1, __ATOMIC_RELEASE);
    return n < 0 ? -errno : n;
}

static void limits(struct ring *r) {
    max_workers("first", r->fd, 0, 0);
    max_workers("no-ring", -1, 0, 0);
    printf("arg-none %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_MAX_WORKERS, NULL, 2));
    unsigned counts[2] = {0, 0};
    printf("arg-one %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_MAX_WORKERS, counts, 1));
    printf("arg-fault %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_MAX_WORKERS, (void *)8, 2));
    max_workers("above-int-max", r->fd, 0x80000000U, 0);
    max_workers("above-nproc", r->fd, 2, 5000);
    max_workers("set", r->fd, 0, 0);
    /* A write back that faults is EFAULT, with the limits set. */
    unsigned *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    page[0] = 3;
    page[1] = 0;
    mprotect(page, 4096, PROT_READ);
    printf("write-fault %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_MAX_WORKERS, page, 2));
    max_workers("after-fault", r->fd, 0, 0);
    munmap(page, 4096);
    /* The thread's other rings share its io-wq. */
    struct ring other;
    if (setup(&other, 1)) {
        printf("other ring failed\n");
        return;
    }
    max_workers("other-ring", other.fd, 0, 0);
    close(other.fd);
}

static int handshake[2][2];

static void wait_for(int which) {
    char c;
    if (read(handshake[which][0], &c, 1) != 1) printf("handshake lost\n");
}

static void go(int which) {
    if (write(handshake[which][1], "", 1) != 1) printf("handshake lost\n");
}

/* Another thread: no context, then one from its submission, with the
 * ring's limits; then the main thread's call reaches it. */
static void *thread(void *arg) {
    struct ring *r = arg;
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    max_workers("thread-no-context", r->fd, 0, 0);
    printf("thread-aff-no-context %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &one, 8));
    printf("thread-unaff-no-context %ld\n", reg(r->fd, IORING_UNREGISTER_IOWQ_AFF, NULL, 0));
    printf("thread-nop %ld\n", nop(r));
    max_workers("thread-context", r->fd, 0, 0);
    printf("thread-aff %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &one, 8));
    fflush(stdout);
    go(0);
    wait_for(1);
    max_workers("thread-after-main", r->fd, 0, 0);
    return NULL;
}

static void threads(struct ring *r) {
    if (pipe(handshake[0]) || pipe(handshake[1])) return;
    pthread_t t;
    pthread_create(&t, NULL, thread, r);
    wait_for(0);
    max_workers("main-sets", r->fd, 1, 7);
    fflush(stdout);
    go(1);
    pthread_join(t, NULL);
}

static void affinity(struct ring *r) {
    cpu_set_t one, own, none;
    CPU_ZERO(&one);
    CPU_SET(0, &one);
    CPU_ZERO(&none);
    printf("aff-null %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, NULL, 8));
    printf("aff-none %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &one, 0));
    printf("aff-fault %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, (void *)8, 8));
    printf("aff-cpu0 %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &one, 8));
    printf("aff-empty %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &none, 8));
    if (sched_getaffinity(0, sizeof own, &own)) printf("sched_getaffinity failed\n");
    printf("aff-own %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, &own, sizeof own));
    printf("unaff-arg %ld\n", reg(r->fd, IORING_UNREGISTER_IOWQ_AFF, &one, 0));
    printf("unaff-count %ld\n", reg(r->fd, IORING_UNREGISTER_IOWQ_AFF, NULL, 1));
    printf("unaff %ld\n", reg(r->fd, IORING_UNREGISTER_IOWQ_AFF, NULL, 0));
}

/* The words affinity_bounds asks sched_getaffinity for. */
#define OWN_WORDS 64

/* IORING_REGISTER_IOWQ_AFF of `len` bytes with only bit `cpu` set. The buffer
   holds the largest mask sched_getaffinity fills in `OWN_WORDS`, with room for
   the bits affinity_bounds sets past it; a bit or length beyond the buffer is
   refused here (-1000, no errno) and never written or read. */
static long only_bit(int fd, int cpu, unsigned len) {
    static uint64_t bits[OWN_WORDS + 2];
    if (cpu < 0 || (unsigned)cpu / 64 >= sizeof bits / 8 || len > sizeof bits) return -1000;
    memset(bits, 0, sizeof bits);
    bits[cpu / 64] |= 1ull << (cpu % 64);
    return reg(fd, IORING_REGISTER_IOWQ_AFF, bits, len);
}

/* A mask is read only as far as the words for every CPU that may come up,
   whose size sched_getaffinity returns: bits past them are not seen, so an
   unreadable page after them does not fault, and a bit in them for a CPU that
   cannot come up is not refused either. */
static void affinity_bounds(struct ring *r) {
    static uint64_t own[OWN_WORDS];
    long size = syscall(SYS_sched_getaffinity, 0, sizeof own, own);
    if (size <= 0 || size % 8) {
        printf("sched_getaffinity %ld\n", size);
        return;
    }
    int last = (int)(8 * size) - 1;
    printf("aff-last-bit %ld\n", only_bit(r->fd, last, (unsigned)size));
    printf("aff-past-read %ld\n", only_bit(r->fd, last + 1, (unsigned)size + 8));
    printf("aff-far-past-read %ld\n", only_bit(r->fd, last + 70, 512));
    /* The page after `guard`'s first is made unreadable. */
    static char guard[8192] __attribute__((aligned(4096)));
    if (mprotect(guard + 4096, 4096, PROT_NONE)) return;
    uint64_t *end = (uint64_t *)(guard + 4096 - size);
    memset(end, 0, (size_t)size);
    end[0] = 1;
    printf("aff-page-after %ld\n", reg(r->fd, IORING_REGISTER_IOWQ_AFF, end, 4096));
    printf("aff-short-page %ld\n",
           reg(r->fd, IORING_REGISTER_IOWQ_AFF, end + 1, (unsigned)size));
    mprotect(guard + 4096, 4096, PROT_READ | PROT_WRITE);
}

static long clock_reg(struct ring *r, unsigned id, unsigned resv) {
    unsigned c[4] = {id, 0, 0, resv};
    return reg(r->fd, IORING_REGISTER_CLOCK, c, 0);
}

static void clocks(struct ring *r) {
    unsigned c[4] = {1, 0, 0, 0};
    printf("clock-null %ld\n", reg(r->fd, IORING_REGISTER_CLOCK, NULL, 0));
    printf("clock-count %ld\n", reg(r->fd, IORING_REGISTER_CLOCK, c, 1));
    printf("clock-fault %ld\n", reg(r->fd, IORING_REGISTER_CLOCK, (void *)8, 0));
    printf("clock-realtime %ld\n", clock_reg(r, CLOCK_REALTIME, 0));
    printf("clock-resv %ld\n", clock_reg(r, CLOCK_MONOTONIC, 1));
    printf("clock-monotonic %ld\n", clock_reg(r, CLOCK_MONOTONIC, 0));
    printf("clock-boottime %ld\n", clock_reg(r, CLOCK_BOOTTIME, 0));
    /* A wait's timeout runs on it. */
    struct timespec ts = {0, 1000000};
    struct getevents_arg arg = {.ts = (uint64_t)(uintptr_t)&ts};
    long n = syscall(SYS_io_uring_enter, r->fd, 0L, 1L,
                     (long)(IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG), &arg, (long)sizeof arg);
    printf("clock-wait %ld\n", n < 0 ? -errno : n);
}

/* A new process's io-wq starts from its first ring: 4096 entries are more
 * than four for each CPU. */
static void fresh(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct ring big;
        if (setup(&big, 4096)) _exit(1);
        unsigned counts[2] = {0, 0};
        long r = reg(big.fd, IORING_REGISTER_IOWQ_MAX_WORKERS, counts, 2);
        long cpus = sysconf(_SC_NPROCESSORS_ONLN);
        printf("fresh-big %ld bound-is-4-per-cpu=%d unbound=%u\n", r, counts[0] == 4 * cpus,
               counts[1]);
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("fresh-exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

/* execve takes the io-wq away: the new program's first ring makes another. */
static void exec(const char *self) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct ring r;
        if (setup(&r, 4)) _exit(1);
        max_workers("before-exec", r.fd, 2, 0);
        fflush(stdout);
        char *args[] = {(char *)self, "uring-iowq-exec", NULL};
        char *env[] = {NULL};
        execve(self, args, env);
        _exit(2);
    }
    int status;
    waitpid(child, &status, 0);
    printf("exec-exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

int main(int argc, char **argv) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "uring-iowq-exec")) {
        struct ring r;
        if (setup(&r, 1)) return 1;
        max_workers("after-exec", r.fd, 0, 0);
        return 0;
    }
    if (argc < 3 || strcmp(argv[1], "uring-iowq")) return 99;
    struct rlimit nproc;
    if (getrlimit(RLIMIT_NPROC, &nproc) || nproc.rlim_max < NPROC) return 81;
    nproc.rlim_cur = NPROC;
    if (setrlimit(RLIMIT_NPROC, &nproc)) return 82;
    struct ring r;
    if (setup(&r, 4)) return 83;
    limits(&r);
    threads(&r);
    affinity(&r);
    affinity_bounds(&r);
    clocks(&r);
    fresh();
    exec(argv[2]);
    return 0;
}
