/* io_uring's IORING_REGISTER_RESIZE_RINGS and IORING_REGISTER_CLONE_BUFFERS,
 * as Linux 7.0 has them.
 *
 * uring-resize: a ring with IORING_SETUP_DEFER_TASKRUN takes new queues of
 * the sizes asked for, which take the entries of the old ones; a ring takes
 * another's registered buffers, which both then hold. Where Linux master
 * differs from 7.0 (the submission queue's array, which 7.0 leaves zeroed,
 * and the 32-byte completions of a mixed queue), it is not looked at.
 *
 * uring-resize-memlock (as root): a child as nobody finds the queues
 * charged to RLIMIT_MEMLOCK, the old beside the new while it resizes
 * (Linux 7.0's io_create_region). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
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
struct clone_buffers {
    uint32_t src_fd, flags, src_off, dst_off, nr, pad[3];
};
struct rsrc_register {
    uint32_t nr, flags;
    uint64_t resv2, data, tags;
};
#define IORING_SETUP_CQSIZE (1U << 3)
#define IORING_SETUP_SQE128 (1U << 10)
#define IORING_SETUP_CQE32 (1U << 11)
#define IORING_SETUP_SINGLE_ISSUER (1U << 12)
#define IORING_SETUP_DEFER_TASKRUN (1U << 13)
#define IORING_SETUP_NO_SQARRAY (1U << 16)
#define DEFERRED (IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)
#define IORING_REGISTER_BUFFERS 0
#define IORING_UNREGISTER_BUFFERS 1
#define IORING_REGISTER_BUFFERS2 15
#define IORING_REGISTER_CLONE_BUFFERS 30
#define IORING_REGISTER_RESIZE_RINGS 33
#define IORING_REGISTER_SRC_REGISTERED 1U
#define IORING_REGISTER_DST_REPLACE 2U
#define IORING_ENTER_GETEVENTS 1U
#define IORING_OP_READ_FIXED 4
#define OFF_SQES 0x10000000L

struct ring {
    int fd;
    unsigned flags;
    char *rings, *sqes;
    struct io_uring_params p;
};

static size_t sqe_size(unsigned flags) { return flags & IORING_SETUP_SQE128 ? 128 : 64; }
static size_t cqe_size(unsigned flags) { return flags & IORING_SETUP_CQE32 ? 32 : 16; }

/* Maps the queues `p` gives, all of them. */
static int map(struct ring *r, const struct io_uring_params *p) {
    size_t rings = p->cq_off.cqes + cqe_size(r->flags) * p->cq_entries;
    if (!(r->flags & IORING_SETUP_NO_SQARRAY) && p->sq_off.array + 4 * p->sq_entries > rings)
        rings = p->sq_off.array + 4 * p->sq_entries;
    r->rings = mmap(NULL, rings, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, sqe_size(r->flags) * p->sq_entries, PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, OFF_SQES);
    return r->rings == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

static long setup(struct ring *r, unsigned entries, unsigned flags) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    r->flags = flags;
    long fd = syscall(SYS_io_uring_setup, (long)entries, &r->p);
    if (fd < 0) return -errno;
    r->fd = (int)fd;
    return map(r, &r->p) ? -1000 : 0;
}

static long reg(int fd, unsigned op, void *arg, unsigned n) {
    long r = syscall(SYS_io_uring_register, fd, op, arg, (long)n);
    return r < 0 ? -errno : r;
}

static long enter(struct ring *r, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, (long)submit, (long)wait,
                     (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    return n < 0 ? -errno : n;
}

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->rings + off); }

/* Puts an entry of `opcode` and `user_data` at the tail (the slot its
 * index takes, in the array too, if there is one), and moves the tail. */
static void push(struct ring *r, uint8_t opcode, uint64_t user_data, int fd, void *addr,
                 unsigned len, uint16_t index) {
    uint32_t mask = *at(r, r->p.sq_off.ring_mask), t = *at(r, r->p.sq_off.tail);
    char *e = r->sqes + sqe_size(r->flags) * (t & mask);
    memset(e, 0, sqe_size(r->flags));
    e[0] = (char)opcode;
    memcpy(e + 4, &fd, 4);
    /* A read is at the file's position. */
    uint64_t off = opcode ? (uint64_t)-1 : 0;
    memcpy(e + 8, &off, 8);
    uint64_t a = (uint64_t)(uintptr_t)addr;
    memcpy(e + 16, &a, 8);
    memcpy(e + 24, &len, 4);
    memcpy(e + 32, &user_data, 8);
    memcpy(e + 40, &index, 2);
    if (!(r->flags & IORING_SETUP_NO_SQARRAY)) at(r, r->p.sq_off.array)[t & mask] = t & mask;
    __atomic_store_n(at(r, r->p.sq_off.tail), t + 1, __ATOMIC_RELEASE);
}

/* Prints the completions not yet consumed, and consumes them. */
static void reap(const char *label, struct ring *r) {
    printf("%s", label);
    uint32_t mask = *at(r, r->p.cq_off.ring_mask);
    uint32_t head = *at(r, r->p.cq_off.head), tail = *at(r, r->p.cq_off.tail);
    for (; head != tail; head++) {
        char *cqe = r->rings + r->p.cq_off.cqes + cqe_size(r->flags) * (head & mask);
        uint64_t data;
        int32_t res;
        memcpy(&data, cqe, 8);
        memcpy(&res, cqe + 8, 4);
        printf(" %llu:%d", (unsigned long long)data, res);
    }
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
    printf("\n");
}

static long resize(struct ring *r, struct io_uring_params *p, unsigned sq, unsigned cq,
                   unsigned flags) {
    memset(p, 0, sizeof *p);
    p->sq_entries = sq;
    p->cq_entries = cq;
    p->flags = flags;
    return reg(r->fd, IORING_REGISTER_RESIZE_RINGS, p, 1);
}

/* The queues' fields, from the start of `struct io_rings`. */
static void fields(const char *label, struct ring *r) {
    printf("%s", label);
    for (int i = 0; i < 12; i++) printf(" %u", at(r, 0)[i]);
    printf("\n");
}

static void resize_checks(void) {
    struct ring plain, r;
    struct io_uring_params p;
    if (setup(&plain, 4, 0) || setup(&r, 4, DEFERRED | IORING_SETUP_NO_SQARRAY)) {
        printf("setup failed\n");
        return;
    }
    printf("not-deferred %ld\n", resize(&plain, &p, 8, 0, 0));
    printf("arg-null %ld\n", reg(r.fd, IORING_REGISTER_RESIZE_RINGS, NULL, 1));
    printf("arg-count %ld\n", reg(r.fd, IORING_REGISTER_RESIZE_RINGS, &p, 0));
    printf("arg-fault %ld\n", reg(r.fd, IORING_REGISTER_RESIZE_RINGS, (void *)16, 1));
    printf("other-flag %ld\n", resize(&r, &p, 8, 0, 1U << 6));
    printf("no-entries %ld\n", resize(&r, &p, 0, 0, 0));
    printf("cq-below-sq %ld\n", resize(&r, &p, 8, 4, IORING_SETUP_CQSIZE));
    printf("too-many %ld\n", resize(&r, &p, 40000, 0, 0));
    /* Parameters it cannot write back. */
    struct io_uring_params *ro =
        mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ro->sq_entries = 4;
    mprotect(ro, 4096, PROT_READ);
    printf("read-only %ld\n", reg(r.fd, IORING_REGISTER_RESIZE_RINGS, ro, 1));
    munmap(ro, 4096);

    /* Three completions, and an entry not submitted. */
    for (int i = 1; i <= 3; i++) push(&r, 0, i, 0, NULL, 0, 0);
    printf("submit %ld\n", enter(&r, 3, 3));
    push(&r, 0, 9, 0, NULL, 0, 0);
    printf("grow %ld", resize(&r, &p, 8, 16, IORING_SETUP_CQSIZE));
    printf(" sq=%u cq=%u flags=%#x cqes=%u array=%u features=%u\n", p.sq_entries, p.cq_entries,
           p.flags, p.cq_off.cqes, p.sq_off.array, p.features);
    struct ring old = r;
    if (map(&r, &p)) {
        printf("map failed\n");
        return;
    }
    r.p = p;
    fields("grown", &r);
    reap("grown-cqes", &r);
    printf("pending %ld\n", enter(&r, 1, 1));
    reap("pending-cqe", &r);
    /* The old mapping keeps the old pages, which no longer change. */
    printf("old-tail %u\n", *at(&old, old.p.cq_off.tail));

    /* What does not fit leaves the queues as they are, after the
       parameters went back. */
    push(&r, 0, 10, 0, NULL, 0, 0);
    push(&r, 0, 11, 0, NULL, 0, 0);
    printf("submit %ld\n", enter(&r, 2, 2));
    long n = resize(&r, &p, 1, 1, IORING_SETUP_CQSIZE);
    printf("cq-overflow %ld sq=%u cq=%u\n", n, p.sq_entries, p.cq_entries);
    reap("kept", &r);
    push(&r, 0, 12, 0, NULL, 0, 0);
    push(&r, 0, 13, 0, NULL, 0, 0);
    printf("sq-overflow %ld\n", resize(&r, &p, 1, 0, 0));
    printf("submit %ld\n", enter(&r, 2, 2));
    reap("kept", &r);
    printf("shrink %ld\n", resize(&r, &p, 1, 0, 0));
    if (map(&r, &p)) {
        printf("map failed\n");
        return;
    }
    r.p = p;
    fields("shrunk", &r);
    push(&r, 0, 14, 0, NULL, 0, 0);
    printf("submit %ld\n", enter(&r, 1, 1));
    reap("shrunk-cqe", &r);
    close(r.fd);
    close(plain.fd);

    /* Large entries move whole, each to its slot. */
    unsigned large = DEFERRED | IORING_SETUP_NO_SQARRAY | IORING_SETUP_SQE128 | IORING_SETUP_CQE32;
    if (setup(&r, 2, large)) {
        printf("large setup failed\n");
        return;
    }
    push(&r, 0, 5, 0, NULL, 0, 0);
    printf("large-submit %ld\n", enter(&r, 1, 1));
    push(&r, 0, 6, 0, NULL, 0, 0);
    n = resize(&r, &p, 4, 0, 0);
    printf("large-grow %ld flags=%#x\n", n, p.flags);
    if (map(&r, &p)) {
        printf("map failed\n");
        return;
    }
    r.p = p;
    fields("large", &r);
    printf("large-pending %ld\n", enter(&r, 1, 1));
    reap("large-cqes", &r);
    close(r.fd);

    /* With the array, only its offset is looked at. */
    if (setup(&r, 4, DEFERRED)) {
        printf("array setup failed\n");
        return;
    }
    printf("array %ld", resize(&r, &p, 16, 0, 0));
    printf(" array=%u flags=%#x\n", p.sq_off.array, p.flags);
    close(r.fd);
}

static char buffers[3][16] __attribute__((aligned(4096)));
static struct iovec vecs[3] = {
    {buffers[0], 16},
    {buffers[1], 16},
    {buffers[2], 16},
};

static long clone_from(struct ring *dst, uint32_t src, uint32_t flags, uint32_t src_off,
                       uint32_t dst_off, uint32_t nr) {
    struct clone_buffers c = {src, flags, src_off, dst_off, nr, {0, 0, 0}};
    return reg(dst->fd, IORING_REGISTER_CLONE_BUFFERS, &c, 1);
}

/* A fixed read of 3 bytes of `file` into registered buffer `index`, which
   is `buffers[which]`. */
static void read_fixed(const char *label, struct ring *r, int file, unsigned index,
                       unsigned which) {
    memset(buffers[which], 0, 16);
    push(r, IORING_OP_READ_FIXED, 1, file, buffers[which], 3, (uint16_t)index);
    long n = enter(r, 1, 1);
    printf("%s %ld [%.3s]", label, n, buffers[which]);
    reap("", r);
}

static int single_fd;

/* Another thread may not clone a ring's buffers that has a single
   submitter. */
static void *other_thread(void *arg) {
    (void)arg;
    struct ring mine;
    if (setup(&mine, 4, 0)) {
        printf("thread setup failed\n");
        return NULL;
    }
    printf("other-submitter %ld\n", clone_from(&mine, single_fd, 0, 0, 0, 0));
    close(mine.fd);
    return NULL;
}

static void clone_checks(void) {
    struct ring src, dst, tagged;
    if (setup(&src, 4, 0) || setup(&dst, 4, 0) || setup(&tagged, 4, 0)) {
        printf("setup failed\n");
        return;
    }
    struct clone_buffers c = {(uint32_t)src.fd, 0, 0, 0, 0, {0, 0, 0}};
    printf("arg-null %ld\n", reg(dst.fd, IORING_REGISTER_CLONE_BUFFERS, NULL, 1));
    printf("arg-count %ld\n", reg(dst.fd, IORING_REGISTER_CLONE_BUFFERS, &c, 2));
    printf("arg-fault %ld\n", reg(dst.fd, IORING_REGISTER_CLONE_BUFFERS, (void *)16, 1));
    printf("flags %ld\n", clone_from(&dst, src.fd, 4, 0, 0, 0));
    c.pad[2] = 1;
    printf("pad %ld\n", reg(dst.fd, IORING_REGISTER_CLONE_BUFFERS, &c, 1));
    printf("bad-fd %ld\n", clone_from(&dst, 999, 0, 0, 0, 0));
    int ends[2];
    if (pipe(ends)) return;
    printf("not-ring %ld\n", clone_from(&dst, ends[0], 0, 0, 0, 0));
    printf("registered-past %ld\n", clone_from(&dst, 16, IORING_REGISTER_SRC_REGISTERED, 0, 0, 0));
    printf("registered-empty %ld\n", clone_from(&dst, 0, IORING_REGISTER_SRC_REGISTERED, 0, 0, 0));
    printf("no-buffers %ld\n", clone_from(&dst, src.fd, 0, 0, 0, 0));
    printf("register %ld\n", reg(src.fd, IORING_REGISTER_BUFFERS, vecs, 3));
    printf("offset-no-count %ld\n", clone_from(&dst, src.fd, 0, 1, 0, 0));
    printf("dst-offset-no-count %ld\n", clone_from(&dst, src.fd, 0, 0, 1, 0));
    printf("too-many %ld\n", clone_from(&dst, src.fd, 0, 0, 0, 4));
    printf("past-source %ld\n", clone_from(&dst, src.fd, 0, 2, 0, 2));
    printf("dst-wraps %ld\n", clone_from(&dst, src.fd, 0, 0, 0xffffffff, 1));
    printf("dst-past-max %ld\n", clone_from(&dst, src.fd, 0, 0, 16384, 1));

    /* Both rings hold them: the source's go, and the clone's stay. */
    printf("clone %ld\n", clone_from(&dst, src.fd, 0, 0, 0, 0));
    printf("busy %ld\n", clone_from(&dst, src.fd, 0, 0, 0, 0));
    printf("unregister-source %ld\n", reg(src.fd, IORING_UNREGISTER_BUFFERS, NULL, 0));
    int file = ends[0];
    if (write(ends[1], "abcdefghi", 9) != 9) return;
    read_fixed("read-clone", &dst, file, 2, 2);

    /* Into a range of tagged buffers, replacing them: only those replaced
       post their tags, and the clones have none. */
    uint64_t tags[3] = {11, 12, 13};
    struct rsrc_register rr = {3, 0, 0, (uint64_t)(uintptr_t)vecs, (uint64_t)(uintptr_t)tags};
    printf("register-tagged %ld\n", reg(tagged.fd, IORING_REGISTER_BUFFERS2, &rr, sizeof rr));
    printf("replace-one %ld\n", clone_from(&tagged, dst.fd, IORING_REGISTER_DST_REPLACE, 0, 1, 1));
    reap("replaced", &tagged);
    printf("past-end %ld\n", clone_from(&tagged, dst.fd, IORING_REGISTER_DST_REPLACE, 0, 5, 1));
    read_fixed("read-empty-slot", &tagged, file, 4, 1);
    read_fixed("read-past-end", &tagged, file, 5, 0);
    printf("unregister-tagged %ld\n", reg(tagged.fd, IORING_UNREGISTER_BUFFERS, NULL, 0));
    reap("unregistered", &tagged);
    /* A ring may replace its own. */
    printf("own-busy %ld\n", clone_from(&dst, dst.fd, 0, 0, 0, 0));
    printf("own-replace %ld\n", clone_from(&dst, dst.fd, IORING_REGISTER_DST_REPLACE, 0, 0, 0));

    /* Another process's ring was made by another address space. */
    pid_t child = fork();
    if (child == 0) {
        struct ring mine;
        if (setup(&mine, 4, 0)) _exit(1);
        printf("other-process %ld\n", clone_from(&mine, dst.fd, 0, 0, 0, 0));
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child-exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    /* A ring with a single submitter: only that thread clones from it. */
    struct ring single;
    if (setup(&single, 4, IORING_SETUP_SINGLE_ISSUER)) return;
    printf("register-single %ld\n", reg(single.fd, IORING_REGISTER_BUFFERS, vecs, 1));
    single_fd = single.fd;
    pthread_t t;
    if (pthread_create(&t, NULL, other_thread, NULL)) return;
    pthread_join(t, NULL);
    printf("own-thread %ld\n", clone_from(&tagged, single.fd, 0, 0, 0, 0));
}

/* As nobody, whose queues and buffers RLIMIT_MEMLOCK holds. */
static void memlock(void) {
    struct rlimit limit = {4096, 4 * 4096};
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(80);
    if (setrlimit(RLIMIT_MEMLOCK, &limit)) _exit(81);
    struct ring r, other;
    struct io_uring_params p;
    /* Each ring's queues take two pages. */
    printf("one-page %ld\n", setup(&r, 4, DEFERRED));
    limit.rlim_cur = 2 * 4096;
    setrlimit(RLIMIT_MEMLOCK, &limit);
    printf("two-pages %ld\n", setup(&r, 4, DEFERRED));
    /* The new rings fit beside the old queues, the new entries do not: the
       parameters went back first. */
    limit.rlim_cur = 3 * 4096;
    setrlimit(RLIMIT_MEMLOCK, &limit);
    long n = resize(&r, &p, 4, 0, 0);
    printf("resize-three %ld cq=%u\n", n, p.cq_entries);
    limit.rlim_cur = 4 * 4096;
    setrlimit(RLIMIT_MEMLOCK, &limit);
    printf("resize-four %ld\n", resize(&r, &p, 4, 0, 0));
    /* The old queues went: another ring's fit, and then no buffer. */
    printf("other %ld\n", setup(&other, 4, 0));
    printf("buffer %ld\n", reg(other.fd, IORING_REGISTER_BUFFERS, vecs, 1));
}

int main(int argc, char **argv) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "uring-resize-memlock")) {
        pid_t child = fork();
        if (child == 0) {
            memlock();
            _exit(0);
        }
        int status;
        waitpid(child, &status, 0);
        printf("memlock-exit %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 0;
    }
    if (argc < 2 || strcmp(argv[1], "uring-resize")) return 99;
    resize_checks();
    clone_checks();
    return 0;
}
