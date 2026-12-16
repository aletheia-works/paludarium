/* io_uring's IORING_REGISTER_MEM_REGION and the waits whose arguments are
 * in a ring's region (IORING_ENTER_EXT_ARG_REG), as Linux 7.0 has them.
 *
 * uring-region: a ring takes one region, the kernel's pages, which its
 * descriptor maps, or the program's, which the kernel pins; a ring still
 * disabled may take one that holds the arguments of its waits.
 *
 * uring-region-memlock (as root): a child as nobody finds that a region's
 * pages charge RLIMIT_MEMLOCK, with registered buffers, and that one that
 * fails gives its charge back. */
#define _GNU_SOURCE
#include <errno.h>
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
struct region_desc {
    uint64_t user_addr, size;
    uint32_t flags, id;
    uint64_t mmap_offset, resv[4];
};
struct mem_region_reg {
    uint64_t region_uptr, flags, resv[2];
};
struct reg_wait {
    int64_t tv_sec, tv_nsec;
    uint32_t min_wait_usec, flags;
    uint64_t sigmask;
    uint32_t sigmask_sz, pad[3];
    uint64_t pad2[2];
};
#define IORING_SETUP_R_DISABLED (1U << 6)
#define IORING_REGISTER_BUFFERS 0
#define IORING_REGISTER_ENABLE_RINGS 12
#define IORING_REGISTER_MEM_REGION 34
#define IORING_MEM_REGION_TYPE_USER 1U
#define IORING_MEM_REGION_REG_WAIT_ARG 1ULL
#define IORING_REG_WAIT_TS 1U
#define IORING_ENTER_GETEVENTS 1U
#define IORING_ENTER_EXT_ARG (1U << 3)
#define IORING_ENTER_EXT_ARG_REG (1U << 6)
#define REG_WAIT (IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG | IORING_ENTER_EXT_ARG_REG)
#define OFF_SQES 0x10000000L
#define PARAM_REGION 0x20000000L

struct ring {
    int fd;
    char *rings, *sqes;
    struct io_uring_params p;
};

static long setup(struct ring *r, unsigned flags) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    long fd = syscall(SYS_io_uring_setup, 4L, &r->p);
    if (fd < 0) return -errno;
    r->fd = (int)fd;
    size_t rings = r->p.cq_off.cqes + 16 * r->p.cq_entries;
    if (r->p.sq_off.array + 4 * r->p.sq_entries > rings)
        rings = r->p.sq_off.array + 4 * r->p.sq_entries;
    r->rings = mmap(NULL, rings, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->sqes = mmap(NULL, 64 * r->p.sq_entries, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, OFF_SQES);
    return r->rings == MAP_FAILED || r->sqes == MAP_FAILED ? -1000 : 0;
}

static long reg(int fd, unsigned op, void *arg, unsigned n) {
    long r = syscall(SYS_io_uring_register, fd, op, arg, (long)n);
    return r < 0 ? -errno : r;
}

static long enter(struct ring *r, unsigned submit, unsigned wait, unsigned flags, long arg,
                  long size) {
    long n = syscall(SYS_io_uring_enter, r->fd, (long)submit, (long)wait, (long)flags, arg, size);
    return n < 0 ? -errno : n;
}

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->rings + off); }

/* Puts a NOP of `user_data` at the tail, and moves the tail. */
static void nop(struct ring *r, uint64_t user_data) {
    uint32_t mask = *at(r, r->p.sq_off.ring_mask), t = *at(r, r->p.sq_off.tail);
    char *e = r->sqes + 64 * (t & mask);
    memset(e, 0, 64);
    memcpy(e + 32, &user_data, 8);
    at(r, r->p.sq_off.array)[t & mask] = t & mask;
    __atomic_store_n(at(r, r->p.sq_off.tail), t + 1, __ATOMIC_RELEASE);
}

/* Prints the completions not yet consumed, and consumes them. */
static void reap(const char *label, struct ring *r) {
    printf("%s", label);
    uint32_t mask = *at(r, r->p.cq_off.ring_mask);
    uint32_t head = *at(r, r->p.cq_off.head), tail = *at(r, r->p.cq_off.tail);
    for (; head != tail; head++) {
        char *cqe = r->rings + r->p.cq_off.cqes + 16 * (head & mask);
        uint64_t data;
        int32_t res;
        memcpy(&data, cqe, 8);
        memcpy(&res, cqe + 8, 4);
        printf(" %llu:%d", (unsigned long long)data, res);
    }
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
    printf("\n");
}

static struct region_desc desc;
static struct mem_region_reg region_reg;

/* IORING_REGISTER_MEM_REGION of `d`, with the registration's `flags`. */
static long region(int fd, uint64_t flags, struct region_desc d) {
    desc = d;
    memset(&region_reg, 0, sizeof region_reg);
    region_reg.region_uptr = (uint64_t)(uintptr_t)&desc;
    region_reg.flags = flags;
    return reg(fd, IORING_REGISTER_MEM_REGION, &region_reg, 1);
}

static struct region_desc kernel(uint64_t size) { return (struct region_desc){.size = size}; }

static struct region_desc user(void *addr, uint64_t size) {
    return (struct region_desc){
        .user_addr = (uint64_t)(uintptr_t)addr, .size = size, .flags = IORING_MEM_REGION_TYPE_USER};
}

static void *page(int prot) {
    return mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

/* A wait argument with a timeout of a millisecond, or none. */
static void put_wait(char *base, long off, int timeout, uint32_t flags, void *mask, uint32_t size) {
    struct reg_wait w = {0};
    if (timeout) w.tv_nsec = 1000000;
    w.flags = flags | (timeout ? IORING_REG_WAIT_TS : 0);
    w.sigmask = (uint64_t)(uintptr_t)mask;
    w.sigmask_sz = size;
    memcpy(base + off, &w, sizeof w);
}

static void arguments(void) {
    struct ring r;
    printf("setup %ld\n", setup(&r, 0));
    printf("arg-null %ld\n", reg(r.fd, IORING_REGISTER_MEM_REGION, NULL, 1));
    printf("arg-count %ld\n", reg(r.fd, IORING_REGISTER_MEM_REGION, &region_reg, 2));
    printf("arg-fault %ld\n", reg(r.fd, IORING_REGISTER_MEM_REGION, (void *)16, 1));
    memset(&region_reg, 0, sizeof region_reg);
    region_reg.region_uptr = 16;
    printf("desc-fault %ld\n", reg(r.fd, IORING_REGISTER_MEM_REGION, &region_reg, 1));
    desc = kernel(4096);
    region_reg.region_uptr = (uint64_t)(uintptr_t)&desc;
    region_reg.resv[1] = 1;
    printf("reg-resv %ld\n", reg(r.fd, IORING_REGISTER_MEM_REGION, &region_reg, 1));
    printf("reg-flags %ld\n", region(r.fd, 2, kernel(4096)));
    printf("wait-enabled %ld\n", region(r.fd, IORING_MEM_REGION_REG_WAIT_ARG, kernel(4096)));
    char *mine = page(PROT_READ | PROT_WRITE);
    struct region_desc d = kernel(4096);
    d.resv[3] = 1;
    printf("desc-resv %ld\n", region(r.fd, 0, d));
    d = kernel(4096);
    d.flags = 2;
    printf("desc-flags %ld\n", region(r.fd, 0, d));
    printf("user-no-addr %ld\n", region(r.fd, 0, user(NULL, 4096)));
    d = user(mine, 4096);
    d.flags = 0;
    printf("addr-not-user %ld\n", region(r.fd, 0, d));
    printf("no-size %ld\n", region(r.fd, 0, kernel(0)));
    d = kernel(4096);
    d.mmap_offset = 4096;
    printf("offset %ld\n", region(r.fd, 0, d));
    d = kernel(4096);
    d.id = 1;
    printf("id %ld\n", region(r.fd, 0, d));
    printf("too-big %ld\n", region(r.fd, 0, kernel(1ULL << 43)));
    printf("part-page %ld\n", region(r.fd, 0, kernel(100)));
    printf("part-addr %ld\n", region(r.fd, 0, user(mine + 8, 4096)));
    printf("wraps %ld\n", region(r.fd, 0, user((void *)(uintptr_t)-4096, 8192)));
    printf("too-many %ld\n", region(r.fd, 0, kernel(1ULL << 40)));
    printf("read-only %ld\n", region(r.fd, 0, user(page(PROT_READ), 4096)));

    /* The kernel's pages, which the descriptor maps whole. */
    long done = region(r.fd, 0, kernel(8192));
    printf("kernel %ld offset=%#llx\n", done, (unsigned long long)desc.mmap_offset);
    void *small = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, PARAM_REGION);
    printf("map-small %d\n", small == MAP_FAILED ? -errno : 0);
    char *one = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, PARAM_REGION);
    char *two = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, PARAM_REGION + 4096);
    if (one == MAP_FAILED || two == MAP_FAILED) {
        printf("map %d\n", -errno);
        return;
    }
    printf("zero %d %d\n", one[0], one[8191]);
    one[5] = 7;
    two[4096 + 9] = 3;
    printf("shared %d %d\n", two[5], one[4096 + 9]);
    printf("busy %ld\n", region(r.fd, 0, kernel(4096)));
    put_wait(one, 0, 1, 0, NULL, 0);
    printf("not-wait %ld\n", enter(&r, 0, 1, REG_WAIT, 0, 64));

    /* The program's pages, which the descriptor does not map. */
    struct ring other;
    printf("other %ld\n", setup(&other, 0));
    done = region(other.fd, 0, user(mine, 4096));
    printf("user %ld offset=%#llx\n", done, (unsigned long long)desc.mmap_offset);
    void *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, other.fd, PARAM_REGION);
    /* Its error, ENOMEM in Linux 7.0 and EINVAL in master (df645b745941),
     * is left to a unit test. */
    printf("map-user refused=%d\n", map == MAP_FAILED);

    /* A description it cannot write back frees the region. */
    struct ring third;
    printf("third %ld\n", setup(&third, 0));
    struct region_desc *fixed = page(PROT_READ | PROT_WRITE);
    *fixed = kernel(4096);
    mprotect(fixed, 4096, PROT_READ);
    memset(&region_reg, 0, sizeof region_reg);
    region_reg.region_uptr = (uint64_t)(uintptr_t)fixed;
    printf("write-back %ld\n", reg(third.fd, IORING_REGISTER_MEM_REGION, &region_reg, 1));
    printf("after-write-back %ld\n", region(third.fd, 0, kernel(4096)));
}

static void waits(void) {
    struct ring r;
    printf("disabled %ld\n", setup(&r, IORING_SETUP_R_DISABLED));
    char *mine = page(PROT_READ | PROT_WRITE);
    printf("wait-region %ld\n", region(r.fd, IORING_MEM_REGION_REG_WAIT_ARG, user(mine, 4096)));
    printf("enter-disabled %ld\n", enter(&r, 0, 1, REG_WAIT, 64, 64));
    printf("enable %ld\n", reg(r.fd, IORING_REGISTER_ENABLE_RINGS, NULL, 0));
    put_wait(mine, 64, 1, 0, NULL, 0);
    printf("timeout %ld\n", enter(&r, 0, 1, REG_WAIT, 64, 64));
    printf("size %ld\n", enter(&r, 0, 1, REG_WAIT, 64, 24));
    printf("unaligned %ld\n", enter(&r, 0, 1, REG_WAIT, 68, 64));
    printf("past-end %ld\n", enter(&r, 0, 1, REG_WAIT, 4096 - 56, 64));
    printf("wraps %ld\n", enter(&r, 0, 1, REG_WAIT, -8, 64));
    /* The struct that ends the region is read at offset 0
     * (array_index_nospec bounds the offset by the size less the struct). */
    put_wait(mine, 4096 - 64, 0, 2, NULL, 0);
    put_wait(mine, 0, 1, 0, NULL, 0);
    printf("last %ld\n", enter(&r, 0, 1, REG_WAIT, 4096 - 64, 64));
    put_wait(mine, 4096 - 64, 1, 0, NULL, 0);
    put_wait(mine, 0, 0, 2, NULL, 0);
    printf("last-first %ld\n", enter(&r, 0, 1, REG_WAIT, 4096 - 64, 64));
    uint64_t mask = 0;
    put_wait(mine, 192, 1, 0, &mask, 4);
    printf("mask-size %ld\n", enter(&r, 0, 1, REG_WAIT, 192, 64));
    put_wait(mine, 192, 1, 0, (void *)16, 8);
    printf("mask-fault %ld\n", enter(&r, 0, 1, REG_WAIT, 192, 64));
    put_wait(mine, 192, 1, 0, &mask, 8);
    printf("mask %ld\n", enter(&r, 0, 1, REG_WAIT, 192, 64));
    /* Without a timeout, a completion ends it. */
    nop(&r, 7);
    printf("submit %ld\n", enter(&r, 1, 1, REG_WAIT, 128, 64));
    reap("done", &r);
    put_wait(mine, 128, 0, 2, NULL, 0);
    printf("flags %ld\n", enter(&r, 0, 0, REG_WAIT, 128, 64));
    /* Without IORING_ENTER_EXT_ARG, the argument is a signal mask. */
    printf("no-ext-arg %ld\n",
           enter(&r, 0, 0, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG_REG, 0, 0));
    /* The page is pinned: what is mapped there later is not the region. */
    munmap(mine, 4096);
    printf("unmapped %ld\n", enter(&r, 0, 1, REG_WAIT, 64, 64));
    char *again = mmap(mine, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                       -1, 0);
    printf("remapped %d %ld\n", again == mine, enter(&r, 0, 1, REG_WAIT, 64, 64));

    /* The kernel's pages, through the descriptor's mapping. */
    struct ring k;
    printf("kernel-disabled %ld\n", setup(&k, IORING_SETUP_R_DISABLED));
    printf("kernel-wait %ld\n", region(k.fd, IORING_MEM_REGION_REG_WAIT_ARG, kernel(4096)));
    char *map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, k.fd, PARAM_REGION);
    if (map == MAP_FAILED) {
        printf("kernel-map %d\n", -errno);
        return;
    }
    printf("kernel-enable %ld\n", reg(k.fd, IORING_REGISTER_ENABLE_RINGS, NULL, 0));
    put_wait(map, 0, 1, 0, NULL, 0);
    printf("kernel-timeout %ld\n", enter(&k, 0, 1, REG_WAIT, 0, 64));
}

static void memlock(void) {
    struct rlimit limit = {8192, 8192};
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(80);
    if (setrlimit(RLIMIT_MEMLOCK, &limit)) _exit(81);
    struct ring a, b, c;
    long sa = setup(&a, 0), sb = setup(&b, 0), sc = setup(&c, 0);
    printf("setup %ld %ld %ld\n", sa, sb, sc);
    printf("three %ld\n", region(a.fd, 0, kernel(3 * 4096)));
    printf("one %ld\n", region(a.fd, 0, kernel(4096)));
    printf("two %ld\n", region(b.fd, 0, kernel(8192)));
    printf("unpinned %ld\n", region(b.fd, 0, user(page(PROT_READ), 4096)));
    printf("user %ld\n", region(b.fd, 0, user(page(PROT_READ | PROT_WRITE), 4096)));
    printf("full %ld\n", region(c.fd, 0, kernel(4096)));
    struct iovec vec = {page(PROT_READ | PROT_WRITE), 4096};
    printf("buffer %ld\n", reg(c.fd, IORING_REGISTER_BUFFERS, &vec, 1));
}

int main(int argc, char **argv) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 2 && !strcmp(argv[1], "uring-region-memlock")) {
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
    if (argc < 2 || strcmp(argv[1], "uring-region")) return 99;
    arguments();
    waits();
    return 0;
}
