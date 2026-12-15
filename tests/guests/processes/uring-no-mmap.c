/* IORING_SETUP_NO_MMAP: a ring's queues are the program's memory, at the
 * user_addr of the parameters' offsets. It is checked as io_create_region
 * checks it, pinned, cleared only where struct io_rings is, and used
 * whatever is mapped there later. The descriptor maps no queue, and
 * IORING_REGISTER_RESIZE_RINGS takes new memory the same way.
 * IORING_SETUP_REGISTERED_FD_ONLY, which needs it, gives a slot among the
 * thread's registered rings and no descriptor. */
#define _GNU_SOURCE
#include <errno.h>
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
#define IORING_ENTER_GETEVENTS 1U
#define IORING_ENTER_REGISTERED_RING (1U << 4)
#define IORING_UNREGISTER_RING_FDS 21U
#define IORING_REGISTER_RESIZE_RINGS 33U
#define IORING_REGISTER_USE_REGISTERED_RING (1U << 31)
#define SINGLE_ISSUER (1U << 12)
#define DEFER_TASKRUN (1U << 13)
#define NO_MMAP (1U << 14)
#define REGISTERED_FD_ONLY (1U << 15)
#define NO_SQARRAY (1U << 16)
#define PAGE 4096UL

struct ring {
    int fd;
    unsigned enter_flags;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static char *pages(unsigned count, int prot) {
    return mmap(NULL, count * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

/* A ring of `entries` at `rings` and `sqes`, or the error. */
static int setup(struct ring *r, uint32_t flags, unsigned entries, char *rings, char *sqes) {
    memset(r, 0, sizeof *r);
    r->p.flags = flags;
    r->p.cq_off.user_addr = (uint64_t)rings;
    r->p.sq_off.user_addr = (uint64_t)sqes;
    r->sq = rings;
    r->sqes = (struct sqe *)sqes;
    r->fd = (int)syscall(SYS_io_uring_setup, (long)entries, &r->p);
    return r->fd < 0 ? -errno : 0;
}

static void refused(const char *label, uint32_t flags, unsigned entries, char *rings, char *sqes) {
    struct ring r;
    int error = setup(&r, flags, entries, rings, sqes);
    if (!error) close(r.fd);
    printf("%s: %d\n", label, error);
}

static void push(struct ring *r, uint64_t user_data) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = (struct sqe){.opcode = IORING_OP_NOP, .user_data = user_data};
    if (!(r->p.flags & NO_SQARRAY)) at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

static long enter(struct ring *r, unsigned submit) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, 0,
                     (long)(IORING_ENTER_GETEVENTS | r->enter_flags), NULL, 0L);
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

/* Whether the descriptor maps `offset`. Its error, ENOMEM in Linux 7.0 and
 * EINVAL in master (df645b745941), is left to a unit test. */
static void maps(struct ring *r, const char *label, long offset) {
    void *m = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, offset);
    printf("%s: refused=%d\n", label, m == MAP_FAILED);
}

static void checks(void) {
    char *mem = pages(3, PROT_READ | PROT_WRITE);
    char *fixed = pages(1, PROT_READ);
    char *gone = pages(1, PROT_READ | PROT_WRITE);
    memset(mem, 0xa5, 3 * PAGE);
    munmap(gone, PAGE);
    refused("registered-alone", REGISTERED_FD_ONLY, 4, mem, mem + PAGE);
    refused("no-rings", NO_MMAP, 4, NULL, mem + PAGE);
    refused("no-entries", NO_MMAP, 4, mem, NULL);
    refused("rings-unaligned", NO_MMAP, 4, mem + 64, mem + PAGE);
    refused("entries-unaligned", NO_MMAP, 4, mem, mem + PAGE + 64);
    refused("rings-overflow", NO_MMAP, 4, (char *)-PAGE, mem + PAGE);
    refused("entries-overflow", NO_MMAP, 4, mem, (char *)-PAGE);
    refused("rings-kernel", NO_MMAP, 4, (char *)(-2 * PAGE), mem + PAGE);
    refused("rings-read-only", NO_MMAP, 4, fixed, mem + PAGE);
    refused("entries-read-only", NO_MMAP, 4, mem, fixed);
    refused("rings-unmapped", NO_MMAP, 4, gone, mem + PAGE);
    refused("entries-unmapped", NO_MMAP, 4, mem, gone);
    /* 128 entries take two pages, of which one is left. */
    char *two = pages(2, PROT_READ | PROT_WRITE);
    munmap(two + PAGE, PAGE);
    refused("entries-short", NO_MMAP, 128, mem, two);
    unsigned changed = 0;
    for (unsigned long i = 0; i < 3 * PAGE; i++) changed += (unsigned char)mem[i] != 0xa5;
    printf("changed: %u\n", changed);
}

static int works(void) {
    char *mem = pages(2, PROT_READ | PROT_WRITE);
    memset(mem, 0xa5, 2 * PAGE);
    struct ring r;
    if (setup(&r, NO_MMAP, 4, mem, mem + PAGE)) return 80;
    int addresses = r.p.cq_off.user_addr == (uint64_t)mem &&
                    r.p.sq_off.user_addr == (uint64_t)mem + PAGE;
    unsigned kept = 0;
    for (unsigned long i = r.p.cq_off.cqes; i < 2 * PAGE; i++) kept += (unsigned char)mem[i] == 0xa5;
    uint32_t mask = *at(&r, r.p.sq_off.ring_mask);
    uint32_t tail = *at(&r, r.p.sq_off.tail);
    printf("addresses=%d kept=%d mask=%u tail=%u\n", addresses, kept == 2 * PAGE - r.p.cq_off.cqes,
           mask, tail);
    push(&r, 1);
    push(&r, 2);
    long n = enter(&r, 2);
    printf("enter: %ld\n", n);
    reap(&r, "nops");
    maps(&r, "map-rings", 0);
    maps(&r, "map-entries", 0x10000000);
    /* The ring keeps its pages: what is mapped there next sees nothing. */
    push(&r, 3);
    if (mmap(mem, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1,
             0) != mem)
        return 81;
    n = enter(&r, 1);
    printf("remapped: %ld tail=%u\n", n, *at(&r, r.p.cq_off.tail));
    munmap(mem, 2 * PAGE);
    n = enter(&r, 1);
    printf("unmapped: %ld\n", n);
    close(r.fd);
    return 0;
}

static int resizes(void) {
    char *old = pages(2, PROT_READ | PROT_WRITE);
    char *new = pages(2, PROT_READ | PROT_WRITE);
    memset(new, 0xa5, 2 * PAGE);
    struct ring r;
    if (setup(&r, NO_MMAP | NO_SQARRAY | SINGLE_ISSUER | DEFER_TASKRUN, 4, old, old + PAGE))
        return 82;
    push(&r, 11);
    push(&r, 12);
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    p.sq_entries = 8;
    long n = syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_RESIZE_RINGS, &p, 1L);
    int error = n < 0 ? errno : 0;
    printf("resize-nowhere: %ld errno=%d\n", n, error);
    memset(&p, 0, sizeof p);
    p.sq_entries = 8;
    p.cq_off.user_addr = (uint64_t)new;
    n = syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_RESIZE_RINGS, &p, 1L);
    error = n < 0 ? errno : 0;
    printf("resize-no-entries: %ld errno=%d entries=%u\n", n, error, p.sq_entries);
    memset(&p, 0, sizeof p);
    p.sq_entries = 8;
    p.cq_off.user_addr = (uint64_t)new;
    p.sq_off.user_addr = (uint64_t)new + PAGE;
    n = syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_RESIZE_RINGS, &p, 1L);
    error = n < 0 ? errno : 0;
    printf("resize: %ld errno=%d entries=%u flags=%#x\n", n, error, p.sq_entries, p.flags);
    if (n) return 83;
    r.p = p;
    r.sq = new;
    r.sqes = (struct sqe *)(new + PAGE);
    push(&r, 13);
    n = enter(&r, 3);
    printf("resized: %ld\n", n);
    reap(&r, "resized");
    close(r.fd);
    return 0;
}

static int registered(void) {
    char *mem = pages(4, PROT_READ | PROT_WRITE);
    struct ring r, other;
    int before = dup(0);
    close(before);
    if (setup(&r, NO_MMAP | REGISTERED_FD_ONLY, 4, mem, mem + PAGE)) return 84;
    int after = dup(0);
    close(after);
    printf("slot=%d no-descriptor=%d\n", r.fd, before == after);
    push(&r, 21);
    r.enter_flags = IORING_ENTER_REGISTERED_RING;
    long n = enter(&r, 1);
    printf("registered: %ld\n", n);
    reap(&r, "registered");
    /* Every other slot, then none is free. */
    unsigned made = 0;
    int error;
    while (!(error = setup(&other, NO_MMAP | REGISTERED_FD_ONLY, 4, mem + 2 * PAGE, mem + 3 * PAGE)))
        made++;
    printf("made=%u then %d\n", made, error);
    /* Emptying the slot ends the ring. */
    struct {
        uint32_t offset, resv;
        uint64_t data;
    } update = {.offset = 0};
    n = syscall(SYS_io_uring_register, 0L,
                (long)(IORING_UNREGISTER_RING_FDS | IORING_REGISTER_USE_REGISTERED_RING), &update,
                1L);
    error = n < 0 ? errno : 0;
    printf("unregister: %ld errno=%d\n", n, error);
    n = enter(&r, 0);
    printf("emptied: %ld\n", n);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-no-mmap")) return 99;
    checks();
    int failed = works();
    if (!failed) failed = resizes();
    if (!failed) failed = registered();
    return failed;
}
