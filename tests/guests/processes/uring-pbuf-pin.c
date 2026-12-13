/* A ring of buffers in the program's memory (IORING_REGISTER_PBUF_RING
 * without IOU_PBUF_RING_MMAP) has its pages pinned as it is registered
 * (io_create_region, io_pin_pages): once the program unmaps them, the ring
 * still hands out the buffers it had, and what is mapped there later is
 * not the ring. The address is free once unmapped all the same (mincore
 * gives ENOMEM). A page that cannot be pinned for writing cannot hold a
 * ring (EFAULT). */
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
struct buf_reg {
    uint64_t ring_addr;
    uint32_t ring_entries;
    uint16_t bgid, flags;
    uint64_t resv[3];
};
struct buf {
    uint64_t addr;
    uint32_t len;
    uint16_t bid, tail;
};
#define IORING_OP_READ 22
#define IOSQE_BUFFER_SELECT 32
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_PBUF_RING 22
#define IORING_UNREGISTER_PBUF_RING 23
#define IORING_REGISTER_PBUF_STATUS 26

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

static long reg(struct ring *r, unsigned op, void *arg) {
    long n = syscall(SYS_io_uring_register, r->fd, op, arg, 1L);
    return n < 0 ? -errno : n;
}

/* Registers a ring of `entries` buffers for group `bgid` at `addr`. */
static long pbuf(struct ring *r, void *addr, uint32_t entries, uint16_t bgid) {
    struct buf_reg b = {.ring_addr = (uint64_t)addr, .ring_entries = entries, .bgid = bgid};
    return reg(r, IORING_REGISTER_PBUF_RING, &b);
}

/* Reads up to 4 bytes of `fd` into a buffer of group `bgid`, waits, and
 * prints the completion as "res/flags". */
static void read_one(struct ring *r, const char *label, int fd, uint16_t bgid) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    struct sqe e = {.opcode = IORING_OP_READ, .flags = IOSQE_BUFFER_SELECT, .fd = fd,
                    .off = (uint64_t)-1, .len = 4, .user_data = 1, .buf_index = bgid};
    r->sqes[slot] = e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    long n = syscall(SYS_io_uring_enter, r->fd, 1L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    uint32_t head = *at(r, r->p.cq_off.head);
    struct cqe *c = (struct cqe *)(r->sq + r->p.cq_off.cqes) + (head & *at(r, r->p.cq_off.ring_mask));
    printf("%s: enter=%ld %d/%u\n", label, n < 0 ? -errno : n, c->res, c->flags);
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
}

/* Whether the page at `addr` is mapped: mincore fails with ENOMEM where it
 * is not, and allocates nothing that could be mapped there. */
static int mapped(void *addr) {
    unsigned char vec;
    return mincore(addr, 4096, &vec) == 0;
}

static char bufs[2][8];

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-pbuf-pin")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    struct ring r;
    if (setup(&r)) return 82;
    int p[2];
    if (pipe(p)) return 83;

    struct buf *ring = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ring == MAP_FAILED) return 84;
    printf("register=%ld\n", pbuf(&r, ring, 4, 1));
    ring[0] = (struct buf){.addr = (uint64_t)bufs[0], .len = 4, .bid = 5};
    ring[1] = (struct buf){.addr = (uint64_t)bufs[1], .len = 4, .bid = 6};
    __atomic_store_n(&ring[0].tail, 2, __ATOMIC_RELEASE);

    printf("mapped=%d\n", mapped(ring));
    int unmapped = munmap(ring, 4096);
    printf("munmap=%d mapped=%d\n", unmapped, mapped(ring));
    if (write(p[1], "abcd", 4) != 4) return 85;
    read_one(&r, "unmapped", p[0], 1);
    printf("  buffer=%.4s\n", bufs[0]);

    /* A new mapping there is zeros, which the ring does not see. */
    void *again = mmap(ring, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                       -1, 0);
    printf("remapped=%d\n", again == (void *)ring);
    if (write(p[1], "efgh", 4) != 4) return 86;
    read_one(&r, "remapped", p[0], 1);
    printf("  buffer=%.4s\n", bufs[1]);
    if (write(p[1], "ijkl", 4) != 4) return 87;
    read_one(&r, "emptied", p[0], 1);

    uint32_t status[10] = {1};
    long got = reg(&r, IORING_REGISTER_PBUF_STATUS, status);
    printf("status=%ld head=%u\n", got, status[1]);
    struct buf_reg gone = {.bgid = 1};
    printf("unregister=%ld\n", reg(&r, IORING_UNREGISTER_PBUF_RING, &gone));

    /* A page that cannot be pinned for writing. */
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED) return 88;
    printf("read-only=%ld\n", pbuf(&r, ro, 2, 2));
    return 0;
}
