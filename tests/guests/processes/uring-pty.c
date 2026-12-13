/* A pseudo-terminal's io_uring read or write waits for its file as a
 * pipe's does: a terminal has no FMODE_NOWAIT, so the request polls it first
 * and waits unless it is ready (io_file_supports_nowait). A canonical read
 * waits for a whole line. RWF_NOWAIT is EOPNOTSUPP, and O_NONBLOCK does not
 * stop a read from waiting (io_file_get_flags). A master's read after its
 * slave closed ends with EIO. A request still waiting is seen by reading the
 * completion queue, which does not wait; each one that comes is waited for
 * with io_uring_enter. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <termios.h>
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
#define IORING_OP_READ 22
#define IORING_OP_WRITE 23
#define RWF_NOWAIT 8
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

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-pty")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(20);
    struct ring r;
    if (setup(&r)) return 82;
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) || unlockpt(master)) return 83;
    int slave = open(ptsname(master), O_RDWR | O_NOCTTY);
    if (slave < 0) return 84;
    /* No echo, so the master reads only what the slave writes. */
    struct termios t;
    if (tcgetattr(slave, &t)) return 85;
    t.c_lflag &= ~(tcflag_t)ECHO;
    if (tcsetattr(slave, TCSANOW, &t)) return 86;
    char buf[16];

    /* The master's read waits for the slave's output. */
    submit(&r, "master-read", transfer(IORING_OP_READ, master, buf, sizeof buf, 1, 0));
    if (write(slave, "hi", 2) != 2) return 87;
    wait_one(&r);
    printf("  read=%.2s\n", buf);

    /* A canonical slave's read waits for a whole line. */
    submit(&r, "slave-read", transfer(IORING_OP_READ, slave, buf, sizeof buf, 2, 0));
    if (write(master, "ab", 2) != 2) return 88;
    reap(&r, "  partial");
    if (write(master, "\n", 1) != 1) return 89;
    wait_one(&r);

    /* RWF_NOWAIT is refused, as for preadv2. */
    submit(&r, "nowait", transfer(IORING_OP_READ, master, buf, sizeof buf, 3, RWF_NOWAIT));

    /* O_NONBLOCK does not stop a read from waiting (io_file_get_flags). */
    int flags = fcntl(master, F_GETFL);
    if (fcntl(master, F_SETFL, flags | O_NONBLOCK)) return 90;
    submit(&r, "nonblock", transfer(IORING_OP_READ, master, buf, sizeof buf, 4, 0));
    if (write(slave, "z", 1) != 1) return 93;
    wait_one(&r);
    if (fcntl(master, F_SETFL, flags)) return 91;

    /* The slave's write has room, and its bytes reach the master. */
    submit(&r, "slave-write", transfer(IORING_OP_WRITE, slave, "x", 1, 5, 0));
    printf("  master=%ld\n", (long)read(master, buf, sizeof buf));

    /* A master whose slave closed polls as HUP alone, and its read ends
       with EIO. Linux reaches it through io-wq once the poll's retries are
       spent, so the row waits rather than reaping at once. */
    if (close(slave)) return 92;
    push(&r, transfer(IORING_OP_READ, master, buf, sizeof buf, 6, 0));
    printf("hung-up submitted=%ld\n", enter(&r, 1, 1));
    reap(&r, "  then");
    return 0;
}
