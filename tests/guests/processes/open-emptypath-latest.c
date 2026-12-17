/* O_EMPTYPATH, an empty path for the file a descriptor holds: openat and
 * openat2 (Linux's 31cf44efa6df) and io_uring's IORING_OP_OPENAT and _OPENAT2
 * (080434cbb0), each without the flag, with it, with O_PATH and on a
 * descriptor that is not open. Linux 7.0 has no such flag, so every row but
 * the first of each differs there. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define O_EMPTYPATH_FLAG (1 << 26)
#define NR_OPENAT2 437
#define IORING_OP_OPENAT 18
#define IORING_OP_OPENAT2 28
#define IORING_ENTER_GETEVENTS 1

/* <linux/io_uring.h> and <linux/openat2.h>, which musl has not. */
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
struct how {
    uint64_t flags, mode, resolve;
};

static int ring_fd;
static char *sq;
static struct sqe *sqes;
static struct io_uring_params params;

static uint32_t *word(uint32_t off) { return (uint32_t *)(sq + off); }

static int ring_setup(void) {
    ring_fd = (int)syscall(SYS_io_uring_setup, 4L, &params);
    if (ring_fd < 0) return -1;
    size_t sq_len = params.sq_off.array + params.sq_entries * 4;
    size_t cq_len = params.cq_off.cqes + params.cq_entries * sizeof(struct cqe);
    sq = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, ring_fd,
              0);
    sqes = mmap(NULL, params.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                ring_fd, 0x10000000);
    return sq == MAP_FAILED || sqes == MAP_FAILED ? -1 : 0;
}

/* An open request's result, a descriptor or minus an error. */
static int ring_open(uint8_t opcode, int dir, const char *name, int flags, struct how *how) {
    struct sqe e = {.opcode = opcode, .fd = dir, .addr = (uintptr_t)name, .user_data = 1};
    if (how) {
        e.off = (uintptr_t)how;
        e.len = sizeof *how;
    } else {
        e.op_flags = (uint32_t)flags;
    }
    uint32_t tail = *word(params.sq_off.tail);
    uint32_t slot = tail & *word(params.sq_off.ring_mask);
    sqes[slot] = e;
    word(params.sq_off.array)[slot] = slot;
    __atomic_store_n(word(params.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring_fd, 1L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L) != 1)
        return -1000 - errno;
    uint32_t head = *word(params.cq_off.head);
    struct cqe *cqes = (struct cqe *)(sq + params.cq_off.cqes);
    int res = cqes[head & *word(params.cq_off.ring_mask)].res;
    __atomic_store_n(word(params.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return res;
}

/* How each of the four calls opens `name` from `dir` with `flags`. */
static int opened(int call, int dir, const char *name, int flags) {
    struct how how = {.flags = (uint64_t)flags};
    long r;
    switch (call) {
    case 0:
        r = syscall(SYS_openat, dir, name, flags, 0);
        return r < 0 ? -errno : (int)r;
    case 1:
        r = syscall(NR_OPENAT2, dir, name, &how, sizeof how);
        return r < 0 ? -errno : (int)r;
    case 2:
        return ring_open(IORING_OP_OPENAT, dir, name, flags, NULL);
    default:
        return ring_open(IORING_OP_OPENAT2, dir, name, 0, &how);
    }
}

/* A row: the error, or what the new descriptor reads and its F_GETFL. */
static void row(const char *call, const char *what, int fd) {
    if (fd < 0) {
        printf("%s %s: %d\n", call, what, fd);
        return;
    }
    char buf[8];
    long got = pread(fd, buf, sizeof buf, 0);
    if (got < 0) got = -errno;
    unsigned flags = (unsigned)fcntl(fd, F_GETFL);
    printf("%s %s: read %ld flags %#x\n", call, what, got, flags);
    close(fd);
}

int main(void) {
    static const char *calls[] = {"openat", "openat2", "uring openat", "uring openat2"};
    char file[64];
    snprintf(file, sizeof file, "/tmp/open-emptypath-%d", (int)getpid());
    int made = open(file, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (made < 0 || write(made, "abc", 3) != 3) return 80;
    close(made);
    int held = open(file, O_PATH);
    if (held < 0) return 81;
    if (ring_setup()) return 82;
    for (int call = 0; call < 4; call++) {
        row(calls[call], "plain", opened(call, held, "", O_RDONLY));
        row(calls[call], "empty", opened(call, held, "", O_RDWR | O_EMPTYPATH_FLAG));
        row(calls[call], "path", opened(call, held, "", O_PATH | O_EMPTYPATH_FLAG));
        row(calls[call], "closed", opened(call, 999, "", O_EMPTYPATH_FLAG));
    }
    unlink(file);
    return 0;
}
