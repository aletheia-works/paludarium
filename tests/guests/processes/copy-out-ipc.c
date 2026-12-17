/* Copy-outs of System V and POSIX IPC, aio and io_uring that run into a
 * page they cannot write: copy_to_user writes what fits and gives EFAULT,
 * while put_user writes all of a value or none of it. Where a call reads its
 * struct in first, the page past the edge is read-only instead of unmapped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }

/* A writable page followed by an unmapped one, or by a read-only one:
 * returns the end of the writable one. Both pages are filled with 0xaa
 * first, and `fill` may write the read-only one before it is made so. */
static char *edge(int read_only, void (*fill)(char *end, void *arg), void *arg) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) exit(80);
    memset(two, 0xaa, 2 * page);
    if (fill) fill(two + page, arg);
    if (read_only ? mprotect(two + page, page, PROT_READ) : munmap(two + page, page)) exit(81);
    return two + page;
}

/* Whether the n bytes at p are all still 0xaa. */
static int untouched(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] != 0xaa) return 0;
    return 1;
}

/* A call that writes a struct to `at`: its result, and whether the first n
 * bytes it wrote before the edge match what it writes to mapped memory. */
#define PREFIX 12
static int same(const char *at, const char *full) { return !memcmp(at, full, PREFIX); }

static int case_msg(void) {
    int q = msgget(IPC_PRIVATE, 0600);
    if (q < 0) return 82;
    struct {
        long type;
        char text[16];
    } m = {5, "hello world"};
    char *end = edge(0, NULL, NULL);
    /* The type is put_user'd, then the text copied. */
    if (msgsnd(q, &m, 11, 0)) return 83;
    char *at = end - 12;
    long r = result(syscall(SYS_msgrcv, q, at, 16L, 0L, 0L));
    long type = 0;
    memcpy(&type, at, 8);
    long left = result(syscall(SYS_msgrcv, q, &m, 16L, 0L, (long)IPC_NOWAIT));
    printf("msgrcv text=%ld type=%ld text-written=%d left=%ld\n", r, type, !memcmp(at + 8, "hell", 4),
           left);
    if (msgsnd(q, &m, 11, 0)) return 84;
    at = end - 4;
    memset(at, 0xaa, 4);
    r = result(syscall(SYS_msgrcv, q, at, 16L, 0L, 0L));
    printf("msgrcv type=%ld type-untouched=%d\n", r, untouched(at, 4));
    char full[4096];
    /* Not MSG_INFO: its first field counts the machine's queues. */
    long cmds[] = {IPC_STAT, IPC_INFO};
    const char *names[] = {"stat", "info"};
    for (int i = 0; i < 2; i++) {
        memset(full, 0, sizeof full);
        syscall(SYS_msgctl, q, cmds[i], full);
        r = result(syscall(SYS_msgctl, q, cmds[i], end - PREFIX));
        printf("msgctl %s=%ld prefix=%d\n", names[i], r, same(end - PREFIX, full));
    }
    syscall(SYS_msgctl, q, IPC_RMID, 0L);
    return 0;
}

static int case_sem(void) {
    int s = semget(IPC_PRIVATE, 4, 0600);
    if (s < 0) return 82;
    unsigned short values[4] = {1, 2, 3, 4};
    if (syscall(SYS_semctl, s, 0, SETALL, values)) return 83;
    char *end = edge(0, NULL, NULL);
    long r = result(syscall(SYS_semctl, s, 0, GETALL, end - 4));
    unsigned short got[2];
    memcpy(got, end - 4, 4);
    printf("semctl getall=%ld first=%d,%d\n", r, got[0], got[1]);
    char full[4096];
    /* SEM_INFO's counts come after the first three fields. */
    long cmds[] = {IPC_STAT, IPC_INFO, SEM_INFO};
    const char *names[] = {"stat", "info", "sem-info"};
    for (int i = 0; i < 3; i++) {
        memset(full, 0, sizeof full);
        syscall(SYS_semctl, s, 0, cmds[i], full);
        r = result(syscall(SYS_semctl, s, 0, cmds[i], end - PREFIX));
        printf("semctl %s=%ld prefix=%d\n", names[i], r, same(end - PREFIX, full));
    }
    syscall(SYS_semctl, s, 0, IPC_RMID, 0L);
    return 0;
}

static int case_shm(void) {
    int m = shmget(IPC_PRIVATE, 4096, 0600);
    if (m < 0) return 82;
    char *end = edge(0, NULL, NULL);
    char full[4096];
    long cmds[] = {IPC_STAT, IPC_INFO};
    const char *names[] = {"stat", "info"};
    for (int i = 0; i < 2; i++) {
        memset(full, 0, sizeof full);
        syscall(SYS_shmctl, m, cmds[i], full);
        long r = result(syscall(SYS_shmctl, m, cmds[i], end - PREFIX));
        printf("shmctl %s=%ld prefix=%d\n", names[i], r, same(end - PREFIX, full));
    }
    syscall(SYS_shmctl, m, IPC_RMID, 0L);
    return 0;
}

static int case_mqueue(void) {
    char name[64];
    snprintf(name, sizeof name, "/paludarium-copy-out-%d", (int)getpid());
    struct mq_attr attr = {.mq_maxmsg = 4, .mq_msgsize = 16};
    mqd_t q = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (q < 0) return 82;
    mq_unlink(name);
    char *end = edge(0, NULL, NULL);
    /* The text is copied up to the edge. */
    if (mq_send(q, "hello", 5, 3)) return 83;
    unsigned prio = 0;
    long r = result(syscall(SYS_mq_timedreceive, q, end - 4, 16L, &prio, 0L));
    struct mq_attr now;
    mq_getattr(q, &now);
    printf("mq_timedreceive text=%ld written=%d prio=%u left=%ld\n", r, !memcmp(end - 4, "hell", 4),
           prio, (long)now.mq_curmsgs);
    /* The priority is put_user'd first: none of it, and no text. */
    if (mq_send(q, "abc", 3, 5)) return 84;
    char text[16];
    memset(text, 0xaa, sizeof text);
    memset(end - 4, 0xaa, 4);
    r = result(syscall(SYS_mq_timedreceive, q, text, 16L, end - 2, 0L));
    mq_getattr(q, &now);
    printf("mq_timedreceive prio=%ld prio-untouched=%d text-untouched=%d left=%ld\n", r,
           untouched(end - 2, 2), untouched(text, 3), (long)now.mq_curmsgs);
    char full[sizeof(struct mq_attr)];
    syscall(SYS_mq_getsetattr, q, 0L, full);
    r = result(syscall(SYS_mq_getsetattr, q, 0L, end - PREFIX));
    printf("mq_getsetattr old=%ld prefix=%d\n", r, same(end - PREFIX, full));
    mq_close(q);
    return 0;
}

/* <linux/aio_abi.h>, which musl has not. */
struct iocb {
    uint64_t data;
    uint32_t key, rw_flags;
    uint16_t opcode;
    int16_t reqprio;
    uint32_t fildes;
    uint64_t buf, nbytes;
    int64_t offset;
    uint64_t reserved2;
    uint32_t flags, resfd;
};
struct io_event {
    uint64_t data, obj;
    int64_t res, res2;
};

static void zero_word(char *end, void *arg) {
    (void)arg;
    memset(end - 4, 0, 8);
}

static int case_aio(void) {
    /* io_setup reads *ctxp (it must be 0), then put_user's the id: none of
     * it past the edge. */
    char *end = edge(1, zero_word, NULL);
    long r = result(syscall(SYS_io_setup, 4L, end - 4));
    uint32_t low;
    memcpy(&low, end - 4, 4);
    printf("io_setup straddling=%ld low-written=%d\n", r, low != 0);
    unsigned long ctx = 0;
    if (syscall(SYS_io_setup, 4L, &ctx)) return 82;
    int zero = open("/dev/zero", O_RDONLY);
    if (zero < 0) return 83;
    char bytes[2];
    struct iocb one = {.data = 11, .fildes = zero, .buf = (uintptr_t)&bytes[0], .nbytes = 1};
    struct iocb two = one;
    two.data = 22;
    two.buf = (uintptr_t)&bytes[1];
    struct iocb *list[2] = {&one, &two};
    if (syscall(SYS_io_submit, ctx, 2L, list) != 2) return 84;
    /* The events are copied up to the edge; the ring's head stays. */
    end = edge(0, NULL, NULL);
    struct io_event *at = (struct io_event *)(end - sizeof(struct io_event) - 8);
    r = result(syscall(SYS_io_getevents, ctx, 2L, 2L, at, 0L));
    printf("io_getevents straddling=%ld first=%llu second-data=%llu\n", r,
           (unsigned long long)at[0].data, (unsigned long long)at[1].data);
    struct io_event events[2];
    r = result(syscall(SYS_io_getevents, ctx, 2L, 2L, events, 0L));
    printf("io_getevents then=%ld\n", r);
    syscall(SYS_io_destroy, ctx);
    return 0;
}

/* <linux/io_uring.h>, which musl has not. */
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    uint32_t sq_off[10], cq_off[10];
};
#define IORING_REGISTER_PROBE 8
#define IORING_REGISTER_RING_FDS 20
#define IORING_UNREGISTER_RING_FDS 21
#define IORING_REGISTER_PBUF_RING 22
#define IORING_REGISTER_PBUF_STATUS 26

static void put_params(char *end, void *arg) {
    (void)arg;
    memset(end - 16, 0, sizeof(struct io_uring_params));
}
static void put_zeros(char *end, void *arg) { memset(end - 16, 0, (size_t)(uintptr_t)arg); }
static void put_ring_update(char *end, void *arg) {
    uint32_t update[4] = {0xffffffffU, 0, (uint32_t)(uintptr_t)arg, 0};
    memcpy(end - 2, update, sizeof update);
}
static void put_status(char *end, void *arg) {
    (void)arg;
    uint32_t status[10] = {1, 0xaaaaaaaaU};
    memcpy(end - 6, status, sizeof status);
}

static int lowest_free(void) {
    int fd = dup(0);
    close(fd);
    return fd;
}

static int case_uring(void) {
    /* io_uring_setup reads its params in, then copies them out: what
     * fits, and no ring. */
    struct io_uring_params full = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 3L, &full);
    if (ring < 0) return 82;
    int free_fd = lowest_free();
    char *end = edge(1, put_params, NULL);
    long r = result(syscall(SYS_io_uring_setup, 3L, end - 16));
    printf("io_uring_setup straddling=%ld prefix=%d same-free-fd=%d\n", r,
           !memcmp(end - 16, &full, 16), lowest_free() == free_fd);
    /* The probe likewise: 16 bytes of header fit. */
    char probe[16 + 8 * 4] = {0};
    syscall(SYS_io_uring_register, ring, IORING_REGISTER_PROBE, probe, 4L);
    end = edge(1, put_zeros, (void *)sizeof probe);
    r = result(syscall(SYS_io_uring_register, ring, IORING_REGISTER_PROBE, end - 16, 4L));
    printf("probe straddling=%ld prefix=%d\n", r, !memcmp(end - 16, probe, 16));
    /* A registered ring's update goes back whole: 2 bytes of its offset. */
    end = edge(1, put_ring_update, (void *)(uintptr_t)ring);
    r = result(syscall(SYS_io_uring_register, ring, IORING_REGISTER_RING_FDS, end - 2, 1L));
    uint16_t low;
    memcpy(&low, end - 2, 2);
    uint32_t again[4] = {0xffffffffU, 0, (uint32_t)ring, 0};
    long next = result(syscall(SYS_io_uring_register, ring, IORING_REGISTER_RING_FDS, again, 1L));
    printf("ring-fds straddling=%ld offset-low=%#x next=%ld slot=%u\n", r, low, next, again[0]);
    syscall(SYS_io_uring_register, ring, IORING_UNREGISTER_RING_FDS, again, 1L);
    /* A buffer ring's status: its group, then 2 bytes of its head. */
    void *buffers = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buffers == MAP_FAILED) return 83;
    struct {
        uint64_t ring_addr;
        uint32_t ring_entries;
        uint16_t bgid, flags;
        uint64_t resv[3];
    } reg = {(uintptr_t)buffers, 4, 1, 0, {0}};
    if (syscall(SYS_io_uring_register, ring, IORING_REGISTER_PBUF_RING, &reg, 1L)) return 84;
    end = edge(1, put_status, NULL);
    r = result(syscall(SYS_io_uring_register, ring, IORING_REGISTER_PBUF_STATUS, end - 6, 1L));
    uint32_t head;
    memcpy(&head, end - 2, 4);
    printf("pbuf-status straddling=%ld head=%#x\n", r, head);
    close(ring);
    return 0;
}

/* An io_uring submission entry, as <linux/io_uring.h> has it. */
struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, rw_flags;
    uint64_t user_data, pad[3];
};
#define IORING_OP_WRITE 23

/* One IORING_OP_WRITE of `len` bytes at `buf` to `fd` at offset 0, on a
 * ring of its own, waited for: its result. */
static long ring_write(int fd, const void *buf, uint32_t len) {
    struct io_uring_params p = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 1L, &p);
    if (ring < 0) return -1000;
    /* sq_off: head, tail, ring_mask, ring_entries, flags, dropped, array;
     * cq_off: ... cqes at 5. One mapping holds both rings. */
    size_t sq_len = p.sq_off[6] + p.sq_entries * 4, cq_len = p.cq_off[5] + p.cq_entries * 16;
    size_t rings_len = sq_len > cq_len ? sq_len : cq_len;
    char *rings = mmap(NULL, rings_len, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    struct sqe *sqes = mmap(NULL, p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE,
                            MAP_SHARED, ring, 0x10000000);
    long res = -1001;
    if (rings != MAP_FAILED && sqes != MAP_FAILED) {
        sqes[0] = (struct sqe){.opcode = IORING_OP_WRITE, .fd = fd, .addr = (uintptr_t)buf,
                               .len = len, .user_data = 1};
        ((uint32_t *)(rings + p.sq_off[6]))[0] = 0;
        __atomic_store_n((uint32_t *)(rings + p.sq_off[1]), 1, __ATOMIC_RELEASE);
        long n = syscall(SYS_io_uring_enter, ring, 1L, 1L, 1L, NULL, 0L);
        res = n == 1 ? ((int32_t *)(rings + p.cq_off[5]))[2] : -1002;
    }
    if (rings != MAP_FAILED) munmap(rings, rings_len);
    if (sqes != MAP_FAILED) munmap(sqes, p.sq_entries * sizeof(struct sqe));
    close(ring);
    return res;
}

/* One IOCB_CMD_PWRITE of `len` bytes at `buf` to `fd` at offset 0, waited
 * for: its result, or io_submit's error. */
static long aio_one(unsigned long ctx, int fd, const void *buf, size_t len) {
    struct iocb cb = {.data = 1, .opcode = 1, .fildes = (uint32_t)fd, .buf = (uintptr_t)buf,
                      .nbytes = len};
    struct iocb *list[1] = {&cb};
    long r = syscall(SYS_io_submit, ctx, 1L, list);
    if (r != 1) return r < 0 ? -errno : -1003;
    struct io_event event;
    if (syscall(SYS_io_getevents, ctx, 1L, 1L, &event, NULL) != 1) return -1004;
    return event.res;
}

/* Writes from a buffer that runs into a page it cannot read, by write, writev,
 * aio and io_uring: /dev/null and /dev/zero take every byte without reading
 * one, /dev/full refuses them (ENOSPC; aio has no write of it, EINVAL), and
 * /dev/urandom and a regular file take the bytes before the page that
 * cannot be read, EFAULT when there are none. */
static int case_write(void) {
    long page = sysconf(_SC_PAGESIZE);
    /* The second page is PROT_NONE rather than unmapped, so that no mapping
     * made later (aio's ring, io_uring's) takes its place. */
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) return 81;
    memset(two, 0xaa, page);
    char *end = two + page;
    if (mprotect(end, page, PROT_NONE)) return 81;
    char path[] = "/tmp/copy-out-write-XXXXXX";
    int file = mkstemp(path);
    if (file < 0) return 82;
    unlink(path);
    unsigned long ctx = 0;
    if (syscall(SYS_io_setup, 4L, &ctx)) return 83;
    static const char *const names[] = {"/dev/null", "/dev/zero", "/dev/full", "/dev/urandom",
                                        "file"};
    for (int i = 0; i < 5; i++) {
        int fd = i < 4 ? open(names[i], O_WRONLY) : file;
        if (fd < 0) return 84;
        /* A readable page and then the unmapped one, or only that one. */
        for (int none = 0; none < 2; none++) {
            char *at = none ? end : end - page;
            size_t len = 2 * (size_t)page;
            struct iovec v = {at, len};
#define FRESH() (fd == file && (ftruncate(file, 0) || lseek(file, 0, SEEK_SET)) ? exit(85) : (void)0)
            FRESH();
            printf("%s %s write=%ld", names[i], none ? "none" : "part", result(write(fd, at, len)));
            FRESH();
            printf(" writev=%ld", result(writev(fd, &v, 1)));
            FRESH();
            printf(" aio=%ld", aio_one(ctx, fd, at, len));
            FRESH();
            printf(" io_uring=%ld\n", ring_write(fd, at, (uint32_t)len));
#undef FRESH
        }
        if (fd != file) close(fd);
    }
    syscall(SYS_io_destroy, ctx);
    close(file);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "copy-out-aio")) return case_aio();
    if (!strcmp(mode, "copy-out-io-uring")) return case_uring();
    if (!strcmp(mode, "copy-out-mqueue")) return case_mqueue();
    if (!strcmp(mode, "copy-out-msg")) return case_msg();
    if (!strcmp(mode, "copy-out-sem")) return case_sem();
    if (!strcmp(mode, "copy-out-shm")) return case_shm();
    if (!strcmp(mode, "copy-out-write")) return case_write();
    return 99;
}
