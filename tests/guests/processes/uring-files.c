/* io_uring requests that stand for a file or socket call:
 * IORING_OP_FIXED_FD_INSTALL, _BIND, _LISTEN, _SYNC_FILE_RANGE, _FSETXATTR,
 * _SETXATTR, _FGETXATTR and _GETXATTR, with the checks their preparation
 * makes, each result beside the plain call's (uring/call). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/xattr.h>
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
#define IOSQE_FIXED_FILE 1
#define IOSQE_IO_LINK 4
#define IORING_OP_READ 22
#define IORING_OP_SYNC_FILE_RANGE 8
#define IORING_OP_FSETXATTR 41
#define IORING_OP_SETXATTR 42
#define IORING_OP_FGETXATTR 43
#define IORING_OP_GETXATTR 44
#define IORING_OP_FIXED_FD_INSTALL 54
#define IORING_OP_BIND 56
#define IORING_OP_LISTEN 57
#define IORING_FIXED_FD_NO_CLOEXEC 1
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_FILES 2
#define IORING_REGISTER_PERSONALITY 9

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static int setup(struct ring *r) {
    memset(&r->p, 0, sizeof r->p);
    r->fd = (int)syscall(SYS_io_uring_setup, 4L, &r->p);
    if (r->fd < 0) return -1;
    size_t sq_len = r->p.sq_off.array + r->p.sq_entries * 4;
    size_t cq_len = r->p.cq_off.cqes + r->p.cq_entries * sizeof(struct cqe);
    r->sq = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
                 0);
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, 0x10000000);
    return r->sq == MAP_FAILED || r->sqes == MAP_FAILED ? -1 : 0;
}

/* Submits one entry, waits for it and gives its result. */
static int one(struct ring *r, const struct sqe *e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = *e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, r->fd, 1L, 1L, (long)IORING_ENTER_GETEVENTS, NULL, 0L) != 1)
        return -1000 - errno;
    uint32_t head = *at(r, r->p.cq_off.head);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    int res = cqes[head & *at(r, r->p.cq_off.ring_mask)].res;
    __atomic_store_n(at(r, r->p.cq_off.head), head + 1, __ATOMIC_RELEASE);
    return res;
}

static long sys(long r) { return r < 0 ? -errno : r; }

static struct sqe entry(uint8_t opcode, int fd, uint8_t flags) {
    struct sqe e = {.opcode = opcode, .flags = flags, .fd = fd, .user_data = 1};
    return e;
}

static int case_install(void) {
    struct ring r;
    if (setup(&r)) return 82;
    int efd = eventfd(0, 0);
    int slots[2] = {efd, -1};
    if (syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, slots, 2L)) return 83;
    struct sqe e = entry(IORING_OP_FIXED_FD_INSTALL, efd, 0);
    int unfixed = one(&r, &e);
    e = entry(IORING_OP_FIXED_FD_INSTALL, 0, IOSQE_FIXED_FILE);
    e.op_flags = 2;
    int flags = one(&r, &e);
    e = entry(IORING_OP_FIXED_FD_INSTALL, 0, IOSQE_FIXED_FILE);
    e.len = 1;
    int len = one(&r, &e);
    int personality = (int)syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_PERSONALITY, NULL, 0L);
    e = entry(IORING_OP_FIXED_FD_INSTALL, 0, IOSQE_FIXED_FILE);
    e.personality = (uint16_t)personality;
    int with_personality = one(&r, &e);
    e = entry(IORING_OP_FIXED_FD_INSTALL, 1, IOSQE_FIXED_FILE);
    int empty = one(&r, &e);
    e = entry(IORING_OP_FIXED_FD_INSTALL, 0, IOSQE_FIXED_FILE);
    int installed = one(&r, &e);
    e.op_flags = IORING_FIXED_FD_NO_CLOEXEC;
    int kept = one(&r, &e);
    uint64_t three = 3, got = 0;
    int shared = write(kept, &three, 8) == 8 && read(efd, &got, 8) == 8 && got == 3;
    int dup_flags = fcntl(dup(efd), F_GETFD);
    printf("install dup-cloexec=%d ", dup_flags);
    printf("unfixed=%d flags=%d len=%d personality=%d empty=%d new=%d cloexec=%d,%d "
           "shared=%d\n",
           unfixed, flags, len, with_personality, empty, installed > efd,
           installed >= 0 ? fcntl(installed, F_GETFD) : -1, kept >= 0 ? fcntl(kept, F_GETFD) : -1,
           shared);
    return 0;
}

static int case_bind_listen(void) {
    struct ring r;
    if (setup(&r)) return 82;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    int efd = eventfd(0, 0);
    struct sockaddr_un name = {.sun_family = AF_UNIX};
    snprintf(name.sun_path + 1, sizeof name.sun_path - 1, "paludarium-uring-%d", (int)getpid());
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                                strlen(name.sun_path + 1));
    struct sqe e = entry(IORING_OP_BIND, s, 0);
    e.addr = (uintptr_t)&name;
    e.off = len;
    e.len = 1;
    int stray = one(&r, &e);
    e.len = 0;
    e.off = 129;
    int long_name = one(&r, &e);
    e.off = len;
    e.addr = 8;
    int fault = one(&r, &e);
    e.addr = (uintptr_t)&name;
    e.fd = efd;
    int not_socket = one(&r, &e);
    e.fd = s;
    int bound = one(&r, &e);
    int again = one(&r, &e);
    e = entry(IORING_OP_LISTEN, s, 0);
    e.len = 5;
    e.off = 1;
    int listen_stray = one(&r, &e);
    e.off = 0;
    e.fd = efd;
    int listen_not_socket = one(&r, &e);
    e.fd = s;
    int listened = one(&r, &e);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    int connected = connect(c, (struct sockaddr *)&name, len) == 0;
    /* The plain calls on a fresh socket, in the same steps. */
    int t = socket(AF_UNIX, SOCK_STREAM, 0);
    name.sun_path[1] ^= 1;
    long sys_long = sys(bind(t, (struct sockaddr *)&name, 129));
    long sys_fault = sys(bind(t, (struct sockaddr *)8, len));
    long sys_not_socket = sys(bind(efd, (struct sockaddr *)&name, len));
    long sys_bound = sys(bind(t, (struct sockaddr *)&name, len));
    long sys_again = sys(bind(t, (struct sockaddr *)&name, len));
    long sys_listen_not = sys(listen(efd, 5));
    long sys_listened = sys(listen(t, 5));
    printf("bind stray=%d long=%d/%ld fault=%d/%ld not-socket=%d/%ld bound=%d/%ld again=%d/%ld\n",
           stray, long_name, sys_long, fault, sys_fault, not_socket, sys_not_socket, bound,
           sys_bound, again, sys_again);
    printf("listen stray=%d not-socket=%d/%ld listened=%d/%ld connected=%d\n", listen_stray,
           listen_not_socket, sys_listen_not, listened, sys_listened, connected);
    return 0;
}

static int case_xattr(void) {
    struct ring r;
    if (setup(&r)) return 82;
    char dir[] = "/tmp/uring-xattr-XXXXXX";
    if (!mkdtemp(dir) || chdir(dir)) return 83;
    int fd = open("file", O_CREAT | O_RDWR, 0600);
    if (fd < 0) return 84;
    char value[16] = "hello";
    struct sqe e = entry(IORING_OP_SETXATTR, 0, 0);
    e.addr = (uintptr_t)"user.uring";
    e.off = (uintptr_t)value;
    e.len = 5;
    e.addr3 = (uintptr_t)"file";
    int set = one(&r, &e);
    e.op_flags = XATTR_CREATE;
    int exists = one(&r, &e);
    e.op_flags = 8;
    int bad_flags = one(&r, &e);
    e.op_flags = 0;
    e.flags = IOSQE_FIXED_FILE;
    int fixed = one(&r, &e);
    e.flags = 0;
    e.addr3 = (uintptr_t)"";
    int empty = one(&r, &e);
    e.addr3 = (uintptr_t)"missing";
    int missing = one(&r, &e);
    char got[16] = {0};
    e = entry(IORING_OP_GETXATTR, 0, 0);
    e.addr = (uintptr_t)"user.uring";
    e.off = (uintptr_t)got;
    e.len = sizeof got;
    e.addr3 = (uintptr_t)"file";
    int read_back = one(&r, &e);
    e.len = 2;
    int small = one(&r, &e);
    e.len = 0;
    int size = one(&r, &e);
    e.len = sizeof got;
    e.op_flags = 1;
    int get_flags = one(&r, &e);
    e.op_flags = 0;
    e.addr = (uintptr_t)"user.none";
    int none = one(&r, &e);
    e.addr = (uintptr_t)"other.uring";
    int ns = one(&r, &e);
    long s_exists = sys(setxattr("file", "user.uring", value, 5, XATTR_CREATE));
    long s_flags = sys(setxattr("file", "user.uring", value, 5, 8));
    long s_empty = sys(setxattr("", "user.uring", value, 5, 0));
    long s_missing = sys(setxattr("missing", "user.uring", value, 5, 0));
    long s_read = sys(getxattr("file", "user.uring", got, sizeof got));
    long s_small = sys(getxattr("file", "user.uring", got, 2));
    long s_size = sys(getxattr("file", "user.uring", NULL, 0));
    long s_none = sys(getxattr("file", "user.none", got, sizeof got));
    long s_ns = sys(getxattr("file", "other.uring", got, sizeof got));
    printf("setxattr set=%d exists=%d/%ld flags=%d/%ld fixed=%d empty=%d/%ld missing=%d/%ld\n", set,
           exists, s_exists, bad_flags, s_flags, fixed, empty, s_empty, missing, s_missing);
    printf("getxattr read=%d/%ld value=%s small=%d/%ld size=%d/%ld flags=%d none=%d/%ld "
           "namespace=%d/%ld\n",
           read_back, s_read, got, small, s_small, size, s_size, get_flags, none, s_none, ns, s_ns);
    /* On an open file, by descriptor and by registered slot. */
    int slots[1] = {fd};
    if (syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, slots, 1L)) return 85;
    int fset[2], fget[2];
    char fgot[2][16] = {{0}};
    for (int fixed_file = 0; fixed_file < 2; fixed_file++) {
        e = entry(IORING_OP_FSETXATTR, fixed_file ? 0 : fd, fixed_file ? IOSQE_FIXED_FILE : 0);
        e.addr = (uintptr_t)(fixed_file ? "user.fixed" : "user.plain");
        e.off = (uintptr_t)value;
        e.len = 5;
        fset[fixed_file] = one(&r, &e);
        e = entry(IORING_OP_FGETXATTR, fixed_file ? 0 : fd, fixed_file ? IOSQE_FIXED_FILE : 0);
        e.addr = (uintptr_t)(fixed_file ? "user.fixed" : "user.plain");
        e.off = (uintptr_t)fgot[fixed_file];
        e.len = sizeof fgot[fixed_file];
        fget[fixed_file] = one(&r, &e);
    }
    e = entry(IORING_OP_FGETXATTR, fd, 0);
    e.addr = (uintptr_t)"user.plain";
    e.op_flags = 1;
    int fget_flags = one(&r, &e);
    e.op_flags = 0;
    e.fd = 999;
    int fget_bad = one(&r, &e);
    e = entry(IORING_OP_FSETXATTR, fd, 0);
    e.addr = (uintptr_t)"user.plain";
    e.off = (uintptr_t)value;
    e.len = 5;
    e.op_flags = XATTR_CREATE;
    int fset_exists = one(&r, &e);
    char seen[16] = {0};
    long s_fget = sys(fgetxattr(fd, "user.fixed", seen, sizeof seen));
    long s_fget_bad = sys(fgetxattr(999, "user.plain", seen, sizeof seen));
    long s_fset_exists = sys(fsetxattr(fd, "user.plain", value, 5, XATTR_CREATE));
    printf("fxattr set=%d,%d get=%d,%d/%ld values=%s,%s flags=%d bad=%d/%ld exists=%d/%ld\n",
           fset[0], fset[1], fget[0], fget[1], s_fget, fgot[0], fgot[1], fget_flags, fget_bad,
           s_fget_bad, fset_exists, s_fset_exists);
    /* The name is read as the request is prepared: a read before it in its
     * link that rewrites it does not change the name it uses. */
    if (fsetxattr(fd, "user.a", "A", 1, 0) || fsetxattr(fd, "user.b", "B", 1, 0)) return 87;
    int names[2];
    if (pipe(names) || write(names[1], "user.b", 7) != 7) return 88;
    char name[8] = "user.a", linked[4] = {0};
    e = entry(IORING_OP_READ, names[0], IOSQE_IO_LINK);
    e.addr = (uintptr_t)name;
    e.len = 7;
    struct sqe get = entry(IORING_OP_FGETXATTR, fd, 0);
    get.addr = (uintptr_t)name;
    get.off = (uintptr_t)linked;
    get.len = sizeof linked;
    get.user_data = 2;
    uint32_t tail = *at(&r, r.p.sq_off.tail);
    struct sqe both[2] = {e, get};
    for (int i = 0; i < 2; i++) {
        uint32_t slot = (tail + i) & *at(&r, r.p.sq_off.ring_mask);
        r.sqes[slot] = both[i];
        at(&r, r.p.sq_off.array)[slot] = slot;
    }
    __atomic_store_n(at(&r, r.p.sq_off.tail), tail + 2, __ATOMIC_RELEASE);
    long linked_submitted =
        syscall(SYS_io_uring_enter, r.fd, 2L, 2L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    uint32_t head = *at(&r, r.p.cq_off.head);
    struct cqe *cqes = (struct cqe *)(r.sq + r.p.cq_off.cqes);
    int read_res = cqes[head & *at(&r, r.p.cq_off.ring_mask)].res;
    int get_res = cqes[(head + 1) & *at(&r, r.p.cq_off.ring_mask)].res;
    __atomic_store_n(at(&r, r.p.cq_off.head), head + 2, __ATOMIC_RELEASE);
    printf("linked-name submitted=%ld read=%d get=%d value=%s name=%s\n", linked_submitted,
           read_res, get_res, linked, name);
    /* The value of a set too: a read before it that rewrites it does not
     * change the value it sets. */
    char set_value[4] = "old", seen_value[4] = {0};
    if (write(names[1], "new", 3) != 3) return 89;
    e = entry(IORING_OP_READ, names[0], IOSQE_IO_LINK);
    e.addr = (uintptr_t)set_value;
    e.len = 3;
    struct sqe setter = entry(IORING_OP_FSETXATTR, fd, 0);
    setter.addr = (uintptr_t)"user.v";
    setter.off = (uintptr_t)set_value;
    setter.len = 3;
    setter.user_data = 2;
    tail = *at(&r, r.p.sq_off.tail);
    struct sqe pair[2] = {e, setter};
    for (int i = 0; i < 2; i++) {
        uint32_t slot = (tail + i) & *at(&r, r.p.sq_off.ring_mask);
        r.sqes[slot] = pair[i];
        at(&r, r.p.sq_off.array)[slot] = slot;
    }
    __atomic_store_n(at(&r, r.p.sq_off.tail), tail + 2, __ATOMIC_RELEASE);
    long value_submitted =
        syscall(SYS_io_uring_enter, r.fd, 2L, 2L, (long)IORING_ENTER_GETEVENTS, NULL, 0L);
    head = *at(&r, r.p.cq_off.head);
    int value_read = cqes[head & *at(&r, r.p.cq_off.ring_mask)].res;
    int value_set = cqes[(head + 1) & *at(&r, r.p.cq_off.ring_mask)].res;
    __atomic_store_n(at(&r, r.p.cq_off.head), head + 2, __ATOMIC_RELEASE);
    long seen_len = fgetxattr(fd, "user.v", seen_value, 3);
    printf("linked-value submitted=%ld read=%d set=%d seen=%ld/%.3s buffer=%.3s\n",
           value_submitted, value_read, value_set, seen_len, seen_value, set_value);
    /* sync_file_range: the range, the flags, the file's type. */
    int fds[2];
    if (pipe(fds)) return 86;
    struct {
        int fd;
        uint8_t fixed;
        uint64_t off;
        uint32_t len, flags;
    } ranges[] = {{fd, 0, 0, 4096, 2}, {0, 1, 0, 0, 7}, {fd, 0, 0, 0, 8},
                  {fd, 0, -1ULL, 0, 0}, {fds[0], 0, 0, 0, 0}, {999, 0, 0, 0, 0}};
    printf("sync_file_range");
    for (unsigned i = 0; i < sizeof ranges / sizeof ranges[0]; i++) {
        e = entry(IORING_OP_SYNC_FILE_RANGE, ranges[i].fd, ranges[i].fixed ? IOSQE_FIXED_FILE : 0);
        e.off = ranges[i].off;
        e.len = ranges[i].len;
        e.op_flags = ranges[i].flags;
        int uring = one(&r, &e);
        long call = sys(syscall(SYS_sync_file_range, ranges[i].fixed ? fd : ranges[i].fd,
                                (long)ranges[i].off, (long)ranges[i].len, (long)ranges[i].flags));
        printf(" %d/%ld", uring, call);
    }
    e = entry(IORING_OP_SYNC_FILE_RANGE, fd, 0);
    e.addr = 1;
    printf(" addr=%d\n", one(&r, &e));
    unlink("file");
    chdir("/");
    rmdir(dir);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "uring-install")) return case_install();
    if (!strcmp(mode, "uring-bind-listen")) return case_bind_listen();
    if (!strcmp(mode, "uring-xattr")) return case_xattr();
    return 99;
}
