/* What io_uring does on Linux master and not on every older kernel CI has, for
 * cases marked `latest`: modes "uring-latest-fixed" (registered buffers with
 * plain sends and receives), "uring-latest-provided" (what a receive uses of
 * provided buffers) and "uring-latest-rest"; and "uring-provided-zero", an
 * ordinary case, with what every 7.0 kernel in CI does alike.
 * Each wait has a limit, as an older kernel may never complete a request. It
 * starts as root, in a network namespace of its own with `lo` up. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* <linux/netlink.h> and <linux/io_uring.h>, which musl has not. */
struct nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type, nlmsg_flags;
    uint32_t nlmsg_seq, nlmsg_pid;
};
#define NLM_F_REQUEST 1
#define NETLINK_ROUTE 0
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
    uint16_t buf_index, personality;
    union {
        uint32_t file_index, optlen;
        struct {
            uint16_t addr_len, pad3;
        };
    };
    uint64_t addr3, pad2;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
enum { NOP, READV, WRITEV, FSYNC, CANCEL = 14, READ = 22, SEND = 26, RECV, PROVIDE = 31,
       MKDIR = 37, SEND_ZC = 47, SENDMSG_ZC, FUTEX_WAIT = 51 };
enum { LINK = 1 << 2, SELECT = 1 << 5 };
enum { POLL_FIRST = 1, MULTISHOT = 2, FIXED = 4, BUNDLE = 16, VECTORIZED = 32 };
enum { BUFFERS2 = 15, UPDATE2, PBUF_RING = 22, PBUF_STATUS = 26 };

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct params p;
};
static struct ring r;

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

static void setup(struct ring *r) {
    memset(&r->p, 0, sizeof r->p);
    r->fd = (int)syscall(SYS_io_uring_setup, 16L, &r->p);
    size_t sq_len = r->p.sq_off.array + r->p.sq_entries * 4;
    size_t cq_len = r->p.cq_off.cqes + r->p.cq_entries * sizeof(struct cqe);
    r->sq = mmap(NULL, sq_len > cq_len ? sq_len : cq_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
                 0);
    r->sqes = mmap(NULL, r->p.sq_entries * sizeof(struct sqe), PROT_READ | PROT_WRITE, MAP_SHARED,
                   r->fd, 0x10000000);
    if (r->fd < 0 || r->sq == MAP_FAILED || r->sqes == MAP_FAILED) _exit(81);
}

static void push(struct sqe e) {
    uint32_t tail = *at(&r, r.p.sq_off.tail);
    uint32_t slot = tail & *at(&r, r.p.sq_off.ring_mask);
    r.sqes[slot] = e;
    at(&r, r.p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(&r, r.p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

static uint32_t waiting(void) {
    return __atomic_load_n(at(&r, r.p.cq_off.tail), __ATOMIC_ACQUIRE) - *at(&r, r.p.cq_off.head);
}

/* Submits what was pushed and waits for `wait` completions, at most 5 s, and
 * once that ran out, which it does not on master, at most 50 ms. */
static long enter(unsigned wait) {
    static int late;
    struct timespec limit = {late ? 0 : 5, late ? 50000000 : 0};
    struct {
        uint64_t sigmask;
        uint32_t sigmask_size, min_wait;
        uint64_t ts;
    } arg = {0, 0, 0, (uintptr_t)&limit};
    unsigned submit = *at(&r, r.p.sq_off.tail) - *at(&r, r.p.sq_off.head);
    long n = syscall(SYS_io_uring_enter, r.fd, submit, wait, 1L | 1L << 3, &arg, sizeof arg);
    n = n < 0 ? -errno : n;
    if (waiting() < wait) late = 1;
    return n;
}

/* Submits, waits and prints the completions there are: "user_data:res/flags",
 * the flags with the buffer's ID. */
static void run(const char *label, unsigned wait) {
    long n = enter(wait);
    uint32_t head = *at(&r, r.p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(&r, r.p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r.sq + r.p.cq_off.cqes);
    printf("%s: %ld", label, n);
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(&r, r.p.cq_off.ring_mask)];
        printf(" %llu:%d/%#x", (unsigned long long)c->user_data, c->res, c->flags);
    }
    printf("\n");
    __atomic_store_n(at(&r, r.p.cq_off.head), head, __ATOMIC_RELEASE);
}

/* Submits, waits and drops the completions: every kernel gives these alike. */
static void quiet(unsigned wait) {
    enter(wait);
    __atomic_store_n(at(&r, r.p.cq_off.head), __atomic_load_n(at(&r, r.p.cq_off.tail), __ATOMIC_ACQUIRE),
                     __ATOMIC_RELEASE);
}

static void one(const char *label, struct sqe e) {
    push(e);
    run(label, 1);
}

static long reg(int fd, unsigned opcode, void *arg, unsigned nr) {
    long n = syscall(SYS_io_uring_register, (long)fd, opcode, arg, nr);
    return n < 0 ? -errno : n;
}

static char page[2][4096] __attribute__((aligned(4096)));
static const char data[] = "abcdefghijklmnopqrstuvwxyz";

static void put(int fd, size_t n) {
    if (send(fd, data, n, 0) != (ssize_t)n) _exit(82);
}

/* What `fd` has waiting. */
static void rest(const char *label, int fd) {
    char got[64];
    ssize_t n = recv(fd, got, sizeof got, MSG_DONTWAIT);
    printf("%s rest: %zd", label, n < 0 ? -errno : n);
    if (n > 0) printf(" %.*s", (int)n, got);
    printf("\n");
}

static struct sqe io(int op, int fd, const void *addr, uint32_t len, uint16_t ioprio, uint64_t id) {
    struct sqe e = {.opcode = op, .fd = fd, .addr = (uintptr_t)addr, .len = len, .ioprio = ioprio,
                    .user_data = id};
    return e;
}

static struct sqe fixed(int op, int fd, const void *addr, uint32_t len, uint16_t index,
                        uint16_t more) {
    struct sqe e = io(op, fd, addr, len, FIXED | more, 1);
    e.buf_index = index;
    return e;
}

/* A sent message of each kind of socket, from and to a registered buffer. */
static void pair(const char *kind, int from, int to) {
    char label[64];
    memcpy(page[0] + 100, data, 26);
    memset(page[1], '.', 64);
    snprintf(label, sizeof label, "%s send", kind);
    one(label, fixed(SEND, from, page[0] + 102, 9, 0, 0));
    snprintf(label, sizeof label, "%s recv", kind);
    one(label, fixed(RECV, to, page[1] + 3, 20, 1, 0));
    printf("%s got: %.32s\n", kind, page[1]);
    put(from, 12);
    memset(page[1], '.', 64);
    snprintf(label, sizeof label, "%s recv short", kind);
    struct sqe e = fixed(RECV, to, page[1] + 3, 5, 1, 0);
    e.op_flags = MSG_TRUNC;
    one(label, e);
    /* TCP drops what it truncates, so there is nothing to see. */
    if (strcmp(kind, "tcp")) printf("%s got short: %.32s\n", kind, page[1]);
    rest(kind, to);
}

static void fixed_buffers(void) {
    struct iovec iov[3] = {{page[0], 4096}, {page[1], 4096}, {NULL, 0}};
    uint64_t tags[3] = {70, 71, 0};
    struct {
        uint32_t nr, flags;
        uint64_t resv2, data, tags;
    } buffers = {3, 0, 0, (uintptr_t)iov, (uintptr_t)tags};
    int sv[2], gram[2], tcp[2], udp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || socketpair(AF_UNIX, SOCK_DGRAM, 0, gram))
        _exit(83);
    one("send no table", fixed(SEND, sv[0], page[0], 4, 0, 0));
    if (reg(r.fd, BUFFERS2, &buffers, sizeof buffers)) _exit(88);

    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof a;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    bind(listener, (void *)&a, sizeof a);
    listen(listener, 1);
    getsockname(listener, (void *)&a, &len);
    tcp[0] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(tcp[0], (void *)&a, sizeof a)) _exit(84);
    tcp[1] = accept(listener, NULL, NULL);
    udp[0] = socket(AF_INET, SOCK_DGRAM, 0);
    udp[1] = socket(AF_INET, SOCK_DGRAM, 0);
    a.sin_port = 0;
    bind(udp[1], (void *)&a, sizeof a);
    getsockname(udp[1], (void *)&a, &len);
    if (connect(udp[0], (void *)&a, sizeof a)) _exit(85);

    pair("stream", sv[0], sv[1]);
    pair("datagram", gram[0], gram[1]);
    pair("tcp", tcp[0], tcp[1]);
    pair("udp", udp[0], udp[1]);

    /* RTM_GETLINK of lo, whose answer's length and type are printed. */
    int nl = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    struct nlmsghdr *h = (void *)page[0];
    memset(page[0], 0, 64);
    *h = (struct nlmsghdr){32, 18, NLM_F_REQUEST, 1, 0};
    ((int *)(h + 1))[1] = 1;
    one("netlink send", fixed(SEND, nl, page[0], 32, 0, 0));
    push(fixed(RECV, nl, page[1], 4096, 1, 0));
    enter(1);
    uint32_t head = *at(&r, r.p.cq_off.head);
    struct cqe *c = (struct cqe *)(r.sq + r.p.cq_off.cqes) + (head & *at(&r, r.p.cq_off.ring_mask));
    h = (void *)page[1];
    printf("netlink recv: whole=%d type=%d\n", c->res == (int)h->nlmsg_len, h->nlmsg_type);
    quiet(0);

    one("slot empty", fixed(SEND, sv[0], page[0], 4, 2, 0));
    one("slot past", fixed(SEND, sv[0], page[0], 4, 3, 0));
    one("range past", fixed(SEND, sv[0], page[0] + 4090, 8, 0, 0));
    one("range before", fixed(RECV, sv[1], page[1] - 1, 4, 1, 0));
    one("range other", fixed(SEND, sv[0], page[1], 4, 0, 0));
    one("range none", fixed(SEND, sv[0], page[0], 0, 0, 0));
    one("not socket", fixed(SEND, r.fd, page[0], 4, 2, 0));
    one("not socket recv", fixed(RECV, 0, page[0], 4, 2, 0));

    struct msghdr msg;
    struct sqe e;
    /* One that waits holds its buffer: its tag comes after it. */
    memset(page[1], '.', 64);
    push(fixed(RECV, sv[1], page[1], 8, 1, 0));
    run("waits", 0);
    reg(r.fd, 1, NULL, 0);
    run("unregistered", 0);
    put(sv[0], 6);
    run("received", 2);
    printf("waited got: %.16s\n", page[1]);

    /* With IORING_RECVSEND_POLL_FIRST it looks once the socket is ready. */
    push(fixed(RECV, sv[1], page[1], 8, 1, POLL_FIRST));
    run("poll first", 0);
    if (reg(r.fd, BUFFERS2, &buffers, sizeof buffers)) _exit(88);
    put(sv[0], 6);
    run("poll first received", 1);

    /* MSG_WAITALL goes on in the buffer. */
    memset(page[1], '.', 64);
    e = fixed(RECV, sv[1], page[1] + 1, 10, 1, 0);
    e.op_flags = MSG_WAITALL;
    push(e);
    run("waitall", 0);
    put(sv[0], 4);
    quiet(0);
    put(sv[0], 8);
    run("waitall whole", 1);
    printf("waitall got: %.16s\n", page[1]);
    rest("waitall", sv[1]);

    /* The zero-copy sends: the notification's addr3, iovecs in a registered
     * buffer, and a message's buffer looked for after its socket. */
    e = io(SEND_ZC, udp[0], data, 4, 0, 5);
    e.addr3 = 0x123456789;
    push(e);
    run("zc addr3", 2);
    struct iovec parts[2] = {{page[0] + 100, 3}, {page[0] + 110, 4}};
    memcpy(page[0] + 100, data, 26);
    push(fixed(SEND_ZC, udp[0], parts, 2, 0, VECTORIZED));
    run("zc vectored", 2);
    parts[1].iov_base = page[1];
    push(fixed(SEND_ZC, udp[0], parts, 2, 0, VECTORIZED));
    run("zc vectored outside", 2);
    msg = (struct msghdr){.msg_iov = parts, .msg_iovlen = 1};
    push(fixed(SENDMSG_ZC, r.fd, &msg, 1, 9, 0));
    run("zc message no socket", 2);
    char skipped[8];
    recv(udp[1], skipped, sizeof skipped, MSG_DONTWAIT);
    rest("zc", udp[1]);
    reg(r.fd, 1, NULL, 0);
    quiet(2);
    int fds[] = {sv[0], sv[1], gram[0], gram[1], tcp[0], tcp[1], udp[0], udp[1], nl, listener};
    for (unsigned i = 0; i < sizeof fds / sizeof *fds; i++) close(fds[i]);
}

struct buf {
    uint64_t addr;
    uint32_t len;
    uint16_t bid, tail;
};
static char into[512];

/* A ring `bgid` of `count` buffers of `len` bytes, IDs from 10. */
static struct buf *buffers(uint16_t bgid, uint16_t flags, uint32_t len, uint16_t count) {
    struct buf *b = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct {
        uint64_t addr;
        uint32_t entries;
        uint16_t bgid, flags;
        uint32_t min_left, resv[5];
    } arg = {(uintptr_t)b, 8, bgid, flags, 0, {0}};
    for (int i = 0; i < count; i++) {
        b[i].addr = (uintptr_t)into + 32 * i;
        b[i].len = len;
        b[i].bid = 10 + i;
    }
    long n = reg(r.fd, PBUF_RING, &arg, 1);
    if (n) _exit(86);
    __atomic_store_n(&b[0].tail, count, __ATOMIC_RELEASE);
    memset(into, '.', sizeof into);
    return b;
}

static void head(const char *label, uint16_t bgid, struct buf *b) {
    uint32_t status[10] = {bgid};
    long n = reg(r.fd, PBUF_STATUS, status, 1);
    printf("%s head: %ld %u", label, n, status[1]);
    for (int i = 0; b && i < 2; i++)
        printf(" %d+%u", b[i].len ? (int)(b[i].addr - (uintptr_t)into) : -1, b[i].len);
    printf("\n");
}

static struct sqe select_(int fd, uint16_t bgid, uint32_t len, uint32_t flags, uint16_t ioprio) {
    struct sqe e = io(RECV, fd, 0, len, ioprio, 1);
    e.flags = SELECT;
    e.op_flags = flags;
    e.buf_index = bgid;
    return e;
}

static void provide(int count, void *addr, uint32_t len, uint16_t bgid, uint16_t bid) {
    struct sqe e = io(PROVIDE, count, addr, len, 0, 9);
    e.off = bid;
    e.buf_index = bgid;
    push(e);
    quiet(1);
}

static void provided_buffers(void) {
    int sv[2];
    struct sqe e, nop = {.user_data = 2};
    struct buf *b;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) _exit(83);
    /* MSG_WAITALL that filled a buffer in part ends short (8444de681a17). */
    b = buffers(1, 2, 10, 2);
    put(sv[0], 2);
    e = select_(sv[1], 1, 0, MSG_WAITALL, 0);
    e.flags |= LINK;
    push(e);
    push(nop);
    run("inc waitall", 2);
    put(sv[0], 2);
    e.ioprio = BUNDLE;
    push(e);
    push(nop);
    run("inc bundle waitall", 2);
    head("inc bundle waitall", 1, b);
    struct iovec one_ = {NULL, 0};
    struct msghdr msg = {.msg_iov = &one_, .msg_iovlen = 1};
    put(sv[0], 2);
    e = io(10, sv[1], &msg, 1, 0, 1);
    e.flags = SELECT | LINK;
    e.op_flags = MSG_WAITALL;
    e.buf_index = 1;
    push(e);
    push(nop);
    run("inc message waitall", 2);
    head("inc message waitall", 1, b);
    b = buffers(2, 0, 4, 4);
    put(sv[0], 2);
    e = select_(sv[1], 2, 8, MSG_WAITALL, BUNDLE);
    e.flags |= LINK;
    push(e);
    push(nop);
    run("bundle waitall", 2);
    head("bundle waitall", 2, b);
    put(sv[0], 6);
    push(e);
    push(nop);
    run("bundle waitall more", 2);
    head("bundle waitall more", 2, b);

    /* A bundle's second try: IORING_CQE_F_BUF_MORE is the last one's. */
    b = buffers(4, 2, 16, 1);
    put(sv[0], 10);
    one("retry more", select_(sv[1], 4, 4, 0, BUNDLE));
    head("retry more", 4, b);
    put(sv[0], 8);
    one("retry used up", select_(sv[1], 4, 4, 0, BUNDLE));
    head("retry used up", 4, b);
    rest("retry", sv[1]);

    /* A multishot one goes on while its last buffer has some left. */
    b = buffers(5, 2, 8, 1);
    push(select_(sv[1], 5, 0, 0, BUNDLE | MULTISHOT));
    quiet(0);
    put(sv[0], 4);
    run("multishot part", 1);
    put(sv[0], 4);
    run("multishot used up", 1);

    /* The limit counts each byte once. */
    provide(4, into, 4, 7, 20);
    put(sv[0], 10);
    e = select_(sv[1], 7, 0, 0, BUNDLE | MULTISHOT);
    e.optlen = 6;
    one("limit", e);
    rest("limit", sv[1]);
    provide(6, into, 4, 10, 60);
    put(sv[0], 6);
    e = select_(sv[1], 10, 0, 0, BUNDLE | MULTISHOT);
    e.optlen = 14;
    push(e);
    run("limit once", 1);
    put(sv[0], 6);
    run("limit once more", 1);
    put(sv[0], 2);
    run("limit once last", 1);
    rest("limit once", sv[1]);

    /* One with a length, and one that left a buffer out, try once. */
    provide(3, into, 4, 8, 30);
    put(sv[0], 8);
    push(select_(sv[1], 8, 4, 0, BUNDLE | MULTISHOT));
    run("length", 2);
    put(sv[0], 4);
    run("length last", 1);
    b = buffers(6, 0, 4, 3);
    put(sv[0], 8);
    one("left out", select_(sv[1], 6, 6, 0, BUNDLE));
    head("left out", 6, NULL);
    rest("left out", sv[1]);

    /* A second try that fails ends it with the first's bytes. */
    char *hole = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    provide(1, into, 4, 9, 50);
    provide(1, hole, 4, 9, 51);
    provide(1, into + 8, 4, 9, 52);
    put(sv[0], 8);
    one("second fails", select_(sv[1], 9, 0, 0, BUNDLE | MULTISHOT));
    one("after it", select_(sv[1], 9, 0, MSG_DONTWAIT, 0));

    /* A ring's buffer outside the user half. */
    b[1].addr = 1ULL << 63;
    put(sv[0], 4);
    one("outside", select_(sv[1], 6, 0, MSG_DONTWAIT, 0));
    int p[2];
    if (pipe(p) || write(p[1], data, 4) != 4) _exit(87);
    e = io(READ, p[0], 0, 4, 0, 1);
    e.off = -1;
    e.flags = SELECT;
    e.buf_index = 6;
    one("outside read", e);
}

/* Datagrams longer than their buffer, and buffers at address 0, which are
 * none: a completion names one that is gone, and a message's the ring's too. */
static void provided_zero(void) {
    int sv[2], gram[2], p[2];
    struct sqe e;
    struct buf *b;
    struct iovec one_ = {NULL, 0};
    struct msghdr msg = {.msg_iov = &one_, .msg_iovlen = 1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || socketpair(AF_UNIX, SOCK_DGRAM, 0, gram) ||
        pipe(p) || write(p[1], data, 4) != 4)
        _exit(83);
    b = buffers(3, 2, 4, 4);
    put(gram[0], 10);
    one("truncated", select_(gram[1], 3, 0, MSG_TRUNC, 0));
    head("truncated", 3, b);

    /* On a ring that made no bundle of several buffers before. */
    struct ring first = r;
    setup(&r);
    b = buffers(3, 2, 4, 4);
    put(gram[0], 10);
    one("truncated bundle first", select_(gram[1], 3, 0, MSG_TRUNC, BUNDLE));
    head("truncated bundle first", 3, b);
    close(r.fd);
    r = first;

    b = buffers(6, 0, 4, 3);
    put(sv[0], 4);
    b[0].addr = 1ULL << 63;
    one("outside bundle", select_(sv[1], 6, 0, MSG_DONTWAIT, BUNDLE));
    head("outside bundle", 6, NULL);
    b[0].addr = 0;
    b[1].addr = 0;
    one("at zero", select_(sv[1], 6, 0, MSG_DONTWAIT, 0));
    head("at zero", 6, NULL);
    int fd = memfd_create("file", 0);
    if (write(fd, data, 8) != 8) _exit(87);
    e = io(READ, fd, 0, 4, 0, 1);
    e.flags = SELECT;
    e.buf_index = 6;
    one("at zero file", e);
    head("at zero file", 6, NULL);
    provide(1, 0, 4, 11, 60);
    provide(1, 0, 4, 11, 61);
    provide(1, 0, 4, 11, 62);
    one("provided at zero", select_(sv[1], 11, 0, MSG_DONTWAIT, 0));
    e.buf_index = 11;
    one("provided at zero file", e);
    struct sqe m = io(10, sv[1], &msg, 1, 0, 1);
    m.flags = SELECT;
    m.op_flags = MSG_DONTWAIT;
    m.buf_index = 11;
    one("provided at zero message", m);
    m.ioprio = MULTISHOT;
    one("provided at zero messages", m);
    b[2].addr = 0;
    m.ioprio = 0;
    m.buf_index = 6;
    one("at zero message", m);
    head("at zero message", 6, NULL);
    e = io(READ, p[0], 0, 4, 0, 1);
    e.off = -1;
    e.flags = SELECT;
    e.buf_index = 6;
    one("at zero pipe", e);
    head("at zero pipe", 6, NULL);
    e = io(49, p[0], 0, 0, 0, 1);
    e.off = -1;
    e.flags = SELECT;
    e.buf_index = 6;
    one("at zero multishot", e);
    head("at zero multishot", 6, NULL);
    provide(1, 0, 4, 12, 63);
    e.buf_index = 12;
    one("provided at zero multishot", e);
    e = io(READ, p[0], 0, 4, 0, 1);
    e.off = -1;
    e.flags = SELECT;
    e.buf_index = 12;
    one("provided at zero pipe", e);
    one("provided at zero gone", e);
    b[2].addr = (uintptr_t)into + 64;
    provide(1, into, 4, 11, 61);
    one("provided after zero", select_(sv[1], 11, 0, MSG_DONTWAIT, 0));
    e = io(31 + 1, 5, 0, 0, 0, 3);
    e.buf_index = 11;
    push(e);
    quiet(1);
    one("at zero bundle", select_(sv[1], 6, 0, MSG_DONTWAIT, BUNDLE));
}

static void mapped(const char *label, long offset) {
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, r.fd, offset);
    printf("%s: %d\n", label, m == MAP_FAILED ? errno : 0);
}

static void others(void) {
    struct sqe e, nop = {.user_data = 2};
    mapped("map past", 0x20000000);
    mapped("map no group", 0x80000000L | 9 << 16);
    mapped("map no region", 0x80000000L);

    uint64_t tags[1] = {0};
    struct {
        uint32_t offset, flags;
        uint64_t data, tags;
        uint32_t nr, resv2;
    } up = {0, 2, 0, (uintptr_t)tags, 1, 0};
    printf("update extended: %ld\n", reg(r.fd, UPDATE2, &up, sizeof up));

    /* A slot whose update fails keeps its file. */
    int p[2];
    if (pipe(p) || write(p[1], data, 8) != 8) _exit(87);
    int list[1] = {p[0]};
    if (reg(r.fd, 2, list, 1)) _exit(89);
    struct {
        uint32_t offset, resv;
        uint64_t fds;
    } files = {0, 0, (uintptr_t)list};
    list[0] = 999;
    reg(r.fd, 6, &files, 1);
    char got[16];
    e = io(READ, 0, got, 4, 0, 1);
    e.off = -1;
    e.flags = 1;
    one("slot kept", e);

    /* A cancellation by an operation past the last. */
    int op = 255;
    e = io(CANCEL, 0, 0, op, 0, 1);
    e.op_flags = 1 << 5;
    one("cancel op past", e);

    /* A failed mkdir or fsync fails its link. */
    e = io(MKDIR, AT_FDCWD, "/tmp", 0700, 0, 1);
    e.flags = LINK;
    push(e);
    push(nop);
    run("mkdir link", 2);
    e = io(FSYNC, eventfd(0, 0), 0, 0, 0, 1);
    e.flags = LINK;
    push(e);
    push(nop);
    run("fsync link", 2);

    /* A cancellation counts every futex wait. */
    static uint32_t word;
    for (int i = 0; i < 2; i++) {
        e = io(FUTEX_WAIT, 2 | 128, &word, 0, 0, 3);
        e.addr3 = 0xffffffff;
        push(e);
    }
    quiet(0);
    e = io(CANCEL, 0, (void *)3, 0, 0, 4);
    e.op_flags = 1;
    push(e);
    run("futex cancelled", 3);

    /* A process's requests are cancelled as it ends. */
    int q[2];
    if (pipe(q)) _exit(87);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        push(io(READ, q[0], got, 4, 0, 1));
        syscall(SYS_io_uring_enter, r.fd, 1L, 0L, 0L, NULL, 0L);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    run("process exited", 1);

    /* Descriptor -1 is held to the task's own restrictions. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        struct {
            uint16_t flags, nr;
            uint32_t resv[3];
            struct {
                uint16_t opcode;
                uint8_t op, resv;
                uint32_t resv2[3];
            } res[1];
        } task = {0, 1, {0}, {{0, 0, 0, {0}}}};
        if (reg(-1, 11, &task, 1)) _exit(91);
        /* IORING_REGISTER_QUERY, where the restrictions allow only opcode 0. */
        printf("task query: %ld\n", reg(-1, 35, NULL, 0));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, &status, 0);
    if (status) _exit(90);
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(50);
    if (unshare(CLONE_NEWNET)) return 80;
    struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (ioctl(s, SIOCSIFFLAGS, &ifr)) return 80;
    close(s);
    setup(&r);
    if (!strcmp(argv[1], "uring-latest-fixed")) fixed_buffers();
    else if (!strcmp(argv[1], "uring-latest-provided")) provided_buffers();
    else if (!strcmp(argv[1], "uring-latest-rest")) others();
    else if (!strcmp(argv[1], "uring-provided-zero")) provided_zero();
    else return 99;
    return 0;
}
