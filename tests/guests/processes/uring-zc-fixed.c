/* IORING_RECVSEND_FIXED_BUF: IORING_OP_SEND_ZC and _SENDMSG_ZC send from a
 * registered buffer's pages, whatever is mapped there by then. What lies
 * outside the buffer is EFAULT. A send that waits keeps the buffer it
 * found when its slot gets another or the table goes, and the buffer's tag
 * posts after the notification; with IORING_RECVSEND_POLL_FIRST a send
 * looks for its buffer once its socket is ready. A datagram of more than
 * 17 pieces of pages (MAX_SKB_FRAGS), of a registered buffer or not, is
 * EMSGSIZE. It runs in a network namespace of its own, with `lo` up. What
 * Linux master changed after 7.0 is not here: iovecs with
 * IORING_OP_SEND_ZC, and when a message looks for its buffer. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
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
    uint16_t addr_len, pad3;
    uint64_t addr3, pad2;
};
struct cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
#define IORING_RECVSEND_POLL_FIRST (1 << 0)
#define IORING_RECVSEND_FIXED_BUF (1 << 2)
#define IORING_SEND_ZC_REPORT_USAGE (1 << 3)
#define IORING_OP_SEND_ZC 47
#define IORING_OP_SENDMSG_ZC 48
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_BUFFERS 0
#define IORING_UNREGISTER_BUFFERS 1
#define IORING_REGISTER_BUFFERS2 15
#define IORING_REGISTER_BUFFERS_UPDATE 16
#define PAGE 4096UL

struct ring {
    int fd;
    char *sq;
    struct sqe *sqes;
    struct io_uring_params p;
};

static uint32_t *at(struct ring *r, uint32_t off) { return (uint32_t *)(r->sq + off); }

struct rsrc_register {
    uint32_t nr, flags;
    uint64_t resv2, data, tags;
};
struct rsrc_update2 {
    uint32_t offset, resv;
    uint64_t data, tags;
    uint32_t nr, resv2;
};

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

static void push(struct ring *r, const struct sqe *e) {
    uint32_t tail = *at(r, r->p.sq_off.tail);
    uint32_t slot = tail & *at(r, r->p.sq_off.ring_mask);
    r->sqes[slot] = *e;
    at(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(at(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
}

/* Submits what was pushed and waits for `wait` completions, then prints
 * those waiting, in order: "user_data:res", "+more" and "+notif". */
static void run(struct ring *r, const char *label, unsigned submit, unsigned wait) {
    long n = syscall(SYS_io_uring_enter, r->fd, submit, wait, (long)IORING_ENTER_GETEVENTS, NULL,
                     0L);
    uint32_t head = *at(r, r->p.cq_off.head);
    uint32_t tail = __atomic_load_n(at(r, r->p.cq_off.tail), __ATOMIC_ACQUIRE);
    struct cqe *cqes = (struct cqe *)(r->sq + r->p.cq_off.cqes);
    printf("%s submitted=%ld", label, n < 0 ? -errno : n);
    if (head == tail) printf(" -");
    for (; head != tail; head++) {
        struct cqe *c = &cqes[head & *at(r, r->p.cq_off.ring_mask)];
        printf(" %llu:%d", (unsigned long long)c->user_data, c->res);
        if (c->flags & 2) printf("+more");
        if (c->flags & 8) printf("+notif");
        if (c->flags & ~10u) printf("+%#x", c->flags & ~10u);
    }
    printf("\n");
    __atomic_store_n(at(r, r->p.cq_off.head), head, __ATOMIC_RELEASE);
}

static struct sqe send_zc(int fd, const void *at, uint32_t len) {
    struct sqe e = {.opcode = IORING_OP_SEND_ZC, .ioprio = IORING_RECVSEND_FIXED_BUF, .fd = fd,
                    .addr = (uintptr_t)at, .len = len, .user_data = 1};
    return e;
}

static struct sqe sendmsg_zc(int fd, const struct msghdr *msg) {
    struct sqe e = {.opcode = IORING_OP_SENDMSG_ZC, .ioprio = IORING_RECVSEND_FIXED_BUF, .fd = fd,
                    .addr = (uintptr_t)msg, .user_data = 2};
    return e;
}

/* What `fd` gets within a tenth of a second, up to 64 bytes: a notification
 * can post just before its bytes arrive. */
static void received(int fd, const char *label) {
    char got[64];
    struct pollfd p = {.fd = fd, .events = POLLIN};
    poll(&p, 1, 100);
    ssize_t n = recv(fd, got, sizeof got, MSG_DONTWAIT);
    printf("%s received=%zd", label, n < 0 ? -errno : n);
    if (n > 0) printf(" %.*s", (int)n, got);
    printf("\n");
}

static void one(struct ring *r, const char *label, struct sqe e, int from) {
    push(r, &e);
    run(r, label, 1, 2);
    if (from >= 0) received(from, label);
}

static int tcp_pair(int *client, int *server) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in where = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof where;
    *client = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(listener, (struct sockaddr *)&where, sizeof where) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&where, &len) ||
        connect(*client, (struct sockaddr *)&where, sizeof where))
        return -1;
    *server = accept(listener, NULL, NULL);
    close(listener);
    return *server < 0 ? -1 : 0;
}

/* Sends till the connection takes no more, and stays so. */
static size_t fill(int fd) {
    static char bytes[1 << 16];
    size_t filled = 0;
    struct pollfd p = {.fd = fd, .events = POLLOUT};
    do {
        ssize_t n;
        while ((n = send(fd, bytes, sizeof bytes, MSG_DONTWAIT)) > 0) filled += (size_t)n;
    } while (poll(&p, 1, 200) > 0);
    return filled;
}

static int drain(int fd, size_t count) {
    static char bytes[1 << 16];
    while (count) {
        ssize_t n = recv(fd, bytes, count < sizeof bytes ? count : sizeof bytes, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        count -= (size_t)n;
    }
    return 0;
}

/* A send on a full connection, whose registered buffer, with tag 31, is
 * replaced by another at the same address, or goes with its table, before
 * the connection drains. */
static int waits(const char *label, int message, uint16_t flags, int unregister) {
    struct ring r;
    int client, server;
    char *page = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || setup(&r) || tcp_pair(&client, &server)) return 90;
    strcpy(page, "old!");
    struct iovec iov = {page, 4};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    uint64_t tag = 31;
    struct rsrc_register table = {.nr = 1, .data = (uintptr_t)&iov, .tags = (uintptr_t)&tag};
    if (syscall(SYS_io_uring_register, r.fd, (long)IORING_REGISTER_BUFFERS2, &table,
                (long)sizeof table))
        return 91;
    size_t filled = fill(client);
    struct sqe e = message ? sendmsg_zc(client, &msg) : send_zc(client, page, 4);
    e.ioprio |= flags;
    push(&r, &e);
    if (syscall(SYS_io_uring_enter, r.fd, 1L, 0L, 0L, NULL, 0L) != 1) return 92;
    if (mmap(page, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) !=
        page)
        return 93;
    strcpy(page, "new!");
    if (unregister) {
        if (syscall(SYS_io_uring_register, r.fd, (long)IORING_UNREGISTER_BUFFERS, NULL, 0L))
            return 94;
    } else {
        struct rsrc_update2 update = {.data = (uintptr_t)&iov, .nr = 1};
        if (syscall(SYS_io_uring_register, r.fd, (long)IORING_REGISTER_BUFFERS_UPDATE, &update,
                    (long)sizeof update) != 1)
            return 95;
    }
    if (drain(server, filled)) return 96;
    run(&r, label, 0, 3);
    received(server, label);
    close(client);
    close(server);
    close(r.fd);
    return 0;
}

/* Messages of `n` pieces, of a registered buffer and then of the caller's
 * memory. None goes on from one page to the next where the one before
 * ended, so that the size of the pages the kernel gave does not count. */
static void pieces(struct ring *r, const char *label, int to, int from, struct iovec *iov, int n) {
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = (size_t)n};
    for (int plain = 0; plain < 2; plain++) {
        char name[40];
        snprintf(name, sizeof name, "%s-%s", label, plain ? "plain" : "fixed");
        struct sqe e = sendmsg_zc(to, &msg);
        e.ioprio = IORING_SEND_ZC_REPORT_USAGE | (plain ? 0 : IORING_RECVSEND_FIXED_BUF);
        one(r, name, e, from);
    }
}

/* `buf` is 32 bytes, 16 on each side of a page's end. */
static int limits(struct ring *r, char *buf, int to, int from, int client, int server) {
    struct iovec iov[18];
    for (int i = 0; i < 18; i++) iov[i] = (struct iovec){buf + i % 15 * 2, 1};
    pieces(r, "pieces-17", to, from, iov, 17);
    pieces(r, "pieces-18", to, from, iov, 18);
    pieces(r, "pieces-tcp", client, server, iov, 18);
    /* The last goes on where the one before ended, with 17 taken. */
    iov[17].iov_base = (char *)iov[16].iov_base + 1;
    pieces(r, "pieces-full", to, from, iov, 18);
    /* Nine bytes one after the other, in one page, and again. */
    for (int i = 0; i < 9; i++) iov[i] = (struct iovec){buf + i, 1};
    for (int i = 9; i < 18; i++) iov[i] = (struct iovec){buf + i - 9, 1};
    pieces(r, "pieces-adjacent", to, from, iov, 18);
    int a = socket(AF_INET6, SOCK_DGRAM, 0), b = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 where = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    socklen_t len = sizeof where;
    if (bind(a, (struct sockaddr *)&where, sizeof where) ||
        getsockname(a, (struct sockaddr *)&where, &len) ||
        connect(b, (struct sockaddr *)&where, sizeof where))
        return 89;
    for (int i = 0; i < 18; i++) iov[i] = (struct iovec){buf + i % 15 * 2, 1};
    pieces(r, "pieces-17-v6", b, a, iov, 17);
    pieces(r, "pieces-18-v6", b, a, iov, 18);
    close(a);
    close(b);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-zc-fixed")) return 99;
    alarm(30);
    if (unshare(CLONE_NEWNET)) return 80;
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int up = socket(AF_INET, SOCK_DGRAM, 0);
    if (ioctl(up, SIOCGIFFLAGS, &ifr)) return 81;
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(up, SIOCSIFFLAGS, &ifr)) return 81;
    struct ring r;
    if (setup(&r)) return 82;
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof to;
    if (bind(a, (struct sockaddr *)&to, sizeof to) ||
        getsockname(a, (struct sockaddr *)&to, &len) ||
        connect(b, (struct sockaddr *)&to, sizeof to))
        return 83;
    char *pages = mmap(NULL, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages == MAP_FAILED) return 84;
    /* No buffer is registered. */
    one(&r, "none", send_zc(b, pages, 4), -1);
    /* The last 16 bytes of a page and the first 16 of the next; then other
     * pages are mapped there. */
    char *buf = pages + PAGE - 16;
    memcpy(buf, "abcdefghijklmnopqrstuvwxyz012345", 32);
    struct iovec table = {buf, 32};
    if (syscall(SYS_io_uring_register, r.fd, (long)IORING_REGISTER_BUFFERS, &table, 1L)) return 85;
    if (mmap(pages, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1,
             0) != pages)
        return 86;
    memset(buf, '-', 32);
    one(&r, "start", send_zc(b, buf, 3), a);
    one(&r, "across", send_zc(b, buf + 14, 4), a);
    one(&r, "end", send_zc(b, buf + 30, 2), a);
    one(&r, "nothing", send_zc(b, buf + 32, 0), a);
    struct sqe e = send_zc(b, buf, 32);
    e.ioprio |= IORING_SEND_ZC_REPORT_USAGE;
    one(&r, "report", e, a);
    e = send_zc(b, buf, 4);
    e.off = (uintptr_t)&to;
    e.addr_len = sizeof to;
    one(&r, "address", e, a);
    one(&r, "before", send_zc(b, buf - 1, 4), a);
    one(&r, "past", send_zc(b, buf + 30, 3), a);
    one(&r, "wraps", send_zc(b, (void *)-1L, 4), a);
    one(&r, "long", send_zc(b, buf, 0x7ffff001), a);
    e = send_zc(b, buf, 4);
    e.buf_index = 1;
    one(&r, "no-slot", e, a);
    struct iovec iov[3] = {{buf + 26, 6}, {buf, 2}, {buf + 15, 2}};
    struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 3};
    one(&r, "message", sendmsg_zc(b, &msg), a);
    msg.msg_iovlen = 0;
    one(&r, "message-nothing", sendmsg_zc(b, &msg), a);
    msg.msg_iovlen = 2;
    iov[1].iov_len = 0;
    one(&r, "message-empty", sendmsg_zc(b, &msg), a);
    iov[1].iov_len = 33;
    one(&r, "message-past", sendmsg_zc(b, &msg), a);
    iov[1].iov_len = (size_t)-1;
    one(&r, "message-negative", sendmsg_zc(b, &msg), a);
    /* A file that is no socket, and a socket that copies. */
    int pipes[2], pair[2];
    if (pipe(pipes) || socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 87;
    msg.msg_iovlen = 1;
    one(&r, "pipe", send_zc(pipes[1], buf, 4), -1);
    one(&r, "pipe-message", sendmsg_zc(pipes[1], &msg), -1);
    one(&r, "unix", send_zc(pair[0], buf, 4), -1);
    one(&r, "unix-message", sendmsg_zc(pair[0], &msg), -1);
    int client, server;
    if (tcp_pair(&client, &server)) return 88;
    one(&r, "tcp", send_zc(client, buf, 32), server);
    msg.msg_iovlen = 2;
    iov[1].iov_len = 2;
    one(&r, "tcp-message", sendmsg_zc(client, &msg), server);
    int failed = limits(&r, buf, b, a, client, server);
    if (!failed) failed = waits("send-replaced", 0, 0, 0);
    if (!failed) failed = waits("send-unregistered", 0, 0, 1);
    if (!failed) failed = waits("send-poll-first", 0, IORING_RECVSEND_POLL_FIRST, 0);
    if (!failed) failed = waits("message-replaced", 1, 0, 0);
    if (!failed) failed = waits("message-unregistered", 1, 0, 1);
    return failed;
}
