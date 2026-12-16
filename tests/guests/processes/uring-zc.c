/* IORING_OP_SEND_ZC and _SENDMSG_ZC: a completion with IORING_CQE_F_MORE,
 * then a notification with IORING_CQE_F_NOTIF, over UDP and TCP on
 * loopback; what IORING_SEND_ZC_REPORT_USAGE reports; the checks before
 * and after the notification is made; and where each notification comes
 * in a link. It runs in a network namespace of its own, with `lo` up. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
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
#define IOSQE_IO_LINK (1 << 2)
#define IOSQE_BUFFER_SELECT (1 << 5)
#define IOSQE_CQE_SKIP_SUCCESS (1 << 6)
#define IORING_RECVSEND_POLL_FIRST (1 << 0)
#define IORING_RECVSEND_BUNDLE (1 << 4)
#define IORING_SEND_ZC_REPORT_USAGE (1 << 3)
#define IORING_OP_SEND_ZC 47
#define IORING_OP_SENDMSG_ZC 48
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

static struct sockaddr_in to;
static char data[] = "zero-copy";

static struct sqe send_zc(int fd, uint32_t len, uint64_t user_data) {
    struct sqe e = {.opcode = IORING_OP_SEND_ZC, .fd = fd, .off = (uintptr_t)&to,
                    .addr = (uintptr_t)data, .len = len, .user_data = user_data,
                    .addr_len = sizeof to};
    return e;
}

/* What `fd` has waiting, up to 32 bytes. */
static void received(int fd, const char *label) {
    char got[32];
    ssize_t n = recv(fd, got, sizeof got, MSG_DONTWAIT);
    printf("%s received=%zd", label, n < 0 ? -errno : n);
    if (n > 0) printf(" %.*s", (int)n, got);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "uring-send-zc")) return 99;
    alarm(20);
    if (unshare(CLONE_NEWNET)) return 80;
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int up = socket(AF_INET, SOCK_DGRAM, 0);
    if (ioctl(up, SIOCGIFFLAGS, &ifr)) return 81;
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(up, SIOCSIFFLAGS, &ifr)) return 81;
    struct ring r;
    if (setup(&r)) return 82;
    /* A UDP socket on loopback, and one that sends to it. */
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof to;
    if (bind(a, (struct sockaddr *)&to, sizeof to) || getsockname(a, (struct sockaddr *)&to, &len))
        return 83;
    struct sqe e = send_zc(b, 4, 1);
    push(&r, &e);
    run(&r, "udp", 1, 2);
    received(a, "udp");
    e = send_zc(b, 9, 2);
    e.ioprio = IORING_SEND_ZC_REPORT_USAGE | IORING_RECVSEND_POLL_FIRST;
    push(&r, &e);
    run(&r, "udp-report", 1, 2);
    received(a, "udp-report");
    /* A message, naming where it goes. */
    struct iovec iov = {data + 5, 4};
    struct msghdr msg = {.msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov,
                         .msg_iovlen = 1};
    struct sqe m = {.opcode = IORING_OP_SENDMSG_ZC, .fd = b, .addr = (uintptr_t)&msg,
                    .user_data = 3};
    push(&r, &m);
    run(&r, "sendmsg", 1, 2);
    received(a, "sendmsg");
    /* A send that fails as it goes: no address. */
    e = send_zc(b, 4, 4);
    e.off = 0;
    e.addr_len = 0;
    push(&r, &e);
    run(&r, "no-address", 1, 2);
    /* Refused before the notification is made, so alone. An addr3 is left
     * out: Linux 7.0 refuses it, and master takes it as the notification's
     * user_data (cb9487333652). */
    e = send_zc(b, 4, 6);
    e.pad2 = 1;
    push(&r, &e);
    run(&r, "pad2", 1, 1);
    e = send_zc(b, 4, 7);
    e.flags = IOSQE_CQE_SKIP_SUCCESS;
    push(&r, &e);
    run(&r, "skip", 1, 1);
    e = send_zc(b, 4, 8);
    e.flags = IOSQE_BUFFER_SELECT;
    push(&r, &e);
    run(&r, "select", 1, 1);
    /* After it: with its notification. */
    e = send_zc(b, 4, 9);
    e.ioprio = IORING_RECVSEND_BUNDLE;
    push(&r, &e);
    run(&r, "bundle", 1, 2);
    e = send_zc(b, 4, 10);
    e.pad3 = 1;
    push(&r, &e);
    run(&r, "pad3", 1, 2);
    e = send_zc(b, 4, 11);
    e.off = 8;
    push(&r, &e);
    run(&r, "bad-address", 1, 2);
    m.user_data = 12;
    m.off = 1;
    push(&r, &m);
    run(&r, "sendmsg-addr2", 1, 2);
    int pipes[2], pair[2];
    if (pipe(pipes) || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 84;
    e = send_zc(pipes[1], 4, 13);
    push(&r, &e);
    run(&r, "pipe", 1, 2);
    e = send_zc(pair[0], 4, 14);
    push(&r, &e);
    run(&r, "unix", 1, 2);
    /* In a link: one that failed before it sent notifies after the rest
     * fails; one that sent, before the rest goes on. */
    e = send_zc(pair[0], 4, 15);
    e.flags = IOSQE_IO_LINK;
    struct sqe next = send_zc(b, 4, 16);
    push(&r, &e);
    push(&r, &next);
    run(&r, "link-failed", 2, 4);
    e = send_zc(b, 4, 17);
    e.flags = IOSQE_IO_LINK;
    next.user_data = 18;
    push(&r, &e);
    push(&r, &next);
    run(&r, "link-sent", 2, 4);
    received(a, "link-sent");
    received(a, "link-sent");
    /* TCP on loopback. */
    int listener = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in where = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    len = sizeof where;
    if (bind(listener, (struct sockaddr *)&where, sizeof where) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&where, &len) ||
        connect(client, (struct sockaddr *)&where, sizeof where))
        return 85;
    int server = accept(listener, NULL, NULL);
    if (server < 0) return 86;
    e = send_zc(client, 9, 19);
    e.off = 0;
    e.addr_len = 0;
    e.ioprio = IORING_SEND_ZC_REPORT_USAGE;
    push(&r, &e);
    run(&r, "tcp", 1, 2);
    received(server, "tcp");
    /* The accepted end sends without copying too. */
    e = send_zc(server, 4, 20);
    e.off = 0;
    e.addr_len = 0;
    push(&r, &e);
    run(&r, "tcp-accepted", 1, 2);
    received(client, "tcp-accepted");
    return 0;
}
