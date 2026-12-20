/* A UDP datagram whose packet's head would be too long for one buffer
   copies its bytes into its thread's page fragment (current->task_frag), the
   page TCP sends copy into too, and holds the page while it waits to be
   read. Seen through a TCP send that faults after it: that goes on in the
   page, and counts the pieces before the fault from there. Each row runs in a
   child of its own, which starts with no page. In a network namespace of its
   own, so as root. What prepares a row is told of only as it fails.

   A transmit stamp that carries the datagram's payload holds the page too,
   until the error queue is read; one of SOF_TIMESTAMPING_OPT_TSONLY holds
   none. So does one of a TCP send's bytes, sent or acknowledged, after
   they are read. Each row keeps to one CPU, as tcp-send-pages does: Linux
   frees a read TCP buffer at once only on the CPU that allocated it, and on
   another a little later (skb_attempt_defer_free).

   A datagram read before the TCP send is left out: Linux may free its
   buffer after the read returns (skb_attempt_defer_free), so the send finds
   the page held in some runs and not in others. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/net_tstamp.h>'s, which the guests' headers do not have: the
   same values as Linux's uapi header. */
#define SOF_TIMESTAMPING_TX_SOFTWARE (1 << 1)
#define SOF_TIMESTAMPING_SOFTWARE (1 << 4)
#define SOF_TIMESTAMPING_TX_ACK (1 << 9)
#define SOF_TIMESTAMPING_OPT_TSONLY (1 << 11)
#ifndef SO_TIMESTAMPING
#define SO_TIMESTAMPING 37
#endif

#define AREA (1 << 20)

static char *area, *into;
static const int big = 4 << 20;

static void need(int right, const char *what) {
    if (!right) perror(what);
}

/* A loopback connection with buffers far longer than any send here. */
static void connection(int *sender, int *peer) {
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof server;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 1), "listen");
    need(!getsockname(listener, (void *)&server, &len), "getsockname");
    *sender = socket(AF_INET, SOCK_STREAM, 0);
    need(!setsockopt(*sender, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    need(!connect(*sender, (void *)&server, sizeof server), "connect");
    *peer = accept(listener, NULL, NULL);
    need(*peer >= 0, "accept");
    need(!setsockopt(*peer, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    close(listener);
}

/* A UDP receiver bound on the loopback of `family`, and a sender
   connected to it; with `closed`, the receiver is closed, so that no
   socket takes what is sent. */
static void datagrams(int family, int *sender, int *receiver, int closed) {
    struct sockaddr_storage name = {.ss_family = family};
    socklen_t len = sizeof name;
    if (family == AF_INET)
        ((struct sockaddr_in *)&name)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else
        ((struct sockaddr_in6 *)&name)->sin6_addr = in6addr_loopback;
    *receiver = socket(family, SOCK_DGRAM, 0);
    need(!setsockopt(*receiver, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    need(!bind(*receiver, (void *)&name, family == AF_INET ? sizeof(struct sockaddr_in)
                                                           : sizeof(struct sockaddr_in6)),
         "bind the receiver");
    need(!getsockname(*receiver, (void *)&name, &len), "getsockname");
    *sender = socket(family, SOCK_DGRAM, 0);
    need(!setsockopt(*sender, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    need(!connect(*sender, (void *)&name, len), "connect");
    if (closed) close(*receiver);
}

/* What a send gives: its count, or its error's name. */
static void show(ssize_t sent) {
    if (sent < 0)
        printf(" %s", errno == EFAULT ? "EFAULT" : strerror(errno));
    else
        printf(" %zd", sent);
}

/* A send of `len` bytes with an unreadable page at `hole`. */
static ssize_t faulting(int fd, long hole, long len) {
    need(!mprotect(area + hole, 4096, PROT_NONE), "mprotect");
    ssize_t sent = send(fd, area, len, MSG_DONTWAIT);
    int error = errno;
    need(!mprotect(area + hole, 4096, PROT_READ | PROT_WRITE), "mprotect back");
    errno = error;
    return sent;
}

static void pause_a_little(void) { poll(NULL, 0, 20); }

enum how {
    UNREAD,
    PEEKED,
    TO_NONE,
    AFTER_TCP_TO_NONE,
    AFTER_TCP_FAULTS,
    OTHER_TASK,
    THEN_TCP_THEN_READ,
    STAMPED,
    STAMPED_ONLY,
    STAMPED_THEN_ERRORS_READ,
    TCP_STAMPED,
    TCP_STAMPED_ONLY,
    TCP_ACK_STAMPED,
    TCP_STAMPED_THEN_ERRORS_READ,
};

/* Keeps this task on the CPU it is on. */
static void one_cpu(void) {
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(sched_getcpu(), &one);
    need(!sched_setaffinity(0, sizeof one, &one), "sched_setaffinity");
}

/* Asks for software transmit stamps as `how` says. */
static void stamping(int fd, enum how how) {
    int flags = SOF_TIMESTAMPING_SOFTWARE;
    flags |= how == TCP_ACK_STAMPED ? SOF_TIMESTAMPING_TX_ACK : SOF_TIMESTAMPING_TX_SOFTWARE;
    if (how == STAMPED_ONLY || how == TCP_STAMPED_ONLY) flags |= SOF_TIMESTAMPING_OPT_TSONLY;
    need(!setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPING, &flags, sizeof flags), "SO_TIMESTAMPING");
}

/* Reads one message of the error queue: how many bytes it held. */
static ssize_t error_queue(int fd) {
    char control[512];
    struct iovec whole = {.iov_base = into, .iov_len = AREA};
    struct msghdr message;
    memset(&message, 0, sizeof message);
    message.msg_control = control;
    message.msg_controllen = sizeof control;
    message.msg_iov = &whole;
    message.msg_iovlen = 1;
    return recvmsg(fd, &message, MSG_ERRQUEUE | MSG_DONTWAIT);
}

/* A child: a datagram of `len` bytes over `family` as `how` says, then a
   TCP send on connection B with a hole at 28672. */
static void run(const char *name, int family, enum how how, long len, long hole) {
    int a, a_peer, b, b_peer, sender, receiver;
    one_cpu();
    connection(&a, &a_peer);
    connection(&b, &b_peer);
    datagrams(family, &sender, &receiver, how == TO_NONE || how == AFTER_TCP_TO_NONE || how >= STAMPED);
    printf("%s, %ld bytes:", name, len);
    if (how >= TCP_STAMPED) {
        /* A's bytes, stamped, then read. */
        stamping(a, how);
        show(send(a, area, len, MSG_DONTWAIT));
        pause_a_little();
        show(recv(a_peer, into, AREA, MSG_DONTWAIT));
        if (how == TCP_STAMPED_THEN_ERRORS_READ) show(error_queue(a));
        pause_a_little();
        show(faulting(b, 28672, 28672 + 8192));
        printf("\n");
        fflush(stdout);
        return;
    }
    if (how >= STAMPED) stamping(sender, how);
    if (how == AFTER_TCP_TO_NONE || how == AFTER_TCP_FAULTS) {
        show(send(a, area, 8192, MSG_DONTWAIT));
        pause_a_little();
    }
    if (how == OTHER_TASK) {
        pid_t child = fork();
        if (child == 0) {
            need(send(sender, area, len, MSG_DONTWAIT) == len, "send by the other task");
            _exit(0);
        }
        waitpid(child, NULL, 0);
    } else if (how == AFTER_TCP_FAULTS) {
        show(faulting(sender, hole, len));
    } else {
        show(send(sender, area, len, MSG_DONTWAIT));
    }
    pause_a_little();
    if (how == STAMPED_THEN_ERRORS_READ) show(error_queue(sender));
    if (how == PEEKED) show(recv(receiver, into, AREA, MSG_PEEK | MSG_DONTWAIT));
    if (how == THEN_TCP_THEN_READ) {
        show(send(a, area, 4096, MSG_DONTWAIT));
        pause_a_little();
        show(recv(receiver, into, AREA, MSG_DONTWAIT));
    }
    pause_a_little();
    show(faulting(b, 28672, 28672 + 8192));
    printf("\n");
    fflush(stdout);
}

static void in_a_child(const char *name, int family, enum how how, long len, long hole) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        run(name, family, how, len, hole);
        _exit(0);
    }
    waitpid(child, NULL, 0);
}

int main(void) {
    need(!unshare(CLONE_NEWNET), "unshare");
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(!ioctl(any, SIOCSIFFLAGS, &up), "lo up");
    area = mmap(NULL, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    into = mmap(NULL, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(area != MAP_FAILED && into != MAP_FAILED, "mmap");
    memset(area, 'x', AREA);
    /* Each side of where a datagram's bytes go in the page, and past it. */
    static const long v4[] = {15990, 16004, 16005, 16006, 20000, 40000, 65507};
    static const long v6[] = {15980, 15991, 15992, 15993, 20000, 65500, 65527};
    for (unsigned i = 0; i < sizeof v4 / sizeof v4[0]; i++)
        in_a_child("IPv4 unread", AF_INET, UNREAD, v4[i], 0);
    for (unsigned i = 0; i < sizeof v6 / sizeof v6[0]; i++)
        in_a_child("IPv6 unread", AF_INET6, UNREAD, v6[i], 0);
    in_a_child("IPv4 peeked", AF_INET, PEEKED, 20000, 0);
    in_a_child("IPv4 to no socket", AF_INET, TO_NONE, 20000, 0);
    in_a_child("8192 unread on A, then IPv4 to no socket", AF_INET, AFTER_TCP_TO_NONE, 20000, 0);
    in_a_child("8192 unread on A, then IPv4 faulting at 28672", AF_INET, AFTER_TCP_FAULTS, 30000,
               28672);
    in_a_child("8192 unread on A, then IPv4 faulting at 20480", AF_INET, AFTER_TCP_FAULTS, 30000,
               20480);
    in_a_child("another task's IPv4 unread", AF_INET, OTHER_TASK, 20000, 0);
    in_a_child("IPv4 unread, 4096 unread on A, IPv4 read", AF_INET, THEN_TCP_THEN_READ, 20000, 0);
    in_a_child("IPv4 to no socket, stamped", AF_INET, STAMPED, 20000, 0);
    in_a_child("IPv4 to no socket, stamped alone", AF_INET, STAMPED_ONLY, 20000, 0);
    in_a_child("IPv4 to no socket, stamped, its stamp read", AF_INET, STAMPED_THEN_ERRORS_READ, 20000,
               0);
    in_a_child("TCP on A, stamped, read", AF_INET, TCP_STAMPED, 8192, 0);
    in_a_child("TCP on A, stamped alone, read", AF_INET, TCP_STAMPED_ONLY, 8192, 0);
    in_a_child("TCP on A, stamped as acknowledged, read", AF_INET, TCP_ACK_STAMPED, 8192, 0);
    in_a_child("TCP on A, stamped, read, its stamp read", AF_INET, TCP_STAMPED_THEN_ERRORS_READ, 8192,
               0);
    return 0;
}
