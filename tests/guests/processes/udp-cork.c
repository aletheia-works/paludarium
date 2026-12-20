/* Corking a UDP datagram: MSG_MORE, or UDP_CORK, holds it back, later
   sends add to it, and the first without either sends it, as clearing
   UDP_CORK does. Prints what each call gives and the lengths of the
   datagrams each receiver then holds. Then what corked sends add goes in
   their thread's page fragment (current->task_frag), seen through a TCP
   send that faults after them, as in udp-send-pages. Each row runs in a
   child of its own, which starts with no page. In a network namespace of
   its own, so as root. What prepares a row is told of only as it fails. */
#define _GNU_SOURCE
#include <arpa/inet.h>  /* htonl */
#include <netinet/in.h> /* the loopback addresses */
#include <sys/socket.h> /* sockets and their options */
#include <net/if.h>     /* struct ifreq */
#include <sys/ioctl.h>  /* bringing the loopback up */
#include <sched.h>      /* a network of its own */
#include <sys/wait.h>   /* waitpid */
#include <unistd.h>     /* fork, close */
#include <errno.h>      /* the error codes shown */
#include <poll.h>       /* a short pause */
#include <stdio.h>      /* printf */
#include <string.h>     /* memset, memcpy */
#include <sys/mman.h>   /* the areas sent from and read into */

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#define UDP_CORK_OPTION 1
#define AREA (1 << 20)

static char *area, *into;
static const int big = 4 << 20;

static void need(int right, const char *what) {
    if (!right) perror(what);
}

/* The name of an error these calls give. */
static const char *error_name(int error) {
    switch (error) {
    case EAGAIN: return "EAGAIN";
    case EINVAL: return "EINVAL";
    case EMSGSIZE: return "EMSGSIZE";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case EFAULT: return "EFAULT";
    case EPIPE: return "EPIPE";
    default: return strerror(error);
    }
}

/* What a call gives: its count, or its error's name. */
static void show(const char *what, long got) {
    if (got < 0)
        printf(" %s=%s", what, error_name(errno));
    else
        printf(" %s=%ld", what, got);
}

/* A UDP socket of `family` bound on the loopback, its name in `name`. */
static int receiver(int family, struct sockaddr_storage *name, socklen_t *len) {
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    memset(name, 0, sizeof *name);
    *len = family == AF_INET6 ? sizeof v6 : sizeof v4;
    memcpy(name, family == AF_INET6 ? (void *)&v6 : (void *)&v4, *len);
    int fd = socket(family, SOCK_DGRAM, 0);
    need(!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    need(!bind(fd, (void *)name, *len), "bind");
    need(!getsockname(fd, (void *)name, len), "getsockname");
    return fd;
}

static int sender(int family) {
    int fd = socket(family, SOCK_DGRAM, 0);
    need(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    return fd;
}

/* The lengths of the datagrams waiting on `fd`, then the error that ends them. */
static void drain(const char *what, int fd) {
    printf(" %s=[", what);
    for (int first = 1;; first = 0) {
        ssize_t n = recv(fd, into, AREA, MSG_DONTWAIT);
        printf("%s", first ? "" : ",");
        if (n < 0) {
            printf("%s]", error_name(errno));
            return;
        }
        printf("%zd", n);
    }
}

static long to(int fd, long len, int flags, struct sockaddr_storage *name, socklen_t namelen) {
    return sendto(fd, area, len, flags, (void *)name, namelen);
}

static long cork(int fd, int value, socklen_t len) {
    return setsockopt(fd, SOL_UDP, UDP_CORK_OPTION, &value, len);
}

/* getsockopt's result, then the value, which starts as -7, and the length. */
static void get_cork(int fd, int name, socklen_t len) {
    int value = -7;
    long got = getsockopt(fd, SOL_UDP, name, &value, &len);
    show(" get", got);
    printf("/%d/%u", value, len);
}

static void corking(int row) {
    struct sockaddr_storage a, b, a6;
    socklen_t al, bl, al6;
    int rx = receiver(AF_INET, &a, &al), rx2 = receiver(AF_INET, &b, &bl);
    int rx6 = receiver(AF_INET6, &a6, &al6);
    int tx;
    switch (row) {
    case 0:
        printf("MSG_MORE, then a send to another address:");
        tx = sender(AF_INET);
        show("more", to(tx, 2, MSG_MORE, &a, al));
        drain("a", rx);
        show("last", to(tx, 3, 0, &b, bl));
        drain("a", rx);
        drain("b", rx2);
        break;
    case 1:
        printf("UDP_CORK, two sends, cleared:");
        tx = sender(AF_INET);
        show("cork", cork(tx, 1, 4));
        get_cork(tx, UDP_CORK_OPTION, 4);
        show("a", to(tx, 5, 0, &a, al));
        show("b", to(tx, 7, 0, &b, bl));
        drain("a", rx);
        show("uncork", cork(tx, 0, 4));
        drain("a", rx);
        drain("b", rx2);
        get_cork(tx, UDP_CORK_OPTION, 4);
        break;
    case 2:
        printf("cleared with nothing, then nothing with MSG_MORE:");
        tx = sender(AF_INET);
        show("cork", cork(tx, 1, 4));
        show("uncork", cork(tx, 0, 4));
        drain("a", rx);
        show("more", to(tx, 0, MSG_MORE, &a, al));
        drain("a", rx);
        show("last", to(tx, 0, 0, &a, al));
        drain("a", rx);
        break;
    case 3:
        printf("IPv4 past the most:");
        tx = sender(AF_INET);
        show("m1", to(tx, 65000, MSG_MORE, &a, al));
        show("m2", to(tx, 507, MSG_MORE, &a, al));
        show("m3", to(tx, 1, MSG_MORE, &a, al));
        drain("a", rx);
        show("last", to(tx, 4, 0, &a, al));
        drain("a", rx);
        break;
    case 4:
        printf("closed while one waits:");
        tx = sender(AF_INET);
        show("more", to(tx, 9, MSG_MORE, &a, al));
        show("close", close(tx));
        drain("a", rx);
        break;
    case 5: {
        printf("connect and disconnect while one waits:");
        tx = sender(AF_INET);
        show("more", to(tx, 9, MSG_MORE, &a, al));
        show("connect", connect(tx, (void *)&b, bl));
        drain("a", rx);
        drain("b", rx2);
        show("send", send(tx, area, 2, 0));
        drain("a", rx);
        drain("b", rx2);
        show("more", send(tx, area, 4, MSG_MORE));
        struct sockaddr unspec = {.sa_family = AF_UNSPEC};
        show("unspec", connect(tx, &unspec, sizeof unspec));
        drain("a", rx);
        drain("b", rx2);
        show("send", to(tx, 1, 0, &a, al));
        drain("a", rx);
        drain("b", rx2);
        break;
    }
    case 6:
        printf("option lengths:");
        tx = sender(AF_INET);
        show("cork2", cork(tx, 1, 2));
        show("cork8", cork(tx, 1, 8));
        get_cork(tx, UDP_CORK_OPTION, 2);
        get_cork(tx, UDP_CORK_OPTION, 0);
        {
            int one = 1;
            show("set99", setsockopt(tx, SOL_UDP, 99, &one, sizeof one));
        }
        get_cork(tx, 99, 4);
        show("cork7", cork(tx, 7, 4));
        get_cork(tx, UDP_CORK_OPTION, 4);
        show("tcp", cork(socket(AF_INET, SOCK_STREAM, 0), 1, 4));
        break;
    case 7: {
        printf("IPv6 socket, IPv4-mapped and IPv6:");
        struct sockaddr_in6 mapped = {.sin6_family = AF_INET6,
                                      .sin6_port = ((struct sockaddr_in *)&a)->sin_port};
        mapped.sin6_addr.s6_addr[10] = mapped.sin6_addr.s6_addr[11] = 0xff;
        memcpy(&mapped.sin6_addr.s6_addr[12], &((struct sockaddr_in *)&a)->sin_addr, 4);
        tx = sender(AF_INET6);
        show("more4", sendto(tx, area, 3, MSG_MORE, (void *)&mapped, sizeof mapped));
        show("to6", to(tx, 4, 0, &a6, al6));
        drain("a", rx);
        drain("a6", rx6);
        show("more6", to(tx, 3, MSG_MORE, &a6, al6));
        show("to4", sendto(tx, area, 4, 0, (void *)&mapped, sizeof mapped));
        drain("a", rx);
        drain("a6", rx6);
        break;
    }
    case 8:
        printf("shut for writing while one waits:");
        tx = sender(AF_INET);
        need(!connect(tx, (void *)&a, al), "connect");
        show("more", send(tx, area, 9, MSG_MORE));
        show("shut", shutdown(tx, SHUT_WR));
        drain("a", rx);
        show("send", send(tx, area, 2, 0));
        show("uncork", cork(tx, 0, 4));
        drain("a", rx);
        break;
    case 9:
        printf("IPv6 past 65488:");
        tx = sender(AF_INET6);
        show("m1", to(tx, 65000, MSG_MORE, &a6, al6));
        show("m2", to(tx, 487, MSG_MORE, &a6, al6));
        show("m3", to(tx, 1, MSG_MORE, &a6, al6));
        show("last", to(tx, 0, 0, &a6, al6));
        drain("a6", rx6);
        break;
    }
    printf("\n");
}

/* A loopback connection with buffers far longer than any send here. */
static void connection(int *sender_fd, int *peer) {
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof server;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 1), "listen");
    need(!getsockname(listener, (void *)&server, &len), "getsockname");
    *sender_fd = socket(AF_INET, SOCK_STREAM, 0);
    need(!setsockopt(*sender_fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    need(!connect(*sender_fd, (void *)&server, sizeof server), "connect");
    *peer = accept(listener, NULL, NULL);
    need(*peer >= 0, "accept");
    need(!setsockopt(*peer, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    close(listener);
}

/* A TCP send of 28672 + 8192 bytes with an unreadable page at 28672. */
static long faulting(int fd) {
    need(!mprotect(area + 28672, 4096, PROT_NONE), "mprotect");
    long sent = send(fd, area, 28672 + 8192, MSG_DONTWAIT);
    int error = errno;
    need(!mprotect(area + 28672, 4096, PROT_READ | PROT_WRITE), "mprotect back");
    errno = error;
    return sent;
}

/* What corked sends hold of the page: a first send of `first` bytes, the
   later ones of `adds`, the last of them sent if `sends`, or the socket
   closed if `closes`. A datagram read before the TCP send is left out, as
   in udp-send-pages. */
static void paged(const char *name, long first, const long *adds, int n, int sends, int closes) {
    struct sockaddr_storage a;
    socklen_t al;
    int b, b_peer;
    connection(&b, &b_peer);
    int rx = receiver(AF_INET, &a, &al);
    int tx = sender(AF_INET);
    (void)rx;
    printf("%s:", name);
    show("first", to(tx, first, MSG_MORE, &a, al));
    for (int added = 0; added < n; added++)
        show("add", to(tx, adds[added], added + 1 == n && sends ? 0 : MSG_MORE, &a, al));
    if (closes) close(tx);
    poll(NULL, 0, 20);
    show("tcp", faulting(b));
    printf("\n");
}

static void in_a_child(int row) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        static const long one[] = {8000}, two[] = {8000, 3000}, after[] = {3000};
        switch (row) {
        case 0: paged("100 waits", 100, NULL, 0, 0, 0); break;
        case 1: paged("100, 8000 added, waits", 100, one, 1, 0, 0); break;
        case 2: paged("100, 8000 added, sent", 100, one, 1, 1, 0); break;
        case 3: paged("100, 8000 and 3000 added, waits", 100, two, 2, 0, 0); break;
        case 4: paged("20000, 3000 added, waits", 20000, after, 1, 0, 0); break;
        case 5: paged("100, 8000 added, closed", 100, one, 1, 0, 1); break;
        default: corking(row - 6);
        }
        fflush(stdout);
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
    for (int row = 0; row < 16; row++)
        in_a_child(row);
    return 0;
}
