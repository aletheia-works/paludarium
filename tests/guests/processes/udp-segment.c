/* UDP segments: UDP_SEGMENT, of the socket or of a sendmsg's control
   message, cuts a datagram longer than it into segments of that size; a
   receiver reads each as a datagram of its own, unless it has UDP_GRO, which
   reads the whole and is told the segments' size. Prints each call's result
   and the lengths each receiver then reads. In a network namespace of its
   own, so as root. What prepares a row is told of only as it fails. */
#define _GNU_SOURCE
#include <arpa/inet.h>  /* htonl */
#include <netinet/in.h> /* the loopback addresses */
#include <sys/socket.h> /* sockets, their options and messages */
#include <net/if.h>     /* struct ifreq */
#include <sys/ioctl.h>  /* bringing the loopback up */
#include <sched.h>      /* a network of its own */
#include <unistd.h>     /* close */
#include <errno.h>      /* the error codes shown */
#include <stdint.h>     /* uint16_t */
#include <stdio.h>      /* printf */
#include <string.h>     /* memset, memcpy */
#include <sys/mman.h>   /* the areas sent from and read into */

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#define SEGMENT_OPTION 103
#define GRO_OPTION 104
#define AREA (1 << 17)

static char *area, *into;
static const int big = 4 << 20;

static void need(int right, const char *what) {
    if (!right) perror(what);
}

static const char *error_name(int error) {
    switch (error) {
    case EAGAIN: return "EAGAIN";
    case EINVAL: return "EINVAL";
    case EMSGSIZE: return "EMSGSIZE";
    case ENOPROTOOPT: return "ENOPROTOOPT";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    default: return strerror(error);
    }
}

/* What a call gave: its count, or its error's name. */
static void show(const char *what, long got) {
    if (got < 0) {
        const char *name = error_name(errno);
        printf(" %s=%s", what, name);
    } else {
        printf(" %s=%ld", what, got);
    }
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

/* A UDP socket of `family` whose datagrams go in segments of `size`. */
static int sender(int family, int size) {
    int fd = socket(family, SOCK_DGRAM, 0);
    need(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    need(!setsockopt(fd, SOL_UDP, SEGMENT_OPTION, &size, sizeof size), "UDP_SEGMENT");
    return fd;
}

static long to(int fd, long len, int flags, struct sockaddr_storage *name, socklen_t namelen) {
    return sendto(fd, area, len, flags, (void *)name, namelen);
}

/* The lengths of the datagrams waiting on `fd`, then the error that ends them. */
static void drain(int fd) {
    printf(" got=[");
    for (int first = 1;; first = 0) {
        ssize_t n = recv(fd, into, AREA, MSG_DONTWAIT);
        printf("%s", first ? "" : ",");
        if (n < 0) {
            const char *name = error_name(errno);
            printf("%s]", name);
            return;
        }
        printf("%zd", n);
    }
}

/* How many datagrams wait on `fd`, and the last one's length. */
static void count(int fd) {
    long n = 0, last = 0;
    for (ssize_t got; (got = recv(fd, into, AREA, MSG_DONTWAIT)) >= 0; n++) last = got;
    printf(" datagrams=%ld last=%ld", n, last);
}

/* setsockopt of `name` at SOL_UDP to `value`, of `len` bytes. */
static void set(int fd, int name, int value, socklen_t len) {
    long got = setsockopt(fd, SOL_UDP, name, &value, len);
    show(" set", got);
}

/* getsockopt of `name` at SOL_UDP: its result, the value (first -7) and length. */
static void get(int fd, int name) {
    int value = -7;
    socklen_t len = sizeof value;
    long got = getsockopt(fd, SOL_UDP, name, &value, &len);
    unsigned shown = len;
    show(" get", got);
    printf("/%d/%u", value, shown);
}

/* sendmsg of `len` bytes to `name`, with a UDP_SEGMENT control message of
   `size` given in `bytes` bytes. */
static long segmented(int fd, long len, int size, int bytes, struct sockaddr_storage *name,
                      socklen_t namelen) {
    union {
        struct cmsghdr header;
        char room[CMSG_SPACE(sizeof(int))];
    } control;
    memset(&control, 0, sizeof control);
    struct iovec part = {.iov_base = area, .iov_len = len};
    struct msghdr head = {.msg_flags = 0};
    head.msg_controllen = CMSG_SPACE(bytes);
    head.msg_control = control.room;
    head.msg_namelen = namelen;
    head.msg_name = name;
    head.msg_iovlen = 1;
    head.msg_iov = &part;
    struct cmsghdr *c = CMSG_FIRSTHDR(&head);
    c->cmsg_level = SOL_UDP;
    c->cmsg_type = SEGMENT_OPTION;
    c->cmsg_len = CMSG_LEN(bytes);
    if (bytes == 2) {
        uint16_t small = size;
        memcpy(CMSG_DATA(c), &small, sizeof small);
    } else {
        memcpy(CMSG_DATA(c), &size, sizeof size);
    }
    return sendmsg(fd, &head, 0);
}

/* recvmsg on `fd`: its result, then each control message's level, type,
   length and first int. */
static void message(int fd) {
    union {
        struct cmsghdr header;
        char room[256];
    } control;
    struct iovec part = {.iov_base = into, .iov_len = AREA};
    struct msghdr head = {.msg_flags = 0};
    head.msg_controllen = sizeof control.room;
    head.msg_control = control.room;
    head.msg_iovlen = 1;
    head.msg_iov = &part;
    long got = recvmsg(fd, &head, MSG_DONTWAIT);
    show(" recv", got);
    if (got < 0) return;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&head); c; c = CMSG_NXTHDR(&head, c)) {
        int value = 0, level = c->cmsg_level, type = c->cmsg_type;
        unsigned long len = c->cmsg_len;
        memcpy(&value, CMSG_DATA(c), sizeof value);
        printf(" cmsg=%d/%d/%lu/%d", level, type, len, value);
    }
}

/* The receive queue /proc/net/udp (or udp6) shows for the socket on `port`:
   the field after its local address, the remote one and the state. */
static long queued(int v6, int port) {
    static char text[1 << 16];
    FILE *proc = fopen(v6 ? "/proc/net/udp6" : "/proc/net/udp", "r");
    if (!proc) return -2;
    size_t size = fread(text, 1, sizeof text - 1, proc);
    fclose(proc);
    text[size] = 0;
    char local[16];
    snprintf(local, sizeof local, ":%04X ", port);
    for (char *at = strstr(text, local); at; at = strstr(at + 1, local)) {
        char remote[64];
        unsigned state, sending, receiving;
        if (sscanf(at + strlen(local), "%63s %x %x:%x", remote, &state, &sending, &receiving) == 4)
            return receiving;
    }
    return -1;
}

/* What `len` bytes in segments of `size`, sent at once or, if `corks`, in
   two halves with MSG_MORE on the first, (0 for none) take of a receiver's
   buffer, which takes them whole if `gro`, before it reads them. */
static void taken(int family, int size, long len, int gro, int corks) {
    struct sockaddr_storage a;
    socklen_t al;
    int rx = receiver(family, &a, &al);
    if (gro) set(rx, GRO_OPTION, 1, 4);
    int tx = sender(family, size);
    int v6 = family == AF_INET6;
    int port = ntohs(v6 ? ((struct sockaddr_in6 *)&a)->sin6_port : ((struct sockaddr_in *)&a)->sin_port);
    const char *ip = v6 ? "IPv6" : "IPv4", *whole = gro ? " to UDP_GRO" : "";
    const char *corked = corks ? " corked" : "";
    printf("%s %ld in %d%s%s:", ip, len, size, whole, corked);
    if (corks) show("more", to(tx, len / 2, MSG_MORE, &a, al));
    show("sent", to(tx, corks ? len - len / 2 : len, 0, &a, al));
    long rmem = queued(v6, port);
    printf(" queued=%ld", rmem);
    count(rx);
    printf("\n");
    close(tx);
    close(rx);
}

static void row(int which) {
    struct sockaddr_storage a, a6;
    socklen_t al, al6;
    int rx = receiver(AF_INET, &a, &al), rx6 = receiver(AF_INET6, &a6, &al6);
    int tx, tx6;
    switch (which) {
    case 0:
        printf("options:");
        tx = socket(AF_INET, SOCK_DGRAM, 0);
        get(tx, SEGMENT_OPTION);
        set(tx, SEGMENT_OPTION, 1000, 4);
        get(tx, SEGMENT_OPTION);
        set(tx, SEGMENT_OPTION, 65535, 4);
        set(tx, SEGMENT_OPTION, 65536, 4);
        set(tx, SEGMENT_OPTION, -1, 4);
        set(tx, SEGMENT_OPTION, 9, 2);
        get(tx, SEGMENT_OPTION);
        get(tx, GRO_OPTION);
        set(tx, GRO_OPTION, 7, 4);
        get(tx, GRO_OPTION);
        close(tx);
        tx = socket(AF_INET, SOCK_STREAM, 0);
        set(tx, SEGMENT_OPTION, 1000, 4);
        get(tx, GRO_OPTION);
        break;
    case 1:
        printf("2500, then 1000, in 1000:");
        tx = sender(AF_INET, 1000);
        show("sent", to(tx, 2500, 0, &a, al));
        drain(rx);
        show("sent", to(tx, 1000, 0, &a, al));
        drain(rx);
        break;
    case 2:
        printf("1500 with a control message of 600:");
        tx = sender(AF_INET, 1000);
        show("sent", segmented(tx, 1500, 600, 2, &a, al));
        drain(rx);
        show("four bytes", segmented(tx, 1500, 600, 4, &a, al));
        drain(rx);
        break;
    case 3:
        printf("1500 corked, then 1500, in 1000:");
        tx = sender(AF_INET, 1000);
        show("more", to(tx, 1500, MSG_MORE, &a, al));
        show("last", to(tx, 1500, 0, &a, al));
        drain(rx);
        break;
    case 4:
        printf("IPv6, 2500 in 1000:");
        tx6 = sender(AF_INET6, 1000);
        show("sent", to(tx6, 2500, 0, &a6, al6));
        drain(rx6);
        break;
    case 5:
        printf("in 500, 64000 and 64001:");
        tx = sender(AF_INET, 500);
        show("sent", to(tx, 64000, 0, &a, al));
        count(rx);
        show("sent", to(tx, 64001, 0, &a, al));
        count(rx);
        break;
    case 6:
        printf("65507 in 65508, then in 65400:");
        tx = sender(AF_INET, 65508);
        show("sent", to(tx, 65507, 0, &a, al));
        drain(rx);
        set(tx, SEGMENT_OPTION, 65400, 4);
        show("sent", to(tx, 65507, 0, &a, al));
        drain(rx);
        break;
    case 7:
        printf("IPv6, 65500 in 65488, then in 65489:");
        tx6 = sender(AF_INET6, 65488);
        show("sent", to(tx6, 65500, 0, &a6, al6));
        drain(rx6);
        set(tx6, SEGMENT_OPTION, 65489, 4);
        show("sent", to(tx6, 65500, 0, &a6, al6));
        drain(rx6);
        break;
    case 8:
        printf("UDP_GRO, 2500 in 1000, then 900:");
        set(rx, GRO_OPTION, 1, 4);
        tx = sender(AF_INET, 1000);
        show("sent", to(tx, 2500, 0, &a, al));
        message(rx);
        show("sent", to(tx, 900, 0, &a, al));
        message(rx);
        message(rx);
        break;
    case 9:
        printf("IPv6 UDP_GRO, 2500 in 1000:");
        set(rx6, GRO_OPTION, 1, 4);
        tx6 = sender(AF_INET6, 1000);
        show("sent", to(tx6, 2500, 0, &a6, al6));
        message(rx6);
        break;
    }
    printf("\n");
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
    for (int which = 0; which < 10; which++) row(which);
    static const struct { int family, size; long len; int gro, corks; } sizes[] = {
        {AF_INET, 0, 1000, 0, 0},     {AF_INET, 0, 2500, 0, 0},      {AF_INET, 1000, 2500, 0, 0},
        {AF_INET, 1000, 2500, 1, 0},  {AF_INET, 100, 12800, 0, 0},   {AF_INET, 100, 12800, 1, 0},
        {AF_INET, 1400, 60000, 0, 0}, {AF_INET, 1400, 60000, 1, 0},  {AF_INET, 65400, 65507, 0, 0},
        {AF_INET, 3000, 9000, 0, 0},  {AF_INET, 4000, 9000, 1, 0},   {AF_INET6, 1000, 2500, 0, 0},
        {AF_INET6, 1000, 2500, 1, 0}, {AF_INET6, 1400, 60000, 0, 0}, {AF_INET6, 1400, 60000, 1, 0},
        /* One no longer than its segment size, and corked ones. */
        {AF_INET, 1000, 500, 0, 0},   {AF_INET, 1000, 500, 1, 0},    {AF_INET6, 1000, 500, 0, 0},
        {AF_INET, 65508, 65507, 0, 0}, {AF_INET, 1000, 3000, 0, 1},  {AF_INET, 1000, 3000, 1, 1},
        {AF_INET6, 1000, 3000, 0, 1},
    };
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++)
        taken(sizes[i].family, sizes[i].size, sizes[i].len, sizes[i].gro, sizes[i].corks);
    return 0;
}
