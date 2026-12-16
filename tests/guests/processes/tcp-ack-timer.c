/* The timer of a TCP side that holds its acknowledgement back, as sock_diag
   tells of it (idiag_timer 5), where Linux 7.0 tells of none (0): after
   data, and after the peer's FIN; in a network namespace of its own, so as
   root. What prepares the rows is told of only as it fails. An
   acknowledgement waits 40 ms, which a busy machine may let pass before the
   question, so each row is tried again, on a connection of its own, while
   no timer runs. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define NETLINK_SOCK_DIAG_ 4
#define SOCK_DIAG_BY_FAMILY 20
#define NLM_F_REQUEST 1
#define SERVER 1001

struct sockid {
    unsigned short sport, dport;
    unsigned src[4], dst[4];
    unsigned device;
    unsigned cookie[2];
};
struct question {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, pid;
    unsigned char family, protocol, ext, pad;
    unsigned states;
    struct sockid id;
};
struct answer {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, pid;
    unsigned char family, state, timer, retrans;
    struct sockid id;
    unsigned expires, rqueue, wqueue, uid, inode;
};

static int diag = -1;

static void need(int right, const char *what) {
    if (!right) perror(what);
}

/* The timer sock_diag shows of the side at the port `from`. */
static int timer_of(int from, int to) {
    struct question q = {.len = sizeof q,
                         .type = SOCK_DIAG_BY_FAMILY,
                         .flags = NLM_F_REQUEST,
                         .family = AF_INET,
                         .protocol = IPPROTO_TCP,
                         .states = ~0u,
                         .id = {.sport = htons((unsigned short)from),
                                .dport = htons((unsigned short)to),
                                .src = {htonl(INADDR_LOOPBACK)},
                                .dst = {htonl(INADDR_LOOPBACK)},
                                .cookie = {~0u, ~0u}}};
    static unsigned char buf[8192];
    struct answer a;
    if (send(diag, &q, sizeof q, 0) < 0) return -errno;
    long n = recv(diag, buf, sizeof buf, 0);
    if (n < (long)sizeof a) return -1;
    memcpy(&a, buf, sizeof a);
    if (a.type != SOCK_DIAG_BY_FAMILY) return -2;
    return a.timer;
}
static struct sockaddr_in at(int port) {
    return (struct sockaddr_in){.sin_family = AF_INET,
                                .sin_port = htons((unsigned short)port),
                                .sin_addr = {htonl(INADDR_LOOPBACK)}};
}
static void show(int listener, int closes, const char *label) {
    static int port = 2000;
    int timer = 0;
    for (int tries = 0; tries < 100 && timer == 0; tries++) {
        struct sockaddr_in server = at(SERVER), client = at(++port);
        int sender = socket(AF_INET, SOCK_STREAM, 0);
        need(!bind(sender, (void *)&client, sizeof client), "bind");
        need(!connect(sender, (void *)&server, sizeof server), "connect");
        int receiver = accept(listener, NULL, NULL);
        const int off = 0;
        need(!setsockopt(receiver, IPPROTO_TCP, TCP_QUICKACK, &off, sizeof off), "TCP_QUICKACK");
        if (closes) shutdown(sender, SHUT_WR);
        else need(send(sender, "x", 1, 0) == 1, "send");
        timer = timer_of(SERVER, port);
        close(sender);
        close(receiver);
    }
    printf("%s: %d\n", label, timer);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(!ioctl(any, SIOCSIFFLAGS, &up), "lo up");
    diag = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG_);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in server = at(SERVER);
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 8), "listen");
    show(listener, 0, "data not acknowledged");
    show(listener, 1, "a FIN not acknowledged");
    return 0;
}
