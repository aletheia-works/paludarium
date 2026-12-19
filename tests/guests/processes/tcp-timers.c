/* The timer of a TCP connection over the loopback, as sock_diag
   (idiag_timer) and /proc/net/tcp (tr) show it, in a network namespace of
   its own (so as root): none when nothing waits, the sender's while its data
   waits for its acknowledgement (1) or for more to go with it (4), which
   comes before SO_KEEPALIVE's (2). The receiver holds its acknowledgement
   back, with TCP_QUICKACK off, for 40 ms. An answer is taken only if the
   data still waited as it was read; else the data is sent anew. How long a
   timer has left is not printed, nor is what sock_diag shows of the
   receiver, whose own timer (5) only a Linux newer than 7.0 tells of.
   Last, the receiver reads nothing until its window is full: what waits
   is not sent, and the probe timer (4) asks for the window. With
   TCP_USER_TIMEOUT the connection ends that long after the
   first probe with ETIMEDOUT, though the receiver answers the probes
   (tcp_probe_timer), and /proc/net/netstat's TCPWinProbe has grown, as
   has TCPACKSkippedSeq: the second probe comes less than 500 ms after the
   first's answer, and is not answered (tcp_oow_rate_limited). */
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
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define NETLINK_SOCK_DIAG_ 4
#define SOCK_DIAG_BY_FAMILY 20
#define NLM_F_REQUEST 1
#define SERVER 1001
#define CLIENT 1100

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
/* A side's timer, and the bytes it has sent that wait. */
struct shown {
    int timer;
    unsigned waits;
};

static int diag = -1, sender = -1, receiver = -1;

static long result(long r) { return r < 0 ? -errno : r; }

static struct shown by_diag(int from, int to) {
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
    if (send(diag, &q, sizeof q, 0) < 0) return (struct shown){-errno, 0};
    long n = recv(diag, buf, sizeof buf, 0);
    if (n < (long)sizeof a) return (struct shown){-1, 0};
    memcpy(&a, buf, sizeof a);
    if (a.type != SOCK_DIAG_BY_FAMILY) return (struct shown){-2, 0};
    return (struct shown){a.timer, a.wqueue};
}
/* TcpExt:'s `item` in /proc/net/netstat, or -1. */
static long tcp_ext(const char *item) {
    size_t len = strlen(item);
    static char text[16384];
    int fd = open("/proc/net/netstat", O_RDONLY);
    long n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n < 0 ? 0 : n] = 0;
    char *names = strstr(text, "TcpExt:");
    char *values = names ? strstr(names + 1, "TcpExt:") : NULL;
    if (!values) return -1;
    int place = -1, at = 0;
    for (char *name = names + 7; *name && *name != '\n'; at++) {
        while (*name == ' ') name++;
        if (!strncmp(name, item, len) && (name[len] == ' ' || name[len] == '\n')) place = at;
        while (*name && *name != ' ' && *name != '\n') name++;
    }
    if (place < 0) return -1;
    char *value = values + 7;
    for (int i = 0; i < place; i++) value = strchr(value + 1, ' ');
    return value ? strtol(value, NULL, 10) : -1;
}
static struct shown by_proc(int from, int to) {
    static char text[8192];
    int fd = open("/proc/net/tcp", O_RDONLY);
    long n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n < 0 ? 0 : n] = 0;
    for (const char *line = strchr(text, '\n'); line && line[1]; line = strchr(line + 1, '\n')) {
        unsigned own, peer, queue, timer;
        if (sscanf(line + 1, " %*u: %*x:%x %*x:%x %*x %x:%*x %x:", &own, &peer, &queue, &timer) == 4 &&
            own == (unsigned)from && peer == (unsigned)to)
            return (struct shown){(int)timer, queue};
    }
    return (struct shown){-1, 0};
}
/* Waits until what was sent is acknowledged, and reads it. */
static void settle(void) {
    char buf[256];
    for (int tries = 0; tries < 500 && by_diag(CLIENT, SERVER).waits; tries++) poll(NULL, 0, 10);
    while (recv(receiver, buf, sizeof buf, MSG_DONTWAIT) > 0) {
    }
}
/* Prints the sender's timer as both show it while a byte sent with `flags`
   waits, or, with no byte, while nothing does. */
static void show(const char *label, int byte, int flags) {
    struct shown (*const ways[])(int, int) = {by_diag, by_proc};
    int timers[2] = {-9, -9};
    for (int way = 0; way < 2; way++) {
        for (int tries = 0; tries < 100; tries++) {
            settle();
            if (byte) {
                const int off = 0;
                setsockopt(receiver, IPPROTO_TCP, TCP_QUICKACK, &off, sizeof off);
                if (send(sender, "x", 1, flags) != 1) printf("%s: send=%d\n", label, -errno);
            }
            struct shown s = ways[way](CLIENT, SERVER);
            if (!byte == !s.waits) {
                timers[way] = s.timer;
                break;
            }
        }
    }
    settle();
    printf("%s: sock_diag=%d proc=%d\n", label, timers[0], timers[1]);
}
static void keep_alive(int fd, int on) {
    printf("SO_KEEPALIVE %d=%ld\n", on, result(setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on)));
}
static struct sockaddr_in at(int port) {
    return (struct sockaddr_in){.sin_family = AF_INET,
                                .sin_port = htons((unsigned short)port),
                                .sin_addr = {htonl(INADDR_LOOPBACK)}};
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    printf("up=%ld\n", result(ioctl(any, SIOCSIFFLAGS, &up)));
    close(any);
    diag = socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG_);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in server = at(SERVER), client = at(CLIENT);
    printf("bind=%ld\n", result(bind(listener, (void *)&server, sizeof server)));
    printf("listen=%ld\n", result(listen(listener, 1)));
    sender = socket(AF_INET, SOCK_STREAM, 0);
    printf("bind=%ld\n", result(bind(sender, (void *)&client, sizeof client)));
    printf("connect=%ld\n", result(connect(sender, (void *)&server, sizeof server)));
    receiver = accept(listener, NULL, NULL);

    show("nothing sent", 0, 0);
    show("a byte not acknowledged", 1, 0);
    show("a byte with MSG_MORE", 1, MSG_MORE);
    show("all acknowledged", 0, 0);
    keep_alive(sender, 1);
    show("kept alive, nothing sent", 0, 0);
    show("kept alive, a byte not acknowledged", 1, 0);
    show("kept alive, a byte with MSG_MORE", 1, MSG_MORE);
    keep_alive(sender, 0);
    show("no more kept alive", 0, 0);

    /* The side that holds its acknowledgement back sends nothing itself:
       /proc/net/tcp shows no timer of it but SO_KEEPALIVE's. */
    const int off = 0;
    setsockopt(receiver, IPPROTO_TCP, TCP_QUICKACK, &off, sizeof off);
    send(sender, "x", 1, 0);
    printf("the receiver: proc=%d\n", by_proc(SERVER, CLIENT).timer);
    keep_alive(receiver, 1);
    int kept = by_diag(SERVER, CLIENT).timer;
    printf("the receiver: sock_diag=%d proc=%d\n", kept, by_proc(SERVER, CLIENT).timer);

    unsigned timeout = 1000;
    printf("user timeout=%ld\n",
           result(setsockopt(sender, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, sizeof timeout)));
    long probes_before = tcp_ext("TCPWinProbe"), skipped_before = tcp_ext("TCPACKSkippedSeq");
    static char chunk[65536];
    long sent;
    while ((sent = send(sender, chunk, sizeof chunk, MSG_DONTWAIT)) > 0) {
    }
    printf("a full window: send=%ld\n", result(sent));
    poll(NULL, 0, 500);
    int by_sock_diag = by_diag(CLIENT, SERVER).timer;
    printf("a full window: sock_diag=%d proc=%d\n", by_sock_diag, by_proc(CLIENT, SERVER).timer);
    struct pollfd ready = {.fd = sender, .events = POLLOUT};
    int polled = poll(&ready, 1, 5000);
    int error = 0;
    socklen_t len = sizeof error;
    getsockopt(sender, SOL_SOCKET, SO_ERROR, &error, &len);
    printf("a full window: ended=%d SO_ERROR=%d\n", polled > 0, error);
    long probes_after = tcp_ext("TCPWinProbe"), skipped_after = tcp_ext("TCPACKSkippedSeq");
    printf("a full window: TCPWinProbe grew=%d\n", probes_before >= 0 && probes_after > probes_before);
    printf("a full window: TCPACKSkippedSeq grew=%d\n", skipped_before >= 0 && skipped_after > skipped_before);
    return 0;
}
