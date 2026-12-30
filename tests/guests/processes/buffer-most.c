/* What each kind of socket keeps for a size at, below and past wmem_max and
   rmem_max, and what a buffer of the most then holds: datagrams of up to
   its size, how many wait in it, and how much of a stream. In a network
   namespace of its own, as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define MOST 4194304
/* The guests are built without Linux's headers. */
struct address {
    unsigned short family, pad;
    unsigned port, groups;
};
static char bytes[2 * MOST + 4096], got[2 * MOST + 4096];

static long result(long r) { return r < 0 ? -errno : r; }
static void need(const char *what, long r) {
    if (r >= 0) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
static int kept(int fd, int name, int value) {
    int size = -1;
    socklen_t len = sizeof size;
    if (setsockopt(fd, SOL_SOCKET, name, &value, sizeof value)) return -errno;
    getsockopt(fd, SOL_SOCKET, name, &size, &len);
    return size;
}
/* A datagram of `len` bytes from `from` to `to`, and what comes of it. One
   that needs a large head (`head`) may find no such piece of memory. */
static void whole(int from, int to, int len, int head) {
    bytes[0] = 'a';
    bytes[len - 1] = 'z';
    long sent = result(send(from, bytes, len, MSG_DONTWAIT));
    memset(got, 0, len);
    long came = result(recv(to, got, sizeof got, MSG_DONTWAIT));
    int fits = head && len > 212961 && len <= 4263616;
    if (fits && sent == -ENOBUFS) sent = came = len;
    else if (sent > 0 && (got[0] != 'a' || got[len - 1] != 'z')) came = 0;
    printf(" %d=%ld/%ld", len, sent, came);
    bytes[len - 1] = 0;
}
/* How many sends of `len` bytes go before one does not. */
static void many(int fd, int len) {
    long sends = 0, sum = 0, r;
    while ((r = result(send(fd, bytes, len, MSG_DONTWAIT))) > 0 && sends < 100000) sends++, sum += r;
    printf(" %d: %ld sends, %ld bytes, then %ld\n", len, sends, sum, r);
}
static void sizes(void) {
    static const int values[] = {212993, MOST - 1, MOST, MOST + 1, 2147483647, -1};
    static const struct {
        const char *name;
        int family, type;
    } kinds[] = {
        {"tcp", AF_INET, SOCK_STREAM},    {"tcp6", AF_INET6, SOCK_STREAM},
        {"udp", AF_INET, SOCK_DGRAM},     {"udp6", AF_INET6, SOCK_DGRAM},
        {"stream", AF_UNIX, SOCK_STREAM}, {"datagram", AF_UNIX, SOCK_DGRAM},
        {"packet", AF_UNIX, SOCK_SEQPACKET}, {"netlink", AF_NETLINK, SOCK_RAW},
        {"mctp", 45, SOCK_DGRAM},
    };
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        int fd = socket(kinds[k].family, kinds[k].type, 0);
        need(kinds[k].name, fd);
        printf("%s:", kinds[k].name);
        for (size_t i = 0; i < sizeof values / sizeof *values; i++) {
            int send = kept(fd, SO_SNDBUF, values[i]), receive = kept(fd, SO_RCVBUF, values[i]);
            printf(" %d>%d,%d", values[i], send, receive);
        }
        printf("\n");
        close(fd);
    }
}
static void local(const char *name, int type) {
    static const int lengths[] = {212960, 212961, 1000000, 4000000, 4263617, 5000000, 2 * MOST - 32, 2 * MOST - 31};
    static const int parts[][2] = {{16000, 80000}, {4096, 1048576}};
    int fds[2];
    if (type != SOCK_STREAM) {
        need("socketpair", socketpair(AF_UNIX, type, 0, fds));
        kept(fds[0], SO_SNDBUF, MOST);
        printf("%s:", name);
        for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++) whole(fds[0], fds[1], lengths[i], 1);
        printf("\n");
        close(fds[0]);
        close(fds[1]);
    }
    for (int size = 1000000; size <= MOST; size += MOST - 1000000)
        for (int i = 0; i < 2; i++) {
            need("socketpair", socketpair(AF_UNIX, type, 0, fds));
            printf("%s of %d:", name, kept(fds[0], SO_SNDBUF, size));
            many(fds[0], parts[type == SOCK_STREAM][i]);
            close(fds[0]);
            close(fds[1]);
        }
}
/* A blocking send of `len` bytes at `at` while the buffer is full, which a
   child empties a little later. */
static long waited(int fds[2], const void *at, int len) {
    while (send(fds[0], bytes, 16000, MSG_DONTWAIT) > 0) {}
    pid_t child = fork();
    need("fork", child);
    if (!child) {
        usleep(100000);
        while (recv(fds[1], got, sizeof got, MSG_DONTWAIT) > 0) {}
        _exit(0);
    }
    long r = result(send(fds[0], at, len, 0));
    waitpid(child, NULL, 0);
    return r;
}
/* What a datagram past the largest head gives beside another reason to refuse
   it: a full buffer, memory that is not there, no peer, a shutdown. */
static void past_head(const char *name, int type) {
    int len = 5000000, fds[2], lone = socket(AF_UNIX, type, 0);
    need("socketpair", socketpair(AF_UNIX, type, 0, fds));
    kept(fds[0], SO_SNDBUF, MOST);
    kept(lone, SO_SNDBUF, MOST);
    printf("%s past the largest head:", name);
    printf(" bad memory=%ld", result(send(fds[0], (void *)8, len, MSG_DONTWAIT)));
    printf(" no peer=%ld", result(send(lone, bytes, len, MSG_DONTWAIT)));
    printf(" blocking=%ld", result(send(fds[0], bytes, len, 0)));
    while (send(fds[0], bytes, 16000, MSG_DONTWAIT) > 0) {}
    printf(" full=%ld", result(send(fds[0], bytes, len, MSG_DONTWAIT)));
    printf(" full, bad memory=%ld", result(send(fds[0], (void *)8, len, MSG_DONTWAIT)));
    printf(" waited=%ld", waited(fds, bytes, len));
    printf(" waited, bad memory=%ld", waited(fds, (void *)8, len));
    printf(" left=%ld", result(recv(fds[1], got, sizeof got, MSG_DONTWAIT)));
    shutdown(fds[0], SHUT_WR);
    printf(" shut=%ld\n", result(send(fds[0], bytes, len, MSG_DONTWAIT | MSG_NOSIGNAL)));
    close(lone);
    close(fds[0]);
    close(fds[1]);
}
static void netlink(void) {
    static const int lengths[] = {212960, 212964, 1000000, 4000000, 4194304, 5000000, 2 * MOST - 32, 2 * MOST - 28};
    int from = socket(AF_NETLINK, SOCK_RAW, 0), to = socket(AF_NETLINK, SOCK_RAW, 0), past = 5000000;
    struct address at = {.family = AF_NETLINK}, group;
    socklen_t len = sizeof at;
    need("netlink", from);
    need("netlink", to);
    need("bind", bind(to, (void *)&at, sizeof at));
    getsockname(to, (void *)&at, &len);
    need("connect", connect(from, (void *)&at, sizeof at));
    kept(from, SO_SNDBUF, MOST);
    kept(to, SO_RCVBUF, MOST);
    printf("netlink:");
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++) whole(from, to, lengths[i], 0);
    printf("\n");
    /* To a group too, which needs its bytes in one head. */
    group = at;
    group.groups = 1;
    printf("netlink to a group: %ld", result(sendto(from, bytes, 1000, 0, (void *)&group, sizeof group)));
    printf(" came=%ld", result(recv(to, got, sizeof got, MSG_DONTWAIT)));
    printf(" past the largest head=%ld", result(sendto(from, bytes, past, 0, (void *)&group, sizeof group)));
    printf(" bad memory=%ld", result(sendto(from, (void *)8, past, 0, (void *)&group, sizeof group)));
    printf(" past the buffer=%ld", result(sendto(from, bytes, 2 * MOST - 28, 0, (void *)&group, sizeof group)));
    group.port = 0x7fffffff;
    printf(" no such port=%ld", result(sendto(from, bytes, past, 0, (void *)&group, sizeof group)));
    group.port = 0;
    printf(" to the kernel=%ld", result(sendto(from, bytes, past, 0, (void *)&group, sizeof group)));
    group.port = at.port;
    need("connect", connect(from, (void *)&group, sizeof group));
    printf(" connected=%ld", result(send(from, bytes, past, 0)));
    printf(" left=%ld\n", result(recv(to, got, sizeof got, MSG_DONTWAIT)));
    close(from);
    close(to);
}
static void udp(void) {
    static const int lengths[] = {1, 1400, 60000};
    for (size_t i = 0; i < sizeof lengths / sizeof *lengths; i++)
        for (int size = 1000000; size <= MOST; size += MOST - 1000000) {
            int from = socket(AF_INET, SOCK_DGRAM, 0), to = socket(AF_INET, SOCK_DGRAM, 0);
            struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
            socklen_t len = sizeof at;
            need("bind", bind(to, (void *)&at, sizeof at));
            getsockname(to, (void *)&at, &len);
            need("connect", connect(from, (void *)&at, sizeof at));
            printf("udp of %d:", kept(to, SO_RCVBUF, size));
            long sent = 0, came = 0;
            for (int n = 0; n < 16000; n++) sent += send(from, bytes, lengths[i], 0) == lengths[i];
            while (recv(to, got, sizeof got, MSG_DONTWAIT) == lengths[i]) came++;
            printf(" %d: %ld sent, %ld came\n", lengths[i], sent, came);
            close(from);
            close(to);
        }
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need("unshare", unshare(CLONE_NEWNET));
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    need("lo", ioctl(fd, SIOCSIFFLAGS, &lo));
    close(fd);
    sizes();
    local("datagram", SOCK_DGRAM);
    local("packet", SOCK_SEQPACKET);
    local("stream", SOCK_STREAM);
    past_head("datagram", SOCK_DGRAM);
    past_head("packet", SOCK_SEQPACKET);
    netlink();
    udp();
    printf("done\n");
    return 0;
}
