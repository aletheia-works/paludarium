/* What an inet socket's send, connect and bind make of the address they are
   given (so as root): in a network namespace of its own, whose first open
   port is 1024 whatever the host's is. A UDP send to port 0, of another
   family and of too short an address; an IPv6 UDP socket given an IPv4 one,
   with IPV6_V6ONLY and without; a UDP send with MSG_OOB; a TCP send, which
   passes over its address; and a port below 1024, with CAP_NET_BIND_SERVICE
   and without. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }
static struct sockaddr_in6 six(int family, const char *ip, int port) {
    struct sockaddr_in6 a = {.sin6_family = (sa_family_t)family, .sin6_port = htons((unsigned short)port)};
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}
static struct sockaddr_in four(int family, const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = (sa_family_t)family, .sin_port = htons((unsigned short)port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}
static int port_of(int s) {
    struct sockaddr_in6 a;
    socklen_t size = sizeof a;
    memset(&a, 0, sizeof a);
    getsockname(s, (void *)&a, &size);
    return ntohs(a.sin6_port);
}
/* The sends and the connects of a fresh UDP socket of `family` to one
   address: each call's result, and whether the socket then has a port. */
static void row(const char *name, int family, int only, const void *to, socklen_t size) {
    static const char bytes[1] = "x";
    struct iovec iov = {(void *)bytes, 1};
    struct msghdr message = {.msg_name = (void *)to, .msg_namelen = size, .msg_iov = &iov, .msg_iovlen = 1};
    int s[3];
    for (int i = 0; i < 3; i++) {
        s[i] = socket(family, SOCK_DGRAM, 0);
        if (only) setsockopt(s[i], IPPROTO_IPV6, IPV6_V6ONLY, &only, sizeof only);
    }
    long sent = result(sendto(s[0], bytes, 1, 0, to, size));
    long told = result(sendmsg(s[1], &message, 0));
    long joined = result(connect(s[2], to, size));
    int after_send = port_of(s[0]) != 0;
    int after_connect = port_of(s[2]) != 0;
    printf("%s: sendto=%ld port=%d sendmsg=%ld connect=%ld port=%d\n", name, sent, after_send, told, joined, after_connect);
    for (int i = 0; i < 3; i++) close(s[i]);
}
static void rows(int port) {
    static const int families[] = {AF_INET, AF_INET6, AF_INET6};
    static const char *const names[] = {"IPv4", "IPv6", "IPv6 alone"};
    char name[80];
    for (int i = 0; i < 3; i++) {
        struct sockaddr_in a = four(AF_INET, "127.0.0.1", port);
        struct sockaddr_in6 b = six(AF_INET6, "::1", port);
#define ROW(text, address, size) (snprintf(name, sizeof name, "%s, %s", names[i], text), row(name, families[i], i == 2, &address, size))
        ROW("127.0.0.1", a, sizeof a);
        ROW("127.0.0.1 in 15 bytes", a, 15);
        ROW("127.0.0.1 in 1 byte", a, 1);
        a.sin_port = 0;
        ROW("127.0.0.1 port 0", a, sizeof a);
        a = four(AF_UNSPEC, "127.0.0.1", port);
        ROW("AF_UNSPEC 127.0.0.1", a, sizeof a);
        a.sin_port = 0;
        ROW("AF_UNSPEC port 0", a, sizeof a);
        ROW("::1 in 23 bytes", b, 23);
        ROW("::1", b, sizeof b);
        b.sin6_port = 0;
        ROW("::1 port 0", b, sizeof b);
        b = six(AF_INET6, "::ffff:127.0.0.1", port);
        ROW("::ffff:127.0.0.1", b, sizeof b);
        b.sin6_port = 0;
        ROW("::ffff:127.0.0.1 port 0", b, sizeof b);
        b = six(AF_UNIX, "::1", port);
        ROW("AF_UNIX", b, sizeof b);
        ROW("AF_UNIX in 15 bytes", b, 15);
    }
}
/* Sends of urgent data, which UDP has not: to an address, to none, and to
   the peer, of each address. */
static void urgent(int port) {
    struct sockaddr_in a = four(AF_INET, "127.0.0.1", port);
    struct sockaddr_in6 b = six(AF_INET6, "::1", port), c = six(AF_INET6, "::ffff:127.0.0.1", port);
    const struct { int family; const char *name; const void *to; socklen_t size; } tries[] = {
        {AF_INET, "IPv4 to 127.0.0.1", &a, sizeof a},
        {AF_INET6, "IPv6 to 127.0.0.1", &a, sizeof a},
        {AF_INET6, "IPv6 to ::ffff:127.0.0.1", &c, sizeof c},
        {AF_INET6, "IPv6 to ::1", &b, sizeof b},
    };
    for (int i = 0; i < 4; i++) {
        int s = socket(tries[i].family, SOCK_DGRAM, 0);
        printf("MSG_OOB, %s: sendto=%ld", tries[i].name, result(sendto(s, "x", 1, MSG_OOB, tries[i].to, tries[i].size)));
        printf(" no address=%ld", result(send(s, "x", 1, MSG_OOB)));
        printf(" connect=%ld", result(connect(s, tries[i].to, tries[i].size)));
        printf(" to the peer=%ld\n", result(send(s, "x", 1, MSG_OOB)));
        close(s);
    }
}
static void streams(void) {
    struct sockaddr_in a = four(AF_INET, "127.0.0.1", 0);
    socklen_t size = sizeof a;
    struct sockaddr_in6 b = six(AF_INET6, "::1", 0);
    char bytes[8];
    int l = socket(AF_INET, SOCK_STREAM, 0), s = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET6, SOCK_STREAM, 0);
    bind(l, (void *)&a, sizeof a);
    listen(l, 1);
    getsockname(l, (void *)&a, &size);
    printf("TCP, IPv4 to ::1 in 15 bytes=%ld", result(connect(s, (void *)&b, 15)));
    printf(" to ::1=%ld\n", result(connect(s, (void *)&b, sizeof b)));
    struct sockaddr_in6 wide = {0};
    memcpy(&wide, &a, sizeof a);
    printf("TCP, IPv6 to 127.0.0.1 in 16 bytes=%ld", result(connect(t, (void *)&wide, 16)));
    printf(" in 28=%ld\n", result(connect(t, (void *)&wide, sizeof wide)));
    printf("TCP, connect=%ld\n", result(connect(s, (void *)&a, sizeof a)));
    int e = accept(l, 0, 0);
    printf("TCP, sendto ::1=%ld", result(sendto(s, "x", 1, 0, (void *)&b, sizeof b)));
    printf(" in 1 byte=%ld", result(sendto(s, "x", 1, 0, (void *)&b, 1)));
    printf(" in 129 bytes=%ld", result(sendto(s, "x", 1, 0, (void *)&b, 129)));
    printf(" read=%ld\n", result(recv(e, bytes, sizeof bytes, 0)));
    close(l), close(s), close(t), close(e);
}
static void binds(const char *who) {
    static const int ports[] = {0, 1, 1023, 1024};
    for (int kind = SOCK_STREAM; kind <= SOCK_DGRAM; kind++) {
        printf("%s, %s:", who, kind == SOCK_STREAM ? "TCP" : "UDP");
        for (int i = 0; i < 4; i++) {
            struct sockaddr_in a = four(AF_INET, "127.0.0.1", ports[i]);
            struct sockaddr_in6 b = six(AF_INET6, "::1", ports[i]);
            int s = socket(AF_INET, kind, 0), t = socket(AF_INET6, kind, 0);
            printf(" %d=%ld", ports[i], result(bind(s, (void *)&a, sizeof a)));
            printf(",%ld", result(bind(t, (void *)&b, sizeof b)));
            close(s), close(t);
        }
        /* Another's address, and a socket bound already. */
        struct sockaddr_in a = four(AF_INET, "192.0.2.1", 81);
        struct sockaddr_in6 b = six(AF_INET6, "2001:db8::1", 81);
        int s = socket(AF_INET, kind, 0), t = socket(AF_INET6, kind, 0);
        printf(" no address=%ld", result(bind(s, (void *)&a, sizeof a)));
        printf(",%ld", result(bind(t, (void *)&b, sizeof b)));
        a = four(AF_INET, "127.0.0.1", 0), b = six(AF_INET6, "::1", 0);
        bind(s, (void *)&a, sizeof a), bind(t, (void *)&b, sizeof b);
        a.sin_port = b.sin6_port = htons(81);
        printf(" again=%ld", result(bind(s, (void *)&a, sizeof a)));
        printf(",%ld\n", result(bind(t, (void *)&b, sizeof b)));
        close(s), close(t);
    }
}
int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "inet-address")) return 99;
    setvbuf(stdout, 0, _IONBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf("up lo=%ld\n", result(ioctl(s, SIOCSIFFLAGS, &lo)));
    close(s);
    /* The one that takes the datagrams, of both families. */
    struct sockaddr_in6 any = six(AF_INET6, "::", 2003);
    int sink = socket(AF_INET6, SOCK_DGRAM, 0);
    printf("bind=%ld\n", result(bind(sink, (void *)&any, sizeof any)));
    rows(2003);
    urgent(2003);
    streams();
    binds("root");
    pid_t child = fork();
    if (!child) {
        if (setgroups(0, 0) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(1);
        binds("nobody");
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
    return 0;
}
