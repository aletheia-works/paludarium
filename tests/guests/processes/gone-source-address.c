/* What sockets bound to an IPv4 address of their network namespace's may do
   once the address is taken away, and once it is back: datagrams to addresses
   of the namespace, a group, the broadcast address and one that no route goes
   to, a connected socket's, a corked one's, connections, and a listen, each
   with the options that may let an address be one the namespace has not. Each
   row gives the error, or what came and from where. Runs as root, in a network
   namespace of its own. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
#define GONE "11.0.0.5"

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static int netlink;
/* Gives the loopback `ip`, or takes it away. */
static void address(int away, const char *ip, int bits) {
    struct {
        uint32_t len;
        uint16_t type, flags;
        uint32_t seq, pid;
        unsigned char family, bits, unused[2];
        uint32_t index;
        uint16_t size, kind;
        struct in_addr local;
    } ask = {.len = sizeof ask, .type = away ? 21 : 20, .flags = away ? 5 : 0x605, .family = AF_INET,
             .bits = (unsigned char)bits, .index = 1, .size = 8, .kind = 2 /* IFA_LOCAL */};
    int32_t answer[64];
    need(inet_pton(AF_INET, ip, &ask.local) - 1, ip);
    need(send(netlink, &ask, sizeof ask, 0), ip);
    need(recv(netlink, answer, sizeof answer, 0), ip);
    errno = -answer[4];
    need(answer[4] ? -1 : 0, ip);
}
static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    need(inet_pton(AF_INET, ip, &a.sin_addr) - 1, ip);
    return a;
}
static const struct {
    const char *name;
    int level, option;
} options[] = {{"no option", 0, 0},
               {"IP_TRANSPARENT", IPPROTO_IP, IP_TRANSPARENT},
               {"IP_FREEBIND", IPPROTO_IP, IP_FREEBIND},
               {"SO_BINDTODEVICE", SOL_SOCKET, SO_BINDTODEVICE},
               {"IP_RECVERR", IPPROTO_IP, IP_RECVERR},
               {"SO_DONTROUTE", SOL_SOCKET, SO_DONTROUTE}};
static int bound(int type, unsigned with) {
    int s = (int)need(socket(AF_INET, type | SOCK_CLOEXEC, 0), "a socket"), on = 1;
    struct sockaddr_in a = at(GONE, 0);
    const void *value = options[with].option == SO_BINDTODEVICE && options[with].level == SOL_SOCKET ? (void *)"lo\0" : &on;
    if (with) need(setsockopt(s, options[with].level, options[with].option, value, 4), options[with].name);
    need(setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof on), "broadcasts");
    need(bind(s, (struct sockaddr *)&a, sizeof a), GONE);
    return s;
}
static int receiver;
static void tell(const char *what, long r) {
    char bytes[64];
    struct sockaddr_in from;
    socklen_t len = sizeof from;
    printf(" %s %d", what, r < 0 ? errno : 0);
    while ((r = recvfrom(receiver, bytes, sizeof bytes, MSG_DONTWAIT, (struct sockaddr *)&from, &len)) >= 0)
        printf(" (%ld from %s)", r, inet_ntoa(from.sin_addr));
}
static long join(int s, const char *ip) {
    struct sockaddr_in a = at(ip, 5000);
    return connect(s, (struct sockaddr *)&a, sizeof a);
}
static long give(int s, const char *ip) {
    struct sockaddr_in a = at(ip, 5000);
    return sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof a);
}

int main(void) {
    static const char *const to[] = {"127.0.0.1", "10.0.0.1",        GONE,     "10.0.0.9",
                                     "224.0.0.9", "255.255.255.255", "9.9.9.9"};
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    struct sockaddr_in any = at("0.0.0.0", 5000);
    int on = 1, off = 0;
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "a namespace");
    netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    receiver = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a receiver");
    need(ioctl(receiver, SIOCSIFFLAGS, &lo), "the loopback");
    need(bind(receiver, (struct sockaddr *)&any, sizeof any), "its address");
    int listener = (int)need(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), "a listener");
    need(bind(listener, (struct sockaddr *)&any, sizeof any), "its address");
    need(listen(listener, 16), "listen");
    address(0, "10.0.0.1", 24);
    for (unsigned with = 0; with < COUNT(options); with++)
        for (int back = 0; back < 2; back++) {
            address(0, GONE, 32);
            int free = bound(SOCK_DGRAM, with), connected = bound(SOCK_DGRAM, with), sent = bound(SOCK_DGRAM, with),
                corked = bound(SOCK_DGRAM, with), stream = bound(SOCK_STREAM, with), other = bound(SOCK_STREAM, with),
                again = bound(SOCK_STREAM, with);
            need(join(connected, "127.0.0.1"), "connect");
            need(join(sent, "127.0.0.1"), "connect");
            need(join(corked, "127.0.0.1"), "connect");
            need(setsockopt(corked, IPPROTO_UDP, 1 /* UDP_CORK */, &on, sizeof on), "a cork");
            need(send(corked, "x", 1, 0), "a part");
            need(join(again, "127.0.0.1"), "connect");
            struct sockaddr nobody = {.sa_family = AF_UNSPEC};
            need(connect(again, &nobody, sizeof nobody), "disconnect");
            printf("%s:", options[with].name);
            tell("before", send(sent, "x", 1, 0));
            /* One whose answer goes nowhere would wait. */
            int streams[] = {stream, other, again};
            for (unsigned i = 0; i < COUNT(streams); i++) need(fcntl(streams[i], F_SETFL, O_NONBLOCK), "no wait");
            address(1, GONE, 32);
            if (back) address(0, GONE, 32);
            printf("\n %s:", back ? "back" : "gone");
            for (unsigned i = 0; i < COUNT(to); i++) tell(to[i], give(free, to[i]));
            printf("\n  connected:");
            tell("send", send(connected, "x", 1, 0));
            tell("send again", send(connected, "x", 1, 0));
            tell("one that sent", send(sent, "x", 1, 0));
            tell("to another", give(connected, "10.0.0.1"));
            tell("more of a corked one", send(corked, "y", 1, 0));
            tell("its end", setsockopt(corked, IPPROTO_UDP, 1, &off, sizeof off));
            printf("\n  connecting:");
            tell("a datagram socket", join(free, "127.0.0.1"));
            tell("its send", send(free, "x", 1, 0));
            tell("to this host", join(stream, "127.0.0.1"));
            tell("to its address", join(other, "10.0.0.1"));
            tell("once disconnected", join(again, "10.0.0.1"));
            struct sockaddr_in name;
            socklen_t len = sizeof name;
            need(getsockname(free, (struct sockaddr *)&name, &len), "its name");
            printf(" name %s", inet_ntoa(name.sin_addr));
            need(getsockname(stream, (struct sockaddr *)&name, &len), "its name");
            printf(" %s\n", inet_ntoa(name.sin_addr));
            int all[] = {free, connected, sent, corked, stream, other, again};
            for (unsigned i = 0; i < COUNT(all); i++) close(all[i]);
            for (int s; (s = accept4(listener, NULL, NULL, SOCK_CLOEXEC)) >= 0;) close(s);
            if (back) address(1, GONE, 32);
        }
    puts("end");
    return 0;
}
