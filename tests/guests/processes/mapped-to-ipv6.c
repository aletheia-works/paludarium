/* What an IPv6 socket bound to an IPv4-mapped address sends to an IPv6 one:
   nothing, as a packet has one version of IP; `::` is the loopback of the
   version it is bound to. By a datagram and a connection, with a filter that
   looks at the packet and a sender that asks for timestamps. Runs as root, in a
   network namespace of its own. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
/* <linux/net_tstamp.h>'s. */
enum { TX_SOFTWARE = 2, SOFTWARE = 16 };
/* <linux/filter.h>'s. */
struct sock_filter {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static struct sockaddr_in6 at(const char *ip, in_port_t port) {
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = port};
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    return a;
}
static void show(const char *what, const struct sockaddr_in6 *a) {
    char ip[INET6_ADDRSTRLEN];
    printf(" %s %s%s", what, inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof ip), a->sin6_port ? " and a port" : "");
}
static void name_of(int s) {
    struct sockaddr_in6 a = {0};
    socklen_t len = sizeof a;
    need(getsockname(s, (struct sockaddr *)&a, &len), "its name");
    show("; it is", &a);
}
static void arrives(int r) {
    struct sockaddr_in6 from = {0};
    socklen_t len = sizeof from;
    char bytes[8];
    long n = recvfrom(r, bytes, sizeof bytes, MSG_DONTWAIT, (struct sockaddr *)&from, &len);
    if (n < 0) {
        printf(", nothing comes");
    } else {
        printf(", %ld come", n);
        show("from", &from);
    }
}

int main(void) {
    static const char *const sources[] = {"::", "::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0"};
    static const char *const destinations[] = {"::1", "::", "::ffff:127.0.0.1", "2001:db8::1"};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "unshare");
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    int control = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "a socket");
    need(ioctl(control, SIOCSIFFLAGS, &lo), "lo");
    for (int looks = 0; looks < 2; looks++) {
        int type = SOCK_DGRAM;
        struct sockaddr_in6 here = at("::", 0);
        socklen_t len = sizeof here;
        struct sock_filter all = {0x06, 0, 0, 0xffffffff};
        struct sock_fprog program = {1, &all};
        int r = (int)need(socket(AF_INET6, type, 0), "a receiver");
        int l = (int)need(socket(AF_INET6, SOCK_STREAM, 0), "a listener");
        need(bind(r, (struct sockaddr *)&here, sizeof here), "bind");
        need(getsockname(r, (struct sockaddr *)&here, &len), "its port");
        in_port_t port = here.sin6_port;
        here.sin6_port = 0;
        need(bind(l, (struct sockaddr *)&here, sizeof here) | listen(l, 8), "listen");
        need(getsockname(l, (struct sockaddr *)&here, &len), "its port");
        if (looks) {
            need(setsockopt(r, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof program), "a filter");
            need(setsockopt(l, SOL_SOCKET, SO_ATTACH_FILTER, &program, sizeof program), "a filter");
        }
        for (unsigned i = 0; i < COUNT(sources); i++)
            for (unsigned j = 0; j < COUNT(destinations); j++) {
                struct sockaddr_in6 from = at(sources[i], 0), to = at(destinations[j], port);
                int stamps = looks ? TX_SOFTWARE | SOFTWARE : 0;
                int s = (int)need(socket(AF_INET6, type, 0), "a sender");
                need(bind(s, (struct sockaddr *)&from, sizeof from), "bind");
                need(setsockopt(s, SOL_SOCKET, SO_TIMESTAMPING, &stamps, sizeof stamps), "stamps");
                printf("%s from %s to %s:", looks ? "looked at," : "a datagram", sources[i], destinations[j]);
                int error = sendto(s, "abc", 3, 0, (struct sockaddr *)&to, sizeof to) < 0 ? errno : 0;
                printf(" %d", error);
                arrives(r);
                error = connect(s, (struct sockaddr *)&to, sizeof to) ? errno : 0;
                printf("; connect %d", error);
                if (!error) {
                    printf(", send %ld", (long)send(s, "abcd", 4, 0));
                    arrives(r);
                }
                name_of(s);
                printf("\n");
                close(s);

                to.sin6_port = here.sin6_port;
                s = (int)need(socket(AF_INET6, SOCK_STREAM, 0), "a client");
                need(bind(s, (struct sockaddr *)&from, sizeof from), "bind");
                error = connect(s, (struct sockaddr *)&to, sizeof to) ? errno : 0;
                printf("    a connection: %d", error);
                name_of(s);
                if (error) {
                    to = at("::ffff:127.0.0.1", here.sin6_port);
                    error = connect(s, (struct sockaddr *)&to, sizeof to) ? errno : 0;
                    printf("; to 127.0.0.1 %d", error);
                }
                if (!error) {
                    struct sockaddr_in6 peer;
                    len = sizeof peer;
                    int a = (int)need(accept(l, (struct sockaddr *)&peer, &len), "accept");
                    show("; of", &peer);
                    close(a);
                }
                printf("\n");
                close(s);
            }
        close(r);
        close(l);
    }
    puts("end");
    return 0;
}
