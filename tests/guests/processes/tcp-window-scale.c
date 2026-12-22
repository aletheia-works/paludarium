/* The window and window scale a connection's handshake offers when a side
   set SO_RCVBUF, in a network namespace of its own with `lo` up (so as
   root): the client's SYN as a filter on the listener reads it, the
   listener's SYN-ACK as a filter on the client does, and TCP_INFO's scales
   on both ends. A filter lets a segment through where one bit of it is set,
   so that one connection each tells the bit: a SYN or a SYN-ACK kept from
   its socket leaves the connect under way. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

/* Classic filters: struct sock_filter and struct sock_fprog. */
struct sf {
    unsigned short code;
    unsigned char jt, jf;
    unsigned k;
};
struct fprog {
    unsigned short len;
    const struct sf *filter;
};
#define LD_H_ABS 0x28
#define LD_B_ABS 0x30
/* In the TCP header, which the filter's offsets are from: the window, and
   the scale, after the MSS, SACK and timestamp options and a NOP. */
#define WINDOW 14
#define SCALE 39

static long result(long r) { return r < 0 ? -errno : r; }
/* 0 leaves the socket's own size. */
static void set_buffer(int fd, int bytes) {
    if (bytes) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes);
}
static long attach(int fd, unsigned short code, unsigned offset, unsigned bit) {
    struct sf f[] = {{code, 0, 0, offset}, {0x45, 0, 1, bit}, {0x06, 0, 0, 0xffffffff}, {0x06, 0, 0, 0}};
    struct fprog p = {4, f};
    return result(setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof p));
}
struct at {
    struct sockaddr_storage address;
    socklen_t size;
};
static int listening(int family, int buffer, struct at *at) {
    memset(at, 0, sizeof *at);
    at->address.ss_family = (sa_family_t)family;
    if (family == AF_INET) {
        ((struct sockaddr_in *)&at->address)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        at->size = sizeof(struct sockaddr_in);
    } else {
        ((struct sockaddr_in6 *)&at->address)->sin6_addr = in6addr_loopback;
        at->size = sizeof(struct sockaddr_in6);
    }
    int fd = socket(family, SOCK_STREAM, 0);
    set_buffer(fd, buffer);
    bind(fd, (void *)&at->address, at->size);
    long r = result(listen(fd, 64));
    if (r) printf("listen=%ld\n", r);
    getsockname(fd, (void *)&at->address, &at->size);
    return fd;
}
/* Whether the connection is made with a filter for one bit on the listener
   (the SYN) or on the client (the SYN-ACK). */
static int passes(int family, int client_buffer, int server_buffer, int answer, unsigned short code, unsigned offset, unsigned bit) {
    struct at at;
    int l = listening(family, server_buffer, &at);
    int c = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    set_buffer(c, client_buffer);
    long r = attach(answer ? c : l, code, offset, bit);
    if (r) printf("attach=%ld\n", r);
    connect(c, (void *)&at.address, at.size);
    struct tcp_info info = {0};
    socklen_t size = sizeof info;
    getsockopt(c, IPPROTO_TCP, TCP_INFO, &info, &size);
    close(c);
    close(l);
    return info.tcpi_state == TCP_ESTABLISHED;
}
static unsigned read_bits(int family, int client_buffer, int server_buffer, int answer, unsigned short code, unsigned offset, int bits) {
    unsigned value = 0;
    for (int i = 0; i < bits; i++)
        value |= (unsigned)passes(family, client_buffer, server_buffer, answer, code, offset, 1u << i) << i;
    return value;
}
static void scales(const char *end, int fd) {
    struct tcp_info info = {0};
    socklen_t size = sizeof info;
    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size);
    printf(" %s snd=%u rcv=%u", end, info.tcpi_snd_wscale, info.tcpi_rcv_wscale);
}
static void rows(int family, int client_buffer, int server_buffer) {
    printf("%s client %d server %d:", family == AF_INET ? "IPv4" : "IPv6", client_buffer, server_buffer);
    for (int answer = 0; answer < 2; answer++) {
        printf(" %s window=%u", answer ? "SYN-ACK" : "SYN",
               read_bits(family, client_buffer, server_buffer, answer, LD_H_ABS, WINDOW, 16));
        printf(" scale=%u", read_bits(family, client_buffer, server_buffer, answer, LD_B_ABS, SCALE, 8));
    }
    struct at at;
    int l = listening(family, server_buffer, &at), c = socket(family, SOCK_STREAM, 0);
    set_buffer(c, client_buffer);
    long r = result(connect(c, (void *)&at.address, at.size));
    int s = accept(l, NULL, NULL);
    printf(" connect=%ld", r);
    scales("client", c);
    scales("server", s);
    /* What is set later leaves the scales as they are. */
    set_buffer(c, 3000);
    set_buffer(s, 3000);
    scales("later client", c);
    scales("server", s);
    printf("\n");
    close(c);
    close(s);
    close(l);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(s, SIOCSIFFLAGS, &ifr)));
    static const int buffers[] = {1, 5000, 33000, 70000, 200000};
    rows(AF_INET, 0, 0);
    for (size_t i = 0; i < sizeof buffers / sizeof *buffers; i++) {
        rows(AF_INET, buffers[i], 0);
        rows(AF_INET, 0, buffers[i]);
    }
    rows(AF_INET, 5000, 70000);
    rows(AF_INET6, 0, 0);
    rows(AF_INET6, 5000, 70000);
    rows(AF_INET6, 200000, 5000);
    close(s);
    return 0;
}
