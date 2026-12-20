/* TCP_NOTSENT_LOWAT and net.ipv4.tcp_notsent_lowat, in a network namespace
   of its own (so as root). The sysctl's file and default, the values it
   takes (proc_douintvec), and its value in a second new namespace. The
   option's values on a socket, read back as set. Then a loopback client
   with 100 corked bytes not sent (its tcp_info's tcpi_notsent_bytes):
   whether poll reports it writable for
   marks above and below twice those bytes, its own and the namespace's,
   and once the bytes are sent. */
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOWAT_FILE "/proc/sys/net/ipv4/tcp_notsent_lowat"
#ifndef TCP_NOTSENT_LOWAT
#define TCP_NOTSENT_LOWAT 25
#endif

static long result(long r) { return r < 0 ? -errno : r; }
static void show(const char *label) {
    char text[32] = {0};
    int fd = open(LOWAT_FILE, O_RDONLY);
    long n = result(read(fd, text, sizeof text - 1));
    close(fd);
    printf("%s: read=%ld %s", label, n, n > 0 ? text : "\n");
}
static long put(const char *value) {
    int fd = open(LOWAT_FILE, O_WRONLY);
    long r = result(write(fd, value, strlen(value)));
    close(fd);
    return r;
}
static long mark(int fd, int value) {
    return result(setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &value, sizeof value));
}
static void read_mark(int fd, const char *label) {
    int value = -7;
    socklen_t len = sizeof value;
    long r = result(getsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &value, &len));
    printf("%s: get=%ld value=%d len=%u\n", label, r, value, (unsigned)len);
}
static int writable(int fd) {
    struct pollfd p = {fd, POLLOUT, 0};
    poll(&p, 1, 0);
    return (p.revents & POLLOUT) != 0;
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
    close(s);

    struct stat info = {0};
    long r = result(stat(LOWAT_FILE, &info));
    printf("stat=%ld mode=%o\n", r, (unsigned)info.st_mode);
    show("new namespace");
    static const char *values[] = {"200", "4294967295", "4294967296", "-1", "x", "0", "7\n", "4294967295"};
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) {
        char label[32];
        printf("value %zu: write=%ld\n", i, put(values[i]));
        snprintf(label, sizeof label, "value %zu", i);
        show(label);
    }
    put("1234");
    pid_t child = fork();
    if (child == 0) {
        printf("another unshare=%ld\n", result(unshare(CLONE_NEWNET)));
        show("another namespace");
        _exit(0);
    }
    waitpid(child, NULL, 0);
    show("this namespace");
    put("4294967295");

    /* The option on a socket not connected. */
    int lone = socket(AF_INET, SOCK_STREAM, 0);
    read_mark(lone, "at first");
    static const int marks[] = {1, 16384, -1, 0x7fffffff, 0};
    for (size_t i = 0; i < sizeof marks / sizeof marks[0]; i++) {
        char label[32];
        printf("mark %d: set=%ld\n", marks[i], mark(lone, marks[i]));
        snprintf(label, sizeof label, "mark %d", marks[i]);
        read_mark(lone, label);
    }
    short half = 1;
    printf("two bytes: set=%ld\n",
           result(setsockopt(lone, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &half, sizeof half)));
    close(lone);

    /* A loopback client with 100 bytes corked. */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof here;
    struct sockaddr *at = (void *)&here;
    bind(listener, at, size);
    listen(listener, 1);
    getsockname(listener, at, &size);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    long joined = result(connect(client, at, size));
    int server = accept(listener, NULL, NULL);
    printf("connect gave %ld, accept %s\n", joined, server >= 0 ? "a socket" : "none");
    int on = 1;
    setsockopt(client, IPPROTO_TCP, TCP_CORK, &on, sizeof on);
    char bytes[100];
    memset(bytes, 'n', sizeof bytes);
    printf("write=%ld\n", result(write(client, bytes, sizeof bytes)));
    struct tcp_info tcp_state;
    socklen_t state_len = sizeof tcp_state;
    memset(&tcp_state, 0, sizeof tcp_state);
    long state_got = result(getsockopt(client, IPPROTO_TCP, TCP_INFO, &tcp_state, &state_len));
    printf("tcp_info=%ld not sent=%u\n", state_got, tcp_state.tcpi_notsent_bytes);
    int out = writable(client);
    printf("no mark: out %d\n", out);
    static const int levels[] = {50, 200, 201, -1};
    for (size_t i = 0; i < sizeof levels / sizeof levels[0]; i++) {
        mark(client, levels[i]);
        out = writable(client);
        printf("own mark %d: out %d\n", levels[i], out);
    }
    mark(client, 0);
    static const char *shared[] = {"200", "201", "100"};
    for (size_t i = 0; i < sizeof shared / sizeof shared[0]; i++) {
        put(shared[i]);
        out = writable(client);
        printf("namespace mark %s: out %d\n", shared[i], out);
    }
    /* Sent, nothing is left below even a mark of 1. */
    put("1");
    int off = 0;
    setsockopt(client, IPPROTO_TCP, TCP_CORK, &off, sizeof off);
    struct pollfd in = {server, POLLIN, 0};
    poll(&in, 1, 5000);
    char got[128];
    printf("server read=%ld\n", result(read(server, got, sizeof got)));
    out = writable(client);
    printf("uncorked: out %d\n", out);
    put("4294967295");
    close(client);
    close(server);
    close(listener);
    return 0;
}
