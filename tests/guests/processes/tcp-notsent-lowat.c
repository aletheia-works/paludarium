/* TCP_NOTSENT_LOWAT and net.ipv4.tcp_notsent_lowat, in a network namespace
   of its own (so as root). The sysctl's file and default, the values it
   takes (proc_douintvec), and its value in a second new namespace. The
   option's values on a socket, read back as set. Then a loopback client
   with 100 corked bytes not sent (its tcp_info's tcpi_notsent_bytes):
   whether poll reports it writable for
   marks above and below twice those bytes, its own and the namespace's,
   and once the bytes are sent. Last, the SIGIO an O_ASYNC client gets for
   room: corked with 200 bytes under a mark of 250, which a poll finds not
   writable, two writes of a segment each (tcpi_snd_mss) go and leave more
   than half the mark behind; uncorked, the rest goes. Each write forgot
   that the poll found no room (tcp_sendmsg_locked clears
   SOCKWQ_ASYNC_NOSPACE), so none comes. Then a client whose server's
   small receive buffer holds its bytes back: a poll finds it not writable
   under a mark of 1000; the server reads a little at a time until its
   window lets some go, which leaves more than half the mark unsent and
   brings none, and then the rest, whose last bytes bring one
   (sk_stream_write_space). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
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

/* The POLL_OUT signals 40 brings, waiting up to `ms` for the first. */
static int room_signals(long ms) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, 40);
    struct timespec wait = {ms / 1000, (ms % 1000) * 1000000};
    siginfo_t info;
    int count = 0;
    while (sigtimedwait(&set, &info, &wait) == 40) {
        count += info.si_code == POLL_OUT;
        wait.tv_sec = 0;
        wait.tv_nsec = 0;
    }
    return count;
}
static unsigned unsent(int fd) {
    struct tcp_info state;
    socklen_t state_len = sizeof state;
    memset(&state, 0, sizeof state);
    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &state, &state_len);
    return state.tcpi_notsent_bytes;
}
static void window_room(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof here;
    struct sockaddr *at = (void *)&here;
    int small = 2304;
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    bind(listener, at, size);
    listen(listener, 1);
    getsockname(listener, at, &size);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    long joined = result(connect(client, at, size));
    int server = accept(listener, NULL, NULL);
    int on = joined == 0;
    setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    fcntl(client, F_SETOWN, getpid());
    fcntl(client, F_SETSIG, 40);
    fcntl(client, F_SETFL, O_ASYNC | O_NONBLOCK);
    static char bytes[4096];
    memset(bytes, 'w', sizeof bytes);
    long wrote = result(write(client, bytes, sizeof bytes));
    wrote += result(write(client, bytes, sizeof bytes));
    usleep(20000);
    unsigned held = unsent(client);
    mark(client, 1000);
    int out = writable(client);
    room_signals(0);
    unsigned left = held;
    for (int i = 0; i < 16 && left >= held; i++) {
        read(server, bytes, 512);
        usleep(20000);
        left = unsent(client);
    }
    int during = room_signals(0);
    for (int i = 0; i < 64 && unsent(client) > 0; i++) {
        read(server, bytes, sizeof bytes);
        usleep(20000);
    }
    int last = room_signals(2000);
    printf("window: wrote %ld, held over 1000 %d, out %d, some went %d, half the mark left %d, "
           "signals %d, last %d\n",
           wrote, held > 1000, out, left < held, left * 2 >= 1000, during, last);
    close(client);
    close(server);
    close(listener);
}
static void async_room(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, 40);
    sigprocmask(SIG_BLOCK, &set, NULL);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in here = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof here;
    struct sockaddr *at = (void *)&here;
    bind(listener, at, size);
    listen(listener, 1);
    getsockname(listener, at, &size);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    connect(client, at, size);
    int server = accept(listener, NULL, NULL);
    struct tcp_info shape;
    socklen_t shape_len = sizeof shape;
    memset(&shape, 0, sizeof shape);
    getsockopt(client, IPPROTO_TCP, TCP_INFO, &shape, &shape_len);
    long segment = shape.tcpi_snd_mss;
    fcntl(client, F_SETOWN, getpid());
    fcntl(client, F_SETSIG, 40);
    fcntl(client, F_SETFL, O_ASYNC | O_NONBLOCK);
    mark(client, 250);
    int on = 1;
    setsockopt(client, IPPROTO_TCP, TCP_CORK, &on, sizeof on);
    static char bytes[4096];
    memset(bytes, 'r', sizeof bytes);
    long held = result(write(client, bytes, 200));
    int out = writable(client);
    room_signals(0);
    struct iovec pieces[64];
    int count = 0;
    for (long left = segment; left > 0 && count < 64; count++) {
        pieces[count].iov_base = bytes;
        pieces[count].iov_len = left < 4096 ? (size_t)left : 4096;
        left -= (long)pieces[count].iov_len;
    }
    long first = result(writev(client, pieces, count));
    long second = result(writev(client, pieces, count));
    int during = room_signals(0);
    int off = 0;
    setsockopt(client, IPPROTO_TCP, TCP_CORK, &off, sizeof off);
    int after = room_signals(2000);
    printf("async: held %ld, out %d, segments %s, signals %d, uncorked %d\n", held, out,
           first == segment && second == segment ? "whole" : "short", during, after);
    close(client);
    close(server);
    close(listener);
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
    async_room();
    window_room();
    return 0;
}
