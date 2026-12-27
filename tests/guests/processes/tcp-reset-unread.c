/* What a reset leaves of the bytes that came before it and were not read:
   as poll shows the hang-up they are all there to read, and the error comes
   behind them, or to the call that asks for it first. In a network namespace
   of its own, so as root. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static char area[1 << 18];

/* Ends the guest where what a row is built on fails: nothing would come. */
static void need(int right, const char *what) {
    if (right) return;
    perror(what);
    exit(1);
}

static void show(const char *what, long n) {
    if (n < 0)
        printf(" %s=-%d", what, errno);
    else
        printf(" %s=%ld", what, n);
}

static int events(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLOUT | POLLRDHUP | POLLPRI};
    return poll(&p, 1, 0) < 0 ? -1 : p.revents;
}

static int unread(int fd) {
    int n = -1;
    need(!ioctl(fd, FIONREAD, &n), "FIONREAD");
    return n;
}

/* The peer sends `bytes` and resets; then `first` is done, and all is read
   with a buffer of `size`. */
static void row(int bytes, int size, const char *first) {
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof server;
    const int big = 1 << 20;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    /* For the window to have room for all of it. */
    need(!setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 1), "listen");
    need(!getsockname(listener, (void *)&server, &len), "getsockname");
    int peer = socket(AF_INET, SOCK_STREAM, 0);
    need(!connect(peer, (void *)&server, sizeof server), "connect");
    int fd = accept(listener, NULL, NULL);
    need(fd >= 0, "accept");
    close(listener);
    for (int left = bytes; left;) {
        ssize_t n = send(peer, area, left, 0);
        need(n > 0, "send");
        left -= n;
    }
    for (int i = 0; i < 5000 && unread(fd) < bytes; i++) usleep(1000);
    int waits = unread(fd), shows = events(fd);
    printf("%d bytes, %s, read by %d: before=%d,%#x", bytes, first, size, waits, shows);
    struct linger now = {.l_onoff = 1};
    need(!setsockopt(peer, SOL_SOCKET, SO_LINGER, &now, sizeof now), "SO_LINGER");
    close(peer);
    struct pollfd hung = {.fd = fd};
    int ready = poll(&hung, 1, 5000);
    waits = unread(fd);
    shows = events(fd);
    printf(" poll=%d,%#x after=%d,%#x;", ready, hung.revents, waits, shows);
    if (!strcmp(first, "a send first")) {
        show("send", send(fd, area, 1, MSG_NOSIGNAL));
        show("send", send(fd, area, 1, MSG_NOSIGNAL));
    } else if (!strcmp(first, "SO_ERROR first")) {
        int error = -1;
        len = sizeof error;
        need(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len), "SO_ERROR");
        printf(" error=%d", error);
    }
    long n;
    do {
        n = recv(fd, area, size, MSG_DONTWAIT);
        show("read", n);
        printf(",%#x", events(fd));
    } while (n > 0);
    show("read", recv(fd, area, size, MSG_DONTWAIT));
    show("send", send(fd, area, 1, MSG_NOSIGNAL));
    printf("\n");
    close(fd);
}

int main(void) {
    need(!unshare(CLONE_NEWNET), "unshare");
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(!ioctl(any, SIOCSIFFLAGS, &up), "lo up");
    close(any);
    static const int sizes[] = {0, 100, 65536, 100000};
    static const char *const firsts[] = {"nothing first", "a send first", "SO_ERROR first"};
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 3; j++) row(sizes[i], 65536, firsts[j]);
    row(100000, 30000, firsts[0]);
    return 0;
}
