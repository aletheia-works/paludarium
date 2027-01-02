// A reader that runs as an urgent byte comes (MSG_OOB) over a TCP connection of the loopback: it never reads the byte
// as one of the others, as its place is known before the bytes with it are (tcp_urg, then tcp_data_queue). How often a
// read or a peek gave it, out of many.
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
#include <sys/wait.h>
#include <unistd.h>

enum { TIMES = 1500 };

static int joined(int both[2]) {
    struct sockaddr_in name = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t length = sizeof name;
    int listener = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    if (bind(listener, (struct sockaddr *)&name, length) != 0 || listen(listener, 1) != 0) return -1;
    getsockname(listener, (struct sockaddr *)&name, &length);
    both[1] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(both[1], (struct sockaddr *)&name, length) != 0) return -1;
    both[0] = accept(listener, NULL, NULL);
    setsockopt(both[1], IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    close(listener);
    return both[0] < 0 ? -1 : 0;
}
// Reads "ab" and the urgent X, and then the byte that follows, each time it comes, with `flags` first.
static void reads(const char *what, int flags) {
    int both[2], turns[2];
    char bytes[16], turn;
    if (joined(both) != 0 || pipe(turns) != 0) return;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        for (int i = 0; i < TIMES; i++) {
            if (read(turns[0], &turn, 1) != 1) _exit(1);
            send(both[1], "abX", 3, MSG_OOB);
        }
        _exit(0);
    }
    int urgent = 0, other = 0;
    for (int i = 0; i < TIMES; i++) {
        if (write(turns[1], "", 1) != 1) break;
        for (int have = 0; have < 2;) {
            ssize_t got = recv(both[0], bytes, sizeof bytes, flags);
            if (got <= 0) {
                other++;
                break;
            }
            urgent += memchr(bytes, 'X', (size_t)got) != NULL;
            if (flags) got = recv(both[0], bytes, (size_t)got, 0);
            have += (int)got;
        }
        // The urgent byte itself, which a read would pass over only once more came.
        while (recv(both[0], bytes, 1, MSG_OOB) != 1 && errno == EAGAIN) {
        }
    }
    waitpid(child, NULL, 0);
    printf("%s: the urgent byte with others %d times, no bytes %d times\n", what, urgent, other);
    close(both[0]);
    close(both[1]);
}
int main(void) {
    if (unshare(CLONE_NEWNET) != 0) return 1;
    struct ifreq loopback = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &loopback);
    alarm(60);
    reads("a read", 0);
    reads("a peek", MSG_PEEK);
    return 0;
}
