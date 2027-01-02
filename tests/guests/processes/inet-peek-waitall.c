/* A peek for all of its buffer (MSG_PEEK with MSG_WAITALL) of a TCP
   connection of the loopback: how long it waits for more, and what ends it
   with fewer: its time, a call that does not wait, the end of the input, a
   reset, a signal, an urgent byte and a page it cannot write; where it
   starts with SO_PEEK_OFF, and under SO_RCVLOWAT. Another process does what
   happens as it sleeps, a step at a time; a row tells how many steps were
   done as it returned. In a network namespace of its own (so as root), whose
   lo it brings up.

   Left out, as the emulator differs there (docs/guide/limitations.md): a
   peek for more than the receive buffer holds, one whose bytes another call
   reads as it sleeps, and one under SO_RCVLOWAT that finds nothing at
   first.

   inet-read-waitall: a read for all of its buffer, ended by an urgent byte,
   the end, a reset and a page it cannot write, and what the next calls
   find. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

enum { ALL = MSG_PEEK | MSG_WAITALL };
static long result(long r) { return r < 0 ? -errno : r; }
static void cut(const char *what) {
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static void late(int n) {
    static const char text[] = "cut short: it took too long\n";
    (void)n;
    (void)!write(2, text, sizeof text - 1);
    _exit(1);
}
static void handled(int n) { (void)n; }
static void set(int fd, int name, int value) {
    if (setsockopt(fd, SOL_SOCKET, name, &value, sizeof value) < 0) cut("setsockopt");
}
static int get(int fd, int name) {
    int value = -99;
    socklen_t size = sizeof value;
    return getsockopt(fd, SOL_SOCKET, name, &value, &size) < 0 ? -errno : value;
}
static int queued(int fd) {
    int n = -1;
    ioctl(fd, FIONREAD, &n);
    return n;
}
static void patience(int fd, int ms) {
    struct timeval t = {ms / 1000, ms % 1000 * 1000};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t) < 0) cut("SO_RCVTIMEO");
}

/* end[0] peeks at what end[1] sends. */
static int end[2];
/* How many steps the other process has done. */
static volatile int *steps;
/* What is peeked at goes before the page after this, which has no access. */
static char *edge;

static void sent(const char *text, int flags) {
    size_t len = strlen(text);
    if (send(end[1], text, len, flags) != (ssize_t)len) cut("send");
}
/* A connection that already has `first`. */
static void pair(const char *first) {
    struct sockaddr_in name = {.sin_family = AF_INET};
    socklen_t size = sizeof name;
    int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(l, (void *)&name, size) < 0 || listen(l, 8) < 0) cut("listen");
    getsockname(l, (void *)&name, &size);
    end[1] = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(end[1], (void *)&name, size) < 0) cut("connect");
    end[0] = accept(l, NULL, NULL);
    if (end[0] < 0) cut("accept");
    setsockopt(end[1], IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    close(l);
    patience(end[0], 5000);
    *steps = 0;
    if (*first) sent(first, 0);
}
static void both(void) {
    while (wait(NULL) > 0) {
    }
    close(end[0]), close(end[1]);
}
/* Starts the other process, which does a step every 100 ms. */
static int other(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) cut("fork");
    return child == 0;
}
static void step(void) {
    usleep(100000);
    ++*steps;
}
/* Sends `a` and then `b` from the other process. */
static void later(const char *a, const char *b) {
    if (!other()) return;
    step(), sent(a, 0);
    if (*b) step(), sent(b, 0);
    _exit(0);
}
static void told(const char *what, long r, const char *from) {
    int done = *steps, offset = get(end[0], SO_PEEK_OFF), left = queued(end[0]);
    printf("%s: %ld \"%.*s\" after %d steps, offset %d, queued %d\n", what, r, r > 0 ? (int)r : 0, from, done, offset, left);
}
static void peek(const char *what, size_t len, int flags) {
    static char into[256];
    memset(into, '.', sizeof into);
    told(what, result(recv(end[0], into, len, flags)), into);
}

static void waits(void) {
    pair("abcde");
    later("fgh", "ijk");
    peek("peek for 10 as it comes", 10, ALL);
    both();
    pair("");
    later("abc", "def");
    peek("peek for 5 of none yet", 5, ALL);
    peek("peek for 6", 6, ALL);
    both();
    pair("abcde");
    peek("peek for 5", 5, ALL);
    peek("peek for 7 that does not wait", 7, ALL | MSG_DONTWAIT);
    fcntl(end[0], F_SETFL, O_NONBLOCK);
    peek("peek for 7 of a nonblocking socket", 7, ALL);
    fcntl(end[0], F_SETFL, 0);
    patience(end[0], 500);
    if (other()) {
        step(), step();
        _exit(0);
    }
    peek("peek for 7, to its time", 7, ALL);
    both();
    /* A message of two buffers, and bytes that are not copied. */
    pair("abc");
    later("def", "");
    char a[2], b[3];
    struct iovec iov[2] = {{a, sizeof a}, {b, sizeof b}};
    struct msghdr m = {.msg_iov = iov, .msg_iovlen = 2};
    long r = result(recvmsg(end[0], &m, ALL));
    printf("recvmsg: %ld \"%.2s\" \"%.3s\" flags %#x\n", r, a, b, m.msg_flags);
    both();
    pair("abc");
    later("def", "");
    r = result(recv(end[0], NULL, 5, ALL | MSG_TRUNC));
    told("peek for 5 with MSG_TRUNC", r, "");
    both();
}
static void ends(void) {
    pair("abc");
    if (other()) {
        step(), shutdown(end[1], SHUT_WR);
        _exit(0);
    }
    peek("peek for 5 to the end", 5, ALL);
    peek("again", 5, ALL);
    both();
    pair("abc");
    if (other()) {
        step(), shutdown(end[0], SHUT_RD);
        _exit(0);
    }
    peek("peek for 5, shut for reading", 5, ALL);
    both();
    /* A close with SO_LINGER of no time resets. */
    pair("abc");
    struct linger none = {1, 0};
    setsockopt(end[1], SOL_SOCKET, SO_LINGER, &none, sizeof none);
    if (other()) {
        step(), close(end[1]);
        _exit(0);
    }
    close(end[1]);
    peek("peek for 5 to a reset", 5, ALL);
    peek("again", 5, ALL);
    peek("read", 5, 0);
    peek("read", 5, 0);
    both();
    for (int i = 0; i < 4; i++) {
        struct sigaction act = {.sa_handler = handled, .sa_flags = i & 1 ? SA_RESTART : 0};
        sigaction(SIGUSR1, &act, NULL);
        pair("abc");
        if (i & 2) patience(end[0], 0);
        pid_t self = getpid();
        if (other()) {
            step(), kill(self, SIGUSR1);
            step(), sent("def", 0);
            _exit(0);
        }
        printf("SA_RESTART %d, a time %d, ", i & 1, !(i & 2));
        peek("peek for 5 to a signal", 5, ALL);
        both();
    }
}
static void urgent(int inl) {
    pair("abc");
    printf("an urgent byte, inline %d\n", inl);
    set(end[0], SO_OOBINLINE, inl);
    if (other()) {
        step(), sent("X", MSG_OOB);
        step(), sent("de", 0);
        _exit(0);
    }
    peek("peek for 6 as it comes", 6, ALL);
    both();
    pair("abc");
    set(end[0], SO_OOBINLINE, inl);
    if (other()) {
        step(), sent("dX", MSG_OOB);
        step(), sent("ef", 0);
        _exit(0);
    }
    peek("peek for 6 as one more and it come", 6, ALL);
    both();
    pair("");
    set(end[0], SO_OOBINLINE, inl);
    if (other()) {
        step(), sent("X", MSG_OOB);
        step(), sent("ab", 0);
        step(), sent("cd", 0);
        _exit(0);
    }
    peek("peek for 4 from it", 4, ALL);
    both();
}
static void offsets(void) {
    pair("abc");
    set(end[0], SO_PEEK_OFF, 1);
    if (other()) {
        step();
        printf("as it sleeps, offset %d\n", get(end[0], SO_PEEK_OFF));
        fflush(stdout);
        sent("defgh", 0);
        _exit(0);
    }
    peek("peek for 5 from 1", 5, ALL);
    both();
    /* Past what there is. */
    pair("abc");
    set(end[0], SO_PEEK_OFF, 4);
    later("de", "fgh");
    peek("peek for 3 from 4", 3, ALL);
    set(end[0], SO_PEEK_OFF, -1);
    peek("peek for 3", 3, ALL);
    both();
}
/* A buffer that ends after 5 of its 8 bytes. */
static void faults(void) {
    static const char *const first[] = {"abc", "abcde", "abcdef"};
    for (int i = 0; i < 3; i++) {
        pair(first[i]);
        set(end[0], SO_PEEK_OFF, 0);
        later("ghi", "");
        long r = result(recv(end[0], edge - 5, 8, ALL));
        printf("%zu there and 3 more, ", strlen(first[i]));
        told("peek for 8 into 5", r, edge - 5);
        both();
    }
}
static void low_water(void) {
    for (size_t len = 5; len <= 9; len += 4) {
        pair("abc");
        set(end[0], SO_RCVLOWAT, 7);
        later("de", "fghijk");
        printf("SO_RCVLOWAT 7, for %zu, ", len);
        peek("peek", len, ALL);
        both();
    }
    pair("abc");
    set(end[0], SO_RCVLOWAT, 7);
    patience(end[0], 500);
    if (other()) {
        step(), sent("de", 0);
        step();
        _exit(0);
    }
    printf("SO_RCVLOWAT 7, for 5, to its time, ");
    peek("peek", 5, ALL);
    both();
}

/* The same reads that take the bytes: what ends one that has some. */
static void taken(const char *what, size_t len, int flags) {
    int mark = -1;
    peek(what, len, flags);
    ioctl(end[0], SIOCATMARK, &mark);
    printf("    at the mark %d\n", mark);
}
static void reads_urgent(int inl, int low) {
    static const char *const first[] = {"abc", "abc", "", "abc"};
    static const char *const then[] = {"X", "dX", "X", "X"};
    for (int i = 0; i < 4; i++) {
        printf("an urgent byte, inline %d, SO_RCVLOWAT %d, \"%s\" and then \"%s\"%s\n", inl, low, first[i], then[i], i == 3 ? " there" : "");
        pair(first[i]);
        set(end[0], SO_OOBINLINE, inl);
        set(end[0], SO_RCVLOWAT, low);
        if (i == 3) sent(then[i], MSG_OOB), sent("de", 0);
        if (other()) {
            if (i < 3) step(), sent(then[i], MSG_OOB);
            step(), sent("fg", 0);
            step(), shutdown(end[1], SHUT_WR);
            _exit(0);
        }
        taken("read of 9", 9, MSG_WAITALL);
        taken("the byte", 1, MSG_OOB);
        taken("read of 9", 9, MSG_WAITALL);
        taken("read of 9", 9, MSG_WAITALL);
        both();
    }
}
static void reads_end(int low) {
    for (int reset = 0; reset < 2; reset++) {
        printf("%s, SO_RCVLOWAT %d\n", reset ? "a reset" : "the end", low);
        pair("abc");
        set(end[0], SO_RCVLOWAT, low);
        struct linger none = {1, 0};
        if (reset) setsockopt(end[1], SOL_SOCKET, SO_LINGER, &none, sizeof none);
        if (other()) {
            step(), sent("de", 0);
            step(), close(end[1]);
            _exit(0);
        }
        close(end[1]);
        peek("read of 9", 9, MSG_WAITALL);
        peek("read of 9", 9, MSG_WAITALL);
        peek("read of 9", 9, MSG_WAITALL);
        both();
    }
}
/* Into a buffer that ends after 5 bytes. */
static void reads_fault(int low) {
    static const char *const first[] = {"abc", "abcde", "abcdef"};
    for (int i = 0; i < 3; i++) {
        for (int all = 0; all < 2; all++) {
            pair(first[i]);
            set(end[0], SO_RCVLOWAT, low);
            later("ghi", "");
            long r = result(recv(end[0], edge - 5, 8, all ? MSG_WAITALL : 0));
            printf("SO_RCVLOWAT %d, %zu there and 3 more, ", low, strlen(first[i]));
            told(all ? "read for all of 8 into 5" : "read of 8 into 5", r, edge - 5);
            wait(NULL);
            peek("the rest", 20, MSG_DONTWAIT);
            both();
        }
    }
}
static void reads(void) {
    for (int low = 1; low < 3; low++) {
        reads_urgent(0, low);
        reads_urgent(1, low);
        reads_end(low);
        reads_fault(low);
    }
}

int main(int argc, char **argv) {
    int takes = argc > 1 && !strcmp(argv[1], "inet-read-waitall");
    if (!takes && (argc < 2 || strcmp(argv[1], "inet-peek-waitall"))) return 99;
    signal(SIGALRM, late);
    alarm(60);
    if (unshare(CLONE_NEWNET) < 0) cut("unshare");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) cut("lo");
    close(s);
    steps = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    edge = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (steps == MAP_FAILED || edge == MAP_FAILED) cut("mmap");
    edge += 4096;
    mprotect(edge, 4096, PROT_NONE);
    if (takes) {
        reads();
        printf("done\n");
        return 0;
    }
    waits();
    ends();
    urgent(0);
    urgent(1);
    offsets();
    faults();
    low_water();
    printf("done\n");
    return 0;
}
