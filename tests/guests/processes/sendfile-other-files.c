// sendfile from files that are not regular. Into a pipe it gives what a splice of them gives (splice_file_to_pipe):
// the bytes of a socket and of /dev/zero, and EINVAL for a file without splice_read, such as a pipe or an eventfd; the
// pipe answers first for its room and its readers. Into any other file go only those that can be sought in
// (splice_direct_to_actor). After each comes whether /proc/self/io counted it as a read and as a write.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <unistd.h>

static const char *error(long result) { return result < 0 ? strerror(errno) : "done"; }

static const char digits[10] = "0123456789";

// A pair whose first end has the digits to read, nothing, or nothing more ever.
static int socket_with(int type, int state) {
    int both[2];
    if (socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, both) != 0) return -1;
    if (state == 0 && write(both[1], digits, 10) != 10) return -1;
    if (state == 2) close(both[1]);
    return both[0];
}
static int pipe_with(int state) {
    int both[2];
    if (pipe2(both, O_NONBLOCK) != 0) return -1;
    if (state == 0 && write(both[1], digits, 10) != 10) return -1;
    if (state == 2) close(both[1]);
    return both[0];
}
enum { INPUTS = 21, OUTPUTS = 11 };
static const char *const inputs[INPUTS] = {
    "a stream",
    "an empty stream",
    "an ended stream",
    "a datagram",
    "no datagram",
    "a packet",
    "an ended packet socket",
    "a pipe",
    "an empty pipe",
    "an ended pipe",
    "an eventfd",
    "/dev/null",
    "/dev/zero",
    "an epoll",
    "a timerfd",
    "an inotify",
    "a signalfd",
    "a directory",
    "a terminal",
    "a memfd",
    "/proc",
};
static int input(int which) {
    sigset_t none;
    sigemptyset(&none);
    switch (which) {
    case 0:
    case 1:
    case 2: return socket_with(SOCK_STREAM, which);
    case 3:
    case 4: return socket_with(SOCK_DGRAM, which - 3);
    case 5: return socket_with(SOCK_SEQPACKET, 0);
    case 6: return socket_with(SOCK_SEQPACKET, 2);
    case 7:
    case 8:
    case 9: return pipe_with(which - 7);
    case 10: return eventfd(3, EFD_NONBLOCK);
    case 11: return open("/dev/null", O_RDWR);
    case 12: return open("/dev/zero", O_RDWR);
    case 13: return epoll_create1(0);
    case 14: return timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    case 15: return inotify_init1(IN_NONBLOCK);
    case 16: return signalfd(-1, &none, SFD_NONBLOCK);
    case 17: return open("/", O_RDONLY | O_DIRECTORY);
    case 18: return open("/dev/ptmx", O_RDWR | O_NONBLOCK | O_NOCTTY);
    case 19: {
        int fd = memfd_create("input", 0);
        if (write(fd, digits, 10) != 10) return -1;
        lseek(fd, 0, SEEK_SET);
        return fd;
    }
    default: return open("/proc/sys/kernel/ostype", O_RDONLY);
    }
}
static const char *const outputs[OUTPUTS] = {
    "a pipe", "a full pipe", "a pipe nobody reads", "a stream",  "a closed stream", "a memfd", "one that appends",
    "null",   "full",        "an eventfd",          "a terminal"};
// The descriptor to write, and in `reads` the one to read what came, or -1.
static int output(int which, int *reads) {
    static char page[65536];
    int both[2];
    *reads = -1;
    switch (which) {
    case 0:
    case 1:
    case 2:
        if (pipe2(both, O_NONBLOCK) != 0) return -1;
        if (which == 1 && write(both[1], page, sizeof page) != sizeof page) return -1;
        if (which == 2) close(both[0]);
        if (which == 0) *reads = both[0];
        return both[1];
    case 3:
    case 4:
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, both) != 0) return -1;
        if (which == 4) close(both[0]);
        if (which == 3) *reads = both[0];
        return both[1];
    case 5:
    case 6: {
        int fd = memfd_create("output", 0);
        if (which == 6) fcntl(fd, F_SETFL, O_APPEND);
        *reads = fd;
        return fd;
    }
    case 7: return open("/dev/null", O_RDWR);
    case 8: return open("/dev/full", O_RDWR);
    case 9: return eventfd(0, EFD_NONBLOCK);
    default: return open("/dev/ptmx", O_RDWR | O_NONBLOCK | O_NOCTTY);
    }
}

// /proc/self/io's counts of reads and writes, less the reads of it.
static int counts = -1;
static void counted(long *reads, long *writes) {
    static long own;
    char text[512] = "";
    if (pread(counts, text, sizeof text - 1, 0) <= 0) return;
    if (sscanf(text, "rchar: %*d wchar: %*d syscr: %ld syscw: %ld", reads, writes) != 2) return;
    *reads -= own++;
}

static void row(int from, int to, size_t count, int placed) {
    int reads, in = input(from), out = output(to, &reads);
    off_t at = 2;
    long reads_before = 0, writes_before = 0, reads_after = 0, writes_after = 0;
    counted(&reads_before, &writes_before);
    long got = sendfile(out, in, placed ? &at : NULL, count);
    int failed = errno;
    counted(&reads_after, &writes_after);
    errno = failed;
    printf(" %ld %s %ld/%ld", got, error(got), reads_after - reads_before, writes_after - writes_before);
    if (placed && at != 2) printf(" at %ld", (long)at);
    char came[64];
    if (to == 5 || to == 6) lseek(reads, 0, SEEK_SET);
    long length = reads < 0 ? 0 : read(reads, came, sizeof came);
    if (length > 0) printf(" %.*s", (int)length, came[0] ? came : "zeros");
    for (int fd = 3; fd < 20 && fd != counts; fd++) close(fd);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    counts = open("/proc/self/io", O_RDONLY);
    counts = fcntl(counts, F_DUPFD, 20);
    close(3);
    for (int from = 0; from < INPUTS; from++) {
        for (int to = 0; to < OUTPUTS; to++) {
            printf("%s to %s:", inputs[from], outputs[to]);
            row(from, to, 0, 0);
            printf(",");
            row(from, to, 8, 0);
            printf(",");
            row(from, to, 8, 1);
            printf("\n");
        }
    }
    return 0;
}
