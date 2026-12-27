/* What watches of the files the kernel makes in /proc and /dev hear, compared
   with Linux: inotify on a file and on its directory, of how it was opened, what
   was done with it and its last close. The files are
   ones that other programs seldom open, as an open of theirs would be heard too,
   and of a directory's events only those of the file are shown. A /dev/zero that a mapping of its own keeps
   is not here: 7.0 lets go of it at the unmapping, master at the close. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TIOCGPTPEER
#define TIOCGPTPEER _IO('T', 0x41)
#endif

static int on_it, on_directory, common;
static char watched[64];
/* With `named` the events of a directory's files alone. */
static void inotify_told(int from, int named) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t n = read(from, events, sizeof events);
    int any = 0;
    for (char *at = events; n > 0 && at < events + n;) {
        struct inotify_event *e = (struct inotify_event *)at;
        if (e->len ? strcmp(e->name, watched) == 0 : !named) printf(" %#x", e->mask), any = 1;
        at += sizeof *e + e->len;
    }
    if (!any) printf(" -");
}
static void told(const char *what, long r) {
    printf("  %s %s%d:", what, r > 0 ? "some " : "", r < 0 ? -errno : 0);
    inotify_told(on_it, 0);
    printf(" |");
    inotify_told(on_directory, common);
    puts("");
}
static int inotify_on(const char *path) {
    int fd = inotify_init1(IN_NONBLOCK);
    if (inotify_add_watch(fd, path, IN_ALL_EVENTS) < 0) printf("no watch of %s: %d\n", path, errno);
    return fd;
}
static void watch(const char *title, const char *path) {
    char directory[64];
    strcpy(directory, path);
    char *last = strrchr(directory, '/');
    *last = 0;
    /* Which other programs list. */
    common = !strcmp(directory, "/proc") || !strcmp(directory, "/dev");
    /* The link leads to the process's directory, by its number. */
    if (strcmp(path, "/proc/self") == 0) sprintf(watched, "%d", (int)getpid());
    else strcpy(watched, last + 1);
    on_it = inotify_on(path), on_directory = inotify_on(directory);
    puts(title);
}
static void unwatch(void) { close(on_it), close(on_directory); }
static void looked(const char *path, int flags) {
    char b[8];
    int fd = open(path, flags | O_NONBLOCK | O_NOCTTY), r;
    printf(" open %#o\n", flags);
    told("open", fd < 0 ? -1 : 0);
    if (fd < 0) return;
    if (!(flags & O_WRONLY)) {
        r = read(fd, b, 1), told("read", r);
        r = pread(fd, b, 1, 0), told("pread", r);
    }
    int two = dup(fd);
    r = close(two), told("a dup closed", r);
    r = close(fd), told("closed", r);
}
/* What else is done with a file of `path`, which takes `text` if any. */
static void done(const char *path, const char *text) {
    char b[8], link[64];
    struct iovec part = {b, 1}, none = {b, 0};
    int fd = open(path, text ? O_RDWR : O_RDONLY);
    long r;
    told("open", fd < 0 ? -1 : 0);
    r = readv(fd, &part, 1), told("readv", r);
    r = readv(fd, &none, 1), told("readv of none", r);
    r = read(fd, b, 0), told("read of none", r);
    r = pread(fd, NULL, 1, 0), told("pread to nowhere", r);
    r = lseek(fd, 0, SEEK_SET), told("lseek", r);
    if (text) {
        r = write(fd, text, strlen(text)), told("write", r);
        struct iovec from = {(void *)text, strlen(text)};
        r = writev(fd, &from, 1), told("writev", r);
        r = write(fd, text, 0), told("write of none", r);
        r = ftruncate(fd, 0), told("ftruncate", r);
    }
    sprintf(link, "/proc/self/fd/%d", fd);
    int again = open(link, O_RDONLY);
    told("open by its link", again < 0 ? -1 : 0);
    r = close(again), told("closed", r);
    /* A child has it too, and is the last. */
    int hold[2];
    pipe(hold);
    int pid = fork();
    if (pid == 0) {
        close(hold[1]);
        read(hold[0], b, 1);
        _exit(0);
    }
    r = close(fd), told("closed, a child has it", r);
    close(hold[0]), close(hold[1]);
    r = waitpid(pid, NULL, 0) == pid ? 0 : -1, told("the child ended", r);
    fd = open(path, O_RDONLY | O_CREAT, 0600), told("open with O_CREAT", fd < 0 ? -1 : 0);
    r = close(fd), told("closed", r);
    if (text) {
        fd = open(path, O_WRONLY | O_TRUNC), told("open with O_TRUNC", fd < 0 ? -1 : 0);
        r = close(fd), told("closed", r);
    }
}
static void in_flight(const char *path) {
    char b = 0, control[CMSG_SPACE(sizeof(int))] = {0};
    int pair[2], fd = open(path, O_RDONLY);
    long r;
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    struct iovec part = {&b, 1};
    struct msghdr m = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET, c->cmsg_type = SCM_RIGHTS, c->cmsg_len = CMSG_LEN(sizeof fd);
    memcpy(CMSG_DATA(c), &fd, sizeof fd);
    r = sendmsg(pair[0], &m, 0), told("sent", r);
    r = close(fd), told("closed", r);
    close(pair[0]);
    r = close(pair[1]), told("the socket closed", r);
}
static void before_the_watch(const char *path) {
    char b[8];
    int fd = open(path, O_RDONLY);
    long r;
    watch("open before the watch", path);
    r = read(fd, b, 1), told("read", r);
    r = close(fd), told("closed", r);
    unwatch();
}
int main(void) {
    static const char *const files[] = {
        "/proc/self/oom_score", "/proc/self/maps", "/proc/self/comm", "/proc/self/mem", "/proc/self/fdinfo/0",
        "/proc/self/mounts", "/proc/self/net/dev", "/proc/self/net/unix", "/proc/sys/kernel/random/poolsize", "/proc/self",
        "/proc/self/fd", "/proc/self/net", "/proc/self/ns", "/proc/self/ns/uts", "/proc/self/task", "/proc/sys/kernel/random",
        "/dev/ptmx",
    };
    static const int ways[] = {O_RDONLY, O_WRONLY, O_RDWR, O_PATH, O_RDONLY | O_DIRECTORY};
    char name[64], b[8];
    long r;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        watch(files[i], files[i]);
        for (size_t way = 0; way < sizeof ways / sizeof *ways; way++) looked(files[i], ways[way]);
        unwatch();
        fflush(stdout);
    }
    static const char *const more[][2] = {
        {"/proc/self/oom_score", NULL}, {"/proc/self/comm", "x"}, {"/proc/self/net/unix", NULL},
    };
    for (size_t i = 0; i < sizeof more / sizeof *more; i++) {
        watch(more[i][0], more[i][0]);
        done(more[i][0], more[i][1]);
        in_flight(more[i][0]);
        unwatch();
        before_the_watch(more[i][0]);
        fflush(stdout);
    }
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    grantpt(master), unlockpt(master);
    strcpy(name, ptsname(master));
    int hold = open(name, O_RDWR | O_NOCTTY | O_NONBLOCK);
    watch("a terminal", name);
    looked(name, O_RDWR);
    int peer = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    told("its open by the master", peer < 0 ? -1 : 0);
    r = close(peer), told("closed", r);
    write(master, "abc\n", 4);
    r = read(hold, b, 1), told("read", r);
    r = write(hold, "x", 1), told("write", r);
    unwatch();
    puts("end");
    return 0;
}
