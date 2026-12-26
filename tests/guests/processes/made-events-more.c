/* What inotify's watches hear of files the kernel makes in /proc and /dev, and
   of ordinary ones beside them, compared with Linux: by a bind mount, of a
   descriptor closed while a call waits on it, with IN_EXCL_UNLINK of names that
   are gone, and of reads of no bytes. The files are its own or ones that no
   other program of the machine opens: not /proc/uptime nor /dev/null, whose
   watches hear of others too. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int watches[6], count, common;
static char shown[64];
static int rising(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return (x > y) - (x < y);
}
/* The events in the order they came, or by their masks; with `named` those
   of a directory's files alone. */
static void heard(int from, int sorted, int named) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t n = read(from, events, sizeof events);
    unsigned masks[256];
    int any = 0;
    for (char *at = events; n > 0 && at < events + n;) {
        struct inotify_event *e = (struct inotify_event *)at;
        if (e->len ? strcmp(e->name, shown) == 0 : !named) masks[any++] = e->mask;
        at += sizeof *e + e->len;
    }
    if (sorted) qsort(masks, any, sizeof *masks, rising);
    for (int i = 0; i < any; i++) printf(" %#x", masks[i]);
    if (!any) printf(" -");
}
static void row(const char *what, long r, int sorted) {
    printf("  %s %d:", what, r < 0 ? -errno : 0);
    for (int i = 0; i < count; i++) printf(i ? " |" : ""), heard(watches[i], sorted, common && (i == 2 || i == 3));
    puts("");
}
static void told(const char *what, long r) { row(what, r, 0); }
static void watch(const char *path, unsigned mask) {
    int fd = inotify_init1(IN_NONBLOCK);
    if (inotify_add_watch(fd, path, mask) < 0) printf("no watch of %s: %d\n", path, errno);
    watches[count++] = fd;
}
/* On the file and its directory, and each with IN_EXCL_UNLINK. */
static void both(const char *title, const char *path) {
    char directory[128];
    strcpy(directory, path);
    char *last = strrchr(directory, '/');
    strcpy(shown, last + 1), *last = 0;
    /* Which other programs list. */
    common = !strcmp(directory, "/proc") || !strcmp(directory, "/dev");
    puts(title);
    watch(path, IN_ALL_EVENTS), watch(path, IN_ALL_EVENTS | IN_EXCL_UNLINK);
    watch(directory, IN_ALL_EVENTS), watch(directory, IN_ALL_EVENTS | IN_EXCL_UNLINK);
}
static void unwatch(void) {
    while (count) close(watches[--count]);
}
static void used(const char *path) {
    char b[4];
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY);
    told("open", fd);
    long r = read(fd, b, 1);
    told("read", r);
    r = close(fd), told("closed", r);
}

struct waiting { int fd, how; long result; int error; _Atomic int tid; };
static void *waits(void *of) {
    struct waiting *w = of;
    char b[8];
    struct iovec part = {b, sizeof b};
    struct pollfd ready = {w->fd, POLLIN, 0};
    w->tid = gettid();
    w->result = w->how == 0 ? read(w->fd, b, sizeof b) : w->how == 1 ? readv(w->fd, &part, 1) : poll(&ready, 1, -1);
    w->error = errno;
    return NULL;
}
/* Whether the thread sleeps in its call, within ten seconds. */
static int asleep(struct waiting *w) {
    char path[64], b[256];
    for (int i = 0; i < 10000; i++, usleep(1000)) {
        if (!w->tid) continue;
        sprintf(path, "/proc/self/task/%d/stat", w->tid);
        int fd = open(path, O_RDONLY);
        ssize_t n = read(fd, b, sizeof b - 1);
        close(fd);
        if (n <= 0) return 0;
        if (b[n] = 0, strstr(b, ") S ")) return 1;
    }
    return 0;
}
static void closed_while_waited(int fd, int by, const char *text) {
    static const char *const names[] = {"read", "readv", "poll"};
    for (int how = 0; how < 3; how++) {
        struct waiting w = {.fd = fcntl(fd, F_DUPFD, 0), .how = how};
        char path[64], what[64];
        pthread_t thread;
        sprintf(path, "/proc/self/fd/%d", fd);
        close(w.fd);
        w.fd = open(path, O_RDONLY | O_NOCTTY);
        told("open again", w.fd);
        int error = pthread_create(&thread, NULL, waits, &w);
        if (error) {
            printf("  no thread: %d\n", error);
            close(w.fd);
            continue;
        }
        if (!asleep(&w)) printf("  the %s does not wait\n", names[how]);
        long r = close(w.fd);
        sprintf(what, "closed while a %s waits", names[how]), told(what, r);
        /* All at once and by their masks: the write wakes the other thread
           before it tells of itself, so either may tell first. */
        write(by, text, strlen(text));
        pthread_join(thread, NULL);
        errno = w.error, sprintf(what, "written, and the %s ended", names[how]), row(what, w.result, 1);
        if (how == 2) { char b[8]; r = read(fd, b, sizeof b), told("read by the other", r); }
    }
}
static void of_no_bytes(const char *path, int flags) {
    char b[4];
    struct iovec none = {b, 0}, part = {b, 1};
    both(path, path);
    int fd = open(path, flags | O_NONBLOCK | O_NOCTTY);
    told("open", fd);
    long r;
    r = read(fd, b, 0), told("read", r);
    r = pread(fd, b, 0, 0), told("pread", r);
    r = readv(fd, &none, 1), told("readv", r);
    r = readv(fd, &none, 0), told("readv of no buffers", r);
    r = preadv(fd, &none, 1, 0), told("preadv", r);
    r = syscall(SYS_preadv2, fd, &none, 1, 0, 0, 0), told("preadv2", r);
    r = syscall(SYS_preadv2, fd, &none, 1, -1, -1, 0), told("preadv2 at the position", r);
    r = preadv(fd, &part, 1, 1 << 20), told("preadv past the end", r);
    r = pread(fd, b, 1, 1 << 20), told("pread past the end", r);
    lseek(fd, 1 << 20, SEEK_SET);
    r = readv(fd, &part, 1), told("readv past the end", r);
    r = readv(fd, NULL, 1), told("readv from nowhere", r);
    if (flags == O_RDWR) {
        r = writev(fd, &none, 1), told("writev", r);
        r = pwritev(fd, &none, 1, 0), told("pwritev", r);
    }
    r = close(fd), told("closed", r);
    unwatch();
}
/* The file of a descriptor opened again: by its link, and a directory by `.`. */
static void again(int fd) {
    char link[64];
    sprintf(link, "/proc/self/fd/%d", fd);
    int other = open(link, O_RDONLY);
    told("opened again by its link", other);
    if (other >= 0) close(other), told("closed", 0);
    other = openat(fd, ".", O_RDONLY), told("opened again by .", other);
    if (other >= 0) close(other), told("closed", 0);
}
/* An open file while another proc file system covers /proc. */
static void covered(const char *path) {
    char b[4], title[64], link[64];
    struct stat before, after;
    sprintf(title, "%s, covered", path);
    both(title, path);
    int fd = open(path, O_RDONLY);
    told("open", fd);
    fstat(fd, &before);
    sprintf(link, "/proc/self/fd/%d", fd);
    long r = mount("none", "/proc", "proc", 0, NULL);
    told("another mounted there", r);
    watch(link, IN_ALL_EVENTS);
    r = read(fd, b, 1), told("read", r);
    r = fstat(fd, &after), printf("  the same device: %d\n", before.st_dev == after.st_dev);
    r = close(fd), told("closed", r);
    r = umount("/proc"), told("unmounted", r);
    unwatch();
}
int main(void) {
    char path[128], b[16];
    long r;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) printf("unshare %d\n", errno);
    mkdir("/tmp/made-events", 0755), mkdir("/tmp/made-events/at", 0755), close(open("/tmp/made-events/file", O_CREAT, 0600));

    r = mount("/proc/sys/kernel/random", "/tmp/made-events/at", NULL, MS_BIND, NULL);
    printf("bind %d\n", r < 0 ? errno : 0);
    both("watched by its own name", "/proc/sys/kernel/random/poolsize");
    used("/proc/sys/kernel/random/poolsize"), used("/tmp/made-events/at/poolsize");
    unwatch();
    both("watched by the bind", "/tmp/made-events/at/poolsize");
    used("/proc/sys/kernel/random/poolsize"), used("/tmp/made-events/at/poolsize");
    unwatch();
    umount("/tmp/made-events/at");
    r = mount("/dev/full", "/tmp/made-events/file", NULL, MS_BIND, NULL);
    printf("bind of a device %d\n", r < 0 ? errno : 0);
    both("watched by its own name", "/dev/full"), used("/dev/full"), used("/tmp/made-events/file"), unwatch();
    both("watched by the bind", "/tmp/made-events/file"), used("/dev/full"), used("/tmp/made-events/file"), unwatch();
    umount("/tmp/made-events/file");
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(master), unlockpt(master);
    strcpy(path, ptsname(master));
    int slave = open(path, O_RDWR | O_NOCTTY);
    both("a terminal", path), closed_while_waited(slave, master, "a\n"), unwatch();
    strcpy(path, "/tmp/made-events/fifo");
    mkfifo(path, 0600);
    int fifo = open(path, O_RDWR);
    both("a FIFO", path), closed_while_waited(fifo, fifo, "a\n"), unwatch();
    close(fifo);

    strcpy(path, "/tmp/made-events/gone");
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    write(fd, "abcd", 4);
    both("an ordinary file, unlinked", path);
    r = unlink(path), told("unlink", r);
    r = pread(fd, b, 1, 0), told("pread", r);
    r = close(fd), told("closed", r);
    unwatch();
    for (int look = 0; look < 2; look++) {
        int of = open("/dev/null", O_RDONLY);
        sprintf(path, "/proc/self/fdinfo/%d", of);
        both(look ? "an fdinfo, its name looked up once it is closed" : "an fdinfo, closed", path);
        fd = open(path, O_RDONLY), told("open", fd);
        r = read(fd, b, 1), told("read", r);
        r = close(of), told("its descriptor closed", r);
        if (look) r = access(path, F_OK), told("looked up", r);
        r = pread(fd, b, 1, 0), told("pread", r);
        r = close(fd), told("closed", r);
        unwatch();
    }
    static const char *const names[] = {"stat", "comm", "fd", "net/unix", "task", ""};
    for (int i = 0; i < 6; i++) {
        int hold[2];
        pipe(hold);
        int pid = fork();
        if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
        sprintf(path, "/proc/%d%s%s", pid, *names[i] ? "/" : "", names[i]);
        char title[64];
        sprintf(title, "a process's %s, which ends", *names[i] ? names[i] : "directory");
        both(title, path);
        fd = open(path, O_RDONLY), told("open", fd);
        close(hold[0]), close(hold[1]);
        waitpid(pid, NULL, 0), told("ended", 0);
        r = pread(fd, b, 1, 0), told("pread", r);
        again(fd);
        r = access(path, F_OK), told("looked up", r);
        again(fd);
        r = close(fd), told("closed", r);
        unwatch();
    }
    covered("/proc/sysvipc/sem"), covered("/proc/self/stat"), covered("/proc/self/fd");

    int file = open("/tmp/made-events/ordinary", O_RDWR | O_CREAT, 0600);
    write(file, "abcd", 4), close(file);
    of_no_bytes("/tmp/made-events/ordinary", O_RDWR);
    of_no_bytes("/tmp/made-events/fifo", O_RDWR);
    of_no_bytes("/dev/zero", O_RDWR);
    of_no_bytes("/dev/full", O_RDONLY);
    of_no_bytes("/proc/self/stat", O_RDONLY);
    of_no_bytes("/proc/self/comm", O_RDWR);
    of_no_bytes("/proc/sys/kernel/random/poolsize", O_RDONLY);
    of_no_bytes("/tmp/made-events", O_RDONLY);
    unlink("/tmp/made-events/ordinary"), unlink("/tmp/made-events/fifo"), unlink("/tmp/made-events/file");
    rmdir("/tmp/made-events/at"), rmdir("/tmp/made-events");
    puts("end");
    return 0;
}
