/* What inotify's watches of the message queue file system hear, compared with
   Linux: on the queue and on its directory, of what is done with it by
   mq_open and its kind and by its path. Of the directory's events those of
   these queues are shown, and its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define AT "/dev/mqueue"
#define ONE AT "/queue-events"
#define TWO AT "/queue-events-2"
static int on_it = -1, on_directory;
static void inotify_told(int from) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t n = from < 0 ? -1 : read(from, events, sizeof events);
    int any = 0;
    for (char *at = events; n > 0 && at < events + n;) {
        struct inotify_event *e = (struct inotify_event *)at;
        if (e->len == 0) printf(" %#x", e->mask), any = 1;
        else if (strncmp(e->name, "queue-events", 12) == 0) printf(" %#x%s", e->mask, e->name + 12), printf("%s", e->cookie ? "+cookie" : ""), any = 1;
        at += sizeof *e + e->len;
    }
    if (!any) printf(" -");
}
static void told(const char *what, long r) {
    int error = errno;
    printf("  %s %d:", what, r < 0 ? -error : 0);
    inotify_told(on_it);
    printf(" |");
    inotify_told(on_directory);
    puts("");
}
static void watch_for(const char *path, unsigned mask) {
    on_it = inotify_init1(IN_NONBLOCK);
    int r = inotify_add_watch(on_it, path, mask);
    printf(" watch of %s %d\n", path, r < 0 ? -errno : 0);
}
static void watch(const char *path) { watch_for(path, IN_ALL_EVENTS); }
static void unwatch(void) { close(on_it), on_it = -1; }
static struct mq_attr small = {.mq_maxmsg = 2, .mq_msgsize = 8};
static long opened(const char *name, int flags) { return syscall(SYS_mq_open, name, flags, 0600, &small); }
int main(void) {
    char b[64];
    long r;
    int fd, q;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    signal(SIGUSR1, SIG_IGN);
    mkdir(AT, 0755), mount("none", AT, "mqueue", 0, NULL);
    unlink(ONE), unlink(TWO);
    on_directory = inotify_init1(IN_NONBLOCK);
    if (inotify_add_watch(on_directory, AT, IN_ALL_EVENTS) < 0) printf("no watch: %d\n", errno);

    puts("by mq_open");
    r = opened("queue-events", O_RDWR), told("of none", r);
    q = opened("queue-events", O_RDWR | O_CREAT | O_NONBLOCK), told("made", q);
    r = opened("queue-events", O_RDWR | O_CREAT | O_EXCL), told("made again", r);
    r = opened("queue-events", 3), told("access mode 3", r);
    watch(ONE);
    fd = opened("queue-events", O_RDONLY), told("O_RDONLY", fd);
    r = close(fd), told("closed", r);
    fd = opened("queue-events", O_WRONLY), told("O_WRONLY", fd);
    r = close(fd), told("closed", r);
    fd = opened("queue-events", O_RDWR | O_CREAT), told("O_CREAT of one there", fd);
    r = close(fd), told("closed", r);
    fd = opened("queue-events", O_RDWR | O_TRUNC), told("O_TRUNC", fd);
    r = close(fd), told("closed", r);
    r = mq_send(q, "m", 1, 0), told("mq_send", r);
    r = read(q, b, sizeof b), told("read", r);
    r = read(q, b, sizeof b), told("read at the end", r);
    r = pread(q, b, 1, 0), told("pread", r);
    r = write(q, "x", 1), told("write", r);
    r = lseek(q, 0, SEEK_SET), told("lseek", r);
    r = mq_receive(q, b, sizeof b, NULL), told("mq_receive", r);
    r = mq_receive(q, b, sizeof b, NULL), told("mq_receive of none", r);
    struct sigevent by = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    r = mq_notify(q, &by), told("mq_notify", r);
    r = mq_notify(q, NULL), told("mq_notify none", r);
    struct mq_attr attr = {.mq_flags = O_NONBLOCK};
    r = syscall(SYS_mq_getsetattr, q, &attr, NULL), told("mq_setattr", r);
    struct pollfd ready = {q, POLLIN | POLLOUT, 0};
    r = poll(&ready, 1, 0), told("poll", r);
    r = fchmod(q, 0640), told("fchmod", r);
    r = fchown(q, 1, 1), told("fchown", r);
    r = fchown(q, 0, 0), told("fchown back", r);
    r = futimens(q, NULL), told("futimens", r);
    r = ftruncate(q, 0), told("ftruncate", r);
    fd = dup(q), r = close(fd), told("a dup closed", r);
    sprintf(b, "/proc/self/fd/%d", q);
    fd = open(b, O_RDONLY), told("open by its link", fd);
    r = close(fd), told("closed", r);
    int pid = fork();
    if (pid == 0) _exit(0);
    r = waitpid(pid, NULL, 0), told("a child ended", r);

    puts("by its path");
    fd = open(ONE, O_RDONLY), told("O_RDONLY", fd);
    r = read(fd, b, sizeof b), told("read", r);
    r = close(fd), told("closed", r);
    fd = open(ONE, O_WRONLY | O_TRUNC), told("O_WRONLY | O_TRUNC", fd);
    r = close(fd), told("closed", r);
    fd = open(ONE, O_RDWR | O_CREAT, 0600), told("O_CREAT of one there", fd);
    r = close(fd), told("closed", r);
    fd = open(ONE, O_PATH), told("O_PATH", fd);
    r = close(fd), told("closed", r);
    struct stat st;
    r = stat(ONE, &st), told("stat", r);
    r = access(ONE, R_OK), told("access", r);
    r = truncate(ONE, 0), told("truncate", r);
    r = chmod(ONE, 0600), told("chmod", r);
    r = chown(ONE, 1, 1), told("chown", r);
    r = chown(ONE, 0, 0), told("chown back", r);
    r = chown(ONE, -1, -1), told("chown of neither", r);
    r = utimensat(AT_FDCWD, ONE, NULL, 0), told("utimensat", r);
    struct timespec access_only[2] = {{1, 0}, {0, UTIME_OMIT}}, change_only[2] = {{0, UTIME_OMIT}, {1, 0}};
    r = utimensat(AT_FDCWD, ONE, access_only, 0), told("utimensat of the access", r);
    r = utimensat(AT_FDCWD, ONE, change_only, 0), told("utimensat of the change", r);
    r = rename(ONE, TWO), told("rename", r);
    r = link(ONE, TWO), told("link", r);
    r = symlink("x", TWO), told("symlink", r);
    /* No mkdir: its error differs between kernels. */
    r = rmdir(ONE), told("rmdir", r);
    r = mknod(TWO, S_IFREG | 0600, 0), told("mknod", r);
    r = unlink(TWO), told("unlink", r);
    fd = open(TWO, O_RDWR | O_CREAT, 0600), told("made by open", fd);
    r = close(fd), told("closed", r);
    r = syscall(SYS_mq_unlink, "queue-events-2"), told("mq_unlink of one nothing has", r);
    r = syscall(SYS_mq_unlink, "queue-events-2"), told("mq_unlink of none", r);

    puts("its end");
    r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink, open still", r);
    r = mq_send(q, "m", 1, 0), told("mq_send", r);
    r = read(q, b, sizeof b), told("read", r);
    r = fchmod(q, 0600), told("fchmod", r);
    int again = opened("queue-events", O_RDWR | O_CREAT);
    told("another of the name made", again);
    r = close(q), told("the first closed", r);
    unwatch();
    watch(ONE);
    r = close(again), told("the other closed", r);
    r = unlink(ONE), told("unlinked", r);
    unwatch();

    puts("unlinked, for a watch with IN_EXCL_UNLINK");
    q = opened("queue-events", O_RDWR | O_CREAT), told("made", q);
    watch_for(ONE, IN_ALL_EVENTS | IN_EXCL_UNLINK);
    r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink", r);
    r = mq_send(q, "m", 1, 0), told("mq_send", r);
    r = read(q, b, sizeof b), told("read", r);
    r = fchmod(q, 0600), told("fchmod", r);
    r = close(q), told("closed", r);
    unwatch();

    puts("open before the watch");
    q = opened("queue-events", O_RDWR | O_CREAT), told("made", q);
    watch(ONE);
    pid = fork();
    if (pid == 0) close(q), _exit(0);
    r = waitpid(pid, NULL, 0), told("a child ended", r);
    r = close(q), told("closed", r);
    r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink of one closed", r);
    unwatch();

    puts("from another IPC namespace");
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        r = unshare(CLONE_NEWIPC), told("unshare", r);
        q = opened("queue-events", O_RDWR | O_CREAT), told("made", q);
        r = close(q), told("closed", r);
        r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink", r);
        fd = open(ONE, O_RDWR | O_CREAT, 0600), told("made by open", fd);
        r = close(fd), told("closed", r);
        r = unlink(ONE), told("unlink", r);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);

    puts("the directory");
    watch(AT);
    fd = open(AT, O_RDONLY | O_DIRECTORY), told("open", fd);
    char entries[4096];
    r = syscall(SYS_getdents64, fd, entries, sizeof entries), told("getdents64", r);
    r = syscall(SYS_getdents64, fd, entries, sizeof entries), told("getdents64 at the end", r);
    int below = openat(fd, "queue-events", O_RDWR | O_CREAT, 0600);
    told("openat makes one", below);
    r = close(below), told("closed", r);
    r = unlinkat(fd, "queue-events", 0), told("unlinkat", r);
    r = close(fd), told("closed", r);
    stat(AT, &st);
    r = chmod(AT, st.st_mode & 07777), told("chmod", r);
    r = utimensat(AT_FDCWD, AT, NULL, 0), told("utimensat", r);
    unwatch();
    puts("end");
    return 0;
}
