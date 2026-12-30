/* What inotify's watches of the message queue file system hear, compared with
   Linux: on the queue and on its directory, of what is done with it by
   mq_open and its kind and by its path. Of the directory's events those of
   these queues are shown, and its own. A child does all of it, with its mounts in a
   namespace of its own, or fails where it gets none; the queues are the
   machine's, so its parent removes them however the child ended. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define AT "/dev/mqueue"
#define MQUEUE_MAGIC 0x19800202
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
/* Rows left out would be alike on both sides: the guest says so and fails. */
static void stops(const char *what) { fflush(stdout), dprintf(2, "cut short: %s: %s\n", what, strerror(errno)), _exit(1); }
/* No row waits for ever: what each process printed until then is shown. */
static void too_long(int signal) { (void)signal, errno = ETIME, stops("a call that waits"); }
static void in_time(unsigned seconds) { signal(SIGALRM, too_long), alarm(seconds); }
/* A child of a child has less time than the one that waits for it. */
static int forked(unsigned seconds) {
    int pid = fork();
    if (pid == 0) in_time(seconds);
    return pid;
}
/* A watch of the queue and one of its directory in one instance, whose events
   are of one order. */
static void in_one(int kept_open, int by_path) {
    char events[4096] __attribute__((aligned(8)));
    int on = inotify_init1(IN_NONBLOCK), q = opened("queue-events", O_RDWR | O_CREAT);
    int directory = inotify_add_watch(on, AT, IN_ALL_EVENTS), queue = inotify_add_watch(on, ONE, IN_ALL_EVENTS);
    if (!kept_open) close(q);
    read(on, events, sizeof events);
    long r = by_path ? unlink(ONE) : syscall(SYS_mq_unlink, "queue-events");
    printf("  %s, open %d: %d %d %ld:", by_path ? "unlink" : "mq_unlink", kept_open, directory > 0, queue > 0, r);
    if (kept_open) close(q);
    ssize_t n = read(on, events, sizeof events);
    for (char *at = events; n > 0 && at < events + n;) {
        struct inotify_event *e = (struct inotify_event *)at;
        if (e->wd == queue) printf(" queue %#x", e->mask);
        else if (e->len && strcmp(e->name, "queue-events") == 0) printf(" directory %#x", e->mask);
        at += sizeof *e + e->len;
    }
    puts(""), close(on);
}
/* Calls that a queue has no file operation for tell nothing of it. What they
   answer is left out: here they are let through (`limitations.md`). */
static void has_none(void) {
    int q = opened("queue-events", O_RDWR | O_CREAT), to = open("/tmp/queue-out", O_RDWR | O_CREAT, 0600), ends[2];
    if (q < 0 || to < 0 || pipe2(ends, O_NONBLOCK)) stops("a file");
    told("made", 0);
    for (int i = 0; i < 2; i++) {
        int fd = i ? open(ONE, O_RDWR) : q;
        if (fd < 0) stops("the queue");
        told(i ? "by its path" : "by mq_open", 0), watch(ONE);
        off_t at = 0;
        sendfile(ends[1], fd, &at, 10), told("sendfile", 0);
        at = 0, splice(fd, &at, ends[1], NULL, 10, SPLICE_F_NONBLOCK), told("splice", 0);
        at = 0, syscall(SYS_copy_file_range, fd, &at, to, NULL, 10L, 0L), told("copy_file_range", 0);
        syscall(SYS_fallocate, fd, 1, 0L, 1000L), told("fallocate", 0);
        syscall(SYS_fallocate, fd, 0, 0L, 1000L), told("fallocate that grows it", 0);
        unwatch();
        if (i) close(fd);
    }
    close(q), close(to), close(ends[0]), close(ends[1]), unlink(ONE), told("removed", 0);
}
/* A new root's own `/dev/mqueue` is a directory as any other, by a link to it. */
static void of_its_own(void) {
    static const char *const paths[] = {"/l", "/d/mqueue", "/l/g", "/d/mqueue/g", "/k"};
    struct stat root, st;
    struct statfs of, fs;
    puts("a new root's own"), fflush(stdout);
    int pid = forked(8);
    if (pid < 0) stops("fork");
    if (pid) {
        int status = 0;
        if (waitpid(pid, &status, 0) != pid || status) stops("a new root's own");
        return;
    }
    if (unshare(CLONE_NEWNS) || mkdir("/tmp/its", 0755) || mount("none", "/tmp/its", "tmpfs", 0, NULL)) stops("/tmp/its");
    if (mkdir("/tmp/its/old", 0755) || mkdir("/tmp/its/dev", 0755) || mkdir("/tmp/its/dev/mqueue", 0755)) stops("a directory");
    int fd = open("/tmp/its/dev/mqueue/g", O_WRONLY | O_CREAT, 0644);
    if (fd < 0 || close(fd)) stops("a file");
    if (symlink("/dev/mqueue", "/tmp/its/l") || symlink("/dev", "/tmp/its/d") || symlink("/dev/mqueue/g", "/tmp/its/k")) stops("a link");
    if (mkdir("/tmp/its/proc", 0755) || mount("none", "/tmp/its/proc", "proc", 0, NULL)) stops("/proc");
    if (syscall(SYS_pivot_root, "/tmp/its", "/tmp/its/old") || chdir("/")) stops("pivot_root");
    if (stat("/", &root) || statfs("/", &of)) stops("the root");
    /* Not by the link of a descriptor that holds one: `limitations.md`. */
    for (int i = 0; i < 5; i++) {
        char events[4096] __attribute__((aligned(8)));
        const char *name = paths[i];
        memset(&st, 0, sizeof st), memset(&fs, 0, sizeof fs);
        int no = stat(name, &st) ? -errno : 0, on = inotify_init1(IN_NONBLOCK);
        printf("  %s: stat %d %d", name, no, st.st_dev == root.st_dev);
        no = statfs(name, &fs) ? -errno : 0;
        printf(", statfs %d %d %d", no, fs.f_type == of.f_type, !memcmp(&fs.f_fsid, &of.f_fsid, sizeof fs.f_fsid));
        int all = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, 0);
        no = fanotify_mark(all, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN, AT_FDCWD, name) ? -errno : 0;
        printf(", marked %d", no);
        no = inotify_add_watch(on, name, IN_ALL_EVENTS) < 0 ? -errno : 0;
        printf(", watched %d:", no);
        close(open("/l/g", O_RDONLY));
        struct fanotify_event_metadata one;
        ssize_t heard = read(all, &one, sizeof one);
        if (heard > 0 && one.fd >= 0) close(one.fd);
        ssize_t n = read(on, events, sizeof events);
        for (char *at = events; n > 0 && at < events + n; at += sizeof(struct inotify_event) + ((struct inotify_event *)at)->len)
            printf(" %#x", ((struct inotify_event *)at)->mask);
        printf(", the mark's %d", heard > 0);
        puts(""), close(on), close(all);
    }
    fflush(stdout), _exit(0);
}
/* The queue file system elsewhere, and for a new root none at its own place,
   for one who then makes a queue. */
static void elsewhere(int pivoted) {
    char name[64], link[64], before[4096] __attribute__((aligned(8)));
    const char *queues = pivoted ? "/queues" : "/tmp/new/queues";
    printf("elsewhere, %s\n", pivoted ? "in a new root" : "beside its own place"), fflush(stdout);
    if (!pivoted) {
        if (mkdir("/tmp/new", 0755) || mount("none", "/tmp/new", "tmpfs", 0, NULL)) stops("/tmp/new");
        if (mkdir("/tmp/new/queues", 0755) || mount(AT, "/tmp/new/queues", NULL, MS_BIND, NULL)) stops("a bind mount");
        if (mkdir("/tmp/new/proc", 0755) || mount("none", "/tmp/new/proc", "proc", 0, NULL)) stops("/proc");
        if (mkdir("/tmp/new/old", 0755)) stops("a new root");
    } else if (syscall(SYS_pivot_root, "/tmp/new", "/tmp/new/old") || chdir("/") || umount2("/old", MNT_DETACH)) stops("pivot_root");
    while (read(on_directory, before, sizeof before) > 0);
    long r = opened("queue-events", O_RDWR | O_CREAT);
    int q = r;
    told("made", r);
    for (int i = 0; i < 4; i++) {
        if (i < 2) sprintf(name, "/proc/self/fd/%d", q);
        else snprintf(name, sizeof name, "%s/queue-events", queues);
        int fd = open(name, i % 2 ? O_RDONLY : O_PATH);
        printf("  %s, %s: %d\n", i < 2 ? "by its link" : "by its path", i % 2 ? "O_RDONLY" : "O_PATH", fd < 0 ? -errno : 0);
        sprintf(link, "/proc/self/fd/%d", fd);
        for (int j = 0; j < 2; j++) {
            on_it = inotify_init1(IN_NONBLOCK);
            r = inotify_add_watch(on_it, j ? link : name, IN_ALL_EVENTS);
            printf("  watched %d", r > 0);
            r = pread(q, link + 32, 16, 0), told("pread", r), unwatch();
        }
        r = close(fd), told("closed", r);
    }
    r = close(q), told("closed", r);
    r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink", r);
}
static int all(void) {
    char b[64];
    long r;
    int fd, q;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    signal(SIGUSR1, SIG_IGN);
    if (unshare(CLONE_NEWNS)) stops("unshare");
    if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL)) stops("private mounts");
    if (mount("none", "/tmp", "tmpfs", 0, "mode=1777")) stops("/tmp");
    struct statfs there;
    if (statfs(AT, &there)) stops(AT);
    if (there.f_type != MQUEUE_MAGIC && mount("none", AT, "mqueue", 0, NULL)) stops("mqueue");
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
    /* A read of an empty one gives nothing here (`limitations.md`). */
    r = ftruncate(q, 80), told("ftruncate back", r);
    fd = dup(q), r = close(fd), told("a dup closed", r);
    sprintf(b, "/proc/self/fd/%d", q);
    fd = open(b, O_RDONLY), told("open by its link", fd);
    r = close(fd), told("closed", r);
    int pid = forked(8);
    if (pid == 0) _exit(0);
    r = waitpid(pid, NULL, 0), told("a child ended", r);

    puts("by its path");
    fd = open(ONE, O_RDONLY), told("O_RDONLY", fd);
    r = read(fd, b, sizeof b), told("read", r);
    r = close(fd), told("closed", r);
    fd = open(ONE, O_WRONLY | O_TRUNC), told("O_WRONLY | O_TRUNC", fd);
    r = close(fd), told("closed", r);
    r = truncate(ONE, 80), told("truncate back", r);
    fd = open(ONE, O_RDWR | O_CREAT, 0600), told("O_CREAT of one there", fd);
    r = close(fd), told("closed", r);
    fd = open(ONE, O_PATH), told("O_PATH", fd);
    r = close(fd), told("closed", r);
    struct stat st;
    r = stat(ONE, &st), told("stat", r);
    r = access(ONE, R_OK), told("access", r);
    r = truncate(ONE, 0), told("truncate", r);
    r = truncate(ONE, 80), told("truncate back", r);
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

    /* By the link of a descriptor, once another has the name. */
    puts("a queue without its name");
    for (int i = 0; i < 2; i++) {
        q = opened("queue-events", O_RDWR | O_CREAT), fd = i ? open(ONE, O_RDWR) : q;
        if (q < 0 || fd < 0) stops("a queue");
        syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink", 0);
        for (int j = 0; j < 2; j++) {
            int other = j ? opened("queue-events", O_RDWR | O_CREAT) : -1;
            sprintf(b, "/proc/self/fd/%d", fd);
            printf(" opened by %s, %s\n", i ? "its path" : "mq_open", j ? "another of the name" : "none of the name");
            watch(b);
            int all = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, 0);
            r = fanotify_mark(all, FAN_MARK_ADD, FAN_ACCESS, AT_FDCWD, b), told("marked", r);
            close(all);
            r = pread(fd, b, sizeof b, 0), told("pread", r);
            r = fchmod(q, 0600), told("fchmod", r);
            if (j) r = pread(other, b, sizeof b, 0), told("pread of the other", r), close(other);
            unwatch();
        }
        if (i) close(fd);
        r = close(q), told("closed", r);
        syscall(SYS_mq_unlink, "queue-events"), told("the other gone", 0);
    }

    puts("open before the watch");
    q = opened("queue-events", O_RDWR | O_CREAT), told("made", q);
    watch(ONE);
    pid = forked(8);
    if (pid == 0) close(q), _exit(0);
    r = waitpid(pid, NULL, 0), told("a child ended", r);
    r = close(q), told("closed", r);
    r = syscall(SYS_mq_unlink, "queue-events"), told("mq_unlink of one closed", r);
    unwatch();

    puts("from another IPC namespace");
    fflush(stdout);
    pid = forked(8);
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
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) stops("another IPC namespace");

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
    puts("in one instance");
    in_one(0, 0), in_one(0, 1), in_one(1, 0), in_one(1, 1);
    puts("calls it has no operation for");
    has_none();
    of_its_own();
    elsewhere(0), elsewhere(1);
    puts("end"), fflush(stdout);
    return 0;
}
int main(void) {
    int status = 0, pid = forked(20);
    if (pid < 0) stops("fork");
    if (pid == 0) _exit(all());
    pid_t ended = waitpid(pid, &status, 0);
    syscall(SYS_mq_unlink, "queue-events"), syscall(SYS_mq_unlink, "queue-events-2");
    if (ended != pid || !WIFEXITED(status)) stops("the child");
    return WEXITSTATUS(status);
}
