/* Which attributes (mode, owner, times and extended ones) each kind of file
   takes by a descriptor, by its path and by its link in /proc/self/fd, and what
   the file shows of them afterwards by each of the three. What
   a file of the machine's own had is put back at once, and the times that a
   caller without rights may only set to now once its rows end. What a change of
   a task's files shows, which the emulator does not keep yet, is left out
   (docs/guide/limitations.md). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { SECONDS = 1000000000, XATTR_CREATE_ = 1, XATTR_REPLACE_ = 2 };

static char base[] = "/tmp/attributes-XXXXXX";

static int told(long r) { return r < 0 ? -errno : 0; }
/* One answer at a time: the calls of one line go in this order. */
static void say(const char *what, int answer) { printf(" %s %d", what, answer); }

/* Raw calls: a C library may go by the link in /proc where one fails. */
static int do_fchmod(int fd, unsigned mode) { return told(syscall(SYS_fchmod, fd, mode)); }
static int do_fchown(int fd, unsigned uid, unsigned gid) { return told(syscall(SYS_fchown, fd, uid, gid)); }
static int do_times(int fd, const char *path, const struct timespec *t, int flags) {
    return told(syscall(SYS_utimensat, fd, path, t, flags));
}

enum way { BY_FD, BY_PATH, BY_LINK, WAYS };
static const char *const ways[] = {"fd", "path", "link"};

/* What is left out of a file's rows: what a change shows; the two `user.`
   names, which only the newest kernels take of a socket, and all others; and
   all by its path, for a caller who is not root. */
enum { SHOWS = 1, NEW_NAMES = 2, ALL_BUT_NEW = 4, PATH_BUT_ROOT = 8 };

struct file {
    const char *name;
    int fd, without;
    char path[96], link[64];
};

static const char *by(const struct file *f, enum way way) { return way == BY_PATH ? f->path : f->link; }

static int set(const struct file *f, enum way way, const char *name, const char *value, int flags) {
    if (way == BY_FD) return told(syscall(SYS_fsetxattr, f->fd, name, value, strlen(value), flags));
    return told(syscall(SYS_setxattr, by(f, way), name, value, strlen(value), flags));
}
/* The length of the value, or the error. */
static int get(const struct file *f, enum way way, const char *name) {
    char value[64];
    long r = way == BY_FD ? syscall(SYS_fgetxattr, f->fd, name, value, sizeof value)
                          : syscall(SYS_getxattr, by(f, way), name, value, sizeof value);
    return r < 0 ? -errno : (int)r;
}
static int drop(const struct file *f, enum way way, const char *name) {
    if (way == BY_FD) return told(syscall(SYS_fremovexattr, f->fd, name));
    return told(syscall(SYS_removexattr, by(f, way), name));
}
/* Whether `name` is listed: 1 or 0, or the error. */
static int listed(const struct file *f, enum way way, const char *name) {
    static char names[65536];
    long r = way == BY_FD ? syscall(SYS_flistxattr, f->fd, names, sizeof names)
                          : syscall(SYS_listxattr, by(f, way), names, sizeof names);
    if (r < 0) return -errno;
    for (char *at = names; at < names + r; at += strlen(at) + 1)
        if (!strcmp(at, name)) return 1;
    return 0;
}

/* The names of each namespace, of one that no handler takes, and of none. */
static const char *const names[] = {"user.t", "trusted.t", "security.t", "system.t", "other.t", "plain", "user.", "trusted.",
                                    "security.", "system."};

static void extended(const struct file *f, enum way way) {
    for (unsigned i = 0; i < COUNT(names); i++) {
        const char *name = names[i];
        if (f->without & (i == 0 || i == 6 ? NEW_NAMES : ALL_BUT_NEW)) continue;
        printf("%s %s %s:", f->name, ways[way], name);
        say("get", get(f, way, name));
        say("drop", drop(f, way, name));
        say("set", set(f, way, name, "abc", 0));
        say("get", get(f, way, name));
        say("listed", listed(f, way, name));
        say("create", set(f, way, name, "de", XATTR_CREATE_));
        say("replace", set(f, way, name, "fghi", XATTR_REPLACE_));
        say("get", get(f, way, name));
        say("drop", drop(f, way, name));
        say("get", get(f, way, name));
        printf("\n");
    }
}

static int stat_of(const struct file *f, enum way way, struct stat *st) {
    return way == BY_FD ? fstat(f->fd, st) : stat(by(f, way), st);
}

static int change_mode(const struct file *f, enum way way, unsigned mode) {
    return way == BY_FD ? do_fchmod(f->fd, mode) : told(syscall(SYS_fchmodat, AT_FDCWD, by(f, way), mode));
}
static int change_owner(const struct file *f, enum way way, unsigned uid, unsigned gid) {
    return way == BY_FD ? do_fchown(f->fd, uid, gid) : told(syscall(SYS_fchownat, AT_FDCWD, by(f, way), uid, gid, 0));
}
static int change_times(const struct file *f, enum way way, const struct timespec *t) {
    return way == BY_FD ? do_times(f->fd, NULL, t, 0) : do_times(AT_FDCWD, by(f, way), t, 0);
}

/* What each way shows of a change: the descriptor, the path and the link. */
static void shown(const struct file *f, const char *what) {
    if (f->without & SHOWS) return;
    printf(" shows");
    for (int way = 0; way < WAYS; way++) {
        struct stat st;
        if (way == BY_PATH && !*f->path) continue;
        if (stat_of(f, way, &st)) {
            printf(" %d", -errno);
        } else if (*what == 'm') {
            printf(" %o", st.st_mode & 07777);
        } else if (*what == 'o') {
            printf(" %u:%u", st.st_uid, st.st_gid);
        } else {
            printf(" %s", st.st_mtim.tv_sec == SECONDS + 2 && st.st_mtim.tv_nsec == 6 ? "set" : "not");
        }
    }
}

static void plain(const struct file *f, enum way way) {
    struct stat was;
    if (stat_of(f, way, &was)) {
        printf("%s %s: stat %d\n", f->name, ways[way], -errno);
        return;
    }
    unsigned mode = was.st_mode & 07777;
    printf("%s %s mode %o:", f->name, ways[way], mode);
    say("same", change_mode(f, way, mode));
    say("other", change_mode(f, way, mode | 0111));
    shown(f, "mode");
    say("back", change_mode(f, way, mode));

    printf("\n%s %s owner:", f->name, ways[way]);
    say("none", change_owner(f, way, -1, -1));
    say("same", change_owner(f, way, was.st_uid, was.st_gid));
    say("other", change_owner(f, way, 1, 2));
    shown(f, "owner");
    say("back", change_owner(f, way, was.st_uid, was.st_gid));
    say("mode", change_mode(f, way, mode));
    printf("\n");

    const struct timespec omit[2] = {{0, UTIME_OMIT}, {0, UTIME_OMIT}}, given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}},
                          one[2] = {{0, UTIME_OMIT}, {SECONDS + 2, 6}}, bad[2] = {{0, SECONDS}, {0, 0}},
                          back[2] = {was.st_atim, was.st_mtim};
    printf("%s %s times:", f->name, ways[way]);
    say("now", change_times(f, way, NULL));
    say("omit", change_times(f, way, omit));
    say("bad", change_times(f, way, bad));
    say("one", change_times(f, way, one));
    say("given", change_times(f, way, given));
    shown(f, "times");
    say("back", change_times(f, way, back));
    printf("\n");
}

/* A file at `path`, below the test's own directory without a slash first. */
static struct file at(const char *name, const char *path, int flags) {
    struct file f = {.name = name};
    if (*path == '/')
        snprintf(f.path, sizeof f.path, "%s", path);
    else
        snprintf(f.path, sizeof f.path, "%s/%s", base, path);
    f.fd = open(f.path, flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (f.fd < 0) printf("%s: open %d\n", name, -errno);
    return f;
}
static struct file of(const char *name, int fd) {
    struct file f = {.name = name, .fd = fd};
    if (fd < 0) printf("%s: made %d\n", name, -errno);
    return f;
}

/* Changes by an empty path, which an O_PATH descriptor takes too. */
static void by_empty(const struct file *f) {
    struct stat was;
    if (fstat(f->fd, &was)) return;
    const struct timespec given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}}, back[2] = {was.st_atim, was.st_mtim};
    printf("%s empty path:", f->name);
    say("mode", told(syscall(452, f->fd, "", (was.st_mode & 07777) | 0111, AT_EMPTY_PATH)));
    shown(f, "mode");
    say("back", told(syscall(452, f->fd, "", was.st_mode & 07777, AT_EMPTY_PATH)));
    say("owner", told(syscall(SYS_fchownat, f->fd, "", 1, 2, AT_EMPTY_PATH)));
    shown(f, "owner");
    say("back", told(syscall(SYS_fchownat, f->fd, "", was.st_uid, was.st_gid, AT_EMPTY_PATH)));
    say("mode", told(syscall(452, f->fd, "", was.st_mode & 07777, AT_EMPTY_PATH)));
    say("times", do_times(f->fd, "", given, AT_EMPTY_PATH));
    shown(f, "times");
    say("back", do_times(f->fd, "", back, AT_EMPTY_PATH));
    printf("\n");
}
static void one_without(struct file f, int without) {
    if (f.fd < 0) return;
    f.without = without;
    snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", f.fd);
    for (int way = 0; way < WAYS; way++) {
        if (way == BY_PATH && (!*f.path || (geteuid() && without & PATH_BUT_ROOT))) continue;
        plain(&f, way);
        extended(&f, way);
    }
    if (fcntl(f.fd, F_GETFL) & O_PATH) by_empty(&f);
    close(f.fd);
}

static void one(struct file f) { one_without(f, 0); }
/* The file of the descriptor `fd` by an O_PATH one, which its link gives. */
static struct file path_only(const char *name, int fd) {
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    struct file f = {.name = name, .fd = open(link, O_PATH)};
    if (f.fd < 0) printf("%s: open %d\n", name, -errno);
    return f;
}

/* The file capabilities of the file at `path` after each change of it: a chown, where it is not of the machine's,
   and writes of `text`. */
static int gives(int fd) {
    const unsigned value[5] = {0x02000000, 1};
    return told(syscall(SYS_fsetxattr, fd, "security.capability", value, sizeof value, 0));
}
static int has(const char *path) {
    unsigned value[6];
    long r = syscall(SYS_getxattr, path, "security.capability", value, sizeof value);
    return r < 0 ? -errno : (int)r;
}
static void capability(const char *name, const char *path, const char *text) {
    struct stat had, now;
    int found = stat(path, &had);
    int fd = open(path, (text ? O_WRONLY : *name == 'd' ? O_RDONLY : O_RDWR) | O_NONBLOCK);
    printf("capability of %s: open %d", name, told(fd));
    if (fd < 0) {
        printf("\n");
        return;
    }
    if (*path != '/') {
        struct file f = {.name = name, .fd = fd};
        snprintf(f.path, sizeof f.path, "%s/%s", base, path);
        snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", fd);
        for (int way = 0; way < WAYS; way++) {
            say(ways[way], gives(fd));
            say("chown", change_owner(&f, way, 0, 0));
            say("has", has(path));
        }
        int only = open(path, O_PATH);
        say("empty path", gives(fd));
        say("chown", told(syscall(SYS_fchownat, only, "", 0, 0, AT_EMPTY_PATH)));
        say("has", has(path));
        close(only);
    }
    if (text) {
        const struct iovec piece = {(void *)text, 1};
        say("set", gives(fd));
        say("write", told(write(fd, text, 1)));
        say("has", has(path));
        say("set", gives(fd));
        say("pwrite", told(pwrite(fd, text, 1, 0)));
        say("has", has(path));
        say("set", gives(fd));
        say("pwritev", told(syscall(SYS_pwritev, fd, &piece, 1, 0, 0)));
        say("has", has(path));
        say("set", gives(fd));
        say("truncate", told(syscall(SYS_truncate, path, 0)));
        say("has", has(path));
        say("set", gives(fd));
        say("ftruncate", told(syscall(SYS_ftruncate, fd, 0)));
        say("has", has(path));
        say("set", gives(fd));
        int again = open(path, O_WRONLY | O_TRUNC);
        say("O_TRUNC", told(again));
        say("has", has(path));
        close(again);
    }
    say("drop", told(syscall(SYS_fremovexattr, fd, "security.capability")));
    /* A truncation gave a file of the machine's a new time. */
    if (*path == '/') {
        const struct timespec times[2] = {had.st_atim, had.st_mtim};
        say("time back", do_times(fd, NULL, times, 0));
        say("differs", found || fstat(fd, &now) || now.st_mtim.tv_sec != had.st_mtim.tv_sec ||
                           now.st_mtim.tv_nsec != had.st_mtim.tv_nsec);
    }
    printf("\n");
    close(fd);
}

static int files(void) {
    if (!geteuid()) {
        capability("file", "file", "1");
        capability("directory", "dir", NULL);
        capability("fifo", "fifo", NULL);
    }
    one(at("file", "file", O_RDWR));
    one(at("directory", "dir", O_RDONLY | O_DIRECTORY));
    one(at("file O_PATH", "file", O_PATH));
    one(at("link itself", "link", O_PATH | O_NOFOLLOW));
    one(at("fifo", "fifo", O_RDWR));
    one(at("fifo to read", "fifo", O_RDONLY));
    one(at("fifo O_PATH", "fifo", O_PATH));
    return 0;
}
/* A slave by an O_PATH descriptor, once its terminal has gone. */
static void closed_terminal(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC), unlock = 0;
    if (master < 0 || syscall(SYS_ioctl, master, 0x40045431, &unlock)) return;
    int slave = (int)syscall(SYS_ioctl, master, 0x5441, O_RDWR | O_NOCTTY | O_CLOEXEC);
    int fd = path_only("closed terminal", slave).fd;
    do_fchmod(slave, 0620);
    for (int closed = 0; closed < 2; closed++) {
        struct stat st = {0};
        if (closed) {
            close(master);
            printf("terminal whose master closed: stat %d", told(fstat(slave, &st)));
            printf(" mode %o links %d\n", st.st_mode, (int)st.st_nlink);
            close(slave);
        }
        printf("terminal O_PATH, %s:", closed ? "closed" : "open");
        say("stat", told(fstat(fd, &st)));
        printf(" mode %o links %d", st.st_mode, (int)st.st_nlink);
        say("chmod", told(syscall(SYS_fchmodat2, fd, "", closed ? 0640 : 0600, AT_EMPTY_PATH)));
        say("stat", told(fstat(fd, &st)));
        printf(" mode %o\n", st.st_mode);
    }
    close(fd);
}
/* Files that are the caller's own, though the kernel's. */
static int own(void) {
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC), unlock = 0;
    if (master >= 0 && !syscall(SYS_ioctl, master, 0x40045431, &unlock)) {
        int slave = (int)syscall(SYS_ioctl, master, 0x5441, O_RDWR | O_NOCTTY | O_CLOEXEC);
        /* Each machine mounts its devpts with a mode of its own. */
        do_fchmod(slave, 0620);
        one(path_only("terminal O_PATH", slave));
        one(of("terminal", slave));
        closed_terminal();
    }
    one_without(at("task file", "/proc/self/comm", O_RDWR), SHOWS);
    one_without(at("task fd", "/proc/self/fd", O_RDONLY | O_DIRECTORY), SHOWS | PATH_BUT_ROOT);
    one(at("namespace", "/proc/self/ns/uts", O_RDONLY));
    struct { long flags, maxmsg, msgsize, curmsgs, pad[4]; } attr = {.maxmsg = 1, .msgsize = 8};
    /* A name that nothing else on the machine has. */
    char name[32];
    snprintf(name, sizeof name, "attributes-%d", getpid());
    int queue = (int)syscall(SYS_mq_open, name, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644, &attr);
    struct file f = of("queue", queue);
    if (queue < 0) return 1;
    snprintf(f.path, sizeof f.path, "/dev/mqueue/%s", name);
    one(f);
    syscall(SYS_mq_unlink, name);
    return 0;
}
/* Files that the whole machine uses: these rows change them, and put them back. */
static int machine(void) {
    one(at("null", "/dev/null", O_RDWR));
    one(at("null O_PATH", "/dev/null", O_PATH));
    one(at("ptmx", "/dev/ptmx", O_RDWR));
    one(at("ptmx O_PATH", "/dev/ptmx", O_PATH));
    one(at("pts", "/dev/pts", O_RDONLY | O_DIRECTORY));
    one(at("pts O_PATH", "/dev/pts", O_PATH | O_DIRECTORY));
    one(at("dev", "/dev", O_RDONLY | O_DIRECTORY));
    one(at("dev O_PATH", "/dev", O_PATH | O_DIRECTORY));
    one(at("proc", "/proc", O_RDONLY | O_DIRECTORY));
    one(at("proc file", "/proc/uptime", O_RDONLY));
    one(at("sysctl", "/proc/sys/kernel/ostype", O_RDONLY));
    one(at("sys", "/sys", O_RDONLY | O_DIRECTORY));
    one(at("sys file", "/sys/devices/system/cpu/online", O_RDONLY));
    one(at("sys file O_PATH", "/sys/devices/system/cpu/online", O_PATH));
    /* Both already hold what is written. */
    if (!geteuid()) {
        capability("CPU", "/sys/devices/system/cpu/cpu1/online", "1");
        capability("clock", "/sys/kernel/time/aux_clocks/0/aux_clock_enable", "0");
    }
    return 0;
}
/* The names that only the newest kernels take of a socket, alone. */
static int sockets_names(void) {
    int sockets[2];
    if (syscall(SYS_socketpair, 1, 1, 0, sockets)) return 1;
    struct file f = of("socket", sockets[0]);
    snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", f.fd);
    f.without = ALL_BUT_NEW;
    extended(&f, BY_FD);
    extended(&f, BY_LINK);
    struct file only = path_only("socket O_PATH", sockets[0]);
    snprintf(only.link, sizeof only.link, "/proc/self/fd/%d", only.fd);
    only.without = ALL_BUT_NEW;
    extended(&only, BY_LINK);
    /* How many it takes that way. */
    int taken = 0, answer = 0;
    for (; taken < 300 && !answer; taken += !answer) {
        char name[32];
        snprintf(name, sizeof name, "user.%d", taken);
        answer = told(syscall(SYS_setxattr, only.link, name, "abc", 3, 0));
    }
    printf("socket O_PATH takes %d, then %d\n", taken, answer);
    return 0;
}
static int nameless(void) {
    int pipes[2], sockets[2];
    if (syscall(SYS_pipe2, pipes, O_CLOEXEC) || syscall(SYS_socketpair, 1, 1, 0, sockets)) return 1;
    one(of("pipe", pipes[0]));
    one_without(of("socket", sockets[0]), NEW_NAMES);
    one_without(path_only("socket O_PATH", sockets[1]), NEW_NAMES);
    one(of("memfd", (int)syscall(SYS_memfd_create, "attributes", 1)));
    one(of("eventfd", (int)syscall(SYS_eventfd2, 0, O_CLOEXEC)));
    one(of("epoll", (int)syscall(SYS_epoll_create1, O_CLOEXEC)));
    one(of("timerfd", (int)syscall(SYS_timerfd_create, 1, O_CLOEXEC)));
    one(of("inotify", (int)syscall(SYS_inotify_init1, O_CLOEXEC)));
    int process = (int)syscall(SYS_pidfd_open, getpid(), 0);
    one(path_only("pidfd O_PATH", process));
    one(of("pidfd", process));
    unsigned long mask = 1ul << 9;
    char ring[120] = {0};
    one(of("signalfd", (int)syscall(SYS_signalfd4, -1, &mask, sizeof mask, O_CLOEXEC)));
    one(of("io_uring", (int)syscall(SYS_io_uring_setup, 1, ring)));
    one(of("userfaultfd", (int)syscall(SYS_userfaultfd, O_CLOEXEC | 1)));
    one(of("secret", (int)syscall(SYS_memfd_secret, O_CLOEXEC)));
    one(of("huge memfd", (int)syscall(SYS_memfd_create, "attributes", 5)));
    one(of("fanotify", (int)syscall(SYS_fanotify_init, 1, O_RDONLY)));
    one(of("fscontext", (int)syscall(SYS_fsopen, "tmpfs", 1)));
    struct { unsigned type, key, value, entries, rest[16]; } map = {2, 4, 4, 1, {0}};
    one(of("map", (int)syscall(SYS_bpf, 0, &map, sizeof map)));
    return 0;
}

/* The nodes of `machine` that anyone may write, whose times go back as root. */
static const char *const nodes[] = {"/dev/null", "/dev/ptmx"};
static struct stat had[COUNT(nodes)];
static int remember(void) {
    for (unsigned i = 0; i < COUNT(nodes); i++)
        if (stat(nodes[i], &had[i])) return 1;
    return 0;
}
static int put_back(void) {
    int failed = 0;
    for (unsigned i = 0; i < COUNT(nodes); i++) {
        const struct timespec times[2] = {had[i].st_atim, had[i].st_mtim};
        struct stat now;
        failed |= do_times(AT_FDCWD, nodes[i], times, 0) || stat(nodes[i], &now) ||
                  now.st_mtim.tv_sec != had[i].st_mtim.tv_sec || now.st_mtim.tv_nsec != had[i].st_mtim.tv_nsec;
    }
    printf("put back: %d\n", failed);
    return failed;
}

/* Runs `f` in a child: whether it failed. */
static int apart(int (*f)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        int failed = f();
        fflush(stdout);
        _exit(failed);
    }
    int status;
    if (waitpid(child, &status, 0) != child || status) {
        printf("apart: %d\n", status);
        return 1;
    }
    return 0;
}
static int nobodys(void) { return setgid(65534) || setuid(65534); }

/* The links of a process to a directory, which has no attribute of these names. */
static int directories(void) {
    static const char *const links[] = {"/proc/self/cwd", "/proc/thread-self/cwd", "/proc/self/root"};
    for (unsigned i = 0; i < COUNT(links); i++) {
        struct file f = {.name = links[i], .fd = -1};
        snprintf(f.path, sizeof f.path, "%s", links[i]);
        printf("%s:", links[i]);
        for (unsigned n = 0; n < COUNT(names); n++) say(names[n], get(&f, BY_PATH, names[n]));
        printf("\n");
    }
    return 0;
}

/* A `fd` directory whose number, not whose task, is the caller's. */
static void whose(const char *what, int fd) {
    struct file f = {.name = what, .fd = fd};
    snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", fd);
    for (int way = 0; way < WAYS; way += BY_LINK) {
        printf("%s %s:", what, ways[way]);
        say("now", change_times(&f, way, NULL));
        say("get", get(&f, way, "user.t"));
        say("set", set(&f, way, "plain", "abc", 0));
        if (way == BY_LINK) say("size", told(syscall(SYS_truncate, f.link, 0)));
        printf("\n");
    }
}
/* The process that has the number of the one whose directory `fd` was. */
static int reused(void) {
    int hold[2];
    if (pipe(hold)) return 1;
    pid_t child = fork();
    if (!child) {
        close(hold[1]);
        char byte;
        if (read(hold[0], &byte, 1) < 0) _exit(1);
        _exit(0);
    }
    char path[32];
    snprintf(path, sizeof path, "/proc/%d/fd", child);
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 2;
    whose("a child's", fd);
    /* The working directory of the later process too. */
    if (fchdir(fd)) return 3;
    close(hold[1]);
    waitpid(child, NULL, 0);
    unsigned long args[11] = {[4] = SIGCHLD, [8] = (unsigned long)&child, [9] = 1};
    fflush(stdout);
    long next = syscall(SYS_clone3, args, sizeof args);
    if (!next) {
        if (getpid() != child || nobodys()) _exit(3);
        whose("an earlier one's", fd);
        printf("an earlier one's, entered:");
        say("now", do_times(AT_FDCWD, ".", NULL, 0));
        say("empty", do_times(AT_FDCWD, "", NULL, AT_EMPTY_PATH));
        printf("\n");
        int own = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
        whose("its own", own);
        fflush(stdout);
        _exit(0);
    }
    int status;
    return next < 0 || waitpid((pid_t)next, &status, 0) != next || status;
}
/* The init of a namespace, of the first init's directory. */
static int first_init(void) {
    if (unshare(CLONE_NEWNS | CLONE_NEWPID) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    pid_t init = fork();
    if (!init) {
        if (mkdir("proc", 0755) || mount("proc", "proc", "proc", 0, NULL)) _exit(1);
        if (getpid() != 1) _exit(2);
        int outer = open("/proc/1/fd", O_PATH | O_DIRECTORY), inner = open("proc/1/fd", O_RDONLY | O_DIRECTORY);
        if (outer < 0 || inner < 0 || nobodys()) _exit(3);
        const int fds[] = {outer, inner};
        for (unsigned i = 0; i < COUNT(fds); i++) {
            char link[32];
            snprintf(link, sizeof link, "proc/self/fd/%d", fds[i]);
            printf("%s:", i ? "its own directory" : "the first init's");
            say("now", do_times(AT_FDCWD, link, NULL, 0));
            say("set", told(syscall(SYS_setxattr, link, "plain", "abc", 3, 0)));
            printf("\n");
        }
        fflush(stdout);
        _exit(0);
    }
    int status;
    int failed = waitpid(init, &status, 0) != init || status;
    /* A link of that proc, in which the caller has no number, by a link of its own. */
    struct file f = {.name = "a link of the other proc", .fd = open("proc/self", O_PATH | O_NOFOLLOW)};
    failed |= f.fd < 0;
    snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", f.fd);
    printf("%s:", f.name);
    for (unsigned n = 0; n < COUNT(names); n++) {
        say(names[n], get(&f, BY_LINK, names[n]));
        say("set", set(&f, BY_LINK, names[n], "abc", 0));
    }
    printf("\n");
    close(f.fd);
    failed |= umount2("proc", MNT_DETACH);
    return rmdir("proc") || failed;
}
/* A setting of the network namespace it was opened in, for one who has another. */
static int setting(void) {
    int fd = unshare(CLONE_NEWNET) ? -1 : open("/proc/sys/net/ipv4/ip_forward", O_RDONLY);
    /* The open file alone does not keep its namespace, whose files would soon be gone (ENOENT). */
    int kept = open("/proc/self/ns/net", O_RDONLY), directory = open("/proc/sys/net/ipv4", O_RDONLY | O_DIRECTORY);
    if (fd < 0 || directory < 0 || kept < 0 || nobodys() || prctl(PR_SET_DUMPABLE, 1) || unshare(CLONE_NEWUSER | CLONE_NEWNET))
        return 1;
    whose("setting", fd);
    /* Root there, which the owner of the file is not. */
    int map = open("/proc/self/uid_map", O_WRONLY);
    if (write(map, "0 65534 1", 9) != 9) return 2;
    whose("setting as root", fd);
    whose("directory as root", directory);
    const struct timespec given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}};
    printf("setting as root:");
    say("given", do_times(fd, NULL, given, 0));
    printf("\n");
    return 0;
}

/* A message of rtnetlink; `body` is of words, as this machine has them. */
static int link_message(unsigned type, const unsigned *body, unsigned words) {
    unsigned message[32] = {16 + 4 * words, type, 1, 0}, answer[64] = {0};
    memcpy(message + 4, body, 4 * words);
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    int failed = send(fd, message, message[0], 0) != (long)message[0] || recv(fd, answer, sizeof answer, 0) < 20;
    close(fd);
    return failed || answer[4];
}
/* A veth `va` whose other end is `vb`, and its end. */
enum { NEW = 16 | 0x605 << 16, DELETE = 17 | 5 << 16, NAME = 7 | 3 << 16, VA = 0x6176, VB = 0x6276 };
static int new_device(void) {
    static const unsigned made[] = {0, 1000, 0, 0, NAME, VA, 48 | 18 << 16, 9 | 1 << 16, 0x68746576, 0,
                                    32 | 2 << 16, 28 | 1 << 16, 0, 1001, 0, 0, NAME, VB};
    return link_message(NEW, made, COUNT(made));
}
static int remove_device(void) {
    static const unsigned gone[] = {0, 1000, 0, 0};
    return link_message(DELETE, gone, COUNT(gone));
}
/* Settings of a network device: once it is gone, or left in another namespace. */
static int of_device(const char *label, int removes) {
    static const char *const paths[] = {"/proc/sys/net/ipv4/conf/va/forwarding", "/proc/sys/net/ipv4/neigh/va/app_solicit",
                                        "/proc/sys/net/ipv4/conf/va", "/proc/sys/net/ipv4/neigh/va"};
    if (unshare(CLONE_NEWNET) || new_device()) return 1;
    int fds[COUNT(paths)];
    for (unsigned i = 0; i < COUNT(paths); i++)
        if ((fds[i] = open(paths[i], O_RDONLY)) < 0) return 2;
    /* A device that is not removed lives on in its namespace, which `kept` keeps. */
    int kept = open("/proc/self/ns/net", O_RDONLY);
    if (kept < 0 || (removes ? remove_device() : unshare(CLONE_NEWNET))) return 3;
    for (int who = 0; who < 2; who++) {
        if (who && nobodys()) return 4;
        for (unsigned i = 0; i < COUNT(paths); i++) {
            const struct timespec given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}};
            char what[64];
            snprintf(what, sizeof what, "%s %d %u", label, who, i);
            whose(what, fds[i]);
            printf("%s:", what);
            say("given", do_times(fds[i], NULL, given, 0));
            say("read", told(syscall(SYS_faccessat2, fds[i], "", R_OK, AT_EMPTY_PATH)));
            say("write", told(syscall(SYS_faccessat2, fds[i], "", W_OK, AT_EMPTY_PATH)));
            struct stat now;
            if (!removes) say("kept", fstat(fds[i], &now) ? -errno : now.st_mtime == SECONDS + 2);
            printf("\n");
        }
    }
    return 0;
}
static int removed(void) {
    return of_device("removed", 1);
}
static int left(void) {
    return of_device("left", 0);
}

/* Changes, attributes, access, reads and writes of open files of /proc/sys, by the descriptor and by its link,
   once what they were opened in is another's or gone. Root sets the time of files of its own network namespace
   alone. From UNMAPPED on, the files are of the namespaces of a user namespace, whose root the caller becomes
   after the open (UNMAPPED), is at it (OWNER) or was at it (NESTED, and UNKEPT, whose IPC namespace ends). */
enum { HERE, LEFT, REMOVED, ENDED, SPACES, USER_SPACE, MAPPED, UNMAPPED, OWNER, NESTED, UNKEPT };
static const char *const states[] = {"here", "left", "removed", "ended", "spaces",
                                     "user", "mapped", "unmapped", "owner", "nested", "unkept"};
/* Whether each is of the network namespace, or else (2) of one that the caller makes from UNMAPPED on. The others
   are the machine's, which even an owner of -1 and -1 gives a new change time: they are not asked for that. */
static const struct { const char *path; int own; } settings[] = {
    {"net", 0}, {"net/ipv4", 1}, {"net/ipv4/ip_forward", 1}, {"net/ipv4/conf/va", 1},
    {"net/ipv4/conf/va/forwarding", 1}, {"net/ipv4/neigh/va/app_solicit", 1},
    {"user", 0}, {"user/max_net_namespaces", 2}, {"kernel", 0}, {"kernel/hostname", 0},
    {"kernel/shmmax", 2}, {"kernel/pid_max", 0}, {"kernel/threads-max", 0}, {"fs/mqueue/msg_max", 2},
};
static void every_call(int state, const char *who, unsigned i, int fd, int written) {
    const struct timespec given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}};
    const int times = settings[i].own == 1 || strcmp(who, "root");
    const int machines = settings[i].own != 1 && (settings[i].own != 2 || state < UNMAPPED);
    struct file f = {.name = settings[i].path, .fd = fd};
    snprintf(f.link, sizeof f.link, "/proc/self/fd/%d", fd);
    for (int way = 0; way < WAYS; way += BY_LINK) {
        printf("%s %s %s %s:", states[state], who, settings[i].path, ways[way]);
        printf(" %d", change_mode(&f, way, 0644));
        if (machines) printf("/-");
        else printf("/%d", change_owner(&f, way, -1, -1));
        printf("/%d", change_owner(&f, way, 0, 0));
        printf("/%d", change_owner(&f, way, 1, 2));
        if (times) {
            printf(" %d", change_times(&f, way, NULL));
            printf("/%d", change_times(&f, way, given));
        } else
            printf(" -/-");
        printf(" %d", get(&f, way, "user.t"));
        printf("/%d", set(&f, way, "plain", "abc", 0));
        printf("/%d", set(&f, way, "user.t", "abc", 0));
        printf("/%d", drop(&f, way, "user.t"));
        for (int may = R_OK; may; may = may == R_OK ? W_OK : 0)
            printf("%c%d", may == R_OK ? ' ' : '/',
                   way == BY_FD ? told(syscall(SYS_faccessat2, fd, "", may, AT_EMPTY_PATH)) : told(access(f.link, may)));
        printf("\n");
    }
    char bytes[64];
    long count = pread(fd, bytes, sizeof bytes, 0);
    printf("%s %s %s read: %d", states[state], who, settings[i].path, count < 0 ? -errno : count > 0);
    if (written >= 0) say("write", told(write(written, "1", 1) - 1));
    printf("\n");
}
static int written_to(const char *path, const char *text) {
    int fd = open(path, O_WRONLY), failed = write(fd, text, strlen(text)) != (long)strlen(text);
    close(fd);
    return failed;
}
static int user_space(const char *map) {
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)) return 1;
    return map && written_to("/proc/self/uid_map", map);
}
/* Waits for the namespace that a setting was opened in, which the kernel ends a little later. */
static int gone(int fd) {
    for (int tries = 0; tries < 1000; tries++, usleep(10000))
        if (syscall(SYS_faccessat2, fd, "", F_OK, AT_EMPTY_PATH)) return 0;
    dprintf(2, "cut short: a namespace did not end\n");
    return 1;
}
static int held(int state) {
    int fds[COUNT(settings)];
    const char *map = "0 65534 1";
    if (state >= UNMAPPED && (nobodys() || prctl(PR_SET_DUMPABLE, 1) || user_space(state == UNMAPPED ? NULL : map))) return 10;
    /* A caller without a group there makes no other user namespace. */
    if (state >= NESTED && (written_to("/proc/self/setgroups", "deny") || written_to("/proc/self/gid_map", map))) return 11;
    if ((state < UNMAPPED && unshare(CLONE_NEWNET)) || new_device()) return 1;
    for (unsigned i = 0; i < COUNT(settings); i++) {
        char path[96];
        snprintf(path, sizeof path, "/proc/sys/%s", settings[i].path);
        if ((fds[i] = open(path, O_RDONLY)) < 0) return 2;
    }
    /* An open setting keeps no namespace: the last two do, until they are closed. */
    int written = open("/proc/sys/net/ipv4/conf/va/forwarding", O_RDWR), kept = open("/proc/self/ns/net", O_RDONLY),
        kept_ipc = open("/proc/self/ns/ipc", O_RDONLY);
    if (written < 0 || kept < 0 || kept_ipc < 0) return 3;
    if (state == ENDED) close(kept);
    if (state == UNKEPT) close(kept_ipc);
    if ((state == LEFT || state == ENDED) && unshare(CLONE_NEWNET)) return 4;
    if (state == REMOVED && remove_device()) return 5;
    if (state == SPACES && unshare(CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID | CLONE_NEWNS)) return 6;
    if (state == ENDED && gone(fds[1])) return 12;
    if (state < USER_SPACE)
        for (unsigned i = 0; i < COUNT(settings); i++) every_call(state, "root", i, fds[i], i == 4 ? written : -1);
    if (state < UNMAPPED && (nobodys() || prctl(PR_SET_DUMPABLE, 1))) return 7;
    if ((state == USER_SPACE || state == MAPPED) && user_space(state == MAPPED ? map : NULL)) return 8;
    if (state == UNMAPPED && written_to("/proc/self/uid_map", map)) return 9;
    if (state >= NESTED && user_space("0 0 1")) return 9;
    if (state == UNKEPT && (gone(fds[10]) || gone(fds[13]))) return 13;
    for (unsigned i = 0; i < COUNT(settings); i++) every_call(state, "nobody", i, fds[i], i == 4 ? written : -1);
    return 0;
}
static int here(void) { return held(HERE); }
static int moved(void) { return held(LEFT); }
static int without_device(void) { return held(REMOVED); }
static int without_network(void) { return held(ENDED); }
static int other_spaces(void) { return held(SPACES); }
static int other_user(void) { return held(USER_SPACE); }
static int other_root(void) { return held(MAPPED); }
static int later_root(void) { return held(UNMAPPED); }
static int own_root(void) { return held(OWNER); }
static int left_root(void) { return held(NESTED); }
static int unkept(void) { return held(UNKEPT); }

/* Whether `listns` gives the namespace of `kind` whose ID is `id`. */
static int kind_listed(unsigned long kind, unsigned long id) {
    unsigned long request[4] = {32, id - 1, kind, 0}, first = 0;
    long r = syscall(470, request, &first, 1, 0);
    return r < 0 && errno != ENOENT ? -errno : r == 1 && first == id;
}
static int space_listed(unsigned long id) { return kind_listed(CLONE_NEWIPC, id); }
/* What is not a task keeps the IPC namespace of open settings, until it lets go: shared memory that is attached, and an
   open file of /proc/sysvipc, but not one opened with O_PATH. */
static int attached(void) {
    static const char *const files[] = {"/proc/sys/kernel/shmmax", "/proc/sys/fs/mqueue/msg_max"};
    static const char *const keepers[] = {"attached", "/proc/sysvipc/shm", "/proc/sysvipc/msg", "/proc/sysvipc/sem"};
    for (unsigned row = 0; row < 2 * COUNT(keepers) - 1; row++) {
        const unsigned keeper = row < COUNT(keepers) ? row : row - COUNT(keepers) + 1;
        const int flags = row < COUNT(keepers) ? O_RDONLY : O_PATH;
        const char *how = flags ? " O_PATH" : "";
        int fds[COUNT(files)], table = -1;
        void *at = NULL;
        unsigned long id = 0;
        if (unshare(CLONE_NEWIPC)) return 1;
        if (!keeper && (at = shmat(shmget(IPC_PRIVATE, 4096, 0600), NULL, 0)) == (void *)-1) return 2;
        if (keeper && (table = open(keepers[keeper], flags)) < 0) return 3;
        for (unsigned i = 0; i < COUNT(files); i++)
            if ((fds[i] = open(files[i], O_RDWR)) < 0) return 4;
        int own = open("/proc/self/ns/ipc", O_RDONLY);
        if (syscall(SYS_ioctl, own, 0x8008b70dul, &id)) return 5;
        close(own);
        printf("%s%s: listed %d\n", keepers[keeper], how, space_listed(id));
        if (unshare(CLONE_NEWIPC)) return 6;
        for (int ended = 0; ended < 2; ended++) {
            /* One that ends does so a little later. */
            if (ended ? (keeper ? close(table) : shmdt(at)) || gone(fds[0]) || gone(fds[1]) : usleep(300000)) return 7;
            printf("%s%s%s: listed %d\n", keepers[keeper], how, ended ? " ended" : "", space_listed(id));
            for (unsigned i = 0; i < COUNT(files); i++) {
                char bytes[32];
                printf("%s%s%s %s:", keepers[keeper], how, ended ? " ended" : "", files[i]);
                say("read", told(pread(fds[i], bytes, sizeof bytes, 0)));
                say("write", told(write(fds[i], "8192", 4)));
                say("access", told(syscall(SYS_faccessat2, fds[i], "", W_OK, AT_EMPTY_PATH)));
                say("times", do_times(fds[i], NULL, NULL, 0));
                printf("\n");
            }
        }
        for (unsigned i = 0; i < COUNT(files); i++) close(fds[i]);
    }
    return 0;
}

/* The ID of the caller's user namespace. */
static unsigned long user_id(void) {
    unsigned long id = 0;
    int own = open("/proc/self/ns/user", O_RDONLY);
    if (syscall(SYS_ioctl, own, 0x8008b70dul, &id)) id = 0;
    close(own);
    return id;
}
/* Makes a user namespace, and one in it that owns a new IPC namespace; tells the IDs of the two and waits. */
static void owner(int ready) {
    unsigned long ids[2] = {0};
    if (!unshare(CLONE_NEWUSER) && !written_to("/proc/self/setgroups", "deny") && !written_to("/proc/self/uid_map", "0 0 1") &&
        !written_to("/proc/self/gid_map", "0 0 1")) {
        ids[0] = user_id();
        if (!unshare(CLONE_NEWUSER | CLONE_NEWIPC)) ids[1] = user_id();
    }
    if (write(ready, ids, sizeof ids) != sizeof ids) _exit(1);
    for (;;) pause();
}
/* What keeps an IPC namespace without a task keeps no user namespace, neither the one that owns it nor the one around
   that, and its settings go on asking for a capability over the owner. */
static int owned(void) {
    static const char *const files[] = {"/proc/sys/kernel/shmmax", "/proc/sys/kernel/shm_next_id"};
    static const char *const keepers[] = {"nothing", "attached", "/proc/sysvipc/shm", "/proc/sysvipc/msg", "/proc/sysvipc/sem"};
    for (unsigned keeper = 0; keeper < COUNT(keepers); keeper++) {
        unsigned long ids[2] = {0};
        int ready[2], fds[COUNT(files)], table = -1, own = open("/proc/self/ns/ipc", O_RDONLY);
        void *at = NULL;
        char path[64];
        if (own < 0 || syscall(SYS_pipe2, ready, O_CLOEXEC)) return 1;
        pid_t child = fork();
        if (!child) owner(ready[1]);
        if (read(ready[0], ids, sizeof ids) != sizeof ids || !ids[0] || !ids[1]) return 2;
        snprintf(path, sizeof path, "/proc/%d/ns/ipc", child);
        int space = open(path, O_RDONLY);
        if (setns(space, CLONE_NEWIPC)) return 3;
        close(space);
        if (keeper == 1 && (at = shmat(shmget(IPC_PRIVATE, 4096, 0600), NULL, 0)) == (void *)-1) return 4;
        if (keeper > 1 && (table = open(keepers[keeper], O_RDONLY)) < 0) return 5;
        for (unsigned i = 0; i < COUNT(files); i++)
            if ((fds[i] = open(files[i], O_RDWR)) < 0) return 6;
        if (setns(own, CLONE_NEWIPC)) return 7;
        printf("owners beside %s: listed %d", keepers[keeper], kind_listed(CLONE_NEWUSER, ids[0]));
        printf(" %d", kind_listed(CLONE_NEWUSER, ids[1]));
        kill(child, SIGKILL);
        if (waitpid(child, NULL, 0) != child) return 8;
        /* They end a little later. */
        for (int tries = 0; tries < 200 && (kind_listed(CLONE_NEWUSER, ids[0]) || kind_listed(CLONE_NEWUSER, ids[1])); tries++)
            usleep(10000);
        if (!keeper && (gone(fds[0]) || gone(fds[1]))) return 9;
        printf(", then %d", kind_listed(CLONE_NEWUSER, ids[0]));
        printf(" %d,", kind_listed(CLONE_NEWUSER, ids[1]));
        for (unsigned i = 0; i < COUNT(files); i++) say("write", told(write(fds[i], "8192", 4)));
        if (keeper && ((keeper == 1 ? shmdt(at) : close(table)) || gone(fds[0]) || gone(fds[1]))) return 10;
        printf(", then");
        for (unsigned i = 0; i < COUNT(files); i++) {
            say("write", told(write(fds[i], "8192", 4)));
            close(fds[i]);
        }
        printf("\n");
        close(own), close(ready[0]), close(ready[1]);
    }
    return 0;
}

/* Whether an open setting of the namespaces of a user namespace that ended still counts that one. */
static int counted(void) {
    static const char *const files[] = {"kernel/shmmax", "fs/mqueue/msg_max", "net/ipv4/ip_forward"};
    const char *map = "0 65534 1";
    if (nobodys() || prctl(PR_SET_DUMPABLE, 1) || user_space(map)) return 1;
    if (written_to("/proc/self/setgroups", "deny") || written_to("/proc/self/gid_map", map)) return 2;
    if (written_to("/proc/sys/user/max_user_namespaces", "1")) return 3;
    for (unsigned i = 0; i < COUNT(files); i++) {
        int ready[2], own[2] = {open("/proc/self/ns/ipc", O_RDONLY), open("/proc/self/ns/net", O_RDONLY)};
        if (own[0] < 0 || own[1] < 0 || syscall(SYS_pipe2, ready, O_CLOEXEC)) return 4;
        pid_t child = fork();
        if (!child) {
            /* Nothing is left to hold the output if the parent gives up. */
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            char made = ENOSPC;
            /* The kernel ends the last one that was made a little later. */
            for (int tries = 0; tries < 300 && made == ENOSPC; tries++, usleep(10000))
                made = (char)(user_space(NULL) ? errno : 0);
            if (write(ready[1], &made, 1) != 1) _exit(1);
            for (;;) pause();
        }
        char path[96], made = 1;
        int theirs[2];
        if (read(ready[0], &made, 1) != 1 || made) {
            printf("made: %d\n", -made);
            return 5;
        }
        snprintf(path, sizeof path, "/proc/%d/ns/ipc", child);
        theirs[0] = open(path, O_RDONLY);
        snprintf(path, sizeof path, "/proc/%d/ns/net", child);
        theirs[1] = open(path, O_RDONLY);
        if (setns(theirs[0], CLONE_NEWIPC) || setns(theirs[1], CLONE_NEWNET)) {
            printf("setns: %d\n", -errno);
            return 6;
        }
        snprintf(path, sizeof path, "/proc/sys/%s", files[i]);
        int fd = open(path, O_RDONLY);
        if (fd < 0 || setns(own[0], CLONE_NEWIPC) || setns(own[1], CLONE_NEWNET)) return 7;
        close(theirs[0]);
        close(theirs[1]);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        /* The kernel ends them a little later. */
        int status = 1;
        for (int tries = 0; tries < 300 && status; tries++, usleep(10000)) {
            if (!(child = fork())) _exit(unshare(CLONE_NEWUSER) ? errno : 0);
            waitpid(child, &status, 0);
        }
        printf("another user namespace beside %s: %d\n", files[i], -WEXITSTATUS(status));
        close(fd);
        for (int at = 0; at < 2; at++) close(ready[at]), close(own[at]);
    }
    return 0;
}

/* A setting of its own network namespace, asked by a caller whom the mode of any other file lets. */
static int capable(void) {
    if (close(open("locked", O_CREAT | O_WRONLY, 0600))) return 4;
    if (unshare(CLONE_NEWNET) || prctl(PR_SET_KEEPCAPS, 1) || nobodys()) return 1;
    /* CAP_DAC_OVERRIDE alone; the C library has no header of these. */
    const struct {
        unsigned version;
        int pid;
    } head = {.version = 0x20080522};
    const struct {
        unsigned effective, permitted, inheritable;
    } data[2] = {{.effective = 1 << 1, .permitted = 1 << 1}};
    if (syscall(SYS_capset, &head, data)) return 2;
    int fd = open("/proc/sys/net/ipv4/ip_forward", O_RDONLY);
    if (fd < 0) return 3;
    whose("setting with a capability", fd);
    printf("setting with a capability:");
    say("open", told(open("/proc/sys/net/ipv4/ip_forward", O_WRONLY)));
    say("root's file", do_times(AT_FDCWD, "locked", NULL, 0));
    unlink("locked");
    say("given", do_times(fd, NULL, (const struct timespec[2]){{SECONDS + 1, 5}, {SECONDS + 2, 6}}, 0));
    printf("\n");
    return 0;
}

/* Which of two faults a call tells of. */
static void both_wrong(void) {
    const struct timespec bad[2] = {{0, SECONDS}, {0, 0}};
    printf("bad times:");
    say("no descriptor", do_times(-1, NULL, bad, 0));
    say("no file", do_times(AT_FDCWD, "missing", bad, 0));
    say("no flag", do_times(AT_FDCWD, "missing", bad, 1));
    say("no path", do_times(AT_FDCWD, NULL, bad, 0));
    say("empty", do_times(AT_FDCWD, "", bad, 0));
    printf("\n");
    /* The working directory by an empty path. */
    const struct timespec given[2] = {{SECONDS + 1, 5}, {SECONDS + 2, 6}};
    struct file here = {.name = "here", .fd = -1, .path = ".", .link = "/proc/self/cwd"};
    printf("here:");
    say("bad", do_times(AT_FDCWD, "", bad, AT_EMPTY_PATH));
    say("now", do_times(AT_FDCWD, "", NULL, AT_EMPTY_PATH));
    say("itself", do_times(AT_FDCWD, "", NULL, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW));
    say("given", do_times(AT_FDCWD, "", given, AT_EMPTY_PATH));
    struct stat st;
    say("set", !stat_of(&here, BY_PATH, &st) && st.st_mtim.tv_sec == SECONDS + 2 && st.st_mtim.tv_nsec == 6);
    say("no path", do_times(AT_FDCWD, NULL, bad, AT_EMPTY_PATH));
    printf("\n");
}

int main(int argc, char **argv) {
    static int (*const parts[])(void) = {files, own, nameless, machine, sockets_names};
    const char *mode = argc > 1 ? argv[1] : "";
    unsigned first, end;
    if (!strcmp(mode, "attributes")) first = 0, end = 3;
    else if (!strcmp(mode, "attributes-machine")) first = 3, end = 4;
    else if (!strcmp(mode, "attributes-socket")) first = 4, end = 5;
    else return 64;
    static const char *const callers[] = {"root", "nobody"};
    umask(0);
    if (!mkdtemp(base) || chmod(base, 0755) || chdir(base)) return 1;
    close(open("file", O_CREAT | O_WRONLY, 0666));
    if (mkdir("dir", 0755) || mkfifo("fifo", 0666) || symlink("file", "link")) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int missed = first == 3 && remember();
    if (!first) {
        both_wrong();
        missed |= apart(directories) | apart(reused) | apart(first_init);
        missed |= apart(setting) | apart(removed) | apart(left) | apart(capable);
        missed |= apart(here) | apart(moved) | apart(without_device) | apart(without_network);
        missed |= apart(other_spaces) | apart(other_user) | apart(other_root);
        missed |= apart(later_root) | apart(own_root) | apart(left_root);
        missed |= apart(unkept) | apart(counted) | apart(attached) | apart(owned);
    }
    for (unsigned who = 0; who < COUNT(callers); who++)
        for (unsigned part = first; part < end; part++) {
            printf("== %s %u\n", callers[who], part);
            fflush(stdout);
            pid_t child = fork();
            if (!child) {
                umask(022);
                /* So that the file of its namespace is its own too. */
                if (unshare(CLONE_NEWUTS)) _exit(8);
                if (who && (setgid(65534) || setuid(65534))) _exit(9);
                int failed = parts[part]();
                fflush(stdout);
                _exit(failed);
            }
            int status;
            if (waitpid(child, &status, 0) != child) status = -1;
            printf("== %d\n", status);
            if (first == 3) status |= put_back();
            /* A part that asked nothing must not pass for one that did. */
            missed |= status;
        }
    /* The last one is there only if `capable` was cut short. */
    unlink("file"), unlink("link"), unlink("fifo"), rmdir("dir"), unlink("locked");
    chdir("/");
    rmdir(base);
    printf("the end\n");
    return missed ? 3 : 0;
}
