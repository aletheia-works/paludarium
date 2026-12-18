// The calls that take a path, of a link in a process's `fd` directory by
// each of its names: the caller's own, its thread's, /dev/fd's, another
// process's, one's that does not let itself be looked at, and a symbolic
// link to one. Each call has one line for the first name, and one for each
// other name whose result is another. As root, then as a user.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <utime.h>

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        exit(1);
    }
}

enum { NAMES = 9, CALLS = 120 };
static const char *const NAME[NAMES] = {
    "self", "pid", "dev", "thread-self", "task", "other", "hidden", "symlink", "symlink to other",
};
static struct {
    const char *call;
    long result[NAMES];
} rows[CALLS];
static int row, name;

// Keeps the result `r` of `call`, -errno for -1.
static void out(const char *call, long r) {
    if (row == CALLS) {
        printf("SETUP: too many calls\n");
        exit(1);
    }
    rows[row].call = call;
    rows[row++].result[name] = r < 0 ? -errno : r;
}

static void print(const char *object, const char *call, const char *of, long r) {
    printf("%s, %s%s: ", object, call, of);
    if (r < 0)
        printf("errno %ld\n", -r);
    else
        printf("%ld\n", r);
}

// Keeps whether `fd` is one, and closes it.
static void opened(const char *call, int fd) {
    out(call, fd < 0 ? fd : 0);
    if (fd >= 0)
        close(fd);
}

struct how {
    uint64_t flags, mode, resolve;
};
static int open2(const char *p, uint64_t resolve) {
    struct how how = {.flags = O_PATH, .resolve = resolve};
    return syscall(437, AT_FDCWD, p, &how, sizeof how);
}

// What the file of the link is, for the calls left out of some.
enum { FILE_, REMOVED, DIRECTORY, MEMFD, PIPE, FIFO, LINK, SOCKET, DEVICE, CLOSED };

static void reads(const char *p, int fd, int kind) {
    struct stat st, held = {0};
    struct statfs fs;
    struct statx sx;
    char b[256];
    int r = stat(p, &st);
    out("stat", r < 0 ? r : (int)(st.st_mode >> 12));
    if (kind != CLOSED) {
        need(fstat(fd, &held), "fstat");
        out("stat, the same file", r == 0 && st.st_ino == held.st_ino && st.st_dev == held.st_dev);
    }
    r = lstat(p, &st);
    out("lstat", r < 0 ? r : (int)(st.st_mode >> 12));
    r = statx(AT_FDCWD, p, 0, STATX_TYPE, &sx);
    out("statx", r < 0 ? r : sx.stx_mode >> 12);
    r = statfs(p, &fs);
    out("statfs, of /proc", r < 0 ? r : fs.f_type == 0x9fa0);
    out("access R", access(p, R_OK));
    out("access W", access(p, W_OK));
    out("access X", access(p, X_OK));
    opened("open R", open(p, O_RDONLY | O_NONBLOCK));
    opened("open W", open(p, O_WRONLY | O_NONBLOCK));
    opened("open NOFOLLOW", open(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK));
    opened("open PATH NOFOLLOW", open(p, O_PATH | O_NOFOLLOW));
    opened("open PATH", open(p, O_PATH));
    opened("openat2", open2(p, 0));
    opened("open DIRECTORY", open(p, O_RDONLY | O_DIRECTORY | O_NONBLOCK));
    opened("openat2 NO_XDEV", open2(p, 1));
    opened("openat2 NO_MAGICLINKS", open2(p, 2));
    opened("openat2 NO_SYMLINKS", open2(p, 4));
    int in = inotify_init();
    r = inotify_add_watch(in, p, IN_OPEN);
    out("inotify_add_watch", r < 0 ? r : 0);
    r = inotify_add_watch(in, p, IN_OPEN | IN_ONLYDIR);
    out("inotify_add_watch ONLYDIR", r < 0 ? r : 0);
    close(in);
    struct {
        struct file_handle h;
        char rest[128];
    } handle = {.h.handle_bytes = 128};
    int mount;
    r = name_to_handle_at(AT_FDCWD, p, &handle.h, &mount, AT_SYMLINK_FOLLOW);
    out("name_to_handle_at FOLLOW", r < 0 ? r : 0);
    r = listxattr(p, b, sizeof b);
    out("listxattr", r < 0 ? r : 0);
}

static void changes(const char *p, int fd, int kind) {
    struct stat st, held = {0};
    fstat(fd, &held);
    char b[256];
    out("chmod", chmod(p, 0700));
    out("fchmodat2 NOFOLLOW", syscall(452, AT_FDCWD, p, 0700, AT_SYMLINK_NOFOLLOW));
    if (kind != CLOSED) {
        fstat(fd, &st);
        out("the mode", st.st_mode & 07777);
    }
    out("chown to itself", chown(p, getuid(), getgid()));
    out("lchown to itself", lchown(p, getuid(), getgid()));
    out("chown", chown(p, 1234, 1235));
    if (kind != CLOSED) {
        fstat(fd, &st);
        out("the owner is another", st.st_uid == 1234 && st.st_gid == 1235);
    }
    out("fchownat", fchownat(AT_FDCWD, p, 1236, -1, 0));
    if (kind != CLOSED) {
        fstat(fd, &st);
        out("the owner is another again", st.st_uid == 1236);
    }
    out("chown back", chown(p, held.st_uid, held.st_gid));
    {
        struct timespec ts[2] = {{5, 0}, {6, 0}};
        struct timeval tv[2] = {{7, 0}, {8, 0}};
        struct utimbuf ut = {9, 10};
        out("utimensat", utimensat(AT_FDCWD, p, ts, 0));
        if (kind != CLOSED) {
            fstat(fd, &st);
            out("the time", st.st_mtime < 100 ? st.st_mtime : 100);
        }
        out("utimes", utimes(p, tv));
        out("utime", utime(p, &ut));
        if (kind != CLOSED) {
            fstat(fd, &st);
            out("the time again", st.st_mtime < 100 ? st.st_mtime : 100);
        }
        struct timespec now[2] = {{0, UTIME_NOW}, {0, UTIME_NOW}};
        utimensat(AT_FDCWD, p, now, 0);
        out("utimensat NOFOLLOW", utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW));
    }
    // A socket's attributes are others here.
    if (kind != SOCKET) {
        out("setxattr", setxattr(p, "user.a", "xy", 2, 0));
        out("getxattr", getxattr(p, "user.a", b, sizeof b));
        out("removexattr", removexattr(p, "user.a"));
    }
    out("truncate", truncate(p, 3));
    if (kind == FILE_ || kind == REMOVED || kind == MEMFD) {
        fstat(fd, &st);
        out("the size", st.st_size);
    }
    out("link", link(p, "linked"));
    unlink("linked");
    out("linkat FOLLOW", linkat(AT_FDCWD, p, AT_FDCWD, "linked", AT_SYMLINK_FOLLOW));
    out("the same file", stat("linked", &st) == 0 && st.st_ino == held.st_ino);
    unlink("linked");
}

static char own[NAMES][64];
static pid_t other, hidden;

static void all(const char *object, int fd, int kind) {
    snprintf(own[0], 64, "/proc/self/fd/%d", fd);
    snprintf(own[1], 64, "/proc/%d/fd/%d", getpid(), fd);
    snprintf(own[2], 64, "/dev/fd/%d", fd);
    snprintf(own[3], 64, "/proc/thread-self/fd/%d", fd);
    snprintf(own[4], 64, "/proc/self/task/%d/fd/%d", getpid(), fd);
    snprintf(own[5], 64, "/proc/%d/fd/%d", other, fd);
    snprintf(own[6], 64, "/proc/%d/fd/%d", hidden, fd);
    snprintf(own[7], 64, "to-self");
    snprintf(own[8], 64, "to-other");
    unlink("to-self");
    unlink("to-other");
    need(symlink(own[0], "to-self"), "symlink");
    need(symlink(own[5], "to-other"), "symlink");
    int here = open(".", O_PATH);
    struct stat held;
    fstat(fd, &held);
    for (name = 0; name < NAMES; name++) {
        row = 0;
        reads(own[name], fd, kind);
        out("chdir", chdir(own[name]));
        need(fchdir(here), "fchdir");
        changes(own[name], fd, kind);
        // As it was, for the next name.
        if (kind == FILE_ || kind == REMOVED || kind == MEMFD)
            truncate(own[0], 0);
        if (kind != CLOSED && kind != LINK)
            chmod(own[0], held.st_mode & 07777);
    }
    close(here);
    for (int i = 0; i < row; i++) {
        print(object, rows[i].call, "", rows[i].result[0]);
        for (int n = 1; n < NAMES; n++)
            if (rows[i].result[n] != rows[i].result[0]) {
                char of[64];
                snprintf(of, sizeof of, " by %s", NAME[n]);
                print(object, rows[i].call, of, rows[i].result[n]);
            }
    }
}

static void run(void) {
    char top[] = "/tmp/descriptor-links-XXXXXX";
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    need(chdir(top), "chdir");
    int file = open("file", O_CREAT | O_RDWR, 0644);
    int path = open("file", O_PATH);
    int removed = open("removed", O_CREAT | O_RDWR, 0644);
    need(unlink("removed"), "unlink");
    need(mkdir("directory", 0755), "mkdir");
    int directory = open("directory", O_RDONLY);
    int memfd = memfd_create("m", 0);
    int ends[2], told[2];
    need(pipe(ends), "pipe");
    need(pipe(told), "pipe");
    need(mkfifo("fifo", 0600), "mkfifo");
    int fifo = open("fifo", O_PATH);
    need(symlink("file", "link"), "symlink");
    int link = open("link", O_PATH | O_NOFOLLOW);
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    int null = open("/dev/null", O_RDWR);
    need(file | path | removed | directory | memfd | fifo | link | sock | null, "open");
    other = fork();
    if (other == 0) {
        pause();
        _exit(0);
    }
    hidden = fork();
    if (hidden == 0) {
        prctl(PR_SET_DUMPABLE, 0);
        write(told[1], "x", 1);
        pause();
        _exit(0);
    }
    char x;
    need(read(told[0], &x, 1), "read");
    all("file", file, FILE_);
    all("O_PATH file", path, FILE_);
    all("removed file", removed, REMOVED);
    all("directory", directory, DIRECTORY);
    all("memfd", memfd, MEMFD);
    all("pipe", ends[1], PIPE);
    all("FIFO", fifo, FIFO);
    all("symbolic link", link, LINK);
    all("socket", sock, SOCKET);
    all("/dev/null", null, DEVICE);
    all("no descriptor", 90, CLOSED);
    kill(hidden, SIGKILL);
    kill(other, SIGKILL);
    need(waitpid(hidden, 0, 0), "waitpid");
    need(waitpid(other, 0, 0), "waitpid");
    struct stat st;
    name = row = 0;
    out("stat", stat(own[5], &st));
    print("an ended process", "stat", "", rows[0].result[0]);
    need(chdir("/"), "chdir");
    static const char *const made[] = {"file", "fifo", "link", "to-self", "to-other"};
    for (unsigned i = 0; i < sizeof made / sizeof *made; i++) {
        char at[96];
        snprintf(at, sizeof at, "%s/%s", top, made[i]);
        unlink(at);
    }
    char at[96];
    snprintf(at, sizeof at, "%s/directory", top);
    rmdir(at);
    rmdir(top);
}

// One call below a directory a descriptor holds, by `name`, as a user who
// may not search the directory above it.
static void below_one(const char *call, const char *name, long r) {
    int e = errno;
    printf("below, %s %s: ", call, name);
    if (r < 0)
        printf("errno %d\n", e);
    else
        printf("%ld\n", r);
}

// Below a directory a descriptor holds (`/proc/self/fd/3/name`), the walk
// goes on from the directory itself: the one above it, which a user may not
// search, is not searched, until `..` leads back into it.
static void below(void) {
    char top[] = "/tmp/descriptor-below-XXXXXX", d[64], f[80];
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    snprintf(d, sizeof d, "%s/d", top);
    snprintf(f, sizeof f, "%s/name", d);
    need(mkdir(d, 0777), "mkdir");
    int made = open(f, O_CREAT | O_WRONLY, 0666);
    need(made, "open");
    close(made);
    int held[2] = {open(d, O_PATH | O_DIRECTORY), open(d, O_RDONLY | O_DIRECTORY)};
    need(held[0] | held[1], "open");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        need(setgroups(0, 0), "setgroups");
        need(setresgid(65534, 65534, 65534), "setresgid");
        need(setresuid(65534, 65534, 65534), "setresuid");
        need(prctl(PR_SET_DUMPABLE, 1), "prctl");
        struct stat st;
        below_one("stat", "by its path", stat(f, &st));
        static const char *const ways[] = {"/proc/self/fd/%d", "/proc/thread-self/fd/%d", "/dev/fd/%d",
                                           "/proc/%d/fd/%d"};
        for (int h = 0; h < 2; h++) {
            for (unsigned w = 0; w < sizeof ways / sizeof *ways; w++) {
                char at[64], name[96], other[96], label[64];
                if (w == 3)
                    snprintf(at, sizeof at, ways[w], getpid(), held[h]);
                else
                    snprintf(at, sizeof at, ways[w], held[h]);
                snprintf(label, sizeof label, "%s %s", h ? "O_RDONLY" : "O_PATH", ways[w]);
                snprintf(name, sizeof name, "%s/name", at);
                below_one("stat", label, stat(name, &st));
                below_one("access", label, access(name, R_OK | W_OK));
                int fd = open(name, O_RDWR);
                below_one("open", label, fd < 0 ? fd : 0);
                if (fd >= 0)
                    close(fd);
                below_one("chmod", label, chmod(name, 0666));
                below_one("truncate", label, truncate(name, 0));
                snprintf(other, sizeof other, "%s/new", at);
                below_one("mkdir", label, mkdir(other, 0755));
                below_one("rmdir", label, rmdir(other));
                below_one("symlink", label, symlink("name", other));
                below_one("unlink", label, unlink(other));
                below_one("rename", label, rename(name, other));
                below_one("rename back", label, rename(other, name));
                below_one("link", label, link(name, other));
                below_one("unlink link", label, unlink(other));
                // The other name of the call is plain: the same text as the
                // first one has after the link, or another.
                below_one("link to its path", label, link(name, f));
                snprintf(other, sizeof other, "%s/other", d);
                below_one("link to another path", label, link(name, other));
                snprintf(other, sizeof other, "%s/name/", at);
                below_one("stat with a slash", label, stat(other, &st));
                snprintf(other, sizeof other, "%s/../d/name", at);
                below_one("stat by ..", label, stat(other, &st));
            }
        }
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    printf("below ended %d\n", status);
    close(held[0]);
    close(held[1]);
    unlink(f);
    rmdir(d);
    rmdir(top);
}

// A symbolic link opened with O_PATH | O_NOFOLLOW is the link itself:
// renamed or removed, its descriptor's fstat shows it as it is now.
static void link_moved(void) {
    char top[] = "/tmp/descriptor-moved-XXXXXX", l[64], m[64];
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    snprintf(l, sizeof l, "%s/link", top);
    snprintf(m, sizeof m, "%s/moved", top);
    need(symlink("target", l), "symlink");
    int fd = open(l, O_PATH | O_NOFOLLOW);
    need(fd, "open");
    struct stat st;
    need(rename(l, m), "rename");
    struct timespec ts[2] = {{5, 0}, {6, 0}};
    need(utimensat(AT_FDCWD, m, ts, AT_SYMLINK_NOFOLLOW), "utimensat");
    fstat(fd, &st);
    printf("moved link: kind %o, links %ld, the time %ld\n", st.st_mode & S_IFMT,
           (long)st.st_nlink, st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    // The descriptor holds the link: its IN_DELETE_SELF waits for the close.
    int in = inotify_init1(IN_NONBLOCK);
    need(in, "inotify_init1");
    need(inotify_add_watch(in, m, IN_DELETE_SELF | IN_DONT_FOLLOW), "inotify_add_watch");
    need(unlink(m), "unlink");
    fstat(fd, &st);
    printf("removed link: kind %o, links %ld, the time %ld\n", st.st_mode & S_IFMT,
           (long)st.st_nlink, st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    char ev[256];
    long r = read(in, ev, sizeof ev);
    printf("removed link, open: events %ld\n", r < 0 ? -errno : r > 0 ? (long)((struct inotify_event *)ev)->mask : 0L);
    close(fd);
    r = read(in, ev, sizeof ev);
    printf("removed link, closed: the first event %lx\n", r < 0 ? (unsigned long)errno : (unsigned long)((struct inotify_event *)ev)->mask);
    close(in);
    rmdir(top);
}

// A FIFO opened to read and write is its file's inode: futimens of it, and
// utimensat through its link, change the times its name shows.
static void fifo_times(void) {
    char top[] = "/tmp/descriptor-fifo-XXXXXX", f[64], link[64];
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    snprintf(f, sizeof f, "%s/fifo", top);
    need(mkfifo(f, 0600), "mkfifo");
    int fd = open(f, O_RDWR);
    need(fd, "open");
    struct timespec ts[2] = {{5, 0}, {6, 0}};
    struct stat st;
    long r = futimens(fd, ts);
    stat(f, &st);
    printf("opened FIFO, futimens: %ld, the time by its name: %ld\n", r,
           st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    fstat(fd, &st);
    printf("opened FIFO, the time of the descriptor: %ld\n",
           st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ts[1].tv_sec = 10;
    r = utimensat(AT_FDCWD, link, ts, 0);
    stat(f, &st);
    printf("opened FIFO, utimensat of its link: %ld, the time by its name: %ld\n", r,
           st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    fstat(fd, &st);
    printf("opened FIFO, the time of the descriptor again: %ld\n",
           st.st_mtime < 100 ? (long)st.st_mtime : 100L);
    close(fd);
    unlink(f);
    rmdir(top);
}

// A pidfd's link opened with O_PATH is a descriptor of its path alone,
// which none of the calls that take a pidfd takes (`fdget`'s EBADF), and
// whose fdinfo shows no process; one opened to read is a pidfd again.
static void pidfd_path(void) {
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    int pidfd = syscall(SYS_pidfd_open, child, 0);
    need(pidfd, "pidfd_open");
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", pidfd);
    int fds[2] = {open(p, O_PATH), open(p, O_RDONLY)};
    static const char *const how[2] = {"O_PATH", "O_RDONLY"};
    for (int i = 0; i < 2; i++) {
        int fd = fds[i];
        printf("pidfd %s: open %s", how[i], fd < 0 ? strerror(errno) : "ok");
        if (fd < 0) {
            printf("\n");
            continue;
        }
        struct stat a, b;
        printf(" path=%d", (fcntl(fd, F_GETFL) & O_PATH) != 0);
        printf(" same=%d", fstat(fd, &a) == 0 && fstat(pidfd, &b) == 0 && a.st_ino == b.st_ino);
        long r = syscall(SYS_pidfd_send_signal, fd, 0, 0, 0);
        printf(" send_signal=%ld", r < 0 ? -errno : r);
        siginfo_t info;
        r = syscall(SYS_waitid, P_PIDFD, fd, &info, WEXITED | WNOHANG, 0);
        printf(" waitid=%ld", r < 0 ? -errno : r);
        r = syscall(SYS_pidfd_getfd, fd, 0, 0);
        printf(" getfd=%ld", r < 0 ? -errno : 0L);
        if (r >= 0)
            close(r);
        static char page[4096];
        struct iovec iov = {page, sizeof page};
        r = syscall(SYS_process_madvise, fd, &iov, 1, MADV_COLD, 0);
        printf(" madvise=%ld", r < 0 ? -errno : 0L);
        r = syscall(SYS_process_mrelease, fd, 0);
        printf(" mrelease=%ld", r < 0 ? -errno : r);
        r = setns(fd, CLONE_NEWUTS);
        printf(" setns=%ld", r < 0 ? -errno : r);
        r = ioctl(fd, _IO(0xFF, 10)); // PIDFD_GET_UTS_NAMESPACE
        printf(" ioctl=%ld", r < 0 ? -errno : 0L);
        if (r >= 0)
            close(r);
        char info_path[64], text[512] = {0};
        snprintf(info_path, sizeof info_path, "/proc/self/fdinfo/%d", fd);
        int in = open(info_path, O_RDONLY);
        need(in, "open fdinfo");
        need(read(in, text, sizeof text - 1), "read fdinfo");
        close(in);
        printf(" fdinfo Pid=%d\n", strstr(text, "\nPid:") != NULL);
        close(fd);
    }
    kill(child, SIGKILL);
    need(waitpid(child, 0, 0), "waitpid");
    close(pidfd);
}

int main(void) {
    umask(0);
    printf("== as root\n");
    run();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        need(setgroups(0, 0), "setgroups");
        need(setresgid(65534, 65534, 65534), "setresgid");
        need(setresuid(65534, 65534, 65534), "setresuid");
        // Its own files in /proc are root's otherwise.
        need(prctl(PR_SET_DUMPABLE, 1), "prctl");
        printf("== as a user\n");
        run();
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    printf("ended %d\n", status);
    below();
    pidfd_path();
    link_moved();
    fifo_times();
    return 0;
}
