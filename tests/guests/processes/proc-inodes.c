/* The inode numbers of the files of /proc: which are the same, which are not,
   and whether a listing gives those that stat does; no number is printed. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static struct file { ino_t number; char path[PATH_MAX]; } seen[2000];
static int count;

/* 0 for a file that is not there. */
static ino_t number(const char *path, int flags) {
    struct stat s;
    return fstatat(AT_FDCWD, path, &s, flags) ? 0 : s.st_ino;
}
static ino_t of_open(int fd) {
    struct stat s;
    return fstat(fd, &s) ? 0 : s.st_ino;
}

/* One file by stat, two opens of it, statx and another open once they are closed. */
static void one(const char *path) {
    struct statx x = {0};
    ino_t first = number(path, 0);
    int a = open(path, O_RDONLY), b = open(path, O_RDONLY);
    int only = open(path, O_PATH);
    statx(AT_FDCWD, path, 0, STATX_INO, &x);
    printf("%s: %s", path, first == 0 ? "0" : first == 1 ? "1" : "a number");
    ino_t one_open = of_open(a), other = of_open(b), path_only = of_open(only);
    printf(", fstat %d %d, O_PATH %d, statx %d", one_open == first, other == first,
           path_only == first, x.stx_ino == first);
    close(a);
    close(b);
    close(only);
    printf(", later %d\n", number(path, 0) == first);
}

/* What a listing gives against lstat, but for processes, which come and go. */
static void listing(const char *directory, const char *parent) {
    DIR *d = opendir(directory);
    if (!d) {
        printf("%s: errno %d\n", directory, errno);
        return;
    }
    int others = 0, twice = 0, from = count;
    for (struct dirent *e; (e = readdir(d));) {
        const char *name = e->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) {
            const char *is = name[1] ? parent : directory;
            printf("%s: %s is %d\n", directory, name, e->d_ino == number(is, 0));
            continue;
        }
        if (!strcmp(directory, "/proc") && *name >= '0' && *name <= '9') continue;
        struct file *file = &seen[count];
        snprintf(file->path, sizeof file->path, "%s/%s", directory, name);
        file->number = number(file->path, AT_SYMLINK_NOFOLLOW);
        /* A file of /proc/sys/net without a network to show. */
        if (!file->number && errno == ENOENT) continue;
        if (file->number != e->d_ino && !others++) printf("  not %s\n", file->path);
        for (int i = from; i < count; i++) twice += seen[i].number == file->number;
        if (count < 1999) count++;
    }
    closedir(d);
    printf("%s: not as lstat %d, twice %d\n", directory, others, twice);
}

static void pair(const char *what, const char *one, const char *other, int flags) {
    ino_t x = number(one, flags), y = number(other, flags);
    printf("%s: %s\n", what, !x || !y ? "missing" : x == y ? "one" : "two");
}
/* The watches of two files, and what a read of the second tells. */
static void watched(const char *a, const char *b) {
    char events[4096];
    int fd = inotify_init1(IN_NONBLOCK);
    int x = inotify_add_watch(fd, a, IN_ACCESS), y = inotify_add_watch(fd, b, IN_ACCESS);
    int file = open(b, O_RDONLY);
    if (read(file, events, 8) != 8) printf("  no read of %s\n", b);
    close(file);
    ssize_t length = read(fd, events, sizeof events);
    int of = length > 0 ? ((struct inotify_event *)events)->wd : -1;
    printf("watch %s and %s: %s, a read of the second %s\n", a, b, x == y ? "one" : "two",
           of < 0 ? "is not told" : of == y ? "is its own" : "is the first's");
    close(fd);
}

int main(void) {
    static const char *const files[] = {
        "/proc", "/proc/loadavg", "/proc/version", "/proc/uptime", "/proc/meminfo",
        "/proc/cmdline", "/proc/locks", "/proc/keys", "/proc/key-users", "/proc/stat",
        "/proc/sysvipc", "/proc/sysvipc/msg", "/proc/sysvipc/sem", "/proc/sysvipc/shm",
        "/proc/sys", "/proc/sys/kernel", "/proc/sys/kernel/ostype", "/proc/self",
        "/proc/thread-self", "/proc/mounts", "/proc/net", "/proc/net/dev",
        "/proc/self/stat", "/proc/self/status", "/proc/self/maps", "/proc/self/smaps",
        "/proc/self/pagemap", "/proc/self/mem", "/proc/self/io", "/proc/self/comm",
        "/proc/self/cmdline", "/proc/self/environ", "/proc/self/auxv", "/proc/self/limits",
        "/proc/self/mountinfo", "/proc/self/mountstats", "/proc/self/uid_map",
        "/proc/self/oom_score_adj", "/proc/self/syscall", "/proc/self/wchan",
        "/proc/self/fd", "/proc/self/fdinfo", "/proc/self/fdinfo/1", "/proc/self/ns",
        "/proc/self/task", "/proc/self/net", "/proc/self/net/dev", "/proc/self/map_files",
    };
    setbuf(stdout, NULL);
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) one(files[i]);
    static const char *const directories[][2] = {
        {"/proc", "/proc"}, {"/proc/sysvipc", "/proc"}, {"/proc/self", "/proc"},
        {"/proc/self/fd", "/proc/self"}, {"/proc/self/fdinfo", "/proc/self"},
        {"/proc/self/task", "/proc/self"}, {"/proc/thread-self", "/proc/self/task"},
        {"/proc/thread-self/fd", "/proc/thread-self"}, {"/proc/self/ns", "/proc/self"},
        {"/proc/self/net", "/proc/self"}, {"/proc/self/map_files", "/proc/self"},
        {"/proc/sys", "/proc"}, {"/proc/sys/kernel", "/proc/sys"}, {"/proc/sys/fs", "/proc/sys"},
    };
    for (size_t i = 0; i < sizeof directories / sizeof *directories; i++)
        listing(directories[i][0], directories[i][1]);
    int shared = 0;
    for (struct file *late = seen; late < seen + count; late++)
        for (struct file *early = seen; early < late; early++)
            if (early->number == late->number && !shared++)
                printf("  %s and %s\n", early->path, late->path);
    printf("files that share a number: %d\n", shared);
    pid_t child = fork();
    if (!child) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (;;) pause();
    }
    static const char *const below[] = {"", "/stat", "/maps", "/fd", "/ns", "/task", "/net",
                                        "/net/dev", "/ns/uts"};
    for (size_t i = 0; i < sizeof below / sizeof *below; i++) {
        char own[64], self[64], other[64];
        snprintf(own, sizeof own, "/proc/%d%s", getpid(), below[i]);
        snprintf(self, sizeof self, "/proc/self%s", below[i]);
        snprintf(other, sizeof other, "/proc/%d%s", child, below[i]);
        printf("/proc/N%s\n", below[i]);
        pair("  self's and its own", self, own, 0);
        pair("  its own and a child's", own, other, 0);
        pair("  its own and a child's, no link followed", own, other, AT_SYMLINK_NOFOLLOW);
    }
    kill(child, SIGKILL);
    while (wait(NULL) != child) {}
    pair("a process's stat and its thread's", "/proc/self/stat", "/proc/thread-self/stat", 0);
    pair("self and thread-self", "/proc/self", "/proc/thread-self", AT_SYMLINK_NOFOLLOW);
    pair("mounts and net", "/proc/mounts", "/proc/net", AT_SYMLINK_NOFOLLOW);
    pair("net/dev by two paths", "/proc/net/dev", "/proc/thread-self/net/dev", 0);
    watched("/proc/loadavg", "/proc/version");
    watched("/proc/self/stat", "/proc/self/status");
    watched("/proc/version", "/proc/version");
    /* Another proc file system. */
    char at[] = "/tmp/proc-inodes-XXXXXX", path[128], what[64];
    if (!mkdtemp(at) || unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)
        || mount("proc", at, "proc", 0, NULL)) {
        printf("mount: errno %d\n", errno);
        return 1;
    }
    static const char *const both[] = {"", "/loadavg", "/sysvipc", "/net/dev", "/self/stat",
                                       "/self/fd", "/sys/kernel/ostype", "/self/ns/uts"};
    for (size_t i = 0; i < sizeof both / sizeof *both; i++) {
        char first[64];
        const char *name = both[i];
        snprintf(first, sizeof first, "/proc%s", name);
        snprintf(path, sizeof path, "%s%s", at, name);
        snprintf(what, sizeof what, "/proc%s in two mounts", name);
        pair(what, first, path, 0);
        int fd = open(path, O_RDONLY);
        printf("  its open file %d\n", of_open(fd) == number(path, 0));
        close(fd);
    }
    umount(at);
    rmdir(at);
    return 0;
}
