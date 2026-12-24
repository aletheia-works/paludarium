/* What a change of an open file's extended attributes and inode flags, and
 * fstatfs of it, take from the mount it was opened on, wherever that is by
 * now. */
#define _GNU_SOURCE
#include <errno.h> /* errno */
#include <fcntl.h> /* open */
#include <sched.h> /* unshare */
#include <stdio.h> /* printf */
#include <stdlib.h> /* mkdtemp */
#include <string.h> /* memset */
#include <sys/ioctl.h> /* ioctl */
#include <sys/mman.h> /* memfd_create */
#include <sys/mount.h> /* mount */
#include <sys/stat.h> /* mkfifo */
#include <sys/syscall.h> /* SYS_fsetxattr */
#include <sys/vfs.h> /* fstatfs */
#include <sys/wait.h> /* waitpid */
#include <sys/xattr.h> /* fsetxattr */
#include <unistd.h> /* syscall */

#define SETFLAGS 0x40086602
#define FSSETXATTR 0x401c5820
#define BAD ((void *)-4096L)

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
static int error(long result) { return result < 0 ? errno : 0; }
static void tmpfs(const char *at, const char *data) { check("tmpfs", mount("t", at, "tmpfs", 0, data)); }
static void read_only(const char *at) {
    check("read-only", mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
}
/* A file with a page, a folder and a FIFO in "a". */
static void fill(void) {
    int fd = open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644);
    check("fill", fd < 0 || write(fd, "bytes", 5) != 5 || close(fd) || mkdir("a/d", 0755) || mkfifo("a/q", 0644));
}

/* Where the mount a file was opened on goes, and whether it is read-only. */
enum way { THERE, SET, SET_COVERED, SET_MOVED, SET_DETACHED, COVERED, COVERED_BY_SET, MOVED, DETACHED, REPLACED, COPIED, WAYS };
static const char *const ways[WAYS] = {
    [THERE] = "there",
    [SET] = "read-only",
    [SET_COVERED] = "read-only, covered",
    [SET_MOVED] = "read-only, moved",
    [SET_DETACHED] = "read-only, detached",
    [COVERED] = "covered",
    [COVERED_BY_SET] = "covered by a read-only one",
    [MOVED] = "moved, another there",
    [DETACHED] = "detached",
    [REPLACED] = "detached, another there",
    [COPIED] = "in a new namespace covered",
};
static void go(enum way way) {
    if (way == SET || way == SET_COVERED || way == SET_MOVED || way == SET_DETACHED) read_only("a");
    if (way == COPIED) check("unshare", unshare(CLONE_NEWNS));
    if (way == SET_MOVED || way == MOVED) check("move", mount("a", "b", NULL, MS_MOVE, NULL));
    if (way == SET_DETACHED || way == DETACHED || way == REPLACED) check("detach", umount2("a", MNT_DETACH));
    if (way == SET_COVERED || way == COVERED || way == COVERED_BY_SET || way == MOVED || way == REPLACED || way == COPIED) {
        tmpfs("a", "size=2m,nr_inodes=200");
        fill();
    }
    if (way == COVERED_BY_SET) read_only("a");
}

static const struct {
    const char *name, *path;
    int flags;
} files[] = {
    {"a file", "a/f", O_RDONLY},
    {"a file as a path", "a/f", O_PATH},
    {"a folder", "a/d", O_RDONLY},
    {"a fifo", "a/q", O_RDONLY | O_NONBLOCK},
    {"a fifo as a path", "a/q", O_PATH},
};
#define FILES (int)(sizeof files / sizeof *files)
enum gone { KEPT, RENAMED, REMOVED, GONE };
static const char *const names[GONE] = {"", ", renamed", ", removed"};

static void told(const char *what, int result, const struct statfs *s) {
    printf("%s %d %lx: %ld blocks, %ld used, %ld inodes, %ld used, flags %lx\n", what, result, (long)s->f_type,
           (long)s->f_blocks, (long)(s->f_blocks - s->f_bfree), (long)s->f_files, (long)(s->f_files - s->f_ffree),
           (long)s->f_flags);
}
static void counted(enum way way, int file, enum gone gone) {
    /* An open end keeps a removed FIFO's inode on Linux (limitations.md). */
    if (gone == REMOVED && file == 3) return;
    tmpfs("a", "size=1m,nr_inodes=100");
    fill();
    int fd = open(files[file].path, files[file].flags);
    check("open", fd < 0);
    if (gone == RENAMED) check("rename", rename(files[file].path, "a/other"));
    if (gone == REMOVED) check("remove", file == 2 ? rmdir(files[file].path) : unlink(files[file].path));
    go(way);
    char link[40];
    sprintf(link, "/proc/self/fd/%d", fd);
    struct statfs s = {0};
    int result = error(fstatfs(fd, &s));
    printf("%s, %s%s:", ways[way], files[file].name, names[gone]);
    told("", result, &s);
    memset(&s, 0, sizeof s);
    result = error(statfs(link, &s));
    told("  by its link", result, &s);
}
/* A remount of the file system shows for a file whose mount is elsewhere. */
static void remounted(enum way way, int file, enum gone gone) {
    (void)gone;
    tmpfs("a", "size=1m,nr_inodes=100");
    fill();
    check("bind", mount("a", "b", NULL, MS_BIND, NULL));
    int fd = open(files[file].path, files[file].flags);
    check("open", fd < 0);
    go(way);
    check("remount", mount(NULL, "b", NULL, MS_REMOUNT | MS_RDONLY, "size=3m,nr_inodes=300"));
    struct statfs s = {0};
    int result = error(fstatfs(fd, &s));
    printf("remounted, %s, %s:", ways[way], files[file].name);
    told("", result, &s);
}

/* Each way a change can fail, the arguments' first. */
static void changes(int fd) {
    static char big[65537];
    unsigned long value[2] = {(unsigned long)"v", 1};
    int none = 0, odd = 0x40000000;
    /* FS_XFLAG_FILESTREAM, which tmpfs does not keep, and one of no name. */
    unsigned zeros[7] = {0}, unkept[7] = {0x4000}, unknown[7] = {1u << 22};
    printf(" set %d", error(fsetxattr(fd, "trusted.a", "v", 1, 0)));
    printf(" %d", error(fsetxattr(fd, "user.a", "v", 1, 0)));
    printf(", flags %d", error(fsetxattr(fd, "trusted.a", "v", 1, 4)));
    printf(", name %d", error(fsetxattr(fd, "", "v", 1, 0)));
    printf(" %d", error(syscall(SYS_fsetxattr, fd, BAD, "v", 1, 0)));
    printf(", value %d", error(fsetxattr(fd, "trusted.a", big, sizeof big, 0)));
    printf(" %d", error(syscall(SYS_fsetxattr, fd, "trusted.a", BAD, 1, 0)));
    printf(", remove %d", error(fremovexattr(fd, "trusted.a")));
    printf(" %d", error(fremovexattr(fd, "trusted.a")));
    printf(", name %d", error(fremovexattr(fd, "")));
    printf(" %d", error(syscall(SYS_fremovexattr, fd, BAD)));
    printf(", at %d", error(syscall(463, fd, "", AT_EMPTY_PATH, "trusted.a", value, sizeof value)));
    printf(" %d", error(syscall(466, fd, "", AT_EMPTY_PATH, "trusted.a")));
    printf(", inode flags %d", error(ioctl(fd, SETFLAGS, &none)));
    printf(" %d", error(ioctl(fd, SETFLAGS, &odd)));
    printf(" %d", error(ioctl(fd, SETFLAGS, BAD)));
    printf(", %d", error(ioctl(fd, FSSETXATTR, zeros)));
    printf(" %d", error(ioctl(fd, FSSETXATTR, unkept)));
    printf(" %d", error(ioctl(fd, FSSETXATTR, unknown)));
    printf(" %d\n", error(ioctl(fd, FSSETXATTR, BAD)));
}
static void changed(enum way way, int file, enum gone gone) {
    int set = way == SET || way == SET_COVERED || way == SET_MOVED || way == SET_DETACHED;
    /* An open end of a FIFO holds no attributes here (limitations.md). */
    if (!set && file >= 3) return;
    tmpfs("a", "size=1m,nr_inodes=100");
    fill();
    int fd = open(files[file].path, files[file].flags);
    check("open", fd < 0);
    if (gone == RENAMED) check("rename", rename(files[file].path, "a/other"));
    if (gone == REMOVED) check("remove", file == 2 ? rmdir(files[file].path) : unlink(files[file].path));
    go(way);
    printf("%s, %s%s:", ways[way], files[file].name, names[gone]);
    changes(fd);
    check("nobody", setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534));
    printf("  not the owner:");
    changes(fd);
}

/* The kernel's own files, of which only the read-only flag is the same on
 * each machine. */
static const char *const kernels[][2] = {
    {"/proc", "b/version"}, {"/proc", "b/self/fd"}, {"/dev", "b/null"}, {"/sys", "b/kernel"},
};
static void generated(enum way way, int file, enum gone gone) {
    (void)gone;
    check("bind", mount(kernels[file][0], "b", NULL, MS_BIND | MS_REC, NULL));
    if (way == SET || way == SET_COVERED || way == SET_DETACHED) read_only("b");
    int fd = open(kernels[file][1], O_RDONLY);
    check("open", fd < 0);
    if (way == SET_COVERED || way == COVERED || way == COVERED_BY_SET) tmpfs("b", "size=1m");
    if (way == COVERED_BY_SET) read_only("b");
    if (way == SET_DETACHED || way == DETACHED) check("detach", umount2("b", MNT_DETACH));
    struct statfs s = {0};
    int result = error(fstatfs(fd, &s)), none = 0;
    printf("%s, %s%s: %d %lx %ld", ways[way], kernels[file][0], kernels[file][1] + 1, result, (long)s.f_type, (long)s.f_flags & 1);
    printf(", set %d", error(fsetxattr(fd, "user.a", "v", 1, 0)));
    printf(", flags %d\n", error(ioctl(fd, SETFLAGS, &none)));
}

/* Runs f where its mounts are not seen by the others. */
static void apart(void (*f)(enum way, int, enum gone), enum way way, int file, enum gone gone) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (unshare(CLONE_NEWNS)) _exit(1);
        f(way, file, gone);
        fflush(stdout);
        _exit(0);
    }
    int ended = -1;
    if (pid > 0) waitpid(pid, &ended, 0);
    if (ended != 0) printf("a child ended with %#x\n", (unsigned)ended);
}

int main(void) {
    char dir[] = "/tmp/own-mount-calls-XXXXXX";
    alarm(100);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir) || mkdir("a", 0755) || mkdir("b", 0755)) return 1;
    for (int way = 0; way < WAYS; way++) {
        for (int file = 0; file < FILES; file++) {
            for (int gone = 0; gone < GONE; gone++) {
                apart(counted, way, file, gone);
                apart(changed, way, file, gone);
            }
        }
    }
    static const enum way places[] = {THERE, COVERED, DETACHED, REPLACED};
    for (size_t i = 0; i < sizeof places / sizeof *places; i++) apart(remounted, places[i], 0, KEPT);
    static const enum way kernel_ways[] = {THERE, SET, SET_COVERED, SET_DETACHED, COVERED, COVERED_BY_SET, DETACHED};
    for (size_t i = 0; i < sizeof kernel_ways / sizeof *kernel_ways; i++) {
        for (int file = 0; file < (int)(sizeof kernels / sizeof *kernels); file++) apart(generated, kernel_ways[i], file, KEPT);
    }
    int memfd = memfd_create("m", 0);
    struct statfs s = {0};
    int result = error(fstatfs(memfd, &s));
    told("a memfd:", result, &s);
    if (rmdir("a") || rmdir("b") || chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    printf("done\n");
    return 0;
}
