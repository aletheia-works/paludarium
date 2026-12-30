/* What a change of an open file's extended attributes and inode flags, and
 * fstatfs of it, take from the mount it was opened on, wherever that is by
 * now; and what an open or a bind of a new name takes from the one it is on. */
#define _GNU_SOURCE
#include <errno.h> /* errno */
#include <fcntl.h> /* open */
#include <sched.h> /* unshare */
#include <stdio.h> /* printf */
#include <stdlib.h> /* mkdtemp */
#include <string.h> /* memset */
#include <sys/ioctl.h> /* ioctl */
#include <sys/eventfd.h> /* eventfd */
#include <sys/mman.h> /* memfd_create */
#include <sys/mount.h> /* mount */
#include <sys/socket.h> /* socket */
#include <sys/stat.h> /* mkfifo */
#include <sys/syscall.h> /* SYS_fsetxattr */
#include <sys/un.h> /* sockaddr_un */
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
/* A file with a page and one of each other kind in "a". */
static void fill(void) {
    int fd = open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644);
    check("fill", fd < 0 || write(fd, "bytes", 5) != 5 || close(fd) || mkdir("a/d", 0755) || mkfifo("a/q", 0644));
    check("nodes", mknod("a/s", S_IFSOCK | 0644, 0) || symlink("f", "a/l"));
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
    {"a socket as a path", "a/s", O_PATH},
    {"a link as a path", "a/l", O_PATH | O_NOFOLLOW},
};
#define FILES (int)(sizeof files / sizeof *files)
enum gone { KEPT, RENAMED, REMOVED, GONE };
static const char *const names[GONE] = {"", ", renamed", ", removed"};

static void told(const char *what, int result, const struct statfs *s) {
    printf("%s %d %lx: %ld blocks, %ld used, %ld inodes, %ld used, flags %lx\n", what, result, (long)s->f_type,
           (long)s->f_blocks, (long)(s->f_blocks - s->f_bfree), (long)s->f_files, (long)(s->f_files - s->f_ffree),
           (long)s->f_flags);
}
/* What of its file system no change of its mount changes. */
static void same(const struct statfs *was, const struct statfs *s) {
    printf("  %s type, blocks of %ld, %ld, names of %ld, %s number\n", was->f_type == s->f_type ? "its" : "another",
           (long)s->f_bsize, (long)s->f_frsize, (long)s->f_namelen,
           memcmp(&was->f_fsid, &s->f_fsid, sizeof s->f_fsid) ? "another" : "its");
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
    char link[40];
    sprintf(link, "/proc/self/fd/%d", fd);
    struct statfs s = {0}, was = {0};
    check("fstatfs", fstatfs(fd, &was));
    go(way);
    int result = error(fstatfs(fd, &s));
    printf("%s, %s%s:", ways[way], files[file].name, names[gone]);
    told("", result, &s);
    same(&was, &s);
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
    if (!set && file == 3) return;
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
 * each machine: through a bind mount of "from" on "at", or a new file
 * system of the type "kind". */
static const struct {
    const char *name, *kind, *from, *at, *path;
    int flags;
} kernels[] = {
    {"/proc/version", NULL, "/proc", "b", "b/version", O_RDONLY},
    {"/proc/self/fd", NULL, "/proc", "b", "b/self/fd", O_RDONLY},
    {"a namespace by its link", NULL, "/proc", "b", "b/self/ns/mnt", O_RDONLY},
    {"the link of a namespace", NULL, "/proc", "b", "b/self/ns/mnt", O_PATH | O_NOFOLLOW},
    {"a mounted namespace", NULL, "/proc/self/ns/uts", "c", "c", O_RDONLY},
    {"/dev/null", NULL, "/dev", "b", "b/null", O_RDONLY},
    {"/dev/pts", NULL, "/dev/pts", "b", "b", O_RDONLY},
    {"/dev/pts/ptmx", NULL, "/dev/pts", "b", "b/ptmx", O_RDWR | O_NOCTTY},
    {"/dev/shm", NULL, "/dev/shm", "b", "b", O_RDONLY},
    {"/dev/mqueue", NULL, "/dev/mqueue", "b", "b", O_RDONLY},
    {"/sys/kernel", NULL, "/sys", "b", "b/kernel", O_RDONLY},
    {"/version of a proc", "proc", NULL, "b", "b/version", O_RDONLY},
    {"/kernel of a sysfs", "sysfs", NULL, "b", "b/kernel", O_RDONLY},
    {"/ of a bpf", "bpf", NULL, "b", "b", O_RDONLY},
};
#define KERNELS (int)(sizeof kernels / sizeof *kernels)
#define NAMESPACE 2 /* The one a link leads out of /proc to. */
#define BPF (KERNELS - 1)
/* Changes that leave the machine's own files as they were. */
static void harmless(int fd) {
    int none = 0;
    unsigned zeros[7] = {0}, unknown[7] = {1u << 22};
    printf("  set %d", error(fsetxattr(fd, "user.a", "v", 1, 0)));
    printf(", remove %d", error(fremovexattr(fd, "user.a")));
    printf(" %d", error(fremovexattr(fd, "user.a")));
    printf(", inode flags %d", error(ioctl(fd, SETFLAGS, &none)));
    printf(", %d", error(ioctl(fd, FSSETXATTR, zeros)));
    printf(" %d\n", error(ioctl(fd, FSSETXATTR, unknown)));
}
/* The calls themselves: musl's go on by the link in /proc where these fail. */
static void refused(int fd) {
    struct stat now;
    check("fstat", fstat(fd, &now));
    printf("  mode %d", error(syscall(SYS_fchmod, fd, now.st_mode & 07777)));
    printf(", owner %d", error(syscall(SYS_fchown, fd, -1, -1)));
    printf(", times %d\n", error(syscall(SYS_utimensat, fd, NULL, NULL, 0)));
}
static void generated(enum way way, int file, enum gone gone) {
    (void)gone;
    const char *at = kernels[file].at;
    if (kernels[file].kind) {
        /* With a network namespace of its own the sysfs is new too. */
        check("unshare", unshare(CLONE_NEWNET));
        check("mount", mount("x", at, kernels[file].kind, 0, NULL));
    } else {
        check("bind", mount(kernels[file].from, at, NULL, MS_BIND | MS_REC, NULL));
    }
    if (way == SET || way == SET_COVERED || way == SET_DETACHED) read_only(at);
    int fd = open(kernels[file].path, kernels[file].flags);
    check("open", fd < 0);
    struct statfs was = {0}, s = {0};
    check("fstatfs", fstatfs(fd, &was));
    if (way == SET_COVERED || way == COVERED || way == COVERED_BY_SET) {
        tmpfs("a", "size=1m");
        fill();
        check("cover", mount(*at == 'c' ? "a/f" : "a", at, NULL, MS_BIND, NULL));
    }
    if (way == COVERED_BY_SET) read_only(at);
    if (way == SET_DETACHED || way == DETACHED) check("detach", umount2(at, MNT_DETACH));
    int result = error(fstatfs(fd, &s));
    printf("%s, %s: %d %lx %ld\n", ways[way], kernels[file].name, result, (long)s.f_type, (long)s.f_flags & 1);
    same(&was, &s);
    harmless(fd);
    if (file == BPF) {
        /* file_getattr and file_setattr, by the descriptor and by the path. */
        unsigned long attributes[4] = {0};
        printf("  got %d", error(syscall(468, fd, "", attributes, sizeof attributes, AT_EMPTY_PATH)));
        printf(" %d", error(syscall(468, AT_FDCWD, at, attributes, sizeof attributes, 0)));
        memset(attributes, 0, sizeof attributes);
        printf(", given %d", error(syscall(469, fd, "", attributes, sizeof attributes, AT_EMPTY_PATH)));
        printf(" %d\n", error(syscall(469, AT_FDCWD, at, attributes, sizeof attributes, 0)));
    }
    /* What Linux takes of these is not all taken here (limitations.md). */
    if ((way == SET || way == SET_COVERED || way == SET_DETACHED) && file != NAMESPACE) refused(fd);
}
/* Files on no mount that a call could reach. */
static void unmounted(const char *what, int fd) {
    struct statfs s = {0};
    int result = error(fstatfs(fd, &s));
    printf("%s:", what);
    told("", result, &s);
    same(&s, &s);
}

/* A new name on a read-only mount: what is wrong with the name comes first. */
static int bound(const char *path) {
    struct sockaddr_un at = {.sun_family = AF_UNIX};
    strcpy(at.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int result = error(bind(fd, (struct sockaddr *)&at, sizeof at));
    close(fd);
    return result;
}
static void named(enum way way, int file, enum gone gone) {
    (void)gone;
    static const int opens[] = {O_RDONLY, O_WRONLY, O_RDWR, O_RDONLY | O_EXCL};
    char path[300] = "a/";
    memset(path + 2, 'n', 256);
    tmpfs("a", "size=1m,nr_inodes=100,mode=777");
    fill();
    go(way);
    if (file) check("nobody", setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534));
    printf("%s, new names%s: a long one", ways[way], file ? ", not the owner" : "");
    for (size_t i = 0; i < sizeof opens / sizeof *opens; i++) printf(" %d", error(open(path, opens[i] | O_CREAT, 0600)));
    path[8] = 0;
    printf(", a new one");
    for (size_t i = 0; i < sizeof opens / sizeof *opens; i++) printf(" %d", error(open(path, opens[i] | O_CREAT, 0600)));
    printf(", bind %d", bound("a/missing/s"));
    printf(" %d", bound("a/f/s"));
    printf(" %d", bound("a/f"));
    printf(" %d\n", bound("a/new"));
}
/* A new file where a link on a read-only mount leads, by the working directory's. */
static void linked(enum way way, int file, enum gone gone) {
    (void)way, (void)gone;
    static const int opens[] = {O_RDONLY, O_WRONLY, O_RDWR};
    struct stat made = {0};
    tmpfs("a", "size=1m,nr_inodes=100,mode=777");
    tmpfs("b", "size=1m,nr_inodes=100,mode=777");
    check("link", symlink("../b/new", "a/to") || symlink("/proc/self/cwd/to", "b/l"));
    read_only("a");
    check("chdir", chdir("a"));
    check("nobody", setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534));
    int result = error(open("../b/l", opens[file] | O_CREAT, 0600));
    int there = error(stat("../b/new", &made));
    printf("made by links: %d %d, owner %u\n", result, there, (unsigned)made.st_uid);
}
/* The attributes of a file by its descriptor's link: its own mount allows them. */
static void by_link(enum way way, int file, enum gone gone) {
    (void)way, (void)gone;
    tmpfs("a", "size=1m,nr_inodes=100");
    fill();
    int fd = open("a/f", O_RDONLY);
    check("set", fd < 0 || fsetxattr(fd, "trusted.old", "v", 1, 0));
    if (file) read_only("a");
    check("bind", mount("a", "a", NULL, MS_BIND, NULL));
    if (file) check("writable", mount(NULL, "a", NULL, MS_REMOUNT | MS_BIND, NULL));
    if (!file) read_only("a");
    char link[40];
    sprintf(link, "/proc/self/fd/%d", fd);
    printf("attributes by its link, %s: %d", file ? "read-only below" : "below a read-only one", error(setxattr(link, "trusted.a", "v", 1, 0)));
    printf(" %d", error(removexattr(link, "trusted.old")));
    printf(", by the path %d\n", error(setxattr("a/f", "trusted.b", "v", 1, 0)));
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
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir) || mkdir("a", 0755) || mkdir("b", 0755) || mknod("c", S_IFREG | 0644, 0)) return 1;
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
    for (int file = 0; file < 2; file++) {
        apart(named, THERE, file, KEPT);
        apart(named, SET, file, KEPT);
        apart(by_link, THERE, file, KEPT);
    }
    for (int file = 0; file < 3; file++) apart(linked, THERE, file, KEPT);
    static const enum way kernel_ways[] = {THERE, SET, SET_COVERED, SET_DETACHED, COVERED, COVERED_BY_SET, DETACHED};
    for (size_t i = 0; i < sizeof kernel_ways / sizeof *kernel_ways; i++) {
        for (int file = 0; file < KERNELS; file++) apart(generated, kernel_ways[i], file, KEPT);
    }
    int ends[2];
    check("pipe", pipe(ends));
    unmounted("a memfd", memfd_create("m", 0));
    unmounted("a pipe", ends[0]);
    unmounted("a socket", socket(AF_UNIX, SOCK_STREAM, 0));
    unmounted("an eventfd", eventfd(0, 0));
    unmounted("a pidfd", (int)syscall(434, getpid(), 0));
    if (unlink("c") || rmdir("a") || rmdir("b") || chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    printf("done\n");
    return 0;
}
