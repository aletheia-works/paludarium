#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A symbolic link on one tmpfs to a file, a folder or nothing on another:
 * which of the two each call takes the link, or what it leads to, to be on. */

static void check(const char *what, int failed) {
    if (!failed) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
static dev_t links, files;
static const char *side(dev_t device) {
    return device == links ? "the link's" : device == files ? "the file's" : "another";
}
static uint64_t mount_of(const char *path, int flags) {
    /* `STATX_MNT_ID`, and `stx_mnt_id`'s place, which the C library may not name. */
    struct statx s = {0};
    uint64_t id;
    if (statx(AT_FDCWD, path, flags, 0x1000, &s)) return 0;
    memcpy(&id, (const char *)&s + 144, sizeof id);
    return id;
}
/* The file system of the open file `fd` by its `f_fsid`. */
static const char *system_of(int fd) {
    struct statfs s, link, file;
    if (fstatfs(fd, &s) || statfs("a", &link) || statfs("b", &file)) return "none";
    return !memcmp(&s.f_fsid, &link.f_fsid, sizeof s.f_fsid)   ? "the link's"
           : !memcmp(&s.f_fsid, &file.f_fsid, sizeof s.f_fsid) ? "the file's"
                                                               : "another";
}
static void mounts(const char *path) {
    struct stat s;
    uint64_t link = mount_of("a", 0), file = mount_of("b", 0), bound = mount_of("c", 0);
    printf("%s:", path);
    if (stat(path, &s)) printf(" stat %d,", errno);
    else printf(" stat %s,", side(s.st_dev));
    if (lstat(path, &s)) printf(" lstat %d,", errno);
    else printf(" lstat %s,", side(s.st_dev));
    for (int i = 0; i < 2; i++) {
        uint64_t on = mount_of(path, i ? AT_SYMLINK_NOFOLLOW : 0);
        printf(" statx %s,", !on ? "none" : on == link ? "the link's" : on == file ? "the file's" : on == bound ? "the bind's" : "another");
    }
    static const int flags[] = {O_RDONLY, O_PATH, O_PATH | O_NOFOLLOW};
    for (int i = 0; i < 3; i++) {
        int fd = open(path, flags[i]);
        if (fd < 0) printf(" open %d", errno);
        else printf(" fstat %s", fstat(fd, &s) ? "none" : side(s.st_dev));
        printf(",");
        if (i == 2 && fd >= 0) printf(" fstatfs %s", system_of(fd));
        printf(i < 2 ? "" : "\n");
        if (fd >= 0) close(fd);
    }
}
static int heard(int fd) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t got = read(fd, events, sizeof events);
    int any = 0;
    for (ssize_t at = 0; at < got; any++) {
        const struct inotify_event *event = (const void *)(events + at);
        printf(" %#x", event->mask);
        at += (ssize_t)(sizeof *event + event->len);
    }
    return any;
}
/* `openat2` from the folder `from`. */
static int walked(const char *from, const char *path, uint64_t flags, uint64_t resolve) {
    uint64_t how[3] = {flags, 0, resolve};
    int folder = open(from, O_PATH | O_DIRECTORY);
    long fd = syscall(437, folder, path, how, sizeof how);
    int error = errno;
    close(folder);
    if (fd < 0) return error;
    close((int)fd);
    return 0;
}
static int moved(const char *from, const char *to) { return rename(from, to) ? errno : 0; }
/* A file on a tmpfs mounted at `at`, by each way to name it, linked (`linkat`)
 * and renamed there and into another mount. */
static void named(const char *label, const char *at) {
    static const char *const ways[] = {"path", "folder", "empty path", "/proc", "removed", "unnamed"};
    char file[64], other[64], self[64];
    snprintf(file, sizeof file, "%s/f", at);
    snprintf(other, sizeof other, "%s/g", at);
    if (mount("named", at, "tmpfs", 0, "mode=0755")) {
        printf("on %s: %d\n", label, errno);
        return;
    }
    int folder = open(at, O_PATH | O_DIRECTORY);
    for (int way = 0; way < 6; way++) {
        printf("on %s, by %s:", label, ways[way]);
        for (int call = 0; call < 4; call++) {
            const char *to = call & 1 ? "b/g" : other;
            unlink(file);
            unlink(to);
            int fd = open(file, O_RDWR | O_CREAT, 0644);
            check("make a file", fd < 0);
            if (way == 4) check("remove it", unlink(file));
            if (way == 5) {
                close(fd);
                fd = open(at, O_TMPFILE | O_RDWR, 0644);
                check("make one of no name", fd < 0);
            }
            snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
            int from = way == 0 || way == 3 ? AT_FDCWD : way == 1 ? folder : fd;
            const char *name = way == 0 ? file : way == 1 ? "f" : way == 3 ? self : "";
            int flags = way < 2 ? 0 : way == 3 ? AT_SYMLINK_FOLLOW : AT_EMPTY_PATH;
            int failed = call < 2 ? linkat(from, name, AT_FDCWD, to, flags) : renameat(from, name, AT_FDCWD, to);
            printf(" %s%s %d", call < 2 ? "link" : "rename", call & 1 ? " out" : "", failed ? errno : 0);
            close(fd);
        }
        printf("\n");
    }
    close(folder);
    unlink("b/g");
    int made = open(file, O_RDWR | O_CREAT, 0644);
    close(made);
    char above[64];
    snprintf(above, sizeof above, "%s", at);
    char *last = strrchr(above, '/');
    *last = 0;
    int within = walked(at, "f", O_RDONLY, 1), into = walked(above, file + (last + 1 - above), O_RDONLY, 1);
    printf("on %s, walked to: %d from its root, %d from above\n", label, within, into);
    check("unmount", umount(at));
}

int main(void) {
    char dir[] = "/tmp/link-mounts-XXXXXX";
    struct stat s;
    alarm(60);
    umask(0);
    check("mount namespace", unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    check("folder", !mkdtemp(dir) || chdir(dir) || mkdir("a", 0755) || mkdir("b", 0755) || mkdir("c", 0755));
    check("mount", mount("a", "a", "tmpfs", 0, "mode=0755") || mount("b", "b", "tmpfs", 0, "mode=0755") ||
                       mount("a", "c", NULL, MS_BIND, NULL));
    check("stat", stat("a", &s));
    links = s.st_dev;
    check("stat", stat("b", &s));
    files = s.st_dev;
    int made = open("b/f", O_WRONLY | O_CREAT, 0644);
    check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made) || mkdir("b/d", 0755) || mkdir("a/d", 0755));
    check("links", symlink("../b/f", "a/f") || symlink("../b/d", "a/to") || symlink("../b/none", "a/none") ||
                       symlink("../../b/f", "a/d/f") || symlink("a/f", "twice") || symlink("../c/d", "a/bound"));

    static const char *const paths[] = {"a/f", "a/to", "a/none", "a/d/f", "a/to/.", "b/f", "a/bound", "c/bound", "a/bound/f"};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) mounts(paths[i]);

    int file = inotify_init1(IN_NONBLOCK), link_ = inotify_init1(IN_NONBLOCK);
    check("watch", inotify_add_watch(file, "b", IN_ALL_EVENTS) < 0 || inotify_add_watch(link_, "a", IN_ALL_EVENTS) < 0);
    int fd = open("a/f", O_RDWR | O_TRUNC);
    check("change", fd < 0 || write(fd, "x", 1) != 1 || ftruncate(fd, 0) || fallocate(fd, 0, 0, 9) || close(fd));
    check("truncate", truncate("a/f", 3) || chmod("a/f", 0600));
    printf("the file's folder heard");
    heard(file);
    printf("; the link's");
    printf("%s\n", heard(link_) ? "" : " nothing");

    signal(SIGIO, SIG_IGN);
    fd = open("b/f", O_RDONLY);
    check("lease", fd < 0 || fcntl(fd, F_SETLEASE, F_RDLCK));
    int again = open("a/f", O_WRONLY | O_NONBLOCK);
    printf("a leased file, opened by the link: %d\n", again < 0 ? errno : 0);
    fcntl(fd, F_SETLEASE, F_UNLCK);
    close(fd);

    /* Without crossing a mount (`RESOLVE_NO_XDEV`), nor by a link
     * (`RESOLVE_NO_SYMLINKS`). */
    printf("the link itself, no mount crossed: %d\n", walked("a", "f", O_PATH | O_NOFOLLOW, 1));
    printf("through the link, no mount crossed: %d\n", walked("a", "f", O_RDONLY, 1));
    printf("through the link, no link either: %d\n", walked("a", "f", O_RDONLY, 1 | 4));
    printf("the file, no mount crossed: %d\n", walked("b", "f", O_RDONLY, 1));

    /* Links on the other file system, one of them of the file's inode
     * number, take nothing from the file (`F_SET_RW_HINT`, `F_GET_RW_HINT`). */
    uint64_t hint = 3, now = 0;
    char name[32];
    fd = open("b/f", O_RDWR);
    check("hint", fd < 0 || fcntl(fd, 1036, &hint));
    for (int i = 0; i < 64; i++) {
        snprintf(name, sizeof name, "a/link%d", i);
        check("many links", symlink("../b/f", name));
    }
    check("read the hint", fcntl(fd, 1035, &now));
    printf("the file's write hint, links made: %d\n", (int)now);
    close(fd);

    printf("the link to the file's mount: %d\n", moved("a/f", "b/link"));
    printf("the link in its mount: %d\n", moved("a/f", "a/g"));
    printf("the dangling link in its mount: %d\n", moved("a/none", "a/gone"));
    printf("a file onto the link: %d\n", moved("b/f", "a/g"));
    printf("a hard link of the link in its mount: %d\n", linkat(AT_FDCWD, "a/g", AT_FDCWD, "a/h", 0) ? errno : 0);
    printf("a hard link of the link in the file's: %d\n", linkat(AT_FDCWD, "a/g", AT_FDCWD, "b/h", 0) ? errno : 0);
    printf("a hard link of the file in the link's: %d\n",
           linkat(AT_FDCWD, "a/g", AT_FDCWD, "a/i", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a hard link of the file in its own: %d\n",
           linkat(AT_FDCWD, "a/g", AT_FDCWD, "b/i", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a hard link of the link to the bind in its mount: %d\n", linkat(AT_FDCWD, "a/bound", AT_FDCWD, "a/j", 0) ? errno : 0);
    printf("a hard link of the link to the bind in the bind: %d\n", linkat(AT_FDCWD, "a/bound", AT_FDCWD, "c/k", 0) ? errno : 0);

    /* A bind mount of the same file system is another mount: to a walk, a
     * rename and a hard link, but for a name it is mounted on. */
    check("inner bind", mkdir("a/e", 0755) || mkdir("a/z", 0755) || mount("a/d", "a/e", NULL, MS_BIND, NULL));
    printf("a folder, no mount crossed: %d\n", walked("a", "d", O_RDONLY, 1));
    printf("a bind mount of it, no mount crossed: %d\n", walked("a", "e", O_RDONLY, 1));
    printf("up from the bind mount, no mount crossed: %d\n", walked("a/e", "..", O_RDONLY, 1));
    printf("a folder to the bind: %d\n", moved("a/z", "c/z"));
    printf("a folder onto the inner bind: %d\n", moved("a/z", "a/e"));
    fd = open("a/file", O_RDWR | O_CREAT, 0644);
    check("cover", fd < 0 || close(open("a/cover", O_RDWR | O_CREAT, 0644)));
    struct statx held = {0};
    uint64_t opened, own = mount_of("a", 0);
    check("bind over the file", mount("a/cover", "a/file", NULL, MS_BIND, NULL));
    check("statx", statx(fd, "", AT_EMPTY_PATH, 0x1000, &held));
    memcpy(&opened, (const char *)&held + 144, sizeof opened);
    printf("the mount of a file since covered: %s\n", opened == own ? "its own" : "another");
    printf("the mount at its name: %s\n", mount_of("a/file", 0) == own ? "its own" : "another");
    check("unlink", umount("a/file") || unlink("a/file"));
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    printf("a removed file linked in its mount: %d\n",
           linkat(AT_FDCWD, name, AT_FDCWD, "a/file", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a removed file linked in the bind: %d\n",
           linkat(AT_FDCWD, name, AT_FDCWD, "c/file", AT_SYMLINK_FOLLOW) ? errno : 0);
    close(fd);

    char folder[64];
    snprintf(folder, sizeof folder, "%s/t", dir);
    check("folders", mkdir(folder, 0755) || mkdir("/dev/link-mounts", 0755));
    named("a folder", folder);
    named("one in /dev", "/dev/link-mounts");
    named("/dev/shm", "/dev/shm");
    named("/dev/mqueue", "/dev/mqueue");
    named("/dev/pts", "/dev/pts");
    named("/proc/sys", "/proc/sys");
    check("folders gone", rmdir(folder) || rmdir("/dev/link-mounts"));
    check("clean", umount("a/e") || umount("c") || rmdir("c") || unlink("twice") || umount("a") || umount("b") || rmdir("a") || rmdir("b") || chdir("/") || rmdir(dir));
    printf("the end\n");
    return 0;
}
