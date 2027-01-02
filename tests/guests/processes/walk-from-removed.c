/* Walks that start in a directory that `rmdir`, or a rename onto it, removed: a working
   directory, an open one, a root, and those of another process, by its links in /proc.
   `.` and an empty path are the directory itself, which has no name in it; `..` is the
   one it was in, also once that is renamed or removed too; and no other file that has
   its path by then is found. Each directory is told by its inode. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define T "/tmp/walk-from-removed"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static int top;
static dev_t device;
static ino_t itself, above, beside;

static int failed(long result) { return result < 0 ? errno : 0; }
static ino_t inode(const char *path) {
    struct stat st;
    return stat(path, &st) ? 0 : st.st_ino;
}
/* What `path` from `dir` is: which directory, and how many links it has. */
static void find(const char *row, int dir, const char *path) {
    struct stat st;
    int error = failed(fstatat(dir, path, &st, AT_EMPTY_PATH));
    printf(" %s:", row);
    if (error) {
        printf("%d", error);
        return;
    }
    if (st.st_dev != device) {
        printf("outside");
        return;
    }
    ino_t i = st.st_ino;
    printf("%s/%d", i == itself ? "itself" : i == above ? "above" : i == beside ? "beside" : "else",
           (int)st.st_nlink);
}
static void named(const char *row, const char *link) {
    char name[300];
    ssize_t n = readlink(link, name, sizeof name - 1);
    int error = failed(n);
    name[n < 0 ? 0 : n] = 0;
    printf(" %s %d '%s'", row, error, name);
}
static void where(void) {
    char name[300] = "";
    int error = failed(syscall(SYS_getcwd, name, sizeof name));
    printf(" getcwd %d '%s'", error, name);
}
static void list(int fd) {
    char entries[512];
    long n = syscall(SYS_getdents64, fd, entries, sizeof entries);
    int error = failed(n);
    printf(" lists %d %s", error, n > 0 ? "names" : "none");
}
static void opened(const char *row, int fd) {
    char path[64];
    printf("\n  %s: open %d", row, failed(fd));
    if (fd < 0) return;
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    named("is", path), find("link", AT_FDCWD, path);
    strcat(path, "/..");
    find("link/..", AT_FDCWD, path);
    list(fd), find("''", fd, ""), find(".", fd, "."), find("..", fd, ".."), find("none", fd, "none");
    int made = openat(fd, "new", O_CREAT | O_WRONLY, 0600);
    printf(" makes %d", failed(made));
    close(made), close(fd);
}
/* Runs `way` in a child, and says what is where it then is. */
static void goes(const char *row, int (*way)(void)) {
    fflush(stdout);
    if (!fork()) {
        printf("\n  %s: %d", row, way());
        where(), find(".", AT_FDCWD, "."), find("..", AT_FDCWD, ".."), find("/", AT_FDCWD, "/");
        fflush(stdout);
        _exit(0);
    }
    wait(0);
}
static int by_dot(void) { return failed(chdir(".")); }
static int up(void) { return failed(chdir("..")); }
static int by_link(void) { return failed(chdir("/proc/self/cwd")); }
static int by_descriptor(void) {
    int fd = open(".", O_PATH);
    return failed(chdir("/")) + failed(fchdir(fd));
}
static int as_root(void) { return failed(chroot(".")) + failed(chdir("/")); }

static void look(const char *when) {
    static const char *const names[] = {"",       ".",    "./.",    "..", "../", "../beside",
                                        "sub/..", "none", "./none", "f"};
    static const char *const links[] = {"/proc/self/cwd", "/proc/self/cwd/", "/proc/self/cwd/..",
                                        "/proc/self/cwd/f"};
    struct stat st;
    struct statfs fs;
    printf("%s:", when);
    where(), named("cwd", "/proc/self/cwd");
    printf("\n ");
    for (unsigned i = 0; i < COUNT(names); i++) find(*names[i] ? names[i] : "''", AT_FDCWD, names[i]);
    for (unsigned i = 0; i < COUNT(links); i++) find(links[i], AT_FDCWD, links[i]);
    opened(".", open(".", O_RDONLY | O_DIRECTORY));
    opened("its link", open("/proc/self/cwd", O_RDONLY | O_DIRECTORY));
    printf("\n  changes: chmod %d", failed(chmod(".", 0711)));
    printf(" %o", stat(".", &st) ? 0 : st.st_mode);
    printf(" back %d", failed(chmod(".", 0755)));
    printf(" chown %d", failed(chown(".", 0, 0)));
    printf(" access %d", failed(access(".", R_OK | X_OK)));
    printf(" statfs %d", failed(statfs(".", &fs)));
    printf(" truncate %d", failed(truncate(".", 0)));
    printf("\n  names: creat %d", failed(open("new", O_CREAT | O_WRONLY, 0600)));
    printf(" mkdir %d", failed(mkdir("new", 0700)));
    printf(" in .. %d", failed(mkdir("../made", 0700)));
    printf(" %d", failed(rmdir("../made")));
    printf(" link %d", failed(link("../file", "new")));
    printf(" rename %d", failed(rename("../file", "new")));
    printf(" rmdir . %d", failed(rmdir(".")));
    printf("\n  mounts: mount %d", failed(mount("on", ".", "tmpfs", 0, 0)));
    printf(" umount %d", failed(umount2(".", 0)));
    printf(" bind %d", failed(mount(".", "../beside", 0, MS_BIND, 0)));
    printf(" read-only %d", failed(mount(0, T, 0, MS_REMOUNT | MS_RDONLY, 0)));
    printf(" and back %d", failed(mount(0, T, 0, MS_REMOUNT, 0)));
    goes("chdir(.)", by_dot), goes("chdir(..)", up), goes("chdir by its link", by_link);
    goes("fchdir", by_descriptor), goes("chroot(.)", as_root);
    printf("\n");
}
static void removed(const char *when, const char *how) {
    char at[64], path[96];
    snprintf(at, sizeof at, T "/%s", how);
    mkdir(at, 0755);
    snprintf(path, sizeof path, "%s/beside", at), mkdir(path, 0755), beside = inode(path);
    snprintf(path, sizeof path, "%s/file", at), close(open(path, O_CREAT | O_WRONLY, 0644));
    snprintf(path, sizeof path, "%s/other", at), mkdir(path, 0755);
    snprintf(path, sizeof path, "%s/cwd", at), mkdir(path, 0755);
    if (chdir(path)) printf("chdir: %d\n", errno);
    itself = inode("."), above = inode("..");
    if (!strcmp(how, "renamed-onto"))
        printf("rename %d\n", failed(rename("../other", path)));
    else
        printf("rmdir %d\n", failed(rmdir(path)));
    if (!strcmp(how, "directory")) mkdir(path, 0700), close(open("../cwd/f", O_CREAT | O_WRONLY, 0600));
    if (!strcmp(how, "file")) close(open(path, O_CREAT | O_WRONLY, 0600));
    if (!strcmp(how, "above-renamed")) printf("rename %d\n", failed(rename(at, T "/now")));
    if (!strcmp(how, "above-removed")) {
        snprintf(path, sizeof path, "%s/beside", at), rmdir(path);
        snprintf(path, sizeof path, "%s/other", at), rmdir(path);
        snprintf(path, sizeof path, "%s/file", at), unlink(path);
        printf("rmdir %d\n", failed(rmdir(at)));
    }
    look(when);
    if (chdir("/")) printf("chdir: %d\n", errno);
}

/* From a root that is removed. */
static void rooted(const char *when) {
    static const char *const names[] = {"/", "/.", "/..", "/../..", "/f", "/../f", ".", "..", "f"};
    printf("%s:", when);
    for (unsigned i = 0; i < COUNT(names); i++) find(names[i], AT_FDCWD, names[i]);
    int fd = open("/", O_RDONLY | O_DIRECTORY);
    printf(" open %d", failed(fd));
    list(fd), close(fd);
    printf(" creat %d", failed(open("/new", O_CREAT | O_WRONLY, 0600)));
    printf(" mkdir %d", failed(mkdir("/new", 0700)));
    printf(" chdir %d", failed(chdir("/")));
    where();
    printf(" chroot %d\n", failed(chroot("/")));
}
static void root(void) {
    int proc = open("/proc", O_PATH | O_DIRECTORY);
    mkdir(T "/root", 0755), itself = inode(T "/root"), above = inode(T), beside = 0;
    printf("chroot %d", failed(chroot(T "/root")));
    printf(" chdir %d", failed(chdir("/")));
    printf(" rmdir %d\n", failed(unlinkat(top, "root", AT_REMOVEDIR)));
    rooted("root removed");
    mkdirat(top, "root", 0700), close(openat(top, "root/f", O_CREAT | O_WRONLY, 0600));
    rooted("its name taken");
    printf("unshare %d\n", failed(unshare(CLONE_NEWNS)));
    rooted("in a new mount namespace");
    if (fchdir(proc)) printf("fchdir: %d\n", errno);
    named("root", "self/root"), find("by it", AT_FDCWD, "self/root"), find("f", AT_FDCWD, "self/root/f");
    printf("\n");
}

/* Another process, whose working directory and root are removed, by its links. */
static void other(const char *when, int pid) {
    static const char *const links[] = {"cwd", "root"};
    static const char *const names[] = {"", "/", "/.", "/..", "/f"};
    printf("%s:", when);
    for (unsigned i = 0; i < COUNT(links); i++) {
        char link[64], path[80];
        snprintf(link, sizeof link, "/proc/%d/%s", pid, links[i]);
        printf("\n "), named(links[i], link);
        for (unsigned k = 0; k < COUNT(names); k++) {
            snprintf(path, sizeof path, "%s%s", link, names[k]);
            find(*names[k] ? names[k] : "link", AT_FDCWD, path);
        }
        fflush(stdout);
        if (!fork()) {
            printf(" chdir %d", failed(chdir(link)));
            find(".", AT_FDCWD, "."), find("..", AT_FDCWD, "..");
            printf(" chroot %d", failed(chroot(link)));
            find("/", AT_FDCWD, "/"), find("/f", AT_FDCWD, "/f");
            fflush(stdout);
            _exit(0);
        }
        wait(0);
    }
    printf("\n");
}
static void others(void) {
    int ready[2], go[2];
    char c;
    if (pipe(ready) || pipe(go)) printf("pipe: %d\n", errno);
    mkdir(T "/p", 0755), mkdir(T "/p/a", 0755);
    itself = inode(T "/p/a"), above = inode(T "/p"), beside = 0;
    fflush(stdout);
    int pid = fork();
    if (!pid) {
        close(go[1]);
        int error = failed(chdir(T "/p/a")) + failed(chroot("."));
        if (write(ready[1], error ? "e" : "r", 1) != 1 || read(go[0], &c, 1) < 0) _exit(1);
        _exit(0);
    }
    if (read(ready[0], &c, 1) != 1 || c != 'r') printf("not ready\n");
    other("another's, still there", pid);
    printf("rmdir %d\n", failed(rmdir(T "/p/a")));
    other("removed", pid);
    mkdir(T "/p/a", 0700), close(open(T "/p/a/f", O_CREAT | O_WRONLY, 0600));
    other("the name taken", pid);
    unlink(T "/p/a/f"), rmdir(T "/p/a");
    printf("rmdir %d\n", failed(rmdir(T "/p")));
    other("the directory above removed", pid);
    close(go[1]);
    waitpid(pid, 0, 0);
}

int main(void) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) return 1;
    mkdir(T, 0755);
    mount("files", T, "tmpfs", 0, 0);
    top = open(T, O_PATH | O_DIRECTORY);
    struct stat st;
    if (fstat(top, &st)) printf("fstat: %d\n", errno);
    device = st.st_dev;
    removed("removed", "alone");
    removed("removed, a directory of its name there", "directory");
    removed("removed, a file of its name there", "file");
    removed("removed, the one above renamed", "above-renamed");
    removed("removed, the one above too", "above-removed");
    removed("renamed onto", "renamed-onto");
    others();
    fflush(stdout);
    if (!fork()) {
        root();
        fflush(stdout);
        _exit(0);
    }
    wait(0);
    close(top);
    umount2(T, MNT_DETACH);
    rmdir(T);
    return 0;
}
