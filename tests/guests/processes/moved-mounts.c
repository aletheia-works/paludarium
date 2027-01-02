/* What descriptors from before find once the mount they were opened on is moved
   (`mount`, `move_mount`), goes to `put_old` with the old root or becomes the new one
   (`pivot_root`), or is detached (`umount2`), with other files at the place it had:
   names from them, `..`, their links in /proc, and the changes they make. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define T "/tmp/moved-mounts"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static void file(int dir, const char *name, const char *text) {
    int fd = openat(dir, name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) printf(" make %s: %d", name, errno);
    close(fd);
}
static void text(int dir, const char *name) {
    char buffer[32] = "";
    int fd = openat(dir, name, O_RDONLY);
    if (fd < 0)
        printf(" %d", errno);
    else if (read(fd, buffer, sizeof buffer - 1) < 0)
        printf(" (%d)", errno);
    else
        printf(" %s", buffer);
    close(fd);
}
static int order(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void list(int dir) {
    char *names[32];
    size_t n = 0;
    int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY);
    DIR *d = fd < 0 ? 0 : fdopendir(fd);
    if (!d) {
        printf(" [%d]", errno);
        return;
    }
    for (struct dirent *e; (e = readdir(d)) && n < COUNT(names);)
        if (e->d_name[0] != '.') names[n++] = strdup(e->d_name);
    closedir(d);
    qsort(names, n, sizeof *names, order);
    printf(" [");
    for (size_t i = 0; i < n; i++) printf("%s%s", i ? " " : "", names[i]);
    printf("]");
}
static int proc;
static void link_of(const char *name) {
    char to[256];
    ssize_t n = readlinkat(proc, name, to, sizeof to - 1);
    printf(" %s", n < 0 ? strerror(errno) : (to[n] = 0, to));
}
static void tree(const char *at, const char *side) {
    char name[128];
    sprintf(name, "%s/in", at);
    mkdir(name, 0755);
    sprintf(name, "%s/f", at);
    file(AT_FDCWD, name, side);
    sprintf(name, "%s/in/f", at);
    file(AT_FDCWD, name, side);
}
enum { MOUNT, BELOW, FILE_, OUTSIDE, ROOT, MADE };
static const char *const what[] = {"its root", "a directory", "a file", "outside", "the root", "a mount in it"};
static int fds[6], watch;
static void events(void) {
    char buffer[4096] __attribute__((aligned(8)));
    ssize_t n = read(watch, buffer, sizeof buffer);
    printf(" events");
    for (char *at = buffer; at < buffer + n;) {
        struct inotify_event *e = (void *)at;
        printf(" %x%s%s", e->mask, e->len ? ":" : "", e->len ? e->name : "");
        at += sizeof *e + e->len;
    }
}
static void ask(int i) {
    char name[64], number[16];
    struct stat st;
    printf("  %s:", what[i]);
    sprintf(number, "fd/%d", fds[i]);
    link_of(number);
    if (i == FILE_) {
        text(proc, number);
        printf(" chmod %d", fchmodat(proc, number, 0600, 0) ? errno : 0);
        fstat(fds[i], &st);
        printf(" %o", st.st_mode);
        printf(" link %d", linkat(proc, number, fds[BELOW], "linked", AT_SYMLINK_FOLLOW) ? errno : 0);
        printf(" %d\n", unlinkat(fds[BELOW], "linked", 0) ? errno : 0);
        return;
    }
    const char *const names[] = {"f", "in/f", "../f", "../in/f", "."};
    for (size_t n = 0; n + 1 < COUNT(names); n++) text(fds[i], names[n]);
    if (i == ROOT)
        text(fds[i], &T "/f"[1]);
    else
        list(fds[i]);
    sprintf(name, "%s/f", number);
    text(proc, name);
    printf(" stat %d", fstatat(fds[i], "..", &st, 0) ? errno : 0);
    if (i != OUTSIDE && i != ROOT) {
        file(fds[i], "new", "new");
        printf(" rename %d", renameat(fds[i], "new", fds[i], "newer") ? errno : 0);
        text(fds[i], "newer");
        printf(" unlink %d", unlinkat(fds[i], "newer", 0) ? errno : 0);
        printf(" mkdir %d", mkdirat(fds[i], "sub", 0755) ? errno : 0);
        printf(" rmdir %d", unlinkat(fds[i], "sub", AT_REMOVEDIR) ? errno : 0);
    }
    int here = open(".", O_PATH);
    char at[256];
    printf(" fchdir %d", fchdir(fds[i]) ? errno : 0);
    printf(" %s", syscall(SYS_getcwd, at, sizeof at) < 0 ? "?" : at);
    text(AT_FDCWD, "f");
    printf(" up %d", chdir("..") ? errno : 0);
    printf(" %s", syscall(SYS_getcwd, at, sizeof at) < 0 ? "?" : at);
    if (fchdir(here)) printf(" back %d", errno);
    close(here);
    printf("\n");
}
/* The mount calls that take a descriptor's link, or the descriptor. */
static void mounts(void) {
    char made[16], in[16];
    sprintf(made, "fd/%d", fds[MADE]);
    sprintf(in, "fd/%d", fds[BELOW]);
    printf("  mounts:");
    printf(" fchdir %d", fchdir(proc) ? errno : 0);
    printf(" remount %d", mount(0, made, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) ? errno : 0);
    file(fds[MADE], "new", "new");
    printf(" mount %d", mount("on", in, "tmpfs", 0, 0) ? errno : 0);
    text(fds[BELOW], "f"), text(fds[MOUNT], "in/f");
    printf(" move_mount %d", syscall(SYS_move_mount, fds[MADE], "", fds[OUTSIDE], "", 4 | 0x40) ? errno : 0);
    text(fds[OUTSIDE], "../in/f"), text(fds[MADE], "../f"), text(fds[MOUNT], "made/f");
    printf(" umount2 %d", umount2(made, 0) ? errno : 0);
    printf(" %d", umount2(made, MNT_DETACH) ? errno : 0);
    printf(" %d", umount2(made, MNT_DETACH) ? errno : 0);
    text(fds[MADE], "f"), text(fds[MADE], "../f"), text(fds[OUTSIDE], "../in/f");
    sprintf(made, "fd/%d", fds[MOUNT]);
    printf(" outer %d", umount2(made, 0) ? errno : 0);
    printf(" %d", umount2(made, MNT_DETACH) ? errno : 0);
    printf(" %d", umount2(made, MNT_DETACH) ? errno : 0);
    text(fds[MOUNT], "f"), text(fds[MOUNT], "../f"), text(fds[BELOW], "../f"), text(fds[BELOW], "f");
    printf("\n");
}
static const char *const calls[] = {"mount",      "move_mount", "twice",        "pivot_root old", "pivot_root new",
                                    "pivot_root .", "detach",   "detach above", "move above",     "other"};
static int call(const char *name) {
#define IS(s) if (!strcmp(name, s))
    IS("mount") return mount(T "/m", T "/n", 0, MS_MOVE, 0);
    IS("move_mount") return syscall(SYS_move_mount, fds[MOUNT], "", AT_FDCWD, T "/n", 4);
    IS("twice") return mount(T "/m", T "/n", 0, MS_MOVE, 0) || mount(T "/n", T "/a/n", 0, MS_MOVE, 0);
    IS("pivot_root old") return syscall(SYS_pivot_root, T "/new", T "/new/old");
    IS("pivot_root new") return syscall(SYS_pivot_root, T "/m", T "/m/in");
    /* As the container runtimes do it. */
    IS("pivot_root .") {
        int old = open("/", O_RDONLY | O_DIRECTORY), new = open(T "/new", O_RDONLY | O_DIRECTORY);
        int r = fchdir(new) || syscall(SYS_pivot_root, ".", ".") || fchdir(old);
        r = r || mount("", ".", "", MS_SLAVE | MS_REC, 0) || umount2(".", MNT_DETACH) || chdir("/");
        list(AT_FDCWD);
        return r;
    }
    IS("detach") return umount2(T "/m", MNT_DETACH);
    IS("detach above") return umount2(T, MNT_DETACH);
    IS("move above") return mount(T, T "-above", 0, MS_MOVE, 0);
    /* By another process. */
    pid_t child = fork();
    if (!child) _exit(mount(T "/m", T "/n", 0, MS_MOVE, 0) ? errno : 0);
    int status;
    waitpid(child, &status, 0);
    return errno = WEXITSTATUS(status), status;
}
static void one(size_t i) {
    const char *name = calls[i];
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    tree(T, "base");
    const char *const dirs[] = {T "/m", T "/n", T "/a", T "/a/n", T "/new"};
    for (size_t i = 0; i < COUNT(dirs); i++) mkdir(dirs[i], 0755);
    tree(T "/m", "covered");
    mount("m", T "/m", "tmpfs", 0, 0);
    tree(T "/m", "moved");
    mkdir(T "/m/made", 0755);
    mount("made", T "/m/made", "tmpfs", 0, 0);
    tree(T "/m/made", "made");
    mount("new", T "/new", "tmpfs", 0, 0);
    tree(T "/new", "new");
    mkdir(T "/new/old", 0755);
    const char *const paths[] = {T "/m", T "/m/in", T "/m/in/f", T "/in", "/", T "/m/made"};
    for (size_t i = 0; i < COUNT(paths); i++) fds[i] = open(paths[i], i == FILE_ ? O_RDWR : O_RDONLY | O_DIRECTORY);
    proc = open("/proc/self", O_RDONLY | O_DIRECTORY);
    watch = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(watch, T "/m/in", IN_CREATE | IN_DELETE | IN_MOVE);
    printf("%s:", name);
    fflush(stdout);
    printf(" %d\n", call(name) ? errno : 0);
    for (size_t i = 0; i < COUNT(fds); i++) ask(i);
    printf("  by path:"), text(AT_FDCWD, T "/m/in/f"), text(AT_FDCWD, T "/n/in/f"), events(), printf("\n");
    mounts();
}
/* Every mount call on a mount that was unmounted, by its descriptors, as `root` says
   the one that was this process's root. */
static void unmounted(size_t root) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/m", 0755), mkdir(T "/new", 0755);
    mount("m", T "/m", "tmpfs", 0, 0);
    mount("new", T "/new", "tmpfs", 0, 0);
    tree(T "/m", "m");
    mkdir(T "/m/made", 0755), mkdir(T "/new/to", 0755), mkdir(T "/new/from", 0755);
    mount("made", T "/m/made", "tmpfs", 0, 0);
    mount("from", T "/new/from", "tmpfs", 0, 0);
    proc = open("/proc/self", O_PATH);
    int from = open(T "/new/from", O_PATH), to = open(T "/new/to", O_PATH), made = open(T "/m/made", O_PATH);
    static const char *const names[] = {"root", "directory", "file", "mount in it"};
    const int on[] = {open(T "/m", O_PATH), open(T "/m/in", O_PATH), open(T "/m/f", O_PATH), made};
    if (root) {
        printf("the root unmounted: %d", chdir(T "/new") ? errno : 0);
        printf(" %d", syscall(SYS_pivot_root, ".", ".") ? errno : 0);
        printf(" %d\n", umount2(".", MNT_DETACH) ? errno : 0);
    } else
        printf("unmounted: %d\n", umount2(T "/m", MNT_DETACH) ? errno : 0);
    /* The working directory is in /proc, where a descriptor's link has a short path. */
    if (fchdir(proc)) exit(2);
    char from_path[16], to_path[16], path[16];
    sprintf(from_path, "fd/%d", from), sprintf(to_path, "fd/%d", to);
    for (size_t i = 0; i < COUNT(on); i++) {
        unsigned long read_only[4] = {1, 0, 0, 0}, private[4] = {0, 0, MS_PRIVATE, 0};
        sprintf(path, "fd/%d", on[i]);
        printf("  %s:", names[i]);
#define TOLD(what, call) printf(" " what " %d", (call) < 0 ? errno : 0)
        TOLD("remount", mount(0, path, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0));
        TOLD("superblock", mount(0, path, 0, MS_REMOUNT, 0));
        TOLD("private", mount(0, path, 0, MS_PRIVATE, 0));
        TOLD("mount", mount("new", path, "tmpfs", 0, 0));
        TOLD("bind onto", mount(to_path, path, 0, MS_BIND, 0));
        TOLD("bind", mount(path, to_path, 0, MS_BIND, 0));
        TOLD("move onto", mount(from_path, path, 0, MS_MOVE, 0));
        TOLD("move", mount(path, to_path, 0, MS_MOVE, 0));
        TOLD("move_mount onto", syscall(SYS_move_mount, from, "", on[i], "", 4 | 0x40));
        TOLD("from it", syscall(SYS_move_mount, on[i], "", to, "", 4 | 0x40));
        TOLD("one onto another", syscall(SYS_move_mount, made, "", on[i], "", 4 | 0x40));
        TOLD("beneath", syscall(SYS_move_mount, from, "", on[i], "", 4 | 0x40 | 0x200));
        TOLD("open_tree", syscall(SYS_open_tree, on[i], "", AT_EMPTY_PATH | 1));
        TOLD("no copy", syscall(SYS_open_tree, on[i], "", AT_EMPTY_PATH));
        TOLD("mount_setattr", syscall(442, on[i], "", AT_EMPTY_PATH, read_only, sizeof read_only));
        TOLD("and", syscall(442, on[i], "", AT_EMPTY_PATH, private, sizeof private));
        TOLD("umount2", umount2(path, 0));
        TOLD("and", umount2(path, MNT_DETACH));
        TOLD("pivot_root", syscall(SYS_pivot_root, path, path));
        printf("\n");
    }
}
static void apart(void (*asked)(size_t), size_t i) {
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        asked(i);
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status) printf("status %x\n", status);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    mkdir(T, 0755);
    mkdir(T "-above", 0755);
    for (size_t i = 0; i < COUNT(calls); i++) apart(one, i);
    for (size_t i = 0; i < 2; i++) apart(unmounted, i);
    rmdir(T "-above");
    rmdir(T);
    return 0;
}
