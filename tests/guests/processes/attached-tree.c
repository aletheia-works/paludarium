/* What descriptors opened in a tree that `open_tree` copied, and a program that runs
   from it, find and are named before `move_mount` attaches the tree, after that, and as
   its mount moves, is covered, loses files and is taken off: names from them, `..`,
   their links in /proc, and the mounts made of them. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#define FROM_EMPTY 4 /* MOVE_MOUNT_F_EMPTY_PATH */
#define T "/tmp/attached-tree"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static int failed(long result) { return result < 0 ? errno : 0; }
static int tree, at_root, dir, program, sub, in_sub, writer, to_kid[2], from_kid[2];

static void file(const char *name) { close(open(name, O_CREAT | O_WRONLY, 0644)); }
static void find(const char *row, int from, const char *name) {
    struct stat st;
    int told = failed(fstatat(from, name, &st, 0));
    int fd = openat(from, name, O_RDONLY);
    printf(" %s:%d/%d", row, told, failed(fd));
    close(fd);
}
static void named(const char *row, int fd) {
    char link[64], name[300];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, name, sizeof name - 1);
    name[n < 0 ? 0 : n] = 0;
    printf(" %s=%s", row, name);
}
/* A name past the link of `fd` in /proc. */
static void past(const char *prefix, int fd, const char *name) {
    char path[96];
    struct stat st;
    snprintf(path, sizeof path, "%s/%d%s", prefix, fd, name);
    printf(" %s%s:%d", prefix[6] == 's' ? "" : "root", name, failed(stat(path, &st)));
}
static void attach(int fd, const char *on) {
    int error = failed(syscall(SYS_move_mount, fd, "", AT_FDCWD, on, FROM_EMPTY));
    printf(" attach %d", error);
    if (!error) printf(" off %d", failed(umount2(on, MNT_DETACH)));
}
/* A bind of the file of `fd`, a copy of it attached, and itself moved. */
static void mounts(const char *row, int fd, const char *on) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int error = failed(mount(link, on, 0, MS_BIND, 0));
    printf(" | %s: bind %d", row, error);
    if (!error) printf(" off %d", failed(umount2(on, MNT_DETACH)));
    int copy = (int)syscall(SYS_open_tree, fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE);
    printf(" copy %d", failed(copy));
    if (copy >= 0) attach(copy, on);
    close(copy);
    printf(" itself");
    attach(fd, on);
}
/* The program that runs from the tree, in its directory: what it finds and is named. */
static int kid(void) {
    for (char c; read(0, &c, 1) == 1;) {
        char exe[300], cwd[300] = "", out[900];
        struct stat st;
        ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
        exe[n < 0 ? 0 : n] = 0;
        int error = failed(syscall(SYS_getcwd, cwd, sizeof cwd));
        int here = failed(stat(".", &st)), name = failed(stat("f", &st));
        int up = failed(stat("../program", &st));
        n = snprintf(out, sizeof out, "%s in %s (%d): %d %d %d", exe, cwd, error, here, name, up);
        if (write(1, out, (size_t)n) != n) return 1;
    }
    return 0;
}
static void look(const char *when) {
    printf("%s:", when);
    find("tree", tree, "."), find("tree/program", tree, "program"), find("tree/d/f", tree, "d/f");
    find("tree/..", tree, ".."), find("root/d", at_root, "d"), find("dir/f", dir, "f");
    find("dir/..", dir, "../program"), find("dir/../..", dir, "../../beside");
    find("sub/x", sub, "x"), find("tree/s/x", tree, "s/x"), find("sub/..", sub, "../d/f");
    printf("\n ");
    named("tree", tree), named("dir", dir), named("program", program), named("sub", sub);
    named("in sub", in_sub), named("writer", writer);
    printf("\n  write %d |", failed(write(writer, "y", 1)));
    past("/proc/self/fd", dir, ""), past("/proc/self/fd", dir, "/f");
    past("/proc/self/fd", dir, "/../program"), past("/proc/self/fd", program, "");
    mounts("dir", dir, T "/on");
    mounts("program", program, T "/on-file");
    char answer[900] = "";
    if (write(to_kid[1], "l", 1) != 1 || read(from_kid[0], answer, sizeof answer - 1) < 0) printf(" kid");
    printf("\n  runs %s\n", answer);
}
static void copy_self(const char *to) {
    static char buffer[65536];
    int from = open("/proc/self/exe", O_RDONLY), into = open(to, O_CREAT | O_WRONLY, 0755);
    for (ssize_t n; (n = read(from, buffer, sizeof buffer)) > 0;)
        if (write(into, buffer, (size_t)n) != n) printf("copy: %d\n", errno);
    close(from), close(into);
}
static void start_kid(void) {
    if (pipe(to_kid) || pipe(from_kid)) printf("pipe: %d\n", errno);
    if (fork()) {
        close(to_kid[0]), close(from_kid[1]);
        return;
    }
    char *const argv[] = {"program", "kid", 0}, *const envp[] = {0};
    if (fchdir(dir)) _exit(8);
    dup2(to_kid[0], 0), dup2(from_kid[1], 1);
    syscall(SYS_close_range, 3, ~0u, 0);
    execve("../program", argv, envp);
    _exit(7);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) return kid();
    setvbuf(stdout, 0, _IONBF, 0);
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) return 1;
    mkdir(T, 0755);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/in", 0755), mkdir(T "/p", 0755), mkdir(T "/p/to", 0755);
    mkdir(T "/p/beside", 0755), mkdir(T "/on", 0755), mkdir(T "/there", 0755);
    file(T "/on-file");
    mount("in", T "/in", "tmpfs", 0, 0);
    mkdir(T "/in/d", 0755), mkdir(T "/in/s", 0755);
    mount("sub", T "/in/s", "tmpfs", 0, 0);
    file(T "/in/s/x"), file(T "/in/d/f"), copy_self(T "/in/program");

    unsigned copied = OPEN_TREE_CLONE | AT_RECURSIVE;
    tree = (int)syscall(SYS_open_tree, AT_FDCWD, T "/in", copied);
    at_root = openat(tree, ".", O_PATH), dir = openat(tree, "d", O_RDONLY | O_DIRECTORY);
    program = openat(tree, "program", O_PATH), sub = openat(tree, "s", O_RDONLY | O_DIRECTORY);
    in_sub = openat(tree, "s/x", O_RDONLY), writer = openat(tree, "d/f", O_WRONLY);
    start_kid();

    look("in the tree");
    printf("attach %d\n", failed(syscall(SYS_move_mount, tree, "", AT_FDCWD, T "/p/to", FROM_EMPTY)));
    look("attached");
    printf("rename %d\n", failed(rename(T "/p", T "/q")));
    look("its directory renamed");
    printf("move %d\n", failed(mount(T "/q/to", T "/there", 0, MS_MOVE, 0)));
    look("moved");
    printf("cover %d\n", failed(mount("cover", T "/there", "tmpfs", 0, 0)));
    look("covered");
    printf("uncover %d\n", failed(umount(T "/there")));
    printf("rename %d\n", failed(rename(T "/there/d", T "/there/e")));
    look("a directory renamed");
    printf("unlink %d", failed(unlink(T "/there/e/f")));
    printf(" %d\n", failed(unlink(T "/there/program")));
    look("files removed");
    printf("take off %d\n", failed(umount2(T "/there", MNT_DETACH)));
    look("taken off");
    close(to_kid[1]);
    wait(0);
    umount2(T, MNT_DETACH);
    rmdir(T);
    return 0;
}
