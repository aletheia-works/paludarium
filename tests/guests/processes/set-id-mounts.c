/* A program with set-ID bits, run from a mount of the caller's namespace, from a copy
   that `open_tree` makes, and from one that was taken off: by a directory of it, by a
   descriptor of the program, and from the working directory. The bits count on a mount
   of the caller's mount namespace alone. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#define T "/tmp/set-id-mounts"

static void copy_self(const char *name) {
    static char bytes[1 << 16];
    int from = open("/proc/self/exe", O_RDONLY), to = open(name, O_WRONLY | O_CREAT | O_EXCL, 0700);
    for (ssize_t n; (n = read(from, bytes, sizeof bytes)) > 0;)
        if (write(to, bytes, (size_t)n) != n) printf("cannot copy: %d\n", errno);
    if (fchown(to, 5, 6) || fchmod(to, 06755)) printf("no set-ID bits: %d\n", errno);
    close(from), close(to);
}
static void runs(const char *how, int dir, const char *path, int flags) {
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        char *args[] = {"set-id-mounts", (char *)how, 0}, *none[] = {0};
        if (setgid(1) || setuid(1)) printf("no other user: %d\n", errno);
        syscall(SYS_execveat, dir, path, args, none, flags);
        printf("%s: %d\n", how, errno);
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
}
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc > 1) {
        printf("%s: user %d", argv[1], (int)geteuid());
        printf(" group %d\n", (int)getegid());
        return 0;
    }
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) {
        printf("unshare: %d\n", errno);
        return 1;
    }
    mkdir(T, 0755);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/m", 0755), mkdir(T "/to", 0755);
    mount("in", T "/m", "tmpfs", 0, 0);
    copy_self(T "/m/self");
    int dir = open(T "/m", O_RDONLY | O_DIRECTORY), file = open(T "/m/self", O_PATH);
    runs("by a directory", dir, "self", 0);
    runs("by itself", file, "", AT_EMPTY_PATH);
    int tree = (int)syscall(SYS_open_tree, AT_FDCWD, T "/m", OPEN_TREE_CLONE);
    int in_tree = openat(tree, "self", O_PATH);
    runs("a tree, by its root", tree, "self", 0);
    runs("a tree, by itself", in_tree, "", AT_EMPTY_PATH);
    printf("mounted: %d\n", syscall(SYS_move_mount, tree, "", AT_FDCWD, T "/to", 4) ? errno : 0);
    runs("the tree mounted, by its root", tree, "self", 0);
    runs("the tree mounted, by itself", in_tree, "", AT_EMPTY_PATH);
    if (chdir(T "/m")) printf("chdir: %d\n", errno);
    runs("here", AT_FDCWD, "./self", 0);
    printf("taken off: %d\n", umount2(T "/m", MNT_DETACH) ? errno : 0);
    runs("taken off, by a directory", dir, "self", 0);
    runs("taken off, by itself", file, "", AT_EMPTY_PATH);
    runs("taken off, here", AT_FDCWD, "./self", 0);
    if (chdir("/")) printf("chdir: %d\n", errno);
    umount2(T, MNT_DETACH);
    rmdir(T);
    return 0;
}
