/* What the mount calls make of a directory held by a descriptor, by the
   descriptor's link plain and after another link of /proc, and of names below
   it, once its mount is unmounted and still in use. Each result is 0 or the
   errno. Left out as docs/guide/limitations.md lists them: a mount that is
   attached or not in use, a directory removed, another mount namespace, and
   the calls that change or do not follow a link by its path. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define T "/tmp/dir-in-tree"
static int e(long r) { return r < 0 ? errno : 0; }
static void need(long r, const char *what) {
    if (r >= 0) return;
    printf("%s: %s\n", what, strerror(errno));
    fflush(stdout);
    _exit(1);
}
static void put(const char *path, const char *text) {
    int f = open(path, O_WRONLY);
    need(f, path);
    need(write(f, text, strlen(text)), path);
    close(f);
}
static const char *stages[] = {"in the tree", "by path"};
static const char *ends[] = {"", "/", "/.", "/..", "/h", "/h/", "/g", "/g/", "/g/x", "/none"};
static void tries(int fd) {
    for (int by = 0; by < 3; by++) for (int i = 0; i < 10; i++) {
        char p[128];
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            snprintf(p, sizeof p, "%s/%d%s", by == 0 ? "/proc/self/fd" : by == 1 ? "/proc/self/root/proc/self/fd" : "/proc/thread-self/root/proc/self/fd", fd, ends[i]);
            printf("  %d %-6s:", by, ends[i]);
            int got = open(p, O_PATH);
            printf(" open=%d", e(got));
            got = syscall(428, AT_FDCWD, p, 0);
            printf(" tree0=%d", e(got));
            got = syscall(428, AT_FDCWD, p, 1);
            printf(" tree1=%d", e(got));
            got = syscall(428, AT_FDCWD, p, 2);
            printf(" ns=%d", e(got));
            got = mount(p, T "/onto", NULL, MS_BIND, NULL);
            printf(" bind=%d", e(got));
            if (got >= 0) umount2(T "/onto", MNT_DETACH);
            got = syscall(433, AT_FDCWD, p, 0);
            printf(" fspick=%d", e(got));
            unsigned long long set[4] = {0};
            got = syscall(442, AT_FDCWD, p, 0, set, 32);
            printf(" setattr=%d", e(got));
            printf(" umount=%d", e(umount2(p, MNT_EXPIRE)));
            got = mount("none", p, "tmpfs", 0, NULL);
            printf(" mount=%d", e(got));
            if (got >= 0) umount2(p, MNT_DETACH);
            printf("\n");
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
}
static void one(int by_path) {
    need(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "0 0 1");
    put("/proc/self/gid_map", "0 0 1");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mount("none", T, "tmpfs", 0, NULL), "tmpfs");
    mkdir(T "/d", 0755);
    mkdir(T "/d/sub", 0755);
    mkdir(T "/d/sub/h", 0755);
    mkdir(T "/onto", 0755);
    mkdir(T "/to", 0755);
    close(open(T "/d/sub/g", O_CREAT | O_WRONLY, 0644));
    int tree = syscall(428, AT_FDCWD, T "/d", 1);
    need(tree, "tree");
    int fd = by_path ? -1 : openat(tree, "sub", O_PATH);
    need(syscall(429, tree, "", AT_FDCWD, T "/to", 4), "attach");
    if (by_path) fd = open(T "/to/sub", O_PATH);
    need(fd, "open");
    need(chdir(T "/to"), "chdir");
    need(umount2(T "/to", MNT_DETACH), "umount");
    tries(fd);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    mkdir(T, 0755);
    for (int by_path = 0; by_path < 2; by_path++) {
        printf("%s\n", stages[by_path]);
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            one(by_path);
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    rmdir(T);
    printf("end\n");
    fflush(stdout);
    return 0;
}
