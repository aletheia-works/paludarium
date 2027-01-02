/* A root that `chroot` makes of a directory that a rename took out of the root of its
   mount: by the working directory, by a descriptor's link, of a directory below it, and
   again. What it and the working directory are, and where names and `..` lead, as renames
   move it on, back into the mount, within it and out again. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define T "/tmp/root-left-mount"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static int base, proc;
static void make(int dir, const char *name) { close(openat(dir, name, O_CREAT | O_WRONLY, 0644)); }
static void link_of(const char *name) {
    char to[256];
    ssize_t n = readlinkat(proc, name, to, sizeof to - 1);
    printf(" %s", n < 0 ? strerror(errno) : (to[n] = 0, to));
}
static void opened(const char *path) {
    char name[32];
    int fd = open(path, O_RDONLY);
    sprintf(name, "fd/%d", fd);
    printf(" %s", path);
    link_of(name);
    close(fd);
}
static void stands(const char *when) {
    static const char *const paths[] = {"file", "/file", "..", "/..", "below/..", "/below/..", "../dir", "/below/../file"};
    char at[256];
    struct stat st;
    printf("  %s: at %s", when, syscall(SYS_getcwd, at, sizeof at) < 0 ? "?" : at);
    link_of("cwd"), link_of("root");
    for (size_t i = 0; i < COUNT(paths); i++) printf(" %s %d", paths[i], stat(paths[i], &st) ? errno : 0);
    printf(" opened"), opened("/file"), opened("/"), opened("below");
    printf("\n");
}
static void moved(const char *from, const char *to, const char *when) {
    if (renameat(base, from, base, to)) printf("  %s: %d\n", to, errno);
    stands(when);
}
static const char *const ways[] = {"by the working directory", "by a link", "of one that was the root", "of one below", "again"};
static void root(const char *path) { printf(" chroot %d", chroot(path) ? errno : 0); }
static void one(size_t way) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/dir", 0755), mkdir(T "/alias", 0755), mkdir(T "/other", 0755);
    mount(T "/dir", T "/alias", 0, MS_BIND, 0);
    mkdir(T "/dir/sub", 0755), mkdir(T "/dir/sub/below", 0755), mkdir(T "/dir/sub/below/below", 0755);
    base = open(T, O_RDONLY | O_DIRECTORY), proc = open("/proc/self", O_RDONLY | O_DIRECTORY);
    make(base, "dir/sub/file"), make(base, "dir/sub/below/file");
    printf("%s:", ways[way]);
    if (chdir(T "/alias/sub")) exit(2);
    if (way == 2) root(".");
    if (renameat(base, "dir/sub", base, "other/sub")) exit(3);
    if (way == 1) {
        char link[64];
        sprintf(link, "/proc/self/fd/%d", open(".", O_PATH));
        if (fchdir(base)) exit(4);
        root(link);
        if (chdir("/")) exit(5);
    } else
        root(way == 3 ? "below" : ".");
    if (way == 4) root("/");
    printf("\n");
    stands("out");
    moved("other/sub", "other/moved", "moved on");
    moved("other/moved", "dir/back", "back");
    moved("dir/back", "dir/home", "in it");
    moved("dir/home", "other/again", "out again");
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    mkdir(T, 0755);
    for (size_t way = 0; way < COUNT(ways); way++) {
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            one(way);
            fflush(stdout);
            _exit(0);
        }
        int status;
        waitpid(child, &status, 0);
        if (status) printf("status %x\n", status);
    }
    rmdir(T);
    return 0;
}
