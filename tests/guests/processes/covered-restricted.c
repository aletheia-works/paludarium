/* openat2 with each RESOLVE_ flag, from a directory that something is mounted on
   since, by its descriptor, as the working directory and as the root: the walk is
   in the directory, and only `..` back to it comes to what covers it. The covered
   side and the cover have files of the same names and of other texts. */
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

#define T "/tmp/covered-restricted"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static void file(const char *name, const char *text) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) printf("%s: %d\n", name, errno);
    close(fd);
}
/* What both sides have, told apart by `side`. */
static void fill(const char *at, const char *side) {
    char name[96];
    mkdir(at, 0755);
    sprintf(name, "%s/s", at);
    mkdir(name, 0755);
    sprintf(name, "%s/s/f", at);
    file(name, side);
    sprintf(name, "%s/f", at);
    file(name, side);
    sprintf(name, "%s/only-%s", at, side);
    file(name, side);
    sprintf(name, "%s/up", at);
    if (unlink(name), symlink("s/../f", name)) printf("symlink\n");
    sprintf(name, "%s/to", at);
    if (unlink(name), symlink("s/f", name)) printf("symlink\n");
    sprintf(name, "%s/whole", at);
    if (unlink(name), symlink("/f", name)) printf("symlink\n");
    sprintf(name, "%s/beside", at);
    if (unlink(name), symlink(T "/a/f", name)) printf("symlink\n");
}
static long openat2_(int dir, const char *path, unsigned long flags, unsigned long resolve) {
    unsigned long long how[3] = {flags, flags & O_CREAT ? 0644 : 0, resolve};
    return syscall(437, dir, path, how, sizeof how);
}
static const struct {
    const char *name;
    unsigned long flag;
} how[] = {
    {"none", 0},        {"no-xdev", 1}, {"no-magiclinks", 2}, {"no-symlinks", 4},
    {"beneath", 8},     {"in-root", 16}, {"no-xdev in-root", 17},
};
static void ask(const char *who, int dir, int fd) {
    char by_link[2][64];
    sprintf(by_link[0], "/proc/self/fd/%d/f", fd);
    sprintf(by_link[1], "/proc/self/fd/%d/s/../f", fd);
    const char *const paths[] = {
        "f", "./f", "s/f", "s/../f", "s/../s/f", "../f", "../a/f", "../none/../a/s/f", "to", "up", "whole",
        "beside", "/f", T "/a/f", "only-below", "only-cover", "none", "f/", "s/", "/proc/self/cwd/f",
        by_link[0], by_link[1],
    };
    for (size_t h = 0; h < COUNT(how); h++) {
        printf("%s, %s:", who, how[h].name);
        for (size_t p = 0; p < COUNT(paths); p++) {
            char text[16] = "";
            long got = openat2_(dir, paths[p], O_RDONLY, how[h].flag);
            if (got < 0) {
                printf(" %d", errno);
                continue;
            }
            if (read(got, text, sizeof text - 1) < 0) sprintf(text, "(%d)", errno);
            close(got);
            printf(" %s", text);
        }
        /* A file that it makes, and where that is. */
        struct stat st;
        long got = openat2_(dir, "made", O_WRONLY | O_CREAT | O_EXCL, how[h].flag);
        printf(" made %d", got < 0 ? errno : 0);
        printf(" %d", fstatat(fd, "made", &st, 0) ? errno : 0);
        printf(" %d", unlinkat(fd, "made", 0) ? errno : 0);
        if (got >= 0) close(got);
        /* A directory below, and a name from it. */
        got = openat2_(dir, "s", O_PATH | O_DIRECTORY, how[h].flag);
        long in = openat2_(got, "f", O_RDONLY, how[h].flag);
        printf(" and %d %d", got < 0, in < 0);
        in = openat2_(got, "../f", O_RDONLY, how[h].flag);
        printf(" %d\n", in < 0 ? errno : 0);
        if (in >= 0) close(in);
        if (got >= 0) close(got);
    }
}
static void cover(const char *from) {
    if (*from ? mount(from, T "/a", NULL, MS_BIND, NULL) : mount("none", T "/a", "tmpfs", 0, NULL)) printf("mount %d\n", errno);
    if (!*from) fill(T "/a", "cover");
}
static void one(const char *what, const char *from) {
    char who[64], c = 0;
    int ready[2], go[2];
    fill(T "/a", "below");
    int fd = open(T "/a", O_RDONLY | O_DIRECTORY);
    if (pipe(ready) || pipe(go) || chdir(T "/a")) printf("%d\n", errno);
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        /* It is the root, and what is above it mounts on it. */
        if (chroot(".") || write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        sprintf(who, "%s, by the root", what);
        ask(who, AT_FDCWD, fd);
        fflush(stdout);
        _exit(0);
    }
    if (read(ready[0], &c, 1) != 1) printf("%d\n", errno);
    cover(from);
    sprintf(who, "%s, by descriptor", what);
    ask(who, fd, fd);
    sprintf(who, "%s, by directory", what);
    ask(who, AT_FDCWD, fd);
    fflush(stdout);
    if (write(go[1], &c, 1) != 1) printf("%d\n", errno);
    waitpid(child, NULL, 0);
    if (chdir("/") || umount2(T "/a", MNT_DETACH)) printf("%d\n", errno);
    close(fd);
    for (int i = 0; i < 2; i++) close(ready[i]), close(go[i]);
}
int main(void) {
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    mkdir(T, 0755);
    if (mount("none", T, "tmpfs", 0, NULL)) return 2;
    fill(T "/b", "cover");
    one("tmpfs", "");
    one("bind", T "/b");
    umount2(T, MNT_DETACH);
    rmdir(T);
    return 0;
}
