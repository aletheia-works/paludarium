/* A terminal's master that is open while the devpts it is in is moved, covered or taken
   off: what the master is named, and the terminal that `TIOCGPTPEER` opens, with another
   devpts at that place too; and names from an open directory of a devpts taken off. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef TIOCGPTPEER
#define TIOCGPTPEER _IO('T', 0x41)
#endif
#define T "/tmp/moved-terminals"

static void named(int fd) {
    char path[64], name[256];
    sprintf(path, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(path, name, sizeof name);
    printf(" [%.*s]", n < 0 ? 1 : (int)n, n < 0 ? "?" : name);
}
static void devpts(const char *at) {
    mkdir(at, 0755);
    if (mount("devpts", at, "devpts", 0, "ptmxmode=666")) printf("devpts %s: %d\n", at, errno);
}
static int master(const char *path) {
    int unlocked = 0, fd = open(path, O_RDWR | O_NOCTTY);
    if (fd < 0 || ioctl(fd, TIOCSPTLCK, &unlocked)) printf("master %s: %d\n", path, errno);
    return fd;
}
static void peer(const char *when, int fd) {
    struct stat st;
    printf("%s: master", when);
    named(fd);
    int slave = ioctl(fd, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    printf(" peer %d", slave < 0 ? errno : 0);
    if (slave >= 0) {
        named(slave);
        printf(" terminal %d", fstat(slave, &st) ? -1 : (int)minor(st.st_rdev));
        close(slave);
    }
    printf("\n");
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) {
        printf("unshare: %d\n", errno);
        return 1;
    }
    mkdir(T, 0755);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/to", 0755);
    /* Taken off, and another put there. */
    devpts(T "/off");
    int fd = master(T "/off/ptmx");
    peer("in place", fd);
    printf("umount %d\n", umount2(T "/off", MNT_DETACH) ? errno : 0);
    peer("taken off", fd);
    devpts(T "/off");
    peer("another there", fd);
    int other = master(T "/off/ptmx");
    peer("the other's", other);
    close(other), close(fd);
    /* A directory of one that is taken off. */
    devpts(T "/open");
    int dir = open(T "/open", O_RDONLY | O_DIRECTORY);
    umount2(T "/open", MNT_DETACH);
    fd = openat(dir, "ptmx", O_RDWR | O_NOCTTY);
    int unlocked = 0;
    printf("open by it %d\n", fd < 0 || ioctl(fd, TIOCSPTLCK, &unlocked) ? errno : 0);
    peer("by it", fd);
    devpts(T "/open");
    other = master(T "/open/ptmx");
    for (const char *const *name = (const char *const[]){"ptmx", "0", "1", 0}; *name; name++) {
        int found = openat(dir, *name, O_PATH);
        printf("%s %d", *name, found < 0 ? errno : 0);
        if (found >= 0) named(found), close(found);
        printf("\n");
    }
    char through[64];
    struct stat st;
    sprintf(through, "/proc/self/fd/%d/0", dir);
    printf("by its link %d\n", stat(through, &st) ? errno : 0);
    close(fd);
    printf("closed %d\n", fstatat(dir, "0", &st, 0) ? errno : 0);
    close(other);
    /* Moved, and another put there. */
    devpts(T "/from");
    fd = master(T "/from/ptmx");
    printf("move %d\n", mount(T "/from", T "/to", 0, MS_MOVE, 0) ? errno : 0);
    peer("moved", fd);
    devpts(T "/from");
    peer("another there", fd);
    /* Covered by another file system, and by another devpts. */
    devpts(T "/below");
    int below = master(T "/below/ptmx");
    mount("cover", T "/below", "tmpfs", 0, 0);
    peer("covered", below);
    umount(T "/below");
    devpts(T "/below");
    peer("covered by another", below);
    /* A `ptmx` mounted alone, as its devpts is there, covered and taken off. */
    devpts(T "/alone");
    close(open(T "/ptmx", O_CREAT | O_RDWR, 0600));
    printf("bind %d\n", mount(T "/alone/ptmx", T "/ptmx", 0, MS_BIND, 0) ? errno : 0);
    fd = master(T "/ptmx");
    peer("alone", fd);
    devpts(T "/pts");
    peer("another beside it", fd);
    umount2(T "/alone", MNT_DETACH);
    peer("its devpts taken off", fd);
    umount2(T "/ptmx", MNT_DETACH);
    peer("taken off itself", fd);
    close(fd);
    umount2(T, MNT_DETACH);
    rmdir(T);
    return 0;
}
