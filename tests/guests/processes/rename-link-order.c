#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Which error rename and link give for two paths that each have something
 * wrong: the way to the old name is walked, then the way to the new one, and
 * only then are the last names looked up; a link's old file is found first, and
 * a new name that is there comes before what refuses the file. In a tmpfs of
 * its own (so as root), as root and as another user. */

static const char *const names[] = {
    "file",      "dir",   "full",    "link",       "dangling", "gone",        "file/",         "dir/",       "link/",
    "gone/",     "dir/.", "..",      "/",          "",         "no/x",        "file/x",        "loop/x",     "dir/gone",
    "dir/gone/", "mount", "mount/f", "mount/gone", "closed/f", "closed/no/x", "/proc/version", "/proc/gone",
};
enum { COUNT = sizeof names / sizeof *names };

static void touch(const char *name) { close(open(name, O_CREAT | O_WRONLY, 0666)); }
static int made;
/* A directory with all of them, for what changed the last one. */
static void fresh(void) {
    char name[32];
    umount2("mount", MNT_DETACH);
    chdir("/tmp/order");
    snprintf(name, sizeof name, "%d", made++);
    mkdir(name, 0777), chdir(name);
    touch("file"), mkdir("dir", 0777), mkdir("full", 0777), touch("full/in");
    symlink("file", "link"), symlink("nothing", "dangling"), symlink("loop", "loop");
    mkdir("closed", 0777), touch("closed/f"), chmod("closed", 0);
    mkdir("mount", 0777);
    mount("none", "mount", "tmpfs", 0, "mode=777");
    touch("mount/f");
    /* The user's own, or `fs.protected_hardlinks` has a say. */
    static const char *const owned[] = {"file", "dir",    "full",     "full/in", "link",   "dangling",
                                        "loop", "closed", "closed/f", "mount",   "mount/f"};
    for (size_t i = 0; i < sizeof owned / sizeof *owned; i++) lchown(owned[i], 1000, 1000);
}

static long call(int kind, const char *old, const char *new) {
    static const int follows[] = {0, AT_SYMLINK_FOLLOW, AT_EMPTY_PATH};
    if (kind < 3) return syscall(SYS_renameat2, AT_FDCWD, old, AT_FDCWD, new, kind);
    return linkat(AT_FDCWD, old, AT_FDCWD, new, follows[kind - 3]);
}
static const char *const kinds[] = {"rename", "rename to none", "exchange", "link", "link followed", "link of any"};

/* As `user`, who owns the files. */
static void each(int user) {
    static char longest[300], far[5000];
    memset(longest, 'n', sizeof longest - 1);
    for (size_t i = 0; i < sizeof far - 1; i++) far[i] = i % 2 ? '/' : '.';
    for (int kind = 0; kind < 6; kind++) {
        printf("%s, user %d\n", kinds[kind], user);
        for (int i = 0; i < COUNT; i++) {
            printf("  %s:", names[i]);
            for (int j = 0; j < COUNT + 3; j++) {
                const char *new = j < COUNT ? names[j] : j == COUNT ? longest : j == COUNT + 1 ? far : (char *)8;
                setresuid(-1, user, -1);
                long done = call(kind, names[i], new);
                int error = errno;
                setresuid(-1, 0, -1);
                if (done == 0) fresh();
                printf(" %d", done == 0 ? 0 : error);
            }
            printf("\n");
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    umask(0);
    if (unshare(CLONE_NEWNS) != 0) {
        printf("unshare: %s\n", strerror(errno));
        return 1;
    }
    mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mkdir("/tmp/order", 0777);
    if (mount("none", "/tmp/order", "tmpfs", 0, "mode=777") != 0) {
        printf("mount: %s\n", strerror(errno));
        return 1;
    }
    fresh();
    each(0);
    each(1000);
    umount2("mount", MNT_DETACH);
    chdir("/");
    umount2("/tmp/order", MNT_DETACH);
    rmdir("/tmp/order");
    return 0;
}
