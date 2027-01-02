/* openat2 from a descriptor of, and a working directory on, a bind mount of a
 * directory the kernel makes: a ".." at the mount's root goes on above the
 * place it is mounted at, or is refused, by each RESOLVE flag, also where
 * something covers the mount since, from a directory below its root, and in a
 * process whose root is the mount's. Runs as root, in a mount namespace of
 * its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BASE "/tmp/openat2-up"
#define AT BASE "/d/x"

struct open_how {
    uint64_t flags, mode, resolve;
};
/* RESOLVE_NO_XDEV, _NO_MAGICLINKS, _NO_SYMLINKS, _BENEATH, _IN_ROOT */
static const uint64_t flags[] = {0, 1, 2, 4, 8, 16};

static void done(const char *what, long r) {
    if (r >= 0) return;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static int opened(int from, const char *path, uint64_t resolve) {
    struct open_how how = {.flags = O_PATH, .resolve = resolve};
    return (int)syscall(437 /* openat2 */, from, path, &how, sizeof how);
}
static void row(const char *what, int from, const char *path) {
    printf("%s, %s:", what, path);
    for (unsigned i = 0; i < sizeof flags / sizeof *flags; i++) {
        char link[40], at[300];
        int fd = opened(from, path, flags[i]);
        if (fd < 0) {
            printf(" %d", -errno);
            continue;
        }
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        long n = readlink(link, at, sizeof at - 1);
        at[n < 0 ? 0 : n] = 0;
        printf(" %s", strncmp(at, BASE, strlen(BASE)) ? at : at[strlen(BASE)] ? at + strlen(BASE) : "/");
        close(fd);
    }
    printf("\n");
}
static void rows(const char *what, int fd) {
    static const char *const paths[] = {".", "..", "../x", "../../d", "../..", "../../.."};
    char name[120];
    for (int cwd = 0; cwd < 2; cwd++) {
        snprintf(name, sizeof name, "%s, %s", what, cwd ? "working directory" : "descriptor");
        if (cwd) done("fchdir", fchdir(fd));
        for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) row(name, cwd ? AT_FDCWD : fd, paths[i]);
    }
    done("chdir", chdir("/"));
}

/* In a process whose root is the mount's: whether each way comes to it. */
static void rooted(const char *from) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        static const char *const paths[] = {".", "..", "../..", "/.."};
        int fd = open(AT, O_PATH | O_DIRECTORY);
        struct stat root, found;
        done("the root", fstat(fd, &root));
        done("chroot", chroot(AT));
        done("chdir", chdir("/"));
        for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++) {
            printf("%s, as the root, %s:", from, paths[i]);
            for (unsigned k = 0; k < sizeof flags / sizeof *flags; k++) {
                int got = opened(fd, paths[i], flags[k]);
                if (got < 0) printf(" %d", -errno);
                else printf(" %s", !fstat(got, &found) && found.st_ino == root.st_ino && found.st_dev == root.st_dev ? "it" : "another");
                if (got >= 0) close(got);
            }
            printf("\n");
        }
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, NULL, 0);
}

int main(void) {
    static const struct {
        const char *from, *below;
    } kinds[] = {{"/dev/pts", NULL}, {"/dev", "pts"}, {"/proc/sys/kernel", "random"}, {"/proc", "sys/kernel"}, {"/tmp", "openat2-up"}};
    done("unshare", unshare(CLONE_NEWNS));
    done("private", mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    mkdir(BASE, 0755);
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        char name[120];
        done("tmpfs", mount("up", BASE, "tmpfs", 0, NULL));
        mkdir(BASE "/d", 0755);
        mkdir(AT, 0755);
        done("bind", mount(kinds[i].from, AT, NULL, MS_BIND, NULL));
        int fd = open(AT, O_PATH | O_DIRECTORY);
        done("the mount", fd);
        rows(kinds[i].from, fd);
        if (kinds[i].below) {
            snprintf(name, sizeof name, AT "/%s", kinds[i].below);
            int below = open(name, O_PATH | O_DIRECTORY);
            done("below", below);
            snprintf(name, sizeof name, "%s, below", kinds[i].from);
            rows(name, below);
            close(below);
        }
        rooted(kinds[i].from);
        done("cover", mount("cover", AT, "tmpfs", 0, NULL));
        snprintf(name, sizeof name, "%s, covered", kinds[i].from);
        rows(name, fd);
        close(fd);
        done("umount", umount2(BASE, MNT_DETACH));
    }
    rmdir(BASE);
    puts("the end");
    return 0;
}
