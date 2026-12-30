// openat2 with RESOLVE_CACHED, which goes on only where the walk need not
// wait and is EAGAIN elsewhere: each path without the flag, with it alone and
// with it beside RESOLVE_NO_XDEV, NO_MAGICLINKS and NO_SYMLINKS, by five ways
// of opening. Each name is looked up without the flag first, so that it is
// in the cache, and each link has a time of access later than its other
// times, so that following it need not write a new one. The paths are below
// the working directory or in /proc and /dev, whose mounts are the same on
// every machine.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        exit(1);
    }
}

struct how {
    uint64_t flags, mode, resolve;
};
static int open2(int at, const char *p, uint64_t flags, uint64_t resolve) {
    struct how how = {.flags = flags, .resolve = resolve};
    int fd = syscall(437, at, p, &how, sizeof how);
    if (fd < 0)
        return errno;
    close(fd);
    return 0;
}

enum { CACHED = 0x20 };
static const uint64_t FLAGS[] = {
    O_RDONLY | O_NONBLOCK, O_PATH, O_PATH | O_NOFOLLOW, O_RDONLY | O_NONBLOCK | O_NOFOLLOW, O_RDONLY | O_DIRECTORY,
};
// Alone, then with NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS.
static const uint64_t RESOLVE[] = {0, CACHED, CACHED | 1, CACHED | 2, CACHED | 4};

// One line for the path `p`, shown as `shown`.
static void row(const char *shown, const char *p) {
    printf("%s:", shown);
    for (unsigned r = 0; r < sizeof RESOLVE / sizeof *RESOLVE; r++) {
        printf(" %x[", (unsigned)RESOLVE[r]);
        for (unsigned f = 0; f < sizeof FLAGS / sizeof *FLAGS; f++)
            printf("%s%d", f ? " " : "", open2(AT_FDCWD, p, FLAGS[f], RESOLVE[r]));
        printf("]");
    }
    printf("\n");
}

int main(void) {
    char dir[] = "/tmp/rc-XXXXXX", p[256], shown[256];
    need(mkdtemp(dir) ? 0 : -1, "mkdtemp");
    need(chdir(dir), "chdir");
    need(mkdir("d", 0755), "mkdir");
    close(open("f", O_CREAT | O_WRONLY, 0644));
    close(open("d/g", O_CREAT | O_WRONLY, 0644));
    need(symlink("f", "l"), "symlink");
    need(symlink("d", "ld"), "symlink");
    // Only its owner searches this one.
    need(mkdir("closed", 0700), "mkdir");
    close(open("closed/f", O_CREAT | O_WRONLY, 0644));
    need(chmod(dir, 0755), "chmod");
    struct timespec later[2] = {{.tv_sec = time(0) + 3600}, {.tv_nsec = UTIME_OMIT}};
    need(utimensat(AT_FDCWD, "l", later, AT_SYMLINK_NOFOLLOW), "utimensat");
    need(utimensat(AT_FDCWD, "ld", later, AT_SYMLINK_NOFOLLOW), "utimensat");
    int file = open("f", O_RDONLY), in = open("d", O_RDONLY | O_DIRECTORY);
    need(dup2(file, 20), "dup2");
    need(dup2(in, 21), "dup2");
    void *map = mmap(0, 4096, PROT_READ, MAP_SHARED, file, 0);
    need(map == MAP_FAILED ? -1 : 0, "mmap");
    char range[64];
    snprintf(range, sizeof range, "map_files/%lx-%lx", (unsigned long)map, (unsigned long)map + 4096);

    static const char *const here[] = {"f", "d", "d/g", "l", "l/", "ld", "ld/g", "d/..", ".", "/proc/..", "/proc/self/.."};
    for (unsigned i = 0; i < sizeof here / sizeof *here; i++)
        row(here[i], here[i]);
    static const char *const absolute[] = {
        "/", "/proc", "/proc/self", "/proc/thread-self", "/proc/version", "/proc/mounts", "/proc/net",
        "/proc/sys", "/proc/sys/kernel", "/proc/sys/kernel/ostype", "/dev/null",
    };
    for (unsigned i = 0; i < sizeof absolute / sizeof *absolute; i++)
        row(absolute[i], absolute[i]);
    static const char *const own[] = {
        "", "/status", "/exe", "/exe/", "/cwd", "/cwd/f", "/cwd/l", "/root", "/root/proc", "/fd", "/fd/20", "/fd/21",
        "/fd/21/g", "/fd/99", "/fdinfo/20", "/ns", "/ns/net", "/ns/mnt", "/map_files", "/task", "/net", "/net/dev",
    };
    pid_t pid = getpid();
    static const char *const of[] = {"/proc/self", "/proc/thread-self", "/proc/PID", "/proc/PID/task/PID"};
    for (unsigned o = 0; o < sizeof of / sizeof *of; o++) {
        for (unsigned i = 0; i < sizeof own / sizeof *own; i++) {
            if (o == 0)
                snprintf(p, sizeof p, "/proc/self%s", own[i]);
            else if (o == 1)
                snprintf(p, sizeof p, "/proc/thread-self%s", own[i]);
            else if (o == 2)
                snprintf(p, sizeof p, "/proc/%d%s", pid, own[i]);
            else
                snprintf(p, sizeof p, "/proc/%d/task/%d%s", pid, pid, own[i]);
            snprintf(shown, sizeof shown, "%s%s", of[o], own[i]);
            row(shown, p);
        }
    }
    snprintf(p, sizeof p, "/proc/self/%s", range);
    row("/proc/self/map_files/RANGE", p);

    // Another process's, by one who may look at it and one who may not.
    fflush(stdout);
    pid_t other = fork();
    if (other == 0) {
        pause();
        _exit(0);
    }
    static const char *const others[] = {"", "/exe", "/cwd", "/root", "/fd", "/fd/20", "/status"};
    for (int user = 0; user < 2; user++) {
        fflush(stdout);
        pid_t asks = fork();
        need(asks, "fork");
        if (asks == 0) {
            if (user) {
                need(setgroups(0, 0), "setgroups");
                need(setresgid(65534, 65534, 65534), "setresgid");
                need(setresuid(65534, 65534, 65534), "setresuid");
            }
            for (unsigned i = 0; i < sizeof others / sizeof *others; i++) {
                snprintf(p, sizeof p, "/proc/%d%s", other, others[i]);
                snprintf(shown, sizeof shown, "%s /proc/OTHER%s", user ? "user" : "root", others[i]);
                row(shown, p);
            }
            // A directory that only its owner searches, on the way.
            snprintf(shown, sizeof shown, "%s closed/f", user ? "user" : "root");
            row(shown, "closed/f");
            fflush(stdout);
            _exit(0);
        }
        waitpid(asks, 0, 0);
    }
    need(kill(other, SIGKILL), "kill");
    waitpid(other, 0, 0);
    static const char *const made[] = {"closed/f", "d/g", "f", "l", "ld"};
    for (unsigned i = 0; i < sizeof made / sizeof *made; i++)
        need(unlink(made[i]), "unlink");
    need(rmdir("closed"), "rmdir");
    need(rmdir("d"), "rmdir");
    need(chdir("/"), "chdir");
    need(rmdir(dir), "rmdir");
    printf("done\n");
    return 0;
}
