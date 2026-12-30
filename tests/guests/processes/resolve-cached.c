// openat2 with RESOLVE_CACHED at a magic link, which a walk that does not
// wait does not follow (EAGAIN): each path without the flag, with it alone
// and with it beside RESOLVE_NO_MAGICLINKS and NO_SYMLINKS, by five ways of
// opening. The rows are those the emulator answers as Linux: it finds every
// other name as if it were cached, so no row has a name that Linux asks for
// again whatever is cached (one in fd, fdinfo or map_files, one of /proc
// that is not a task's), a directory that may not be searched, or
// RESOLVE_NO_XDEV. None follows a symbolic link made in the working
// directory either: where the time of its access is to be written, Linux
// gives EAGAIN for it, by the mount's options and the clock, and no test
// keeps those rows. The unit test a_walk_that_does_not_wait_answers_as_linux
// has the rows of /proc and /dev as they were measured on Linux 7.4.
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
// Alone, then with NO_MAGICLINKS, NO_SYMLINKS.
static const uint64_t RESOLVE[] = {0, CACHED, CACHED | 2, CACHED | 4};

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
    int file = open("f", O_RDONLY), in = open("d", O_RDONLY | O_DIRECTORY);
    need(dup2(file, 20), "dup2");
    need(dup2(in, 21), "dup2");

    static const char *const here[] = {"f", "d", "d/g", "d/..", "."};
    for (unsigned i = 0; i < sizeof here / sizeof *here; i++)
        row(here[i], here[i]);
    static const char *const absolute[] = {
        "/", "/proc", "/proc/self", "/proc/thread-self", "/dev/null",
    };
    for (unsigned i = 0; i < sizeof absolute / sizeof *absolute; i++)
        row(absolute[i], absolute[i]);
    static const char *const own[] = {
        "", "/status", "/exe", "/exe/", "/cwd", "/cwd/f", "/root", "/root/proc", "/fd", "/ns", "/ns/net", "/ns/mnt", "/net",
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

    // Another process's, by one who may look at it and one who may not.
    fflush(stdout);
    pid_t other = fork();
    if (other == 0) {
        pause();
        _exit(0);
    }
    // Not its ns/net: one who may not look at the process is refused that
    // link with O_NOFOLLOW, which Linux opens or does not follow.
    static const char *const others[] = {"", "/exe", "/cwd", "/root", "/fd", "/status"};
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
            fflush(stdout);
            _exit(0);
        }
        waitpid(asks, 0, 0);
    }
    need(kill(other, SIGKILL), "kill");
    waitpid(other, 0, 0);
    static const char *const made[] = {"d/g", "f"};
    for (unsigned i = 0; i < sizeof made / sizeof *made; i++)
        need(unlink(made[i]), "unlink");
    need(rmdir("d"), "rmdir");
    need(chdir("/"), "chdir");
    need(rmdir(dir), "rmdir");
    printf("done\n");
    return 0;
}
