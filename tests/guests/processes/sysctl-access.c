/* Who may use the files of /proc/sys, as access, access by the effective IDs
   and open answer it, and how much of a write to files of /proc
   RLIMIT_FSIZE lets through. Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const asked[] = {
    "/proc/sys/kernel/max_lock_depth", "/proc/sys/kernel/ostype",       "/proc/sys/kernel/shmmax",
    "/proc/sys/kernel/shm_next_id", "/proc/sys/kernel/ns_last_pid",  "/proc/sys/fs/nr_open",
    "/proc/sys/vm/drop_caches",     "/proc/sys/net/ipv4/ip_forward", "/proc/sys/user/max_user_namespaces",
    "/proc/sys/kernel",             "/proc/sys",
};

static char allowed(const char *path, int mode, int flags, char letter) {
    long r = syscall(SYS_faccessat2, AT_FDCWD, path, mode, flags);
    return r == 0 ? letter : errno == EACCES ? '-' : '?';
}
static char opens(const char *path, int flags, char letter) {
    int fd = open(path, flags | O_CLOEXEC);
    if (fd < 0) return errno == EACCES ? '-' : errno == EISDIR ? 'd' : '?';
    close(fd);
    return letter;
}
static void ask(const char *who, uid_t ruid, uid_t euid, uid_t fsuid) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setresuid(ruid, euid, -1)) _exit(2);
        setfsuid(fsuid);
        for (unsigned i = 0; i < sizeof asked / sizeof *asked; i++) {
            const char *path = asked[i];
            char real[4] = {allowed(path, R_OK, 0, 'r'), allowed(path, W_OK, 0, 'w'), allowed(path, X_OK, 0, 'x')};
            char effective[4] = {allowed(path, R_OK, AT_EACCESS, 'r'), allowed(path, W_OK, AT_EACCESS, 'w'),
                                 allowed(path, X_OK, AT_EACCESS, 'x')};
            char opened[3] = {opens(path, O_RDONLY, 'r'), opens(path, O_WRONLY, 'w')};
            printf("%s %s: real=%s effective=%s open=%s\n", who, path, real, effective, opened);
        }
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("%s: child=%d\n", who, status);
}

/* Writes what the file already holds, or `text`, under a limit of `limit`. */
static void limited(const char *path, const char *text, rlim_t limit) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        char held[128];
        int fd = open(path, O_RDWR | O_CLOEXEC);
        if (fd < 0) _exit(2);
        if (!text) {
            long n = read(fd, held, sizeof held - 1);
            if (n <= 0) _exit(3);
            held[n] = 0;
            text = held;
            lseek(fd, 0, SEEK_SET);
        }
        struct rlimit size = {limit, limit};
        signal(SIGXFSZ, SIG_IGN);
        if (setrlimit(RLIMIT_FSIZE, &size)) _exit(4);
        long n = write(fd, text, strlen(text));
        int whole = n == (long)strlen(text);
        _exit(whole ? 0 : n < 0 && errno == EFBIG ? 5 : 6);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("limit %llu %s: child=%d\n", (unsigned long long)limit, path, status);
}

int main(void) {
    /* /proc/sys/net is a network namespace's, which the emulator's first one
       without a network has none of. */
    printf("unshare=%d\n", unshare(CLONE_NEWNET) ? errno : 0);
    ask("root", 0, 0, 0);
    ask("root, fsuid 1000", 0, 0, 1000);
    ask("euid root", 1000, 0, 0);
    ask("ruid root", 0, 1000, 1000);
    ask("user", 1000, 1000, 1000);
    const rlim_t limits[] = {0, 1, 4};
    for (int i = 0; i < 3; i++) {
        limited("/proc/sys/kernel/shmmax", NULL, limits[i]);
        limited("/proc/sys/fs/nr_open", NULL, limits[i]);
        limited("/proc/sys/user/max_user_namespaces", NULL, limits[i]);
        limited("/proc/self/comm", "renamed", limits[i]);
        limited("/proc/self/oom_score_adj", "00100", limits[i]);
        limited("/proc/self/coredump_filter", "00000033", limits[i]);
    }
    return 0;
}
