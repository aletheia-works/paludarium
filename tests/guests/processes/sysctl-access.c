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
#include <sys/prctl.h>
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

/* What access by the effective IDs says of the open `fd`, through its link
   and by its number. */
static void ask_open(const char *what, int fd) {
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    char linked[4] = "", held[4] = "";
    const int modes[] = {R_OK, W_OK, X_OK};
    for (int i = 0; i < 3; i++) {
        linked[i] = allowed(link, modes[i], AT_EACCESS, "rwx"[i]);
        long r = syscall(SYS_faccessat2, fd, "", modes[i], AT_EACCESS | AT_EMPTY_PATH);
        held[i] = r == 0 ? "rwx"[i] : errno == EACCES ? '-' : '?';
    }
    printf("%s: link=%s fd=%s\n", what, linked, held);
}
static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0 || write(fd, text, strlen(text)) != (long)strlen(text)) printf("%s: %d\n", path, errno);
    close(fd);
}
/* Opens a setting of a network namespace and leaves for another, in a user
   namespace of its own each time. */
static void ask_left(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        const char *path = "/proc/sys/net/ipv4/ip_forward";
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(2);
        /* Its own /proc/self files are its own only once it may be dumped. */
        prctl(PR_SET_DUMPABLE, 1);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET)) _exit(3);
        /* Whom its user namespace does not map makes no other one. */
        put("/proc/self/setgroups", "deny");
        put("/proc/self/uid_map", "0 1000 1");
        put("/proc/self/gid_map", "0 1000 1");
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        if (fd < 0) _exit(4);
        ask_open("its own", fd);
        /* The open file alone does not keep its namespace, whose files would
           soon be gone (ENOENT). */
        if (open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC) < 0) _exit(6);
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET)) _exit(5);
        ask_open("left", fd);
        char now = allowed(path, W_OK, AT_EACCESS, 'w');
        printf("by path=%c\n", now);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("left: child=%d\n", status);
}

static volatile sig_atomic_t exceeded;
static void on_exceeded(int number) { exceeded = number == SIGXFSZ; }
/* Sizes past the limit for a file that a write past it may still change. */
static void sized(const char *path) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        struct rlimit size = {4, 4};
        signal(SIGXFSZ, on_exceeded);
        int only_read = open(path, O_RDONLY | O_CLOEXEC);
        const off_t most[] = {0x7fffffff, 0x80000000};
        for (int i = 0; i < 2; i++) {
            int allocate = fallocate(fd, 0, 0, most[i]) ? errno : 0;
            int truncate = ftruncate(fd, most[i]) ? errno : 0;
            printf("%s most+%d: fallocate=%d ftruncate=%d signal=%d\n", path, i, allocate, truncate, exceeded);
        }
        printf("%s: read only=%d\n", path, ftruncate(only_read, 0) ? errno : 0);
        if (fd < 0 || setrlimit(RLIMIT_FSIZE, &size)) _exit(2);
        const int lengths[] = {1, 4, 100};
        for (int i = 0; i < 3; i++) {
            exceeded = 0;
            int allocate = fallocate(fd, 0, 0, lengths[i]) ? errno : 0;
            int first = exceeded;
            exceeded = 0;
            int truncate = ftruncate(fd, lengths[i]) ? errno : 0;
            printf("%s %d: fallocate=%d signal=%d ftruncate=%d signal=%d\n", path, lengths[i], allocate, first,
                   truncate, exceeded);
        }
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("sized: child=%d\n", status);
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
    ask_open("drop_caches", open("/proc/sys/vm/drop_caches", O_WRONLY | O_CLOEXEC));
    ask_open("ostype", open("/proc/sys/kernel/ostype", O_RDONLY | O_CLOEXEC));
    ask_left();
    sized("/proc/sys/kernel/shmmax");
    sized("/proc/self/comm");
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
