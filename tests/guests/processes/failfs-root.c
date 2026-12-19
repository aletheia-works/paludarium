/* A root in failfs, new in Linux master (cdf930a00949):
   fchroot(FD_FAILFS_ROOT) makes it the root. Every absolute path, "/"
   itself and a link's absolute target too, fails with EOPNOTSUPP there,
   while names from the working directory and directory descriptors are
   found as before, and ".." goes up to the namespace's root. getcwd names
   the working directory as unreachable, /proc/<pid>/root reads
   "failfs:/", the task counts as chrooted, and fchroot of a directory
   leaves it. Without CAP_SYS_CHROOT it needs no_new_privs, a working
   directory no other task shares and a root that is the namespace's.
   Each change is made in a child; one runs as nobody. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { FAILFS_ROOT = -10004, NOBODY = 65534, FCHROOT = 472 };

static char base[64];

/* 0, or the error of the call that gave `result`. */
static int failed(long result) { return result < 0 ? errno : 0; }

static long fchroot(int fd, unsigned flags) { return syscall(FCHROOT, fd, flags); }

/* The working directory as the getcwd call gives it, with the test's
   directory, whose name holds the pid, as "base", or its error. */
static void cwd(const char *label) {
    char text[PATH_MAX];
    if (syscall(SYS_getcwd, text, sizeof text) < 0) {
        printf("%s getcwd errno=%d\n", label, errno);
        return;
    }
    size_t n = strlen(base);
    const char *at = strstr(text, base);
    if (at && at[n] == 0)
        printf("%s getcwd=%.*sbase\n", label, (int)(at - text), text);
    else printf("%s getcwd=%s\n", label, text);
}

/* What the link at `name` from `dir` reads, or its error. */
static void link_text(const char *label, int dir, const char *name) {
    char text[PATH_MAX];
    ssize_t n = readlinkat(dir, name, text, sizeof text - 1);
    if (n < 0) {
        printf("%s readlink errno=%d\n", label, errno);
        return;
    }
    text[n] = 0;
    printf("%s readlink=%s\n", label, text);
}

/* Runs `body` in a child and waits for it. */
static void child(void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        body();
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
}

/* With CAP_SYS_CHROOT: every absolute path fails, names from the working
   directory and descriptors do not. */
static void lookups(void) {
    struct stat st;
    char path[96];
    int top = open("/", O_PATH | O_DIRECTORY);
    printf("flags=%d\n", failed(fchroot(FAILFS_ROOT, 1)));
    int entered = failed(fchroot(FAILFS_ROOT, 0));
    printf("fchroot=%d\n", entered);
    /* A kernel without failfs leaves the root where it was, where the
       calls below would find and run real files: the run stops there. */
    if (entered) return;
    snprintf(path, sizeof path, "%s/f", base);
    printf("open /=%d\n", failed(open("/", O_RDONLY)));
    printf("open path /=%d\n", failed(open("/", O_PATH)));
    printf("stat /=%d\n", failed(stat("/", &st)));
    printf("open absolute=%d\n", failed(open(path, O_RDONLY)));
    printf("stat absolute=%d\n", failed(stat(path, &st)));
    printf("stat //=%d\n", failed(stat("//tmp", &st)));
    printf("open abs=%d\n", failed(open("abs", O_RDONLY)));
    printf("stat abs=%d\n", failed(stat("abs", &st)));
    printf("lstat abs=%d\n", failed(lstat("abs", &st)));
    printf("open slash=%d\n", failed(open("slash", O_RDONLY)));
    printf("open path slash=%d\n", failed(open("slash", O_PATH)));
    printf("open rel=%d\n", failed(open("rel", O_RDONLY)));
    printf("stat name=%d\n", failed(stat("f", &st)));
    snprintf(path, sizeof path, "../../../..%s/f", base);
    printf("stat dotdot=%d\n", failed(stat(path, &st)));
    printf("from a descriptor=%d\n", failed(fstatat(top, path + 12, &st, 0)));
    printf("execve absolute=%d\n",
           failed(execve("/bin/true", (char *[]){"true", NULL}, (char *[]){NULL})));
    cwd("in failfs");
    link_text("own root", top, "proc/self/root");
    printf("stat own root=%d\n", failed(fstatat(top, "proc/self/root", &st, 0)));
    printf("lstat own root=%d\n",
           failed(fstatat(top, "proc/self/root", &st, AT_SYMLINK_NOFOLLOW)));
    printf("unshare user=%d\n", failed(unshare(CLONE_NEWUSER)));
    printf("fchdir failfs=%d\n", failed(fchdir(FAILFS_ROOT)));
    cwd("both");
    printf("fchdir top=%d\n", failed(fchdir(top)));
    cwd("top");
    printf("fchroot top=%d\n", failed(fchroot(top, 0)));
    snprintf(path, sizeof path, "%s/abs", base);
    printf("open after=%d\n", failed(open(path, O_RDONLY)));
    cwd("after");
}

/* Another task's root reads failfs:/. */
static void seen(void) {
    int ready[2], done[2];
    pipe(ready);
    pipe(done);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fchroot(FAILFS_ROOT, 0);
        write(ready[1], "", 1);
        read(done[0], (char[1]){0}, 1);
        _exit(0);
    }
    read(ready[0], (char[1]){0}, 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/root", (int)pid);
    link_text("other's root", AT_FDCWD, path);
    printf("open other's root=%d\n", failed(open(path, O_RDONLY)));
    snprintf(path, sizeof path, "/proc/%d/root/tmp", (int)pid);
    printf("open other's root name=%d\n", failed(open(path, O_RDONLY)));
    write(done[1], "", 1);
    waitpid(pid, NULL, 0);
}

/* Without CAP_SYS_CHROOT: no_new_privs (EPERM), then a working directory
   no other task shares (EINVAL), then a root that is the namespace's
   (EPERM). */
static void as_nobody(void) {
    int top = open("/", O_PATH | O_DIRECTORY);
    if (setgid(NOBODY) || setuid(NOBODY)) {
        printf("nobody setuid errno=%d\n", errno);
        return;
    }
    printf("nobody fchroot=%d\n", failed(fchroot(FAILFS_ROOT, 0)));
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int go[2];
    pipe(go);
    fflush(stdout);
    /* A child that shares the working directory, until it has ended. */
    long sharer = syscall(SYS_clone, CLONE_FS | SIGCHLD, 0, NULL, NULL, 0);
    if (sharer == 0) {
        read(go[0], (char[1]){0}, 1);
        _exit(0);
    }
    printf("shared fchroot=%d\n", failed(fchroot(FAILFS_ROOT, 0)));
    write(go[1], "", 1);
    waitpid(sharer, NULL, 0);
    printf("alone fchroot=%d\n", failed(fchroot(FAILFS_ROOT, 0)));
    printf("nobody open absolute=%d\n", failed(open("/tmp", O_RDONLY)));
    printf("again=%d\n", failed(fchroot(FAILFS_ROOT, 0)));
    printf("nobody fchroot top=%d\n", failed(fchroot(top, 0)));
    printf("other negative=%d\n", failed(fchroot(-10005, 0)));
}

int main(void) {
    snprintf(base, sizeof base, "/tmp/failfs-root-%d", (int)getpid());
    char path[96], target[96];
    snprintf(path, sizeof path, "%s/f", base);
    if (mkdir(base, 0755) || chdir(base)) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    int fd = open(path, O_WRONLY | O_CREAT, 0644);
    if (fd < 0) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    close(fd);
    snprintf(target, sizeof target, "%s/f", base);
    if (symlink(target, "abs") || symlink("/", "slash") || symlink("f", "rel")) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    child(lookups);
    child(seen);
    child(as_nobody);
    unlink("abs");
    unlink("slash");
    unlink("rel");
    unlink(path);
    chdir("/");
    rmdir(base);
    return 0;
}
