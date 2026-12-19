/* A working directory in failfs, new in Linux master (cdf930a00949):
   fchdir(FD_FAILFS_ROOT) moves it there, for any caller, and every lookup
   from it, "." and ".." too, fails with EOPNOTSUPP, as do the calls that
   take it as their file with AT_EMPTY_PATH. getcwd names it as
   unreachable, and /proc/<pid>/cwd reads "failfs:/" but leads nowhere.
   Absolute paths and directory descriptors work as before, and chdir or
   fchdir leaves it. Each change is made in a child; one runs as nobody. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { FAILFS_ROOT = -10004, NOBODY = 65534 };
enum { FCHMODAT2 = 452, GETXATTRAT = 464, OPENAT2 = 437 };

static char base[64];

/* 0, or the error of the call that gave `result`. */
static int failed(long result) { return result < 0 ? errno : 0; }

/* The working directory as the getcwd call gives it, with the test's
   directory, whose name holds the pid, as "base", or its error. The call
   itself, as musl's getcwd refuses a name that does not start with a
   slash. */
static void cwd(const char *label) {
    char text[PATH_MAX];
    if (syscall(SYS_getcwd, text, sizeof text) >= 0)
        printf("%s getcwd=%s\n", label, strcmp(text, base) ? text : "base");
    else printf("%s getcwd errno=%d\n", label, errno);
}

/* What the link at `path` reads, or its error. */
static void link_text(const char *label, const char *path) {
    char text[PATH_MAX];
    ssize_t n = readlink(path, text, sizeof text - 1);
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

/* The calls that look a name up from the working directory, or take it
   as their file. */
static void lookups(void) {
    struct stat st;
    struct statfs sf;
    char handle[128] = {0}, statx_buffer[256];
    int mount_id;
    int entered = failed(fchdir(FAILFS_ROOT));
    printf("fchdir=%d\n", entered);
    /* A kernel without failfs leaves the working directory where it was,
       which the calls below would change, and after chdir("..") its
       parent, /tmp: the run stops there. */
    if (entered) return;
    cwd("in failfs");
    printf("open .=%d\n", failed(open(".", O_RDONLY)));
    printf("open ..=%d\n", failed(open("..", O_RDONLY)));
    printf("open name=%d\n", failed(open("f", O_RDONLY)));
    printf("open path .=%d\n", failed(open(".", O_PATH)));
    printf("create=%d\n", failed(open("new", O_WRONLY | O_CREAT, 0644)));
    printf("stat .=%d\n", failed(stat(".", &st)));
    printf("lstat name=%d\n", failed(lstat("f", &st)));
    printf("access .=%d\n", failed(access(".", F_OK)));
    printf("mkdir=%d\n", failed(mkdir("d", 0755)));
    printf("unlink=%d\n", failed(unlink("f")));
    printf("symlink=%d\n", failed(symlink("f", "l")));
    printf("readlink name=%d\n", failed(readlink("l", (char[8]){0}, 8)));
    printf("statfs .=%d\n", failed(statfs(".", &sf)));
    printf("chdir .=%d\n", failed(chdir(".")));
    printf("chdir ..=%d\n", failed(chdir("..")));
    printf("empty fstatat=%d\n", failed(fstatat(AT_FDCWD, "", &st, AT_EMPTY_PATH)));
    printf("empty statx=%d\n",
           failed(syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, statx_buffer)));
    printf("empty fchmodat2=%d\n", failed(syscall(FCHMODAT2, AT_FDCWD, "", 0755, AT_EMPTY_PATH)));
    printf("empty fchownat=%d\n", failed(syscall(SYS_fchownat, AT_FDCWD, "", -1, -1, AT_EMPTY_PATH)));
    *(unsigned *)handle = sizeof handle - 8;
    printf("empty name_to_handle_at=%d\n",
           failed(syscall(SYS_name_to_handle_at, AT_FDCWD, "", handle, &mount_id, AT_EMPTY_PATH)));
    struct { unsigned long value; unsigned size, flags; } args = {0, 0, 0};
    printf("empty getxattrat=%d\n",
           failed(syscall(GETXATTRAT, AT_FDCWD, "", AT_EMPTY_PATH, "user.x", &args, sizeof args)));
    struct { unsigned long long flags, mode, resolve; } how = {O_RDONLY, 0, 0};
    printf("openat2 name=%d\n", failed(syscall(OPENAT2, AT_FDCWD, "f", &how, sizeof how)));
    int notify = inotify_init1(IN_CLOEXEC);
    printf("inotify .=%d\n", failed(inotify_add_watch(notify, ".", IN_ALL_EVENTS)));
    struct sockaddr_un name = {.sun_family = AF_UNIX};
    strcpy(name.sun_path, "sock");
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    printf("bind name=%d\n", failed(bind(s, (struct sockaddr *)&name, sizeof name)));
    printf("connect name=%d\n", failed(connect(s, (struct sockaddr *)&name, sizeof name)));
    printf("execve name=%d\n", failed(execve("f", (char *[]){"f", NULL}, (char *[]){NULL})));
    link_text("own cwd", "/proc/self/cwd");
    printf("open own cwd=%d\n", failed(open("/proc/self/cwd", O_RDONLY)));
    printf("open own cwd path=%d\n", failed(open("/proc/self/cwd", O_PATH)));
    printf("stat own cwd=%d\n", failed(stat("/proc/self/cwd", &st)));
    printf("open own cwd name=%d\n", failed(open("/proc/self/cwd/f", O_RDONLY)));
    /* Absolute paths and directory descriptors are unchanged. */
    char path[96];
    snprintf(path, sizeof path, "%s/f", base);
    printf("absolute=%d\n", failed(stat(path, &st)));
    int dir = open(base, O_RDONLY | O_DIRECTORY);
    printf("from a descriptor=%d\n", failed(fstatat(dir, "f", &st, 0)));
    printf("dotdot from a descriptor=%d\n", failed(fstatat(dir, "..", &st, 0)));
    /* A child of fork keeps it. */
    fflush(stdout);
    if (fork() == 0) {
        cwd("forked");
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);
    /* fchdir and chdir leave it. */
    printf("fchdir out=%d\n", failed(fchdir(dir)));
    cwd("after fchdir");
    printf("again=%d\n", failed(fchdir(FAILFS_ROOT)));
    printf("chdir out=%d\n", failed(chdir(base)));
    cwd("after chdir");
    printf("open after=%d\n", failed(open("f", O_RDONLY) < 0 ? -1 : 0));
}

/* Another process's link to it. */
static void seen(void) {
    int ready[2], done[2];
    if (pipe(ready) || pipe(done)) return;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fchdir(FAILFS_ROOT);
        write(ready[1], "", 1);
        read(done[0], (char[1]){0}, 1);
        _exit(0);
    }
    read(ready[0], (char[1]){0}, 1);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/cwd", (int)pid);
    link_text("other's cwd", path);
    printf("open other's cwd=%d\n", failed(open(path, O_RDONLY)));
    write(done[1], "", 1);
    waitpid(pid, NULL, 0);
}

/* Any caller may enter it; another negative number is no descriptor. */
static void as_nobody(void) {
    if (setgid(NOBODY) || setuid(NOBODY)) {
        printf("nobody setuid errno=%d\n", errno);
        return;
    }
    printf("nobody fchdir=%d\n", failed(fchdir(FAILFS_ROOT)));
    cwd("nobody");
    printf("other negative=%d\n", failed(fchdir(-10005)));
}

int main(void) {
    snprintf(base, sizeof base, "/tmp/failfs-cwd-%d", (int)getpid());
    char path[96];
    snprintf(path, sizeof path, "%s/f", base);
    if (mkdir(base, 0755) || chdir(base)) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    int fd = open(path, O_WRONLY | O_CREAT, 0755);
    if (fd < 0) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    close(fd);
    child(lookups);
    child(seen);
    child(as_nobody);
    unlink(path);
    chdir("/");
    rmdir(base);
    return 0;
}
