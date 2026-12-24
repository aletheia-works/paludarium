/* Who may open the files the kernel makes in /dev and /proc, and how: as
   root and as a user, then on read-only mounts of /proc. Prints the error
   of each open, 0 for one that succeeds. */
#define _GNU_SOURCE
/* How an open goes, and what it gives. */
#include <fcntl.h>
#include <errno.h>
/* Namespaces and mounts. */
#include <sched.h>
/* mount */
#include <sys/mount.h>
/* Users and processes. */
#include <grp.h>
#include <unistd.h>
/* What a child came to. */
#include <sys/wait.h>
/* Output and directories. */
#include <stdio.h>
/* mkdir and chmod */
#include <sys/stat.h>
/* mkdtemp */
#include <stdlib.h>

static const struct { int flags; const char *name; } ways[] = {
    {O_RDONLY, "r"}, {O_WRONLY, "w"}, {O_RDWR, "rw"}, {O_RDONLY | O_TRUNC, "r+cut"},
    {O_RDWR | O_TRUNC, "rw+cut"}, {O_PATH, "path"},
    {O_WRONLY | O_NOFOLLOW, "w+itself"}, {O_RDONLY | O_TRUNC | O_NOFOLLOW, "r+cut+itself"},
    {O_WRONLY | O_DIRECTORY, "w+dir"}, {O_RDONLY | O_TRUNC | O_DIRECTORY, "r+cut+dir"},
};

static void attempt(const char *shown, const char *path) {
    printf("  %s", shown);
    for (size_t i = 0; i < sizeof ways / sizeof *ways; i++) {
        int fd = open(path, ways[i].flags | O_NOCTTY);
        int refused = fd < 0 ? errno : 0;
        printf(" %s=%d", ways[i].name, refused);
        if (!refused) close(fd);
    }
    puts("");
}

static void files_of(const char *proc) {
    static const char *const names[] = {
        "", "self", "self/fd", "self/fdinfo", "self/task", "self/comm", "self/status", "uptime", "mounts",
        "sys/kernel", "sys/kernel/ostype", "sys/kernel/domainname",
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char at[80];
        sprintf(at, "%s/%s", proc, names[i]);
        attempt(names[i], at);
    }
}

/* Runs `what` as root, then in a child that is nobody. */
static void both(const char *title, void (*what)(const char *), const char *with) {
    printf("%s, root\n", title);
    what(with);
    printf("%s, user\n", title);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(9);
        what(with);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    if (child < 0 || waitpid(child, &status, 0) != child || status) {
        printf("child: %#x\n", status);
        exit(4);
    }
}

static void devices(const char *slave) {
    attempt("slave", slave);
    attempt("/dev", "/dev");
    attempt("/dev/fd", "/dev/fd");
    attempt("/dev/pts", "/dev/pts");
    attempt("/dev/null", "/dev/null");
}

int main(void) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", "", MS_PRIVATE | MS_REC, "")) return 1;
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) || unlockpt(master)) return 2;
    both("devices", devices, ptsname(master));
    both("/proc", files_of, "/proc");
    /* The rest in the new PID namespace, whose proc is its own. */
    fflush(stdout);
    if (unshare(CLONE_NEWPID)) return 5;
    pid_t init = fork();
    if (init) {
        int status = -1;
        if (init < 0 || waitpid(init, &status, 0) != init || status) return 6;
        puts("the end");
        return 0;
    }
    char at[] = "/tmp/kernel-opens-XXXXXX";
    if (!mkdtemp(at) || chmod(at, 0755) || mount("proc", at, "proc", 0, "")) return 3;
    printf("mount read-only: %d\n", mount("", at, "", MS_REMOUNT | MS_BIND | MS_RDONLY, "") ? errno : 0);
    both("read-only mount", files_of, at);
    printf("superblock read-only: %d\n", mount("", at, "", MS_REMOUNT | MS_RDONLY, "") ? errno : 0);
    both("read-only superblock", files_of, at);
    umount(at);
    rmdir(at);
    fflush(stdout);
    _exit(0);
}
