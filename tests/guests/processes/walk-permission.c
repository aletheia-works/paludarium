/* The permissions that a relative path asks for: each folder on its way and
 * the file, from folders in file systems of several kinds, by a descriptor and
 * by the working folder, as root and as a user.
 *
 * All files it makes or changes are in a tmpfs of its own, in a mount namespace
 * of its own, and it ends at the first step of its preparation that fails. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define USER 1000

/* The folder of the tmpfs, which only this user may enter. */
static char dir[] = "/tmp/walk-permission-XXXXXX";
/* The program's own folder in it, where everything happens. */
static struct stat own;

/* The folders the paths start in: what is mounted at `on`, below the
 * program's own, the folder in it, and the way back to the program's own. */
static const struct {
    const char *source, *type, *folder, *back;
} starts[] = {
    {NULL, NULL, "", ".."},
    {NULL, NULL, "/in", "../.."},
    {"none", "tmpfs", "", ".."},
    {"proc", "proc", "", ".."},
    {"proc", "proc", "/sys/kernel", "../../.."},
    {"/proc/sys", NULL, "/kernel", "../.."},
    {"/dev", NULL, "", ".."},
};
static const char *names[] = {"shut/f", "shut/none", "open/f", "open/none", "private", "read", "shared", "none"};

static void must(const char *what, int failed) {
    if (!failed) return;
    printf("%s: %d\n", what, errno);
    fflush(stdout);
    _exit(1);
}
static int result(int got) { return got < 0 ? errno : 0; }
static int opened(int at, const char *path, int flags) {
    int fd = openat(at, path, flags, 0600);
    int why = result(fd);
    if (fd >= 0) close(fd);
    return why;
}
/* The errors of calls that take the file at `path` from `at`. */
static void row(int at, const char *back, const char *name) {
    char path[128];
    snprintf(path, sizeof path, "%s/%s", back, name);
    printf("%s: read %d", name, opened(at, path, O_RDONLY));
    printf(" write %d", opened(at, path, O_WRONLY));
    printf(" empty %d", opened(at, path, O_WRONLY | O_TRUNC));
    struct stat st;
    printf(" stat %d", result(fstatat(at, path, &st, 0)));
    printf(" access %d", result(faccessat(at, path, R_OK, 0)));
    printf(" chmod %d", result(fchmodat(at, path, 0644, 0)));
    int made = result(mkdirat(at, path, 0700));
    printf(" mkdir %d", made);
    if (!made) unlinkat(at, path, AT_REMOVEDIR);
    printf(" make %d", opened(at, path, O_WRONLY | O_CREAT | O_EXCL));
    printf(" remove %d\n", result(unlinkat(at, path, 0)));
}
/* The errors of calls that change nothing, for a file of the kernel's. */
static void kernels_row(int at, const char *name) {
    printf("%s: read %d", name, opened(at, name, O_RDONLY));
    printf(" keep times %d", opened(at, name, O_RDONLY | O_NOATIME));
    printf(" write %d", opened(at, name, O_WRONLY));
    printf(" only new %d", strcmp(name, "none") ? opened(at, name, O_RDONLY | O_CREAT | O_EXCL) : 0);
    struct stat st;
    printf(" stat %d", result(fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW)));
    printf(" access %d", result(faccessat(at, name, R_OK, 0)));
    printf(" to write %d\n", result(faccessat(at, name, W_OK, 0)));
}
static void make(const char *name, int mode) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    must(name, fd < 0 || fchmod(fd, (mode_t)mode) || close(fd));
}
static void files(void) {
    make("shut/f", 0666);
    make("open/f", 0600);
    make("private", 0600);
    make("read", 0644);
    make("shared", 0666);
}
static void become_user(void) {
    must("a user", setgroups(0, NULL) || setresgid(USER, USER, USER) || setresuid(USER, USER, USER));
    /* Its own files in /proc stay its own. */
    must("dumpable", prctl(PR_SET_DUMPABLE, 1, 0, 0, 0));
}
/* Where the rows start: `folder`, by a descriptor or as the working folder.
 * `back` leads from there to the program's own folder, or this ends. */
static int start(const char *folder, const char *back, int by_cwd) {
    int at = open(folder, O_RDONLY | O_DIRECTORY);
    must("open", at < 0);
    if (by_cwd) {
        must("fchdir", fchdir(at));
        at = AT_FDCWD;
    }
    struct stat led;
    must("stat", fstatat(at, back, &led, 0));
    errno = 0;
    must("the way back", led.st_dev != own.st_dev || led.st_ino != own.st_ino);
    return at;
}
static void ended(pid_t pid) {
    int status = 0;
    must("fork", pid < 0);
    must("wait", waitpid(pid, &status, 0) != pid);
    if (status) printf("ended with %#x\n", (unsigned)status);
}
static pid_t forked(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) alarm(20);
    return pid;
}
/* A user's own way to the kernel's files that a mount at `on` shows. The
 * descriptors are the process's own, so it makes the mounts itself. */
static void kernels(int by_cwd) {
    static const char *const of_proc[] = {".", "version", "self/comm", "self/environ", "sys/kernel/hostname", "none"};
    static const char *const of_dev[] = {".", "null", "none"};
    char numbers[2][32];
    int shut = open("private", O_RDONLY), wide = open("shared", O_RDONLY);
    must("files", shut < 0 || wide < 0);
    snprintf(numbers[0], sizeof numbers[0], "%d", shut);
    snprintf(numbers[1], sizeof numbers[1], "%d", wide);
    must("folders", mkdir("on/proc", 0755) || mkdir("on/dev", 0755) || mkdir("on/fd", 0755));
    must("proc", mount("proc", "on/proc", "proc", 0, NULL));
    must("dev", mount("/dev", "on/dev", NULL, MS_BIND, NULL));
    must("fd", mount("/proc/self/fd", "on/fd", NULL, MS_BIND, NULL));
    int proc = start("on/proc", "../..", 0), dev = start("on/dev", "../..", 0), fd = start("on/fd", "../..", 0);
    become_user();
    printf("- the kernel's files, by the %s\n", by_cwd ? "working folder" : "descriptor");
    /* The owner of `fd` is the one its last lookup by name found. */
    struct stat found;
    must("fd", stat("/proc/self/fd", &found));
    must("fchdir", by_cwd && fchdir(proc));
    for (size_t i = 0; i < sizeof of_proc / sizeof *of_proc; i++) kernels_row(by_cwd ? AT_FDCWD : proc, of_proc[i]);
    must("fchdir", by_cwd && fchdir(dev));
    for (size_t i = 0; i < sizeof of_dev / sizeof *of_dev; i++) kernels_row(by_cwd ? AT_FDCWD : dev, of_dev[i]);
    must("fchdir", by_cwd && fchdir(fd));
    fd = by_cwd ? AT_FDCWD : fd;
    kernels_row(fd, ".");
    printf("the private file's ");
    printf("number: read %d\n", opened(fd, numbers[0], O_RDONLY));
    printf("the shared file's ");
    printf("number: read %d\n", opened(fd, numbers[1], O_RDONLY));
    kernels_row(fd, "none");
}

int main(void) {
    alarm(20);
    umask(0);
    must("a mount namespace", unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    must("a folder", !mkdtemp(dir));
    if (mount("none", dir, "tmpfs", 0, "mode=700")) {
        printf("tmpfs: %d\n", errno);
        rmdir(dir);
        return 1;
    }
    must("chdir", chdir(dir) || mkdir("own", 0755) || chdir("own") || stat(".", &own));
    must("folders", mkdir("shut", 0700) || mkdir("open", 0777) || mkdir("on", 0755) || mkdir("on/in", 0755));
    for (size_t i = 0; i < sizeof starts / sizeof *starts; i++) {
        const char *source = starts[i].source, *type = starts[i].type;
        char folder[96];
        snprintf(folder, sizeof folder, "on%s", starts[i].folder);
        must("mount", source && mount(source, "on", type, type ? 0 : MS_BIND,
                                      type && !strcmp(type, "tmpfs") ? "mode=755" : NULL));
        for (int way = 0; way < 4; way++) {
            files();
            pid_t one = forked();
            if (one == 0) {
                int at = start(folder, starts[i].back, way & 1);
                if (way & 2) become_user();
                printf("- %s%s%s, user %d, by the %s\n", source ? source : "a folder", type ? " mounted" : "",
                       starts[i].folder, (int)getuid(), way & 1 ? "working folder" : "descriptor");
                for (size_t n = 0; n < sizeof names / sizeof *names; n++) row(at, starts[i].back, names[n]);
                fflush(stdout);
                _exit(0);
            }
            ended(one);
        }
        must("umount", source && umount2("on", MNT_DETACH));
    }
    for (int by_cwd = 0; by_cwd < 2; by_cwd++) {
        files();
        pid_t one = forked();
        if (one == 0) {
            /* In a tmpfs and a namespace that go with it. */
            must("mounts", unshare(CLONE_NEWNS) || mount("none", "on", "tmpfs", 0, "mode=755"));
            kernels(by_cwd);
            fflush(stdout);
            _exit(0);
        }
        ended(one);
    }
    must("the end", chdir("/") || umount2(dir, MNT_DETACH) || rmdir(dir));
    printf("the end\n");
    return 0;
}
