/* The permissions that a relative path asks for: each folder on its way and
 * the file, from folders in file systems of several kinds, by a descriptor and
 * by the working folder, as root and as a user. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define USER 1000

static char dir[] = "/tmp/walk-permission-XXXXXX";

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
static void make(const char *name, int mode) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || fchmod(fd, (mode_t)mode)) printf("cannot make %s: %d\n", name, errno);
    if (fd >= 0) close(fd);
}
static void files(void) {
    make("shut/f", 0666);
    make("open/f", 0600);
    make("private", 0600);
    make("read", 0644);
    make("shared", 0666);
}

int main(void) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mounts of its own: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir)) return 1;
    mkdir("shut", 0700);
    mkdir("open", 0777);
    mkdir("on", 0755);
    mkdir("on/in", 0755);
    for (size_t i = 0; i < sizeof starts / sizeof *starts; i++) {
        const char *source = starts[i].source, *type = starts[i].type;
        char on[64], folder[96];
        snprintf(on, sizeof on, "%s/on", dir);
        snprintf(folder, sizeof folder, "%s%s", on, starts[i].folder);
        if (source && mount(source, on, type, type ? 0 : MS_BIND, type && !strcmp(type, "tmpfs") ? "mode=755" : NULL))
            printf("mount: %d\n", errno);
        for (int way = 0; way < 4; way++) {
            files();
            fflush(stdout);
            pid_t one = fork();
            if (one == 0) {
                int at = open(folder, O_RDONLY | O_DIRECTORY);
                if (at < 0) printf("open: %d\n", errno);
                if (way & 1) {
                    if (fchdir(at)) printf("fchdir: %d\n", errno);
                    at = AT_FDCWD;
                }
                if (way & 2 && (setgroups(0, NULL) || setresgid(USER, USER, USER) || setresuid(USER, USER, USER)))
                    printf("cannot become a user: %d\n", errno);
                printf("- %s%s%s, user %d, by the %s\n", source ? source : "a folder", type ? " mounted" : "",
                       starts[i].folder, (int)getuid(), way & 1 ? "working folder" : "descriptor");
                for (size_t n = 0; n < sizeof names / sizeof *names; n++) row(at, starts[i].back, names[n]);
                fflush(stdout);
                _exit(0);
            }
            int ended = 0;
            if (waitpid(one, &ended, 0) != one || ended) printf("ended with %#x\n", (unsigned)ended);
        }
        if (source && umount2(on, MNT_DETACH)) printf("umount: %d\n", errno);
    }
    static const char *made[] = {"shut/f", "open/f", "private", "read", "shared"};
    for (size_t i = 0; i < sizeof made / sizeof *made; i++) unlink(made[i]);
    rmdir("on/in");
    rmdir("on");
    rmdir("open");
    rmdir("shut");
    if (chdir("/") || rmdir(dir)) printf("left something behind: %d\n", errno);
    printf("the end\n");
    return 0;
}
