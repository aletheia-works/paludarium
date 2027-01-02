/* A program run by a descriptor's link, as execve of /proc/self/fd/N and of
   /dev/fd/N and as execveat with an empty path, under a Landlock rule that
   lets what is below one directory run: once the file is renamed, its
   directory is, its first name or its last is gone, and the mount it is on is
   moved. Each row names the directory of the rule and gives each
   way's error. Runs as root, in a mount namespace of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { CREATE_RULESET = 444, ADD_RULE, RESTRICT_SELF };
enum { ACCESS_EXECUTE = 1, RULE_PATH_BENEATH = 1 };
struct path_rule {
    uint64_t allowed;
    int32_t parent;
} __attribute__((packed));

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static void copy(const char *to) {
    static char bytes[65536];
    int from = (int)need(open("/proc/self/exe", O_RDONLY | O_CLOEXEC), "the program");
    int into = (int)need(open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755), to);
    long n;
    while ((n = need(read(from, bytes, sizeof bytes), to)) > 0) need(write(into, bytes, (size_t)n), to);
    close(from);
    close(into);
}
/* Lets run what is below `dir` alone. */
static void allow(const char *dir) {
    uint64_t handled = ACCESS_EXECUTE;
    int rules = (int)need(syscall(CREATE_RULESET, &handled, sizeof handled, 0), "a ruleset");
    struct path_rule rule = {ACCESS_EXECUTE, (int)need(open(dir, O_PATH | O_CLOEXEC), dir)};
    need(syscall(ADD_RULE, rules, RULE_PATH_BENEATH, &rule, 0), "a rule");
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no new privileges");
    need(syscall(RESTRICT_SELF, rules, 0), "the domain");
}
static void row(const char *what, int fd, const char *dir) {
    printf("%s, a rule on %s:", what, dir);
    for (int way = 0; way < 3; way++) {
        fflush(stdout);
        pid_t child = (pid_t)need(fork(), "fork");
        if (!child) {
            char link[32], *argv[] = {"ran", NULL}, *envp[] = {NULL};
            allow(dir);
            snprintf(link, sizeof link, way ? "/dev/fd/%d" : "/proc/self/fd/%d", fd);
            if (way < 2)
                execve(link, argv, envp);
            else
                syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
            printf(" %d", errno);
            fflush(stdout);
            _exit(0);
        }
        int status;
        need(waitpid(child, &status, 0), "wait");
        if (status) printf(" status %x", status);
    }
    puts("");
}
static int held(const char *path) {
    return (int)need(open(path, O_PATH), path);
}

int main(int argc, char **argv) {
    if (argc && !strcmp(argv[0], "ran")) {
        printf(" ran");
        return 0;
    }
    char home[] = "/tmp/exec-by-link-XXXXXX";
    need(unshare(CLONE_NEWNS), "a mount namespace");
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "its mounts");
    need(mkdtemp(home) ? 0 : -1, "a directory");
    need(mount("t", home, "tmpfs", 0, NULL), "a file system");
    need(chdir(home), "it");
    static const char *const dirs[] = {"a", "a/in", "b", "m", "n"};
    for (unsigned i = 0; i < COUNT(dirs); i++) need(mkdir(dirs[i], 0755), dirs[i]);

    copy("a/p");
    int p = held("a/p");
    row("where it was", p, "a");
    row("where it was", p, "b");
    need(rename("a/p", "b/p"), "rename");
    row("renamed", p, "a");
    row("renamed", p, "b");

    copy("a/in/q");
    int q = held("a/in/q");
    need(rename("a/in", "b/in"), "rename");
    row("its directory renamed", q, "a");
    row("its directory renamed", q, "b");
    row("its directory renamed", q, "b/in");

    copy("a/l");
    int l = held("a/l");
    need(link("a/l", "b/l"), "link");
    row("with two names", l, "a");
    row("with two names", l, "b");
    need(unlink("a/l"), "unlink");
    row("its first name gone", l, "a");
    row("its first name gone", l, "b");
    need(unlink("b/l"), "unlink");
    row("both gone", l, "a");
    row("both gone", l, "b");
    row("both gone", l, ".");

    need(mount("t", "m", "tmpfs", 0, NULL), "a mount");
    need(mkdir("m/x", 0755), "a directory there");
    copy("m/x/r");
    int r = held("m/x/r");
    row("on a mount", r, "m/x");
    row("on a mount", r, "m");
    row("on a mount", r, ".");
    need(mount("m", "n", NULL, MS_MOVE, NULL), "a move");
    row("its mount moved", r, "n/x");
    row("its mount moved", r, "n");
    row("its mount moved", r, "m");
    row("its mount moved", r, ".");
    need(rename("n/x", "n/y"), "rename");
    row("and its directory renamed", r, "n/y");
    row("and its directory renamed", r, "m");
    row("and its directory renamed", r, ".");
    need(umount2("n", MNT_DETACH), "an unmount");

    /* On a mount of a part of the file system: what is above there counts, and
       not what is above it in the file system. */
    need(mount("b", "m", NULL, MS_BIND, NULL), "a bind");
    need(mkdir("b/deep", 0755), "a directory");
    need(mount("b/deep", "n", NULL, MS_BIND, NULL), "a bind");
    copy("b/deep/s");
    int s = held("n/s");
    row("by a bind", s, "n");
    row("by a bind", s, "b");
    row("by a bind", s, ".");
    need(mkdir("o", 0755), "a directory");
    need(mount("n", "o", NULL, MS_MOVE, NULL), "a move");
    row("its bind moved", s, "o");
    row("its bind moved", s, "b");
    row("its bind moved", s, "n");
    row("its bind moved", s, ".");
    puts("end");
    return 0;
}
