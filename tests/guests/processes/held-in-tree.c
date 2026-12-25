/* What open_tree and a bind make of a file held in a tree of open_tree, by the
   exe link of a program and by descriptors, before the tree is attached, after,
   and once it is unmounted, also while it is a working directory, and of one
   held in no tree: asked in the namespace
   it was made in, in another and at the limit of mount namespaces. Each result
   is 0 or the errno. Made in a user namespace of its own. What
   docs/guide/limitations.md lists as being implemented is left out: names in a
   tree once it is attached, its files as a source, and a descriptor whose name
   another link of the file took. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define T "/tmp/held-in-tree"
static int e(long r) { return r < 0 ? errno : 0; }
static void need(long r, const char *what) {
    if (r >= 0) return;
    printf("%s: %s\n", what, strerror(errno));
    fflush(stdout);
    _exit(1);
}
static void copy(const char *to) {
    static char b[65536];
    int in = open("/proc/self/exe", O_RDONLY), out = open(to, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    need(in, "in");
    need(out, "out");
    for (long n; (n = read(in, b, sizeof b)) > 0;) need(write(out, b, n), "write");
    close(in);
    close(out);
}
static int spawn(int shared) {
    return syscall(SYS_clone, SIGCHLD | (shared ? CLONE_FILES : 0), 0, 0, 0, 0);
}
static void root(void) {
    char line[1024], r[512], at[256];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %511s %255s", r, at) == 2 && !strcmp(at, T "/at")) printf("[%s]", r);
    if (f) fclose(f);
}
static int stage, change;
static void ask(const char *what, const char *path, long inode) {
    char link[256] = "";
    struct stat s = {0};
    int program = !strcmp(what, "exe"), renamed = change == 2 && !program && (stage == 0 || stage == 3);
    int named = stage == 0 || (stage == 3 && !renamed), source = !(stage == 1 && change == 0) && !renamed;
    printf("  %s:", what);
    if (named) {
        printf(" link=%d", e(readlink(path, link, 255)));
        printf("(%s)", link);
    }
    int tree = syscall(428, AT_FDCWD, path, 1);
    printf(" tree=%d", e(tree));
    if (tree >= 0) {
        fstat(tree, &s);
        printf(" same=%d", (long)s.st_ino == inode);
        int again = syscall(428, tree, "", 0x1001);
        printf(" again=%d", e(again));
        if (again >= 0) close(again);
        if (source) {
            printf(" attach=%d", e(syscall(429, tree, "", AT_FDCWD, T "/at", 4)));
            root();
            umount2(T "/at", MNT_DETACH);
        }
        close(tree);
    }
    printf(" ns=%d", e(syscall(428, AT_FDCWD, path, 2)));
    if (source) {
        printf(" bind=%d", e(mount(path, T "/at", NULL, MS_BIND, NULL)));
        root();
        umount2(T "/at", MNT_DETACH);
    }
    printf("\n");
}
static void all(const char *who, int child, int fd, int again, long inode) {
    char path[64];
    printf(" %s\n", who);
    snprintf(path, sizeof path, "/proc/%d/exe", child);
    ask("exe", path, inode);
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    ask("fd", path, inode);
    snprintf(path, sizeof path, "/proc/self/fd/%d", again);
    ask("reopened elsewhere", path, inode);
    fflush(stdout);
}
static void limit(const char *to) {
    int f = open("/proc/sys/user/max_mnt_namespaces", O_WRONLY);
    need(f, "limit");
    need(write(f, to, strlen(to)), "set limit");
    close(f);
}
static const char *stages[] = {"unattached", "attached", "unmounted", "in no tree", "unmounted and in use"}, *changes[] = {"kept", "removed", "made anew"};
static void put(const char *path, const char *text) {
    int f = open(path, O_WRONLY);
    need(f, path);
    need(write(f, text, strlen(text)), path);
    close(f);
}
static void alone(void) {
    need(unshare(CLONE_NEWUSER | CLONE_NEWNS), "unshare");
    put("/proc/self/setgroups", "deny");
    put("/proc/self/uid_map", "0 0 1");
    put("/proc/self/gid_map", "0 0 1");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mount("none", T, "tmpfs", 0, NULL), "tmpfs");
    mkdir(T "/d", 0755);
}
/* What each four of these give, with room for two copies: a copy of a removed
   file by its descriptor's link (f), one of the last copy (c), that copy opened
   again (o) and kept, the first copy closed (x) and the last (y). */
static void turns(void) {
    static const char does[] = "fcoxy";
    char path[64];
    alone();
    int fd = open(T "/d/f", O_CREAT | O_RDWR, 0644);
    need(fd, "file");
    need(unlink(T "/d/f"), "unlink");
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    limit("3");
    for (int turn = 0; turn < 625; turn++) {
        int copies[4], opened[4], n = 0, o = 0;
        if (turn % 25 == 0) printf("%c%c:", does[turn / 125], does[turn / 25 % 5]);
        printf(" ");
        for (int i = 0, left = turn, by = 125; i < 4; i++, left %= by, by /= 5) {
            char what = does[left / by], link[64];
            int got;
            if (what == 'f' || (what == 'c' && !n)) {
                got = syscall(428, AT_FDCWD, path, 1);
                printf("%d", e(got));
                if (got >= 0) copies[n++] = got;
            } else if (what == 'c') {
                got = syscall(428, copies[n - 1], "", 0x1001);
                printf("%d", e(got));
                if (got >= 0) copies[n++] = got;
            } else if (what == 'o' && n) {
                snprintf(link, sizeof link, "/proc/self/fd/%d", copies[n - 1]);
                got = open(link, O_RDONLY);
                printf("%d", e(got));
                if (got >= 0) opened[o++] = got;
            } else if (what == 'x' && n) {
                close(copies[0]);
                n--;
                for (int k = 0; k < n; k++) copies[k] = copies[k + 1];
            } else if (what == 'y' && n) {
                close(copies[--n]);
            }
            printf("%s", i < 3 ? "," : "");
        }
        while (n) close(copies[--n]);
        while (o) close(opened[--o]);
        if (turn % 25 == 24) printf("\n");
    }
}
static void one(int s, int a) {
    stage = s;
    change = a;
    alone();
    mkdir(T "/to", 0755);
    copy(T "/d/prog");
    need(link(T "/d/prog", T "/d/keep"), "link");
    close(open(T "/at", O_CREAT | O_WRONLY, 0644));
    int tree = s == 3 ? open(T "/d", O_PATH) : syscall(428, AT_FDCWD, T "/d", 1), ready[2], status;
    need(tree, "tree");
    need(pipe(ready), "pipe");
    int fd = openat(tree, "prog", O_PATH);
    need(fd, "open");
    struct stat st;
    fstat(fd, &st);
    pid_t child = fork();
    if (!child) {
        char at[16];
        snprintf(at, sizeof at, "%d", ready[1]);
        char *args[] = {"prog", at, NULL}, *env[] = {NULL};
        need(syscall(322, tree, "prog", args, env, 0), "execveat");
    }
    char b;
    close(ready[1]);
    if (read(ready[0], &b, 1) != 1) {
        printf("not run\n");
        return;
    }
    if (s != 0 && s != 3) need(syscall(429, tree, "", AT_FDCWD, T "/to", 4), "attach");
    if (a) need(unlink(T "/d/prog"), "unlink");
    if (a == 2) need(link(T "/d/keep", T "/d/prog"), "link again");
    if (s == 4) need(chdir(T "/to"), "chdir");
    if (s == 2 || s == 4) need(umount2(T "/to", MNT_DETACH), "umount");
    int pid = spawn(1);
    if (!pid) {
        char path[64];
        need(unshare(CLONE_NEWNS), "unshare again");
        snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
        int got = open(path, O_PATH);
        _exit(got < 0 ? 0 : got);
    }
    waitpid(pid, &status, 0);
    int again = WEXITSTATUS(status);
    all("its namespace", child, fd, again, st.st_ino);
    if (!(pid = spawn(0))) {
        need(unshare(CLONE_NEWNS), "unshare again");
        all("another namespace", child, fd, again, st.st_ino);
        _exit(0);
    }
    waitpid(pid, &status, 0);
    limit("0");
    all("at the limit", child, fd, again, st.st_ino);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
}
int main(int argc, char **argv) {
    /* As the program in the tree, whose caller names it so: the harness gives
       this one an argument too. */
    if (argc > 1 && !strcmp(argv[0], "prog")) {
        need(write(atoi(argv[1]), "x", 1), "ready");
        for (;;) pause();
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    mkdir(T, 0755);
    for (int s = 0; s < 5; s++) for (int a = 0; a < 3; a++) {
        printf("%s, %s\n", stages[s], changes[a]);
        fflush(stdout);
        pid_t pid = fork();
        int status;
        if (!pid) {
            one(s, a);
            fflush(stdout);
            _exit(0);
        }
        waitpid(pid, &status, 0);
        if (status) printf("status=%x\n", status);
    }
    printf("turns\n");
    fflush(stdout);
    pid_t last = fork();
    if (!last) {
        turns();
        fflush(stdout);
        _exit(0);
    }
    int ended;
    waitpid(last, &ended, 0);
    if (ended) printf("status=%x\n", ended);
    rmdir(T);
    printf("end\n");
    return 0;
}
