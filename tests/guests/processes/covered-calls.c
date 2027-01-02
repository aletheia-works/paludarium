/* Calls by a name from a folder that something was mounted on since: by the
   folder's descriptor and as the working directory. The two sides have a
   `name` of another size, the covering one also `cover` and the covered one
   also `own`: what a call answers and which side it changed is printed. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define B "/tmp/covered-calls"
#define CALLS 24
static int e(long r) { return r < 0 ? errno : 0; }
static void put(const char *p, const char *t) {
    int f = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (f < 0 || write(f, t, strlen(t)) < 0) printf("put %s %d\n", p, errno);
    if (f >= 0) close(f);
}
/* What a folder holds, by names from `dir` or below the path `at`. */
static void side(const char *which, int dir, const char *at) {
    static const char *const n[] = {"name", "new", "dir", "sub", "link", "own", "cover", "prog"};
    printf(" %s[", which);
    for (int i = 0; i < 8; i++) {
        char p[128]; struct stat s;
        snprintf(p, sizeof p, "%s%s", at, n[i]);
        if (fstatat(dir, p, &s, AT_SYMLINK_NOFOLLOW)) continue;
        int file = !S_ISDIR(s.st_mode) && i != 7;
        printf("%s:%o:%d:%d ", n[i], s.st_mode, file ? (int)s.st_size : 0, file ? (int)s.st_nlink : 0);
    }
    printf("]");
}
static void fill(const char *d, int cover) {
    char p[128];
#define P(n) (snprintf(p, sizeof p, "%s/%s", d, n), p)
    put(P("name"), cover ? "the covering one" : "own");
    if (mkdir(P("sub"), cover ? 0700 : 0755)) printf("sub %d\n", errno);
    put(P("sub/in"), cover ? "covering" : "ow");
    put(P(cover ? "cover" : "own"), "x");
    if (symlink(cover ? "cover" : "own", P("link"))) printf("link %d\n", errno);
}
static int sized(int d, const char *p) {
    struct stat s; int f = openat(d, p, O_RDONLY);
    if (f < 0) return -errno;
    if (fstat(f, &s)) s.st_size = -1;
    close(f);
    return (int)s.st_size;
}
/* The status a child ends with, which runs `run` and tells its error. */
static int child(int (*run)(int), int d) {
    int st; pid_t c = fork();
    if (!c) _exit(run(d));
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}
static int as_nobody(int d) {
    if (setgid(65534) || setuid(65534)) return 254;
    int r = sized(d, "sub/in");
    return r < 0 ? -r : 100 + r;
}
static int run_it(int d) {
    char *const argv[] = {"prog", "ran", 0}, *const none[] = {0};
    syscall(SYS_execveat, d, "prog", argv, none, 0);
    return errno;
}
static long call(int k, int d) {
    struct stat s; char t[128]; long r; int fd;
    memset(&s, 0, sizeof s);
    switch (k) {
    case 0: r = sized(d, "name"); printf(" size=%ld", r); return r < 0 ? -r : 0;
    case 1: r = e(fstatat(d, "name", &s, 0)); printf(" size=%d", (int)s.st_size); return r;
    case 2: r = e(fd = openat(d, "new", O_CREAT | O_EXCL | O_WRONLY, 0644)); if (!r) close(fd); return r;
    case 3: return e(mkdirat(d, "dir", 0755));
    case 4: return e(unlinkat(d, "name", 0));
    case 5: return e(symlinkat("x", d, "new"));
    case 6: r = readlinkat(d, "link", t, sizeof t - 1); if (r >= 0) { t[r] = 0; printf(" to=%s", t); } return e(r);
    case 7: return e(fchmodat(d, "name", 0600, 0));
    case 8: return e(faccessat(d, "own", F_OK, 0));
    case 9: return e(faccessat(d, "cover", F_OK, 0));
    case 10: r = e(fd = openat(d, "name", O_WRONLY | O_TRUNC)); if (!r) close(fd); return r;
    case 11: r = sized(d, "sub/in"); printf(" size=%ld", r); return r < 0 ? -r : 0;
    case 12: r = sized(d, "sub/../name"); printf(" size=%ld", r); return r < 0 ? -r : 0;
    case 13: r = sized(d, "../dir/name"); printf(" size=%ld", r); return r < 0 ? -r : 0;
    case 14: r = e(fd = openat(d, "./link", O_RDONLY)); if (!r) close(fd); return r;
    case 15: r = e(fd = openat(d, ".", O_RDONLY | O_DIRECTORY)); if (!r) printf(" own by it=%d", e(fstatat(fd, "own", &s, 0))); return r;
    case 16: r = e(fd = openat(d, "..", O_RDONLY | O_DIRECTORY)); if (!r) printf(" cover by it=%d", e(fstatat(fd, "dir/cover", &s, 0))); return r;
    case 17:
        r = d == AT_FDCWD ? e(chdir("sub")) : e(fchdir(openat(d, "sub", O_RDONLY | O_DIRECTORY)));
        printf(" in=%d", sized(AT_FDCWD, "in")); printf(" up=%d", e(chdir(".."))); printf(" name=%d", sized(AT_FDCWD, "name"));
        return r;
    case 18:
        r = d == AT_FDCWD ? e(chdir(".")) : (e(chdir("/")), e(fchdir(d)));
        printf(" own=%d", e(access("own", F_OK))); printf(" cover=%d", e(access("cover", F_OK))); printf(" name=%d", sized(AT_FDCWD, "name"));
        return r;
    case 19: r = syscall(SYS_getcwd, t, sizeof t); if (r >= 0) printf(" [%s]", t); return e(r);
    /* The covering `sub` is searched by its owner alone, the covered one by all. */
    case 20: return child(as_nobody, d);
    /* Only the covered folder has the program. */
    case 21: return child(run_it, d);
    case 22: return e(mknodat(d, "new", S_IFIFO | 0644, 0));
    case 23: r = e(fstatat(d, "link", &s, 0)); printf(" size=%d", (int)s.st_size); return r;
    }
    return -1;
}
/* A cover on the folder above: each name is looked up from the folder below it. */
static void below_another(int d) {
    static const char *const p[] = {"name", "sub/in", "./name", "sub/../name", "sub/./../sub/in", "../dir/name", "../name", "../../covered-calls/dir/name", "own", "sub/../own", "cover"};
    struct stat s;
    for (int i = 0; i < 11; i++) {
        printf(" %s=%d", p[i], sized(d, p[i]));
        int r = e(fstatat(d, p[i], &s, 0));
        printf(":%d", r ? -r : S_ISDIR(s.st_mode) ? 0 : (int)s.st_size);
    }
}
static void copy(const char *to) {
    static char b[1 << 16];
    int f = open("/proc/self/exe", O_RDONLY), g = open(to, O_CREAT | O_WRONLY, 0755); long n;
    while ((n = read(f, b, sizeof b)) > 0) if (write(g, b, n) != n) printf("copy %d\n", errno);
    close(f); close(g);
}
int main(int argc, char **argv) {
    static const char *const how[] = {"tmpfs", "bind"};
    setvbuf(stdout, 0, 2, 0); umask(022);
    if (argc > 1 && !strcmp(argv[1], "ran")) return 77;
    if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0)) printf("alone %d\n", errno);
    mkdir(B, 0755);
    int rows = 0;
    for (int by = 0; by < 2; by++) for (int way = 0; way < 2; way++) for (int k = 0; k < CALLS; k++) {
        /* A child for each, as some change its working directory. */
        pid_t c = fork();
        if (!c) {
            if (mount("base", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755) || mkdir(B "/other", 0755)) printf("base %d\n", errno);
            fill(B "/dir", 0); fill(B "/other", 1);
            if (k == 21) copy(B "/dir/prog");
            int under = open(B "/dir", O_RDONLY | O_DIRECTORY);
            if (chdir(B "/dir")) printf("enter %d\n", errno);
            if (by ? mount(B "/other", B "/dir", 0, MS_BIND, 0) : mount("over", B "/dir", "tmpfs", 0, 0)) printf("cover %d\n", errno);
            if (!by) fill(B "/dir", 1);
            printf("%s, %s %d:", how[by], way ? "AT_FDCWD" : "descriptor", k);
            long r = call(k, way ? AT_FDCWD : under);
            printf(" = %ld", r);
            side("covered", under, ""); side("cover", AT_FDCWD, B "/dir/");
            printf("\n");
            _exit(0);
        }
        int st; waitpid(c, &st, 0); if (st) printf("status %x\n", st); else rows++;
        while (!umount2(B "/dir", MNT_DETACH)) ;
        while (!umount2(B, MNT_DETACH)) ;
    }
    for (int way = 0; way < 2; way++) {
        pid_t c = fork();
        if (!c) {
            if (mount("base", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755)) printf("base %d\n", errno);
            fill(B "/dir", 0);
            int under = open(B "/dir", O_RDONLY | O_DIRECTORY);
            if (chdir(way ? B "/dir" : "/")) printf("enter %d\n", errno);
            if (mount("above", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755)) printf("above %d\n", errno);
            fill(B "/dir", 1);
            printf("above, %s:", way ? "AT_FDCWD" : "descriptor");
            below_another(way ? AT_FDCWD : under);
            printf("\n");
            _exit(0);
        }
        int st; waitpid(c, &st, 0); if (st) printf("status %x\n", st); else rows++;
        while (!umount2(B, MNT_DETACH)) ;
    }
    /* Every row ran: one that did not would be missing on both sides alike. */
    printf("rows=%d of %d\nrmdir=%d\nend\n", rows, 4 * CALLS + 2, e(rmdir(B)));
    return 0;
}
