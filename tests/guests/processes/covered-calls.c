/* Each call by a name from a folder that something was mounted on since:
   by the folder's descriptor and as the working directory. The two sides have
   a `name` of another size, and the covering one also `cover`, the covered one
   also `own`: what a call answers and which side it changed is printed. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/inotify.h>
#include <unistd.h>
#define B "/tmp/covered-calls"
static int e(long r) { return r < 0 ? errno : 0; }
static void put(const char *p, const char *t) { int f = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0755); if (f < 0 || write(f, t, strlen(t)) < 0) printf("put %s %d\n", p, errno); if (f >= 0) close(f); }
static int under = -1; /* a descriptor of the covered folder */
static void side(const char *which, int dir) {
    static const char *const n[] = {"name", "new", "dir", "sub", "link", "own", "cover", "gone"};
    printf(" %s[", which);
    for (int i = 0; i < 8; i++) {
        char p[64]; struct stat s;
        /* By the magic link, so that no name is looked up from the folder itself first. */
        snprintf(p, sizeof p, "/proc/self/fd/%d/%s", dir, n[i]);
        if (!lstat(p, &s)) printf("%s:%o:%d:%d ", n[i], s.st_mode, S_ISDIR(s.st_mode) ? 0 : (int)s.st_size, S_ISDIR(s.st_mode) ? 0 : (int)s.st_nlink);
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
static long call(int k, int d) {
    struct stat s; struct statfs f; char t[128]; unsigned long how[3] = {0, 0, 0}; long r; int fd;
    memset(&s, 0, sizeof s);
    switch (k) {
    case 0: r = e(fd = openat(d, "name", O_RDONLY)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 1: r = e(fstatat(d, "name", &s, 0)); printf(" size=%d", (int)s.st_size); return r;
    case 2: r = e(fd = openat(d, "new", O_CREAT | O_EXCL | O_WRONLY, 0644)); if (!r) close(fd); return r;
    case 3: return e(mkdirat(d, "dir", 0755));
    case 4: return e(unlinkat(d, "name", 0));
    case 5: return e(renameat(d, "name", d, "new"));
    case 6: return e(linkat(d, "name", d, "new", 0));
    case 7: return e(symlinkat("x", d, "new"));
    case 8: r = readlinkat(d, "link", t, sizeof t - 1); if (r >= 0) { t[r] = 0; printf(" to=%s", t); } return e(r);
    case 9: return e(fchmodat(d, "name", 0600, 0));
    case 10: return e(fchownat(d, "name", 0, 0, 0));
    case 11: return e(faccessat(d, "own", F_OK, 0));
    case 12: return e(faccessat(d, "cover", F_OK, 0));
    case 13: return e(utimensat(d, "name", NULL, 0));
    case 14: return e(mknodat(d, "new", S_IFIFO | 0644, 0));
    case 15: r = e(fd = openat(d, "sub/in", O_RDONLY)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 16: r = e(fd = openat(d, "sub/../name", O_RDONLY)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 17: r = e(fd = openat(d, "../dir/name", O_RDONLY)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 18: r = e(fd = openat(d, "./link", O_RDONLY)); if (!r) close(fd); return r;
    case 19: r = e(fd = openat(d, ".", O_RDONLY | O_DIRECTORY)); if (!r) { r = e(fstatat(fd, "own", &s, 0)); printf(" own by it=%ld", r); close(fd); r = 0; } return r;
    case 20: r = e(fd = openat(d, "..", O_RDONLY | O_DIRECTORY)); if (!r) { r = e(fstatat(fd, "dir/cover", &s, 0)); printf(" cover by it=%ld", r); close(fd); r = 0; } return r;
    case 21: r = e(fd = syscall(437, d, "name", how, 24)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 22: how[2] = 8; r = e(fd = syscall(437, d, "name", how, 24)); if (!r) { fstat(fd, &s); close(fd); } printf(" size=%d", (int)s.st_size); return r;
    case 23: { static struct { unsigned n; int type; char h[128]; } h = {128, 0, {0}}; int id = 0; return e(syscall(SYS_name_to_handle_at, d, "name", &h, &id, 0)); }
    case 24: { unsigned long w[32] = {0}, a[32] = {0}; r = e(syscall(SYS_statx, d, "", AT_EMPTY_PATH, 0x1000, a)); int q = e(syscall(SYS_statx, d, "name", 0, 0x1000, w)); printf(" statx=%d same mount=%d", q, w[18] == a[18]); return r; }
    case 25: r = e(fd = openat(d, "", O_RDONLY)); return r;
    case 26: return e(syscall(316, d, "name", d, "own", 2));
    case 27: r = e(fd = syscall(428, d, "sub", 1 | 0x80000)); if (!r) { r = e(fstatat(fd, "in", &s, 0)); printf(" in=%ld:%d", r, (int)s.st_size); close(fd); r = 0; } return r;
    case 28: r = e(fd = openat(d, ".", O_TMPFILE | O_RDWR, 0600)); if (!r) { r = e(linkat(fd, "", d, "new", AT_EMPTY_PATH)); close(fd); } return r;
    /* `..` at the root of a scoped walk, and a link from the root on the way. */
    case 29: case 30: { static const char *const p[] = {"../name", "sub/../../name", "../../sub/../../name", "/name", "../back", "back"};
        if (symlinkat("/name", d, "back") || symlink("/name", B "/dir/back")) printf(" link %d", errno);
        how[2] = k == 29 ? 0x10 : 8;
        for (int i = 0; i < 6; i++) { fd = syscall(437, d, p[i], how, 24); printf(" %s=%d", p[i], e(fd)); if (fd >= 0) { fstat(fd, &s); printf(":%d", (int)s.st_size); close(fd); } }
        return 0; }
    /* A handle, opened beside the folder. What it opens on the covering mount is
       not compared ("A file handle" in docs/guide/limitations.md). */
    case 31: { static struct { unsigned n; int type; char h[128]; } h; int id = 0; h.n = 128;
        r = e(syscall(SYS_name_to_handle_at, d, "name", &h, &id, 0));
        fd = syscall(SYS_open_by_handle_at, d, &h, O_RDONLY); printf(" open=%d", e(fd)); if (fd >= 0) { fstat(fd, &s); printf(":%d", (int)s.st_size); close(fd); }
        return r; }
    }
    return 0;
}
static int sized(int d, const char *p) { struct stat s; int f = openat(d, p, O_RDONLY); if (f < 0) return -errno; if (fstat(f, &s)) s.st_size = -1; close(f); return S_ISDIR(s.st_mode) ? 0 : (int)s.st_size; }
static void leads(int f) { char p[64], t[256]; snprintf(p, sizeof p, "/proc/self/fd/%d", f); long n = readlink(p, t, 255); printf(" %.*s", n < 0 ? 4 : (int)n, n < 0 ? "none" : t); }
/* Calls that take the working directory alone. */
static long here(int k) {
    char t[256]; struct stat s; struct statfs f; int fd; long r;
    memset(&s, 0, sizeof s);
    switch (k) {
    case 0: return e(truncate("name", 1));
    case 1: return e(chdir("sub")) ? errno : (r = e(stat("in", &s)), printf(" in=%d", (int)s.st_size), r);
    case 2: r = e(chdir(".")); printf(" own=%d", e(access("own", F_OK))); return r;
    case 3: r = e(chdir("..")); printf(" cover=%d", e(access("dir/cover", F_OK))); return r;
    case 4: r = syscall(SYS_getcwd, t, sizeof t); if (r >= 0) printf(" [%s]", t); return e(r);
    case 5: r = e(statfs("name", &f)); printf(" type=%lx", (unsigned long)f.f_type); return r;
    case 6: { struct sockaddr_un a = {AF_UNIX, "new"}; fd = socket(AF_UNIX, SOCK_STREAM, 0); r = e(bind(fd, (void *)&a, sizeof a)); close(fd); return r; }
    case 7: return e(setxattr("name", "user.a", "x", 1, 0));
    case 8: r = getxattr("name", "user.a", t, 9); return e(r);
    case 9: fd = inotify_init(); r = e(inotify_add_watch(fd, "own", IN_ALL_EVENTS)); close(fd); return r;
    case 10: { pid_t c = fork(); int st; if (!c) { execl("name", "name", (char *)0); _exit(errno); } waitpid(c, &st, 0); return WEXITSTATUS(st); }
    case 11: return e(rmdir("sub"));
    case 12: r = e(mount("t", "sub", "tmpfs", 0, 0)); if (!r) { printf(" umount=%d", e(umount("sub"))); } return r;
    /* What a name from such a root finds is not compared ("A folder that is
       covered" in docs/guide/limitations.md). */
    case 13: { int p = open("/proc/self", O_RDONLY | O_DIRECTORY); r = e(chroot(".")); if (!r) { printf(" cwd=%s", getcwd(t, sizeof t) ? t : "none"); long n = readlinkat(p, "root", t, 255); printf(" root=%.*s", n < 0 ? 4 : (int)n, n < 0 ? "none" : t); } return r; }
    case 14: { r = e(access("/proc/self/cwd/own", F_OK)); printf(" cover=%d", e(access("/proc/self/cwd/cover", F_OK))); return r; }
    case 15: { long n = readlink("/proc/self/cwd", t, 255); if (n >= 0) { t[n] = 0; printf(" [%s]", t); } return e(n); }
    case 16: r = e(umount2(".", MNT_DETACH)); return r;
    case 17: r = e(mount("t", ".", "tmpfs", 0, 0)); if (!r) printf(" own=%d", e(access("own", F_OK))); return r;
    /* The folder itself, by an empty path: its handle, then its attributes. */
    case 18: { static struct { unsigned n; int type; char h[128]; } h; unsigned long w[32] = {0}, a[32] = {0}; int id = 0;
        h.n = 128; r = e(syscall(SYS_name_to_handle_at, AT_FDCWD, "", &h, &id, AT_EMPTY_PATH));
        syscall(SYS_statx, AT_FDCWD, "name", 0, 0x1000, w); syscall(SYS_statx, AT_FDCWD, B "/dir", 0, 0x1000, a);
        printf(" its mount=%d cover's=%d", w[18] == (unsigned)id, a[18] == (unsigned)id);
        h.n = 128; h.type = 0; long q = e(syscall(SYS_name_to_handle_at, AT_FDCWD, "name", &h, &id, 0));
        fd = syscall(SYS_open_by_handle_at, AT_FDCWD, &h, O_RDONLY); printf(" name=%ld open=%d", q, e(fd));
        if (fd >= 0) { fstat(fd, &s); printf(" size=%d", (int)s.st_size); close(fd); } return r; }
    case 19: { char got[4] = "-"; struct { unsigned long value; unsigned size, flags; } x = {(unsigned long)"x", 1, 0}, y = {(unsigned long)got, 4, 0};
        r = e(syscall(463, AT_FDCWD, "", AT_EMPTY_PATH, "trusted.a", &x, 16)); long q = e(syscall(464, AT_FDCWD, "", AT_EMPTY_PATH, "trusted.a", &y, 16));
        printf(" get=%ld %c", q, got[0]); printf(" cover's=%d", e(getxattr(B "/dir", "trusted.a", got, 4))); return r; }
    /* In a mount that is then moved beneath the cover. */
    case 20: { if (mkdir(B "/third", 0755)) printf("third %d\n", errno); put(B "/third/name", "of the third"); put(B "/third/third", "x");
        fd = syscall(428, AT_FDCWD, B "/third", 1); r = e(fd); printf(" enter=%d", e(fchdir(fd)));
        printf(" beneath=%d", e(syscall(429, fd, "", AT_FDCWD, B "/dir", 0x204))); close(fd);
        printf(" stat=%d", e(stat("name", &s))); printf(" size=%d", (int)s.st_size);
        printf(" third=%d", e(access("third", F_OK))); printf(" up=%d", e(access("../dir/cover", F_OK)));
        unsigned long w[32] = {0}, a[32] = {0}; syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x1000, a); syscall(SYS_statx, AT_FDCWD, "name", 0, 0x1000, w);
        printf(" same mount=%d", w[18] == a[18]); return r; }
    /* The paths that are shown: of descriptors before and after their names move and go. */
    case 21: { int f[4] = {open("name", O_RDWR), open("sub/in", O_RDONLY), open("sub", O_RDONLY | O_DIRECTORY), open(".", O_RDONLY | O_DIRECTORY)};
        for (int i = 0; i < 4; i++) leads(f[i]);
        printf(" %d", e(rename("name", "new"))); printf(" %d", e(rename("sub", "dir")));
        for (int i = 0; i < 4; i++) leads(f[i]);
        printf(" %d", e(unlink("new"))); printf(" %d", e(unlink("dir/in"))); printf(" %d", e(rmdir("dir")));
        for (int i = 0; i < 4; i++) leads(f[i]);
        return 0; }
    /* The working directory renamed, from the folder and by another process. */
    case 22: { int d = open(".", O_RDONLY | O_DIRECTORY); r = e(chdir("sub")); printf(" %d", e(renameat(d, "sub", d, "dir")));
        printf(" %s", getcwd(t, sizeof t) ? t : "none"); printf(" in=%d", sized(AT_FDCWD, "in"));
        pid_t c = fork(); if (!c) _exit(e(renameat(d, "dir", d, "gone"))); int st; waitpid(c, &st, 0); printf(" %d", WEXITSTATUS(st));
        printf(" %s", getcwd(t, sizeof t) ? t : "none"); printf(" in=%d", sized(AT_FDCWD, "in"));
        if (fchdir(d)) printf(" back %d", errno);
        return r; }
    /* The links to it, by other names of the process. */
    case 23: { struct stat w; r = e(stat(".", &w)); static const char *const by[] = {"cwd", "task/%d/cwd"};
        for (int i = 0; i < 2; i++) { char q[64], l[128]; snprintf(q, sizeof q, by[i], getpid()); snprintf(l, sizeof l, "/proc/%d/%s", getpid(), q);
            printf(" stat=%d", e(stat(l, &s))); printf(" it=%d", s.st_ino == w.st_ino && s.st_dev == w.st_dev); int d = open(l, O_RDONLY | O_DIRECTORY); printf(" open=%d", e(d)); printf(" own=%d", e(faccessat(d, "own", F_OK, 0))); }
        return r; }
    case 24: { static char p[4096]; static const int n[] = {4000, 4070, 4076};
        for (int i = 0; i < 3; i++) { memset(p, '/', n[i]); p[0] = '.'; strcpy(p + n[i] - 4, "name"); printf(" %d", e(stat(p, &s))); printf(":%d", (int)s.st_size); }
        return 0; }
    case 25: { char b[4096]; int q = inotify_init1(IN_NONBLOCK); static const char *const p[] = {"..", ".", "sub", "name"};
        for (int i = 0; i < 4; i++) printf(" %d", inotify_add_watch(q, p[i], IN_ALL_EVENTS & ~(IN_ACCESS | IN_MODIFY | IN_CLOSE | IN_OPEN)));
        printf(" %d", e(chmod(".", 0711))); printf(" %d", e(chmod("sub", 0711))); printf(" %d", e(mkdir("new", 0755))); printf(" %d", e(rename("new", "sub/new"))); printf(" %d", e(unlink("name")));
        long n = read(q, b, sizeof b); for (char *x = b; x < b + n;) { struct inotify_event *v = (void *)x; printf(" %d", v->wd); printf(":%x", v->mask); printf(":%s", v->len ? v->name : ""); x += sizeof *v + v->len; }
        return n < 0 ? errno : 0; }
    case 26: { fd = open("name", O_RDONLY); r = e((long)mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0)); FILE *m = fopen("/proc/self/maps", "r"); char l[512];
        while (m && fgets(l, sizeof l, m)) if (strstr(l, "name")) { l[strcspn(l, "\n")] = 0; printf(" %s", strrchr(l, ' ') + 1); }
        return r; }
    /* A Landlock rule on the folder above allows it there too. */
    case 27: { unsigned long a = 0x14; struct { unsigned long allowed; int fd; } __attribute__((packed)) u = {0x14, open(B, O_PATH | O_DIRECTORY)};
        int q = syscall(444, &a, 8, 0); r = e(q); printf(" rule=%d", e(syscall(445, q, 1, &u, 0))); prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); printf(" held=%d", e(syscall(446, q, 0)));
        printf(" name=%d", sized(AT_FDCWD, "name")); printf(" in=%d", sized(AT_FDCWD, "sub/in")); printf(" new=%d", e(open("new", O_CREAT | O_WRONLY, 0644))); printf(" elsewhere=%d", e(open("/proc/self/stat", O_RDONLY)));
        return r; }
    case 28: { pid_t c = fork(); int st; fflush(stdout); if (!c) { execl("./prog", "prog", "itself", (char *)0); _exit(errno); } waitpid(c, &st, 0); return WEXITSTATUS(st); }
    }
    return 0;
}
/* What covers a folder above it, not the folder: `/dir` there is another one.
   A step back to the folder by `chdir("..")` and in a scoped `openat2` is not
   compared ("A folder that is covered" in docs/guide/limitations.md). */
static void below_another(int way, int k) {
    static const char *const p[] = {"name", "sub/in", "./name", "sub/../name", "sub/./../sub/in", "../dir/name", "../name", "../../covered-calls/dir/name", "own", "sub/../own", "cover"};
    char t[256]; struct stat s; int d = way ? AT_FDCWD : under;
    if (k == 0) for (int i = 0; i < 11; i++) { printf(" %s=%d", p[i], sized(d, p[i])); int r = e(fstatat(d, p[i], &s, 0)); printf(":%d", r ? -r : S_ISDIR(s.st_mode) ? 0 : (int)s.st_size); }
    if (k == 1) { int f = openat(d, "sub", O_RDONLY | O_DIRECTORY), u = openat(f, "..", O_RDONLY | O_DIRECTORY); printf(" in=%d", sized(f, "in")); printf(" up=%d", sized(f, "../name")); printf(" %d", sized(u, "name")); u = openat(d, "..", O_RDONLY | O_DIRECTORY); printf(" above=%d", sized(u, "dir/name")); }
    if (k == 2) { printf(" enter=%d", way ? e(chdir("sub")) : e(fchdir(openat(d, "sub", O_RDONLY | O_DIRECTORY)))); printf(" in=%d", sized(AT_FDCWD, "in")); printf(" up=%d", e(chdir(".."))); }
    if (k == 3) { snprintf(t, sizeof t, way ? "/proc/self/cwd/name" : "/proc/self/fd/%d/name", under); printf(" link=%d", sized(AT_FDCWD, t)); snprintf(t, sizeof t, way ? "/proc/self/cwd/sub/../name" : "/proc/self/fd/%d/sub/../name", under); printf(" up=%d", sized(AT_FDCWD, t)); }
    if (k == 4) { static const char *const q[] = {"sub/../../name", "../name", "/name"};
        for (int in = 0; in < 2; in++) for (int i = in ? 2 : 0; i < 3; i++) { unsigned long how[3] = {0, 0, in ? 0x10 : 8}; int f = syscall(437, d, q[i], how, 24); int r = e(f); if (f >= 0) { fstat(f, &s); r = -(int)s.st_size; close(f); } printf(" %s=%d", q[i], -r); } }
    if (k == 5) { printf(" new=%d", e(mkdirat(d, "sub/../new", 0755))); printf(" here=%d", e(fstatat(d, "new", &s, 0))); printf(" there=%d", e(stat(B "/dir/new", &s))); }
    if (k == 6) { long r = syscall(SYS_getcwd, t, sizeof t); printf(" cwd=%d", r > 0); if (r > 0) printf(" %s", t); }
}
/* The program from the covered folder: its own link, read and followed. */
static int itself(void) {
    char t[256]; struct stat s, w; long n = readlink("/proc/self/exe", t, 255);
    printf(" exe=%.*s", n < 0 ? 4 : (int)n, n < 0 ? "none" : t);
    printf(" stat=%d", e(stat("/proc/self/exe", &s))); printf(" prog=%d", e(stat("prog", &w))); printf(" it=%d", s.st_ino == w.st_ino && s.st_dev == w.st_dev);
    printf(" open=%d", e(open("/proc/self/exe", O_RDONLY)));
    return 0;
}
static void copy(const char *to) { static char b[1 << 16]; int f = open("/proc/self/exe", O_RDONLY), g = open(to, O_CREAT | O_WRONLY, 0755); long n; while ((n = read(f, b, sizeof b)) > 0) if (write(g, b, n) != n) printf("copy %d\n", errno); close(f); close(g); }
int main(int argc, char **argv) {
    static const char *const how[] = {"tmpfs", "bind"};
    setvbuf(stdout, 0, 2, 0); umask(022);
    if (argc > 1 && !strcmp(argv[1], "itself")) return itself();
    if (unshare(CLONE_NEWNS) || mount(0, "/", 0, MS_REC | MS_PRIVATE, 0)) printf("alone %d\n", errno);
    mkdir(B, 0755);
    for (int by = 0; by < 2; by++) for (int way = 0; way < 3; way++) for (int k = 0; k < (way == 2 ? 29 : 32); k++) {
        /* A child for each, as some change its root or working directory. */
        pid_t c = fork();
        if (!c) {
            if (mount("base", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755) || mkdir(B "/other", 0755)) printf("base %d\n", errno);
            fill(B "/dir", 0); fill(B "/other", 1);
            if (way == 2 && k == 28) copy(B "/dir/prog");
            under = open(B "/dir", O_RDONLY | O_DIRECTORY);
            if (chdir(B "/dir")) printf("enter %d\n", errno);
            if (by ? mount(B "/other", B "/dir", 0, MS_BIND, 0) : mount("over", B "/dir", "tmpfs", 0, 0)) printf("cover %d\n", errno);
            if (!by) fill(B "/dir", 1);
            int top = open(B "/dir", O_RDONLY | O_DIRECTORY);
            if (way) { close(under); }
            printf("%s, %s %d:", how[by], way == 0 ? "descriptor" : way == 1 ? "AT_FDCWD" : "directory", k);
            long r = way == 2 ? here(k) : call(k, way ? AT_FDCWD : under);
            printf(" = %ld", r);
            if (way == 0) side("covered", under);
            else if (way == 2 ? k != 1 && k != 3 && k != 13 && k != 27 : 1) { int d = open("/proc/self/cwd", O_RDONLY | O_DIRECTORY); side("covered", d); }
            /* Not after umount2 took the cover: a descriptor of a directory in a detached
               mount is used by its path here, which no longer leads there ("A detached
               mount's open files keep working" in docs/guide/limitations.md). */
            if (!(way == 2 && (k == 13 || k == 16 || k == 27))) side("cover", top);
            printf("\n");
            _exit(0);
        }
        int st; waitpid(c, &st, 0); if (st) printf("status %x\n", st);
        while (!umount2(B "/dir", MNT_DETACH)) ;
        while (!umount2(B, MNT_DETACH)) ;
    }
    for (int way = 0; way < 2; way++) for (int k = 0; k < 7; k++) {
        pid_t c = fork();
        if (!c) {
            if (mount("base", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755)) printf("base %d\n", errno);
            fill(B "/dir", 0);
            under = open(B "/dir", O_RDONLY | O_DIRECTORY);
            if (chdir(way ? B "/dir" : "/")) printf("enter %d\n", errno);
            if (mount("above", B, "tmpfs", 0, 0) || mkdir(B "/dir", 0755)) printf("above %d\n", errno);
            fill(B "/dir", 1);
            printf("above, %s %d:", way ? "AT_FDCWD" : "descriptor", k);
            below_another(way, k);
            printf("\n");
            _exit(0);
        }
        int st; waitpid(c, &st, 0); if (st) printf("status %x\n", st);
        while (!umount2(B, MNT_DETACH)) ;
    }
    printf("rmdir=%d\nend\n", e(rmdir(B)));
    return 0;
}
