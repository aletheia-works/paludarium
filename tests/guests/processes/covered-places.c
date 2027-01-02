/* A directory that something is mounted on since stays what it is for whoever
   has it: for a call with two names, for the watches of inotify, as a root, and
   by the links of /proc to it. The covered side and the cover have files of the
   same names and of other texts. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define B "/tmp/covered-places"
static int e(long r) { return r < 0 ? errno : 0; }
/* One result at a time, so that the calls are made in the order they are in. */
static void tell(const char *what, int error) { printf(" %s=%d", what, error); }
static void line(const char *what) { printf("%s\n", what); }
static void put(const char *p, const char *t) {
    int f = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (f < 0 || write(f, t, strlen(t)) < 0) printf("put %s %d\n", p, errno);
    if (f >= 0) close(f);
}
static void text(const char *what, int dir, const char *name) {
    char t[32] = "";
    int f = openat(dir, name, O_RDONLY);
    if (f < 0) { printf(" %s:%d", what, errno); return; }
    long n = read(f, t, sizeof t - 1);
    printf(" %s:%s", what, n < 0 ? "unread" : t);
    close(f);
}
static void cover(const char *at, const char *from) {
    printf("%s: %d\n", from ? "bind" : "tmpfs",
           e(from ? mount(from, at, 0, MS_BIND, 0) : mount("t", at, "tmpfs", 0, 0)));
    char p[128];
    snprintf(p, sizeof p, "%s/f", at); put(p, "cover");
    snprintf(p, sizeof p, "%s/s", at); mkdir(p, 0700);
    snprintf(p, sizeof p, "%s/s/f", at); put(p, "cover in s");
}
static void fresh(void) {
    umount2(B, MNT_DETACH);
    mkdir(B, 0755);
    if (mount("t", B, "tmpfs", 0, 0)) printf("mount %d\n", errno);
    const char *dirs[] = {"a", "a/s", "a/m", "b", "c", "a/proc"};
    for (int i = 0; i < 6; i++) { char p[64]; snprintf(p, sizeof p, B "/%s", dirs[i]); mkdir(p, 0755); }
    put(B "/a/f", "below"); put(B "/a/s/f", "below in s"); put(B "/b/g", "below b"); put(B "/c/c", "c");
}
static void two_names(const char *from) {
    fresh();
    int a = open(B "/a", O_RDONLY | O_DIRECTORY), b = open(B "/b", O_PATH | O_DIRECTORY), f = open(B "/a/f", O_PATH);
    mount("m", B "/a/m", "tmpfs", 0, 0);
    chdir(B "/a");
    cover(B "/a", from);
    cover(B "/b", 0);
    for (int w = 0; w < 2; w++) {
        int d = w ? AT_FDCWD : a;
        printf("two names from %s:", w ? "the working directory" : "a descriptor");
        tell("rename", e(renameat(d, "f", d, "f2")));
        tell("back", e(renameat(d, "f2", d, "f")));
        tell("to b", e(renameat(d, "f", b, "f")));
        tell("back", e(renameat(b, "f", d, "f")));
        tell("link", e(linkat(d, "f", b, "l", 0)));
        tell("unlink", e(unlinkat(b, "l", 0)));
        tell("link of a descriptor", e(linkat(f, "", d, "l", AT_EMPTY_PATH)));
        tell("unlink", e(unlinkat(d, "l", 0)));
        tell("exchange", e(renameat2(d, "f", b, "g", RENAME_EXCHANGE)));
        text("b", b, "g");
        tell("exchange", e(renameat2(d, "f", b, "g", RENAME_EXCHANGE)));
        tell("no replace", e(renameat2(d, "f", b, "g", RENAME_NOREPLACE)));
        line("");
        int t = openat(d, ".", O_TMPFILE | O_RDWR, 0600);
        char p[64]; snprintf(p, sizeof p, "/proc/self/fd/%d", t);
        printf(" unnamed:");
        tell("open", e(t));
        tell("link", e(linkat(AT_FDCWD, p, d, "t", AT_SYMLINK_FOLLOW)));
        tell("unlink", e(unlinkat(d, "t", 0)));
        close(t);
        tell("directory", e(renameat(d, "s", b, "s2")));
        tell("back", e(renameat(b, "s2/", d, "s//")));
        line("");
        printf(" refused:");
        tell("rmdir", e(unlinkat(d, "s", AT_REMOVEDIR)));
        tell("file with a slash", e(renameat(d, "f/", b, "q")));
        tell("missing", e(renameat(d, "none", b, "q")));
        tell("missing directory", e(renameat(d, "none/x", b, "q")));
        tell("over a file with a slash", e(renameat(d, "f", b, "g/")));
        tell("dot", e(renameat(d, "s/.", b, "q")));
        tell("to the cover", e(renameat(d, "f", AT_FDCWD, B "/b/q")));
        tell("link to the cover", e(linkat(d, "f", AT_FDCWD, B "/a/q", 0)));
        tell("onto a mount", e(renameat(d, "f", d, "m")));
        tell("a mount", e(renameat(d, "m", b, "m")));
        text("f", d, "f");
        text("the cover's", AT_FDCWD, B "/a/f");
        line("");
    }
    chdir("/"); close(a); close(b); close(f);
}
static void shown(const char *what, int fd) {
    char p[64], l[256];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    long n = readlink(p, l, sizeof l - 1);
    l[n > 0 ? n : 0] = 0;
    printf(" %s %s", what, l);
}
static void moved_names(const char *from) {
    fresh();
    int a = open(B "/a", O_PATH | O_DIRECTORY), s = open(B "/a/s", O_PATH | O_DIRECTORY), f = open(B "/a/s/f", O_RDONLY);
    chdir(B "/a/s");
    cover(B "/a", from);
    int on = open(B "/a/s", O_PATH | O_DIRECTORY);
    char cwd[256];
    printf("moved names:");
    tell("rename", e(renameat(a, "s", a, "s9")));
    shown("directory", s); shown("file", f); shown("the cover's", on);
    printf(" %s", syscall(SYS_getcwd, cwd, sizeof cwd) > 0 ? cwd : "no working directory");
    text("by it", s, "f"); text("by the working directory", AT_FDCWD, "f");
    line("");
    tell("rename on the cover", e(rename(B "/a/s", B "/a/s8")));
    shown("directory", s); shown("the cover's", on);
    tell("unlink", e(unlinkat(a, "s9/f", 0)));
    shown("file", f);
    line("");
    mkdir(B "/away", 0755);
    tell("move the cover", e(mount(B "/a", B "/away", 0, MS_MOVE, 0)));
    printf(" %s", syscall(SYS_getcwd, cwd, sizeof cwd) > 0 ? cwd : "no working directory");
    line("");
    chdir("/"); close(a); close(s); close(f); close(on);
}
static int q;
static void heard(const char *what) {
    char b[4096] __attribute__((aligned(8)));
    long n = read(q, b, sizeof b);
    printf(" %s:", what);
    for (long i = 0; i < n;) {
        struct inotify_event *v = (void *)(b + i);
        printf(" %d:%x:%s", v->wd, v->mask, v->len ? v->name : "");
        i += sizeof *v + v->len;
    }
    line("");
}
static void events(const char *from) {
    fresh();
    int f = open(B "/a/f", O_PATH), d = open(B "/a", O_PATH), r = open(B "/a/f", O_RDWR);
    q = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(q, B "/a/f", IN_ALL_EVENTS);
    inotify_add_watch(q, B "/a", IN_ALL_EVENTS);
    cover(B "/a", from);
    inotify_add_watch(q, B "/a", IN_ALL_EVENTS);
    char n[64]; snprintf(n, sizeof n, "/proc/self/fd/%d", f);
    line("events:");
    int o = open(n, O_TRUNC); heard("emptied by its link");
    close(o); heard("closed");
    o = openat(d, "f", O_RDWR | O_TRUNC); heard("emptied by its name");
    if (write(o, "x", 1) != 1) line("write");
    heard("written");
    close(o); heard("closed");
    chmod(n, 0600); heard("mode by its link");
    fchmodat(d, "f", 0640, 0); heard("mode by its name");
    close(openat(d, "new", O_CREAT | O_RDWR, 0600)); heard("made");
    renameat(d, "new", d, "new2"); heard("renamed");
    unlinkat(d, "new2", 0); heard("removed");
    linkat(d, "f", d, "l", 0); heard("linked");
    symlinkat("x", d, "x"); heard("a symbolic link");
    mkdirat(d, "d", 0700); heard("a directory");
    renameat(d, "f", d, "d/f"); heard("out of sight");
    if (write(r, "y", 1) != 1) line("write");
    heard("written by a descriptor");
    unlinkat(d, "d/f", 0); heard("removed there");
    put(B "/a/f", "cover"); heard("the cover's");
    close(r); close(f); heard("closed");
    close(q); close(d);
}
static void by(const char *pre) {
    char p[128];
    const char *ends[] = {"f", "./f", "s/f", "s/../f"};
    for (int i = 0; i < 4; i++) { snprintf(p, sizeof p, "%s/%s", pre, ends[i]); text(ends[i], AT_FDCWD, p); }
    struct stat s;
    tell("stat", e(stat(pre, &s)));
    snprintf(p, sizeof p, "%s/new", pre);
    tell("mkdir", e(mkdir(p, 0755)));
    tell("rmdir", e(rmdir(p)));
    int f = open(pre, O_PATH | O_DIRECTORY);
    text("by a descriptor of it", f, "f");
    close(f);
    line("");
}
static void links(const char *from) {
    fresh();
    int a[2], b[2];
    if (pipe(a) || pipe(b)) line("pipe");
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        char c;
        tell("proc", e(mount("/proc", B "/a/proc", 0, MS_BIND | MS_REC, 0)));
        chdir(B "/a");
        tell("chroot", e(chroot(".")));
        line(""); fflush(stdout);
        if (write(a[1], "x", 1) != 1 || read(b[0], &c, 1) != 1) _exit(1);
        printf("its root:"); by("/.");
        printf("its root by the link:"); by("/proc/self/root");
        printf("its working directory by the link:"); by("/proc/self/cwd");
        chdir("/s");
        text("a relative name", AT_FDCWD, "f");
        text("up", AT_FDCWD, "../../../f");
        line(""); fflush(stdout);
        _exit(0);
    }
    char c, p[64];
    if (read(a[0], &c, 1) != 1) line("read");
    cover(B "/a", from);
    snprintf(p, sizeof p, "/proc/%d/root", k); printf("another's root:"); by(p);
    snprintf(p, sizeof p, "/proc/%d/cwd", k); printf("another's working directory:"); by(p);
    tell("chdir", e(chdir(p))); text("f", AT_FDCWD, "f");
    printf(" own link:"); by("/proc/self/cwd");
    fflush(stdout);
    pid_t g = fork();
    if (!g) {
        tell("chroot by the link", e(chroot(p)));
        text("/f", AT_FDCWD, "/f");
        line(""); fflush(stdout);
        _exit(0);
    }
    waitpid(g, 0, 0);
    if (write(b[1], "x", 1) != 1) line("write");
    waitpid(k, 0, 0);
    chdir("/");
}
int main(void) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) { printf("namespace %d\n", errno); return 1; }
    for (int i = 0; i < 2; i++) {
        const char *from = i ? B "/c" : 0;
        two_names(from); moved_names(from); events(from); links(from);
        fflush(stdout);
    }
    umount2(B, MNT_DETACH);
    rmdir(B);
    return 0;
}
