/* The calls that change mounts, on names in a directory that something is mounted
   on since: as the working directory, as the root, and by its descriptor, by a link
   of /proc and for the calls that take one. They find the files and the mounts below
   the cover, and a mount on the directory itself goes on top of the cover, which an
   unmount of it takes. Each call is made in a mount namespace of its own. The two
   sides have files of the same names and of other texts. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif

#define T "/tmp/covered-mounts"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static void file(const char *name, const char *text) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) printf("%s: %d\n", name, errno);
    close(fd);
}
/* What both sides have: `s` and `d` are directories, `f` a file, `m` a mount. */
static void fill(const char *at, const char *side) {
    char name[96];
    for (const char *d = "sdm"; *d; d++) {
        sprintf(name, "%s/%c", at, *d);
        mkdir(name, 0755);
        if (*d == 'm' && mount(side, name, "tmpfs", 0, 0)) printf("mount %s: %d\n", name, errno);
        sprintf(name, "%s/%c/%c-%s", at, *d, *d, side);
        file(name, side);
    }
    sprintf(name, "%s/f", at);
    file(name, side);
}
static int order(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
static void list(int dir, const char *path) {
    char *names[32];
    size_t n = 0;
    int fd = openat(dir, path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        printf(" [%d]", errno);
        return;
    }
    DIR *d = fdopendir(fd);
    for (struct dirent *e; (e = readdir(d)) && n < COUNT(names);)
        if (e->d_name[0] != '.') names[n++] = strdup(e->d_name);
    closedir(d);
    qsort(names, n, sizeof *names, order);
    printf(" [");
    for (size_t i = 0; i < n; i++) printf("%s%s", i ? " " : "", names[i]);
    printf("]");
}
/* Where each mount below `T` is, its root there, source and flags. */
static void mounts(int proc) {
    int table = openat(proc, "mountinfo", O_RDONLY);
    FILE *in = table < 0 ? 0 : fdopen(table, "r");
    printf("  mounts:");
    char line[1024];
    while (in && fgets(line, sizeof line, in)) {
        char root[256], point[256], flags[128], rest[512], kind[64], source[64];
        if (sscanf(line, "%*d %*d %*s %255s %255s %127s %511[^\n]", root, point, flags, rest) != 4) continue;
        char *at = strstr(rest, "- ");
        if (!at || sscanf(at, "- %63s %63s", kind, source) != 2) continue;
        if (strcmp(kind, "tmpfs") || !strstr("base below cover made new out outer", source)) continue;
        const char *below = strncmp(point, T, strlen(T)) ? point : point + strlen(T);
        printf(" %s%s at %s", source, strcmp(root, "/") ? root : "", *below ? below : "/");
        if (strcmp(flags, "rw,relatime")) printf(" %s", flags);
        if (strstr(rest, "shared:")) printf(" shared");
        putchar(',');
    }
    putchar('\n');
    if (in) fclose(in);
}
enum way { CWD, ROOT, LINK, DIRFD };
static const char *const ways[] = {"cwd", "root", "link", "dirfd"};
static enum way way;
static int covered, outer;
/* The name of `name` in the covered directory. */
static const char *in(const char *name) {
    static char out[4][96];
    static int next;
    char *to = out[next++ % 4];
    if (way == ROOT)
        sprintf(to, "/%s", name);
    else if (way == LINK)
        sprintf(to, "/proc/self/fd/%d/%s", covered, name);
    else
        strcpy(to, name);
    return to;
}
static int from(void) { return way == DIRFD ? covered : AT_FDCWD; }
static long tree(const char *name, unsigned flags) { return syscall(SYS_open_tree, from(), in(name), flags); }
static long moved(int dir, const char *a, int to, const char *b, unsigned flags) {
    return syscall(SYS_move_mount, dir, a, to, b, flags);
}
static long setattr(const char *name, unsigned long long set, unsigned long long kind) {
    unsigned long long attr[4] = {set, 0, kind, 0};
    return syscall(SYS_mount_setattr, from(), in(name), 0, attr, sizeof attr);
}
static long made(void) {
    int fs = syscall(SYS_fsopen, "tmpfs", 0);
    syscall(SYS_fsconfig, fs, 1, "source", "made", 0);
    syscall(SYS_fsconfig, fs, 6, 0, 0, 0);
    return syscall(SYS_fsmount, fs, 0, 0);
}
/* One call; `old` says that it is one of those without a directory. */
static const struct {
    const char *name;
    int old;
} calls[] = {
    {"mount s", 1}, {"mount f", 1}, {"mount .", 1}, {"mount none", 1}, {"mount ..", 1},
    {"pivot m", 1}, {"pivot s", 1}, {"umount m", 1}, {"umount s", 1}, {"umount .", 1}, {"umount m/..", 1}, {"detach m", 1},
    {"bind s d", 1}, {"bind s out", 1}, {"bind out d", 1}, {"bind f f", 1}, {"bind . out", 1},
    {"rbind . out", 1}, {"rbind . d", 1}, {"bind m s", 1}, {"bind s f", 1},
    {"move m d", 1}, {"move m out", 1}, {"move out d", 1}, {"move s d", 1}, {"move . out", 1},
    {"remount m", 1}, {"remount s", 1}, {"remount fs m", 1}, {"shared m", 1}, {"shared s", 1}, {"shared .", 1},
    {"tree s", 0}, {"tree m", 0}, {"tree .", 0}, {"rtree .", 0}, {"tree f", 0},
    {"tree s to d", 0}, {"rtree . to out", 0}, {"made to s", 0}, {"made to .", 0}, {"made under m", 0},
    {"move_mount m d", 0}, {"move_mount m out", 0}, {"move_mount s d", 0}, {"move_mount out s", 0},
    {"setattr m", 0}, {"setattr s", 0}, {"setattr private m", 0}, {"pick m", 0}, {"pick s", 0},
};
static long call(const char *name) {
    const char *o = way == ROOT ? "/out" : T "/out";
    long fd = -1, r;
    switch (0) { default:
#define IS(text) if (!strcmp(name, text))
    IS("mount s") return mount("new", in("s"), "tmpfs", 0, 0);
    IS("mount f") return mount("new", in("f"), "tmpfs", 0, 0);
    IS("mount .") return mount("new", in("."), "tmpfs", 0, 0);
    IS("mount none") return mount("new", in("none"), "tmpfs", 0, 0);
    IS("mount ..") return way == ROOT ? 0 : mount("new", in(".."), "tmpfs", 0, 0);
    IS("pivot m") {
        mkdir(in("m/old"), 0755);
        r = syscall(SYS_pivot_root, in("m"), in("m/old"));
        int e = errno;
        char at[200];
        printf(" in %s", syscall(SYS_getcwd, at, sizeof at) < 0 ? "?" : at);
        list(AT_FDCWD, "."), list(AT_FDCWD, "/"), list(AT_FDCWD, "/old/" T "/a");
        errno = e;
        return r;
    }
    IS("pivot s") return syscall(SYS_pivot_root, in("s"), in("s"));
    IS("umount m") return umount2(in("m"), 0);
    IS("umount s") return umount2(in("s"), 0);
    IS("umount .") return umount2(in("."), 0);
    IS("umount m/..") return umount2(in("m/.."), MNT_DETACH);
    IS("detach m") return umount2(in("m"), MNT_DETACH);
    IS("bind s d") return mount(in("s"), in("d"), 0, MS_BIND, 0);
    IS("bind s out") return mount(in("s"), o, 0, MS_BIND, 0);
    IS("bind out d") return mount(o, in("d"), 0, MS_BIND, 0);
    IS("bind f f") return mount(in("f"), in("f"), 0, MS_BIND, 0);
    IS("bind . out") return mount(in("."), o, 0, MS_BIND, 0);
    IS("rbind . out") return mount(in("."), o, 0, MS_BIND | MS_REC, 0);
    IS("rbind . d") return mount(in("."), in("d"), 0, MS_BIND | MS_REC, 0);
    IS("bind m s") return mount(in("m"), in("s"), 0, MS_BIND, 0);
    IS("bind s f") return mount(in("s"), in("f"), 0, MS_BIND, 0);
    IS("move m d") return mount(in("m"), in("d"), 0, MS_MOVE, 0);
    IS("move m out") return mount(in("m"), o, 0, MS_MOVE, 0);
    IS("move out d") return mount(o, in("d"), 0, MS_MOVE, 0);
    IS("move s d") return mount(in("s"), in("d"), 0, MS_MOVE, 0);
    IS("move . out") return mount(in("."), o, 0, MS_MOVE, 0);
    IS("remount m") return mount(0, in("m"), 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0);
    IS("remount s") return mount(0, in("s"), 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0);
    IS("remount fs m") return mount(0, in("m"), 0, MS_REMOUNT | MS_NOEXEC, "size=1m");
    IS("shared m") return mount(0, in("m"), 0, MS_SHARED, 0);
    IS("shared s") return mount(0, in("s"), 0, MS_SHARED, 0);
    IS("shared .") return mount(0, in("."), 0, MS_SHARED, 0);
    IS("tree s") fd = tree("s", OPEN_TREE_CLONE);
    IS("tree m") fd = tree("m", OPEN_TREE_CLONE);
    IS("tree .") fd = tree(".", OPEN_TREE_CLONE);
    IS("rtree .") fd = tree(".", OPEN_TREE_CLONE | AT_RECURSIVE);
    IS("tree f") fd = tree("f", OPEN_TREE_CLONE);
    if (fd >= 0) {
        struct stat st;
        fstat(fd, &st);
        if (S_ISDIR(st.st_mode)) list(fd, "."), list(fd, "m");
        close(fd);
        return 0;
    }
    if (!strncmp(name, "tree", 4) && !strstr(name, " to ")) return -1;
    IS("tree s to d") fd = tree("s", OPEN_TREE_CLONE);
    IS("tree s to d") return moved(fd, "", from(), in("d"), 4);
    IS("rtree . to out") fd = tree(".", OPEN_TREE_CLONE | AT_RECURSIVE);
    IS("rtree . to out") return moved(fd, "", AT_FDCWD, o, 4);
    IS("made to s") return moved(made(), "", from(), in("s"), 4);
    IS("made to .") return moved(made(), "", from(), in("."), 4);
    IS("made under m") return moved(made(), "", from(), in("m"), 4 | 0x200);
    IS("move_mount m d") return moved(from(), in("m"), from(), in("d"), 0);
    IS("move_mount m out") return moved(from(), in("m"), AT_FDCWD, o, 0);
    IS("move_mount s d") return moved(from(), in("s"), from(), in("d"), 0);
    IS("move_mount out s") return moved(AT_FDCWD, o, from(), in("s"), 0);
    IS("setattr m") return setattr("m", 1, 0);
    IS("setattr s") return setattr("s", 1, 0);
    IS("setattr private m") return setattr("m", 0, MS_SHARED);
    IS("pick m") fd = syscall(SYS_fspick, from(), in("m"), 0);
    IS("pick s") fd = syscall(SYS_fspick, from(), in("s"), 0);
    if (fd >= 0) {
        r = syscall(SYS_fsconfig, fd, 0, "ro", 0, 0);
        return r ? r : syscall(SYS_fsconfig, fd, 7, 0, 0, 0);
    }
    }
    return -1;
}
static void one(const char *name) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/a", 0755);
    mkdir(T "/out", 0755);
    mount("out", T "/out", "tmpfs", 0, 0);
    file(T "/out/out", "out");
    fill(T "/a", "below");
    mkdir(T "/a/proc", 0755);
    mkdir(T "/a/out", 0755);
    mount("outer", T "/a/out", "tmpfs", 0, 0);
    file(T "/a/out/outer", "outer");
    covered = open(T "/a", O_RDONLY | O_DIRECTORY);
    outer = open("/", O_RDONLY | O_DIRECTORY);
    if (chdir(T "/a")) printf("chdir %d\n", errno);
    if (way != CWD && chdir("/")) printf("chdir %d\n", errno);
    mount("cover", T "/a", "tmpfs", 0, 0);
    fill(T "/a", "cover");
    int self = open("/proc/self", O_RDONLY | O_DIRECTORY);
    if (way == ROOT && (fchdir(covered) || chroot("."))) printf("chroot %d\n", errno);
    printf("%s, %s:", ways[way], name);
    fflush(stdout);
    errno = 0;
    long r = call(name);
    printf(" %d\n", r < 0 ? errno : 0);
    /* A descriptor is used by the path it was opened at, which `pivot_root` changes. */
    if (!strcmp(name, "pivot m")) return;
    printf("  below");
    list(covered, "."), list(covered, "s"), list(covered, "d"), list(covered, "m");
    printf("\n  from the root");
    list(outer, &T[1]), list(outer, &T "/a"[1]), list(outer, &T "/a/s"[1]), list(outer, &T "/a/d"[1]);
    list(outer, &T "/a/m"[1]), list(outer, &T "/out"[1]), list(outer, &T "/out/m"[1]);
    printf("\n");
    if (fchdir(outer) || chroot(".")) printf("back %d\n", errno);
    mounts(self);
}
/* What the link `at` leads to: one of the files by its size. */
static void file_at(const char *what, const char *at) {
    struct stat st;
    if (stat(at, &st))
        printf(" %s %d", what, errno);
    else
        printf(" %s %s", what, st.st_size == 5 ? "cover" : st.st_size == 3 ? "out" : st.st_size > 999 ? "program" : "?");
}
/* The program itself is in the directory, and run from there before something is
   mounted over the directory (`on`: 0) or over the program (1): its `exe` link leads
   to it. And the links of another process that works there. */
static void linked(int on, const char *self, pid_t other) {
    const char *over = on ? T "/a/program" : T "/a";
    char there[64], file_[64], to[64];
    printf("%s covered:", on ? "program" : "directory");
    if (on ? mount(T "/out/cover", over, 0, MS_BIND, 0) : mount("cover", over, "tmpfs", 0, 0)) printf(" %d", errno);
    file(T "/out/a", ""), file(T "/out/b", ""), file(T "/out/c", "");
    printf(" bind %d", mount(self, T "/out/a", 0, MS_BIND, 0) ? errno : 0);
    file_at("a", T "/out/a");
    int fd = syscall(SYS_open_tree, AT_FDCWD, self, OPEN_TREE_CLONE);
    printf(" tree %d", moved(fd, "", AT_FDCWD, T "/out/b", 4) ? errno : 0);
    file_at("b", T "/out/b");
    printf(" remount %d", mount(0, self, 0, MS_REMOUNT | MS_BIND | MS_RDONLY, 0) ? errno : 0);
    printf(" move %d", mount(self, T "/out/c", 0, MS_MOVE, 0) ? errno : 0);
    printf(" onto %d", mount(T "/out/out", self, 0, MS_BIND, 0) ? errno : 0);
    file_at("link", self), file_at("path", T "/a/program");
    printf(" off %d", umount2(self, 0) ? errno : 0);
    printf(" off %d\n", umount2(self, 0) ? errno : 0);
    sprintf(there, "/proc/%d/cwd/s", other), sprintf(file_, "/proc/%d/cwd/f", other), sprintf(to, "/proc/%d/root/s", other);
    printf("  another's: mount %d", mount("new", there, "tmpfs", 0, 0) ? errno : 0);
    list(AT_FDCWD, there), list(AT_FDCWD, to), list(AT_FDCWD, T "/a/s");
    printf(" bind %d", mount(there, T "/out/d", 0, MS_BIND, 0) ? errno : 0);
    printf(" umount %d", umount2(to, 0) ? errno : 0);
    printf(" %d", umount2(there, 0) ? errno : 0);
    list(AT_FDCWD, there);
    printf(" bind %d", mount(T "/out/out", file_, 0, MS_BIND, 0) ? errno : 0);
    file_at("f", file_), file_at("f", T "/a/f");
    printf("\n");
    int proc = open("/proc/self", O_RDONLY | O_DIRECTORY);
    mounts(proc);
    close(proc);
}
static void program(int on, const char *self) {
    int ready[2], done[2];
    char byte;
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    mkdir(T "/a", 0755), mkdir(T "/a/s", 0755), mkdir(T "/out", 0755), mkdir(T "/out/d", 0755);
    file(T "/a/f", "below"), file(T "/a/s/s", "below"), file(T "/out/out", "out"), file(T "/out/cover", "cover");
    /* A copy, as the program's own mount may be another. */
    int from = open(self, O_RDONLY), to = open(T "/a/program", O_WRONLY | O_CREAT, 0755);
    char buffer[65536];
    for (ssize_t n; (n = read(from, buffer, sizeof buffer)) > 0;)
        if (write(to, buffer, n) != n) printf("write %d\n", errno);
    close(from), close(to);
    if (pipe(ready) || pipe(done)) exit(1);
    fflush(stdout);
    pid_t other = fork();
    if (!other) {
        if (chdir(T "/a") || chroot(".")) printf("chroot %d\n", errno);
        if (write(ready[1], "r", 1) != 1 || (close(done[1]), read(done[0], &byte, 1) < 0)) _exit(1);
        _exit(0);
    }
    if (read(ready[0], &byte, 1) != 1) exit(1);
    char number[16];
    sprintf(number, "%d", other);
    execl(T "/a/program", "program", on ? "on" : "above", number, (char *)0);
    printf("exec %d\n", errno);
    exit(1);
}
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    if (argc == 3) {
        linked(!strcmp(argv[1], "on"), "/proc/self/exe", atoi(argv[2]));
        return 0;
    }
    mkdir(T, 0755);
    for (way = CWD; way <= DIRFD; way++)
        for (size_t i = 0; i < COUNT(calls); i++) {
            if (way == DIRFD && calls[i].old) continue;
            if (argc > 1 && strcmp(argv[1], calls[i].name)) continue;
            fflush(stdout);
            pid_t child = fork();
            if (!child) {
                one(calls[i].name);
                fflush(stdout);
                _exit(0);
            }
            int status;
            waitpid(child, &status, 0);
            if (status) printf("status %x\n", status);
        }
    for (int on = 0; on < 2; on++) {
        fflush(stdout);
        pid_t child = fork();
        if (!child) program(on, "/proc/self/exe");
        waitpid(child, 0, 0);
    }
    rmdir(T);
    return 0;
}
