/* A file that something is mounted on, removed or renamed through another
   mount of its file system: EBUSY where the mount is in the caller's mount
   namespace, wherever it shows the file; one in another namespace only goes
   with the file. All of it is in a mount namespace of its own, so it needs
   CAP_SYS_ADMIN. Each result is 0 or the errno. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { OPEN_TREE = 428, CLONE_TREE = 1, RECURSIVE = 0x8000, EXCHANGE = 2 };
static char base[] = "/tmp/mountpoint-busy-XXXXXX";
static int failed(long r) { return r < 0 ? errno : 0; }
static const char *at(const char *name) {
    static char buf[8][256];
    static int n;
    char *b = buf[n++ % 8];
    snprintf(b, 256, "%s/%s", base, name);
    return b;
}
static void need(long r, const char *what) {
    if (r < 0) {
        printf("%s: %s\n", what, strerror(errno));
        exit(1);
    }
}
static void directory(const char *name) { need(mkdir(at(name), 0755), name); }
static void file(const char *name) {
    int fd = open(at(name), O_CREAT | O_WRONLY, 0644);
    need(fd, name);
    close(fd);
}
static int tmpfs(const char *on) { return failed(mount("none", at(on), "tmpfs", 0, NULL)); }
static int bind_on(const char *from, const char *on) { return failed(mount(at(from), at(on), NULL, MS_BIND, NULL)); }
static int unmount(const char *name) { return failed(umount2(at(name), MNT_DETACH)); }
static int move(const char *from, const char *to, int flags) {
    return failed(syscall(SYS_renameat2, AT_FDCWD, at(from), AT_FDCWD, at(to), flags));
}
static int there(const char *name) {
    struct stat st;
    return failed(lstat(at(name), &st));
}
/* The places of the mounts below this program's directory, in their order. */
static void mounts(const char *label) {
    char line[1024], place[256];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    printf("%s mounts:", label);
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %*s %255s", place) == 1 && !strncmp(place, base, strlen(base)))
            printf(" %s", place + strlen(base));
    printf("\n");
    if (f) fclose(f);
}
/* What is mounted on in one of two directories that show the same files, `on`,
   is removed and renamed through the other, `by`. */
static void through(const char *label, const char *on, const char *by) {
    char d[64], f[64], bd[64], bf[64], other[64], new[64], plain[64], link_[64];
    snprintf(d, 64, "%s/d", on);
    snprintf(f, 64, "%s/f", on);
    snprintf(bd, 64, "%s/d", by);
    snprintf(bf, 64, "%s/f", by);
    snprintf(other, 64, "%s/other", by);
    snprintf(new, 64, "%s/new", by);
    snprintf(plain, 64, "%s/plain", by);
    snprintf(link_, 64, "%s/link", by);
    directory(bd);
    directory(other);
    file(bf);
    file(plain);
    need(link(at(bf), at(link_)), "link");
    printf("%s mount=%d", label, tmpfs(d));
    printf(" bind=%d\n", bind_on("file", f));
    printf("  directory rmdir=%d", failed(rmdir(at(bd))));
    printf(" unlink=%d", failed(unlink(at(bd))));
    printf(" from=%d", move(bd, new, 0));
    printf(" onto=%d", move(other, bd, 0));
    printf(" exchange=%d", move(other, bd, EXCHANGE));
    printf(" exchanged=%d", move(bd, other, EXCHANGE));
    printf(" itself=%d", move(bd, bd, 0));
    printf(" file onto=%d", move(plain, bd, 0));
    printf(" noreplace=%d\n", move(other, bd, 1));
    printf("  file unlink=%d", failed(unlink(at(bf))));
    printf(" rmdir=%d", failed(rmdir(at(bf))));
    printf(" from=%d", move(bf, new, 0));
    printf(" onto=%d", move(plain, bf, 0));
    printf(" exchange=%d", move(plain, bf, EXCHANGE));
    printf(" directory onto=%d\n", move(other, bf, 0));
    /* Two names of one file, the first a mount point, then both. */
    for (int both = 0; both < 2; both++) {
        char other_link[64];
        snprintf(other_link, 64, "%s/link", on);
        if (both) printf("  both bind=%d", bind_on("file", other_link));
        printf("  onto its link=%d", move(bf, link_, 0));
        printf(" noreplace=%d", move(bf, link_, 1));
        printf(" exchange=%d", move(bf, link_, EXCHANGE));
        printf(" back=%d", move(link_, bf, 0));
        printf(" noreplace=%d", move(link_, bf, 1));
        printf(" exchange=%d", move(link_, bf, EXCHANGE));
        printf(" there=%d", there(bf));
        printf(" %d", there(link_));
        mounts("");
        if (both) printf("  umount=%d\n", unmount(other_link));
    }
    /* Another name of the file is no mount point. */
    printf("  link unlink=%d", failed(unlink(at(link_))));
    mounts("");
    printf("  umount=%d", unmount(d));
    printf(" %d", unmount(f));
    printf(" then rmdir=%d", failed(rmdir(at(bd))));
    printf(" unlink=%d", failed(unlink(at(bf))));
    printf(" rmdir other=%d", failed(rmdir(at(other))));
    printf(" unlink plain=%d\n", failed(unlink(at(plain))));
}
/* A child in a mount namespace of its own, and the parent, take turns: each
   lets the other go on and waits until it does. A side that ends early closes
   its pipe, which ends the other. */
static int in, out;
static void turn(int go, int wait) {
    char c;
    fflush(stdout);
    if (go && write(out, "x", 1) != 1) exit(1);
    if (wait && read(in, &c, 1) != 1) {
        printf("the other side ended\n");
        exit(1);
    }
}
static pid_t elsewhere(void) {
    int to[2], from[2];
    need(pipe(to), "pipe");
    need(pipe(from), "pipe");
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    in = child ? from[0] : to[0];
    out = child ? to[1] : from[1];
    close(child ? to[0] : to[1]);
    close(child ? from[1] : from[0]);
    if (!child) need(unshare(CLONE_NEWNS), "unshare");
    return child;
}
static void ended(pid_t child) {
    turn(1, 0);
    waitpid(child, NULL, 0);
    close(in);
    close(out);
}

/* What a program holds on the mount on `s/d`: a file, open and mapped, its
   working directory, and a file on a mount on `s/d/in`. */
static struct {
    int file, below;
    char *map;
} held;
static long type_of(int fd) {
    struct statfs fs;
    return fstatfs(fd, &fs) ? -1 : (long)fs.f_type;
}
/* A path from this program's directory on. */
static void shown(const char *label, const char *path) {
    const char *from = strstr(path, base);
    printf(" %s=%s%s", label, from ? "BASE" : "", from ? from + strlen(base) : path);
}
static void link_of(const char *label, const char *link_) {
    char path[512] = "";
    ssize_t n = readlink(link_, path, sizeof path - 1);
    path[n < 0 ? 0 : n] = 0;
    shown(label, path);
}
/* The path of `fd`, or the working directory's for -1. */
static void path_of(const char *label, int fd) {
    char link_[64];
    if (fd >= 0)
        snprintf(link_, sizeof link_, "/proc/self/fd/%d", fd);
    else
        snprintf(link_, sizeof link_, "/proc/self/cwd");
    link_of(label, link_);
}
/* The name in /proc/self/maps of a mapping of `fd`. */
static void mapped(const char *label, int fd) {
    char line[1024], path[512] = "";
    void *map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    unsigned long start;
    if (map == MAP_FAILED) need(-1, "mmap");
    FILE *f = fopen("/proc/self/maps", "r");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%lx", &start) == 1 && start == (unsigned long)map)
            sscanf(line, "%*s %*s %*s %*s %*s %511[^\n]", path);
    if (f) fclose(f);
    munmap(map, 4096);
    shown(label, path);
}
static void hold(void) {
    held.file = open(at("s/d/held"), O_CREAT | O_RDWR, 0644);
    need(held.file, "held");
    need(write(held.file, "before", 6), "write");
    held.map = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, held.file, 0);
    if (held.map == MAP_FAILED) need(-1, "mmap");
    directory("s/d/in");
    printf("  below mount=%d", tmpfs("s/d/in"));
    held.below = open(at("s/d/in/x"), O_CREAT | O_RDWR, 0644);
    need(held.below, "below");
    need(chdir(at("s/d")), "chdir");
    path_of("file", held.file);
    path_of("below", held.below);
    path_of("cwd", -1);
    printf("\n");
}
static void still_held(void) {
    char text[16] = "", path[512];
    struct stat st;
    printf("  held write=%d", failed(pwrite(held.file, "after", 5, 0)));
    printf(" read=%d", failed(pread(held.file, text, 6, 0)));
    printf(" %s map=%.6s", text, held.map);
    held.map[0] = 'A';
    printf(" store=%d", failed(pread(held.file, text, 6, 0)));
    printf(" %s", text);
    printf(" truncate=%d", failed(ftruncate(held.file, 100)));
    printf(" fstat=%d", failed(fstat(held.file, &st)));
    printf(" size=%d nlink=%d type=%lx\n", (int)st.st_size, (int)st.st_nlink, type_of(held.file));
    path_of("  held file", held.file);
    path_of("cwd", -1);
    long n = syscall(SYS_getcwd, path, sizeof path);
    printf(" getcwd=%d", failed(n));
    printf(" %s\n", n < 0 ? "" : strstr(path, base) ? "in BASE" : path);
    int fd = open("new", O_CREAT | O_RDWR, 0644);
    printf("  held open=%d", failed(fd));
    path_of("new", fd);
    mapped("mapped", fd);
    printf(" type=%lx", type_of(fd));
    printf(" mkdir=%d", failed(mkdir("dir", 0755)));
    printf(" rename=%d", failed(rename("new", "dir/new")));
    printf(" stat=%d", failed(stat("held", &st)));
    printf(" create=%d", failed(open("made", O_CREAT | O_RDWR, 0644)));
    printf(" unlink=%d", failed(unlink("made")));
    printf(" below write=%d", failed(write(held.below, "x", 1)));
    printf(" in=%d\n", failed(stat("in", &st)));
    snprintf(path, sizeof path, "/proc/self/fd/%d", held.file);
    printf("  held again=%d", failed(open(path, O_RDWR)));
    struct stat up, here;
    printf(" up=%d", failed(stat("..", &up)));
    printf(" stat=%d", failed(stat(".", &here)));
    printf(" same=%d", up.st_ino == here.st_ino && up.st_dev == here.st_dev);
    printf(" umount=%d", failed(umount2(".", MNT_DETACH)));
    printf(" mount=%d", failed(mount("none", "dir", "tmpfs", 0, NULL)));
    printf(" sync=%d\n", failed(syncfs(held.file)));
}

/* This program, run from the file `run`, before, under and after a mount on
   the directory of its file. */
static int from_under(char *directory_) {
    memcpy(base, directory_, sizeof base - 1);
    printf("runs");
    link_of("exe", "/proc/self/exe");
    printf(" mount=%d", tmpfs("run"));
    link_of("exe", "/proc/self/exe");
    printf(" umount=%d", unmount("run"));
    link_of("exe", "/proc/self/exe");
    printf("\n");
    return 0;
}
/* A mount on the mount whose directory is removed elsewhere is apart from it
   too: only Linux master takes them apart. */
static int below(void) {
    struct stat st;
    directory("d");
    pid_t child = elsewhere();
    if (child == 0) {
        printf("mount=%d", tmpfs("d"));
        directory("d/in");
        printf(" below=%d", tmpfs("d/in"));
        int fd = open(at("d/in/x"), O_CREAT | O_RDWR, 0644);
        need(fd, "x");
        need(chdir(at("d")), "chdir");
        turn(1, 1);
        path_of("file", fd);
        printf(" in=%d", failed(stat("in", &st)));
        printf(" x=%d\n", failed(stat("in/x", &st)));
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" rmdir=%d", failed(rmdir(at("d"))));
    ended(child);
    printf("rmdir=%d\n", failed(rmdir(base)));
    return 0;
}
static void copy_program(const char *name) {
    static char buf[65536];
    int from = open("/proc/self/exe", O_RDONLY);
    int to = open(at(name), O_CREAT | O_WRONLY, 0755);
    need(from, "exe");
    need(to, name);
    for (ssize_t n; (n = read(from, buf, sizeof buf)) > 0;)
        if (write(to, buf, n) != n) exit(1);
    close(from);
    close(to);
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "from-under")) return from_under(argv[2]);
    /* A mode it does not know must not run another's rows. */
    const char *mode = argc > 1 ? argv[1] : "";
    int is_below = !strcmp(mode, "mountpoint-busy-below");
    if (!is_below && strcmp(mode, "mountpoint-busy") && strcmp(mode, "mountpoint-busy-host")) return 2;
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    if (!mkdtemp(base)) return 1;
    if (is_below) return below();
    const char *directories[] = {"s", "s/sub", "b", "c", "t", "u"};
    for (int i = 0; i < 6; i++) directory(directories[i]);
    file("file");
    printf("binds=%d", bind_on("s", "b"));
    printf(" %d", bind_on("s/sub", "c"));
    printf(" tmpfs=%d", tmpfs("t"));
    printf(" %d\n", bind_on("t", "u"));

    through("on the bind", "b", "s");
    through("on the source", "s", "b");
    through("on a bind of a directory below", "c", "s/sub");
    through("below, on the source", "s/sub", "c");
    through("two binds", "c", "b/sub");
    through("on a tmpfs", "u", "t");

    /* A directory that is not empty below the mount, and one above it. */
    directory("s/full");
    directory("s/full/in");
    printf("full mount=%d", tmpfs("b/full"));
    printf(" rmdir=%d", failed(rmdir(at("s/full"))));
    printf(" umount=%d", unmount("b/full"));
    printf(" rmdir=%d\n", failed(rmdir(at("s/full"))));
    printf("above mount=%d", tmpfs("b/full/in"));
    printf(" rmdir=%d", failed(rmdir(at("s/full"))));
    printf(" rename=%d", move("s/full", "s/moved", 0));
    mounts("");
    printf("  rmdir in=%d", failed(rmdir(at("s/moved/in"))));
    printf(" umount=%d", unmount("b/moved/in"));
    printf(" rmdir in=%d", failed(rmdir(at("s/moved/in"))));
    printf(" rmdir=%d\n", failed(rmdir(at("s/moved"))));

    /* A mount that is only in a tree on no namespace. */
    directory("s/tree");
    printf("tree mount=%d", tmpfs("b/tree"));
    int tree = syscall(OPEN_TREE, AT_FDCWD, at("b"), CLONE_TREE | RECURSIVE | O_CLOEXEC);
    printf(" open_tree=%d", failed(tree));
    printf(" umount=%d", unmount("b/tree"));
    printf(" rmdir=%d", failed(rmdir(at("s/tree"))));
    printf(" there=%d\n", there("s/tree"));
    if (tree >= 0) close(tree);

    /* Mounts in another namespace: they go with what they are on. */
    directory("s/d");
    directory("s/e");
    directory("s/g");
    directory("s/h");
    file("s/f");
    pid_t child = elsewhere();
    if (child == 0) {
        printf("elsewhere mounts=%d", tmpfs("s/d"));
        printf(" %d", tmpfs("b/e"));
        printf(" %d", tmpfs("s/g"));
        printf(" %d", bind_on("file", "s/f"));
        int bound = open(at("s/f"), O_RDWR);
        printf(" open=%d\n", failed(bound));
        hold();
        mounts("  its");
        turn(1, 1);
        mounts("  its");
        printf("  its d=%d", there("s/d"));
        printf(" e=%d", there("b/e"));
        printf(" new=%d", there("s/new"));
        printf(" f=%d", there("s/f"));
        printf(" bound write=%d\n", failed(write(bound, "x", 1)));
        still_held();
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf("  rmdir=%d", failed(rmdir(at("s/d"))));
    printf(" through another=%d", failed(rmdir(at("s/e"))));
    printf(" rename=%d", move("s/g", "s/new", 0));
    printf(" unlink=%d\n", failed(unlink(at("s/f"))));
    ended(child);
    /* A directory renamed onto one that is mounted on elsewhere. */
    child = elsewhere();
    if (child == 0) {
        printf("onto elsewhere mount=%d", tmpfs("s/new"));
        turn(1, 1);
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" rename=%d", move("s/h", "s/new", 0));
    ended(child);
    /* One with a working directory on it, whose directory is renamed. */
    child = elsewhere();
    if (child == 0) {
        printf("renamed elsewhere mount=%d", tmpfs("s/new"));
        directory("s/new/in");
        need(chdir(at("s/new/in")), "chdir");
        turn(1, 1);
        path_of("cwd", -1);
        printf(" in=%d", there("s/last/in"));
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" rename=%d", move("s/new", "s/last", 0));
    ended(child);
    need(rename(at("s/last"), at("s/new")), "back");
    /* One on another name of a file of a tmpfs: a rename that does nothing
       leaves it, and what is open below a renamed directory follows. */
    file("t/a");
    need(link(at("t/a"), at("t/b")), "link");
    directory("t/d");
    child = elsewhere();
    if (child == 0) {
        printf("on a link elsewhere bind=%d", bind_on("file", "t/b"));
        printf(" mount=%d", tmpfs("t/d"));
        int below = open(at("t/d/x"), O_CREAT | O_RDWR, 0644);
        turn(1, 1);
        printf("  its unlink=%d", failed(unlink(at("t/b"))));
        path_of("below", below);
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" rename=%d", move("t/a", "t/b", 0));
    printf(" there=%d", there("t/a"));
    printf(" directory=%d\n", move("t/d", "t/e", 0));
    ended(child);
    /* An unmount that propagates to a mount another namespace uses. */
    directory("p");
    printf("shared=%d", tmpfs("p"));
    printf(" %d", failed(mount(NULL, at("p"), NULL, MS_SHARED, NULL)));
    directory("p/d");
    child = elsewhere();
    if (child == 0) {
        turn(1, 1);
        int fd = open(at("p/d/x"), O_CREAT | O_RDWR, 0644);
        printf(" its open=%d", failed(fd));
        need(chdir(at("p/d")), "chdir");
        turn(1, 1);
        printf("  its there=%d", there("p/d/x"));
        printf(" write=%d", failed(write(fd, "x", 1)));
        path_of("file", fd);
        path_of("cwd", -1);
        printf(" create=%d", failed(open("new", O_CREAT | O_RDWR, 0644)));
        printf(" stat=%d", there("p/d/new"));
        /* Unmounted, it is in no namespace that it could move from. */
        printf(" move=%d\n", failed(syscall(429, AT_FDCWD, ".", AT_FDCWD, at("u"), 0)));
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" mount=%d", tmpfs("p/d"));
    turn(1, 1);
    printf(" umount=%d\n", unmount("p/d"));
    ended(child);
    printf("umount=%d\n", unmount("p"));
    /* Mounts on two mounts of one directory that share them, one of which is
       moved onto the other by a rename elsewhere, and one, which has a mount
       on it that a third mount shares, goes with its directory. */
    directory("s/from");
    directory("s/onto");
    directory("s/gone");
    directory("v");
    child = elsewhere();
    if (child == 0) {
        printf("peers bind=%d", bind_on("s", "s"));
        printf(" shared=%d", failed(mount(NULL, at("s"), NULL, MS_SHARED, NULL)));
        printf(" bind=%d", bind_on("s", "p"));
        printf(" mounts=%d", tmpfs("s/from"));
        file("s/from/x");
        printf(" %d", tmpfs("s/onto"));
        printf(" %d", tmpfs("s/gone"));
        printf(" bind=%d", bind_on("s/gone", "v"));
        directory("s/gone/in");
        printf(" mount=%d", tmpfs("s/gone/in"));
        turn(1, 1);
        printf("  its x=%d", there("s/onto/x"));
        printf(" %d", there("p/onto/x"));
        printf(" umount=%d", unmount("v/in"));
        printf(" %d", unmount("v"));
        printf(" %d", unmount("p/onto"));
        printf(" x=%d", there("s/onto/x"));
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf(" rename=%d", move("s/from", "s/onto", 0));
    printf(" rmdir=%d\n", failed(rmdir(at("s/gone"))));
    ended(child);
    printf("rmdir=%d", failed(rmdir(at("s/onto"))));
    printf(" %d\n", failed(rmdir(at("v"))));
    /* A working directory on a mount of a tree `open_tree` copied, whose
       directory is removed. */
    directory("s/tree");
    printf("in a tree mount=%d", tmpfs("b/tree"));
    file("b/tree/x");
    tree = syscall(OPEN_TREE, AT_FDCWD, at("b"), CLONE_TREE | RECURSIVE | O_CLOEXEC);
    printf(" open_tree=%d", failed(tree));
    printf(" chdir=%d", failed(fchdir(tree)));
    printf(" %d", failed(chdir("tree")));
    printf(" umount=%d", unmount("b/tree"));
    printf(" rmdir=%d", failed(rmdir(at("s/tree"))));
    struct stat st;
    printf(" stat=%d", failed(stat("x", &st)));
    path_of("cwd", -1);
    printf("\n");
    need(chdir("/"), "chdir");
    if (tree >= 0) close(tree);
    /* The names of open files once the root of their namespace is detached,
       read through a /proc of the namespace before. */
    printf("root mount=%d", tmpfs("u"));
    directory("u/in");
    printf(" %d", tmpfs("u/in"));
    file("u/f");
    file("u/in/f");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        int fds = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
        int made_ = syscall(OPEN_TREE, AT_FDCWD, at("u"), 2 | RECURSIVE);
        printf(" open_tree=%d", failed(made_));
        printf(" setns=%d", failed(setns(made_, CLONE_NEWNS)));
        int top = open("/f", O_RDONLY), below = open("/in/f", O_RDONLY);
        for (int i = 0; i < 2; i++) {
            char name[16], path[2][256] = {"", ""};
            snprintf(name, 16, "%d", top);
            if (readlinkat(fds, name, path[0], 255) < 0) exit(1);
            snprintf(name, 16, "%d", below);
            if (readlinkat(fds, name, path[1], 255) < 0) exit(1);
            printf(" top=%s below=%s", path[0], path[1]);
            if (!i) printf(" umount=%d", failed(umount2("/", MNT_DETACH)));
        }
        printf("\n");
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    printf("umount=%d\n", unmount("u"));
    /* The files a mount covers, which a bind of the directory above shows:
       a rename in the mount moves neither them nor a mount on them. */
    directory("over");
    directory("over/m");
    directory("over/m/d");
    directory("view");
    printf("covered mount=%d", tmpfs("over/m"));
    printf(" bind=%d", bind_on("over", "view"));
    directory("over/m/d");
    printf(" on=%d", tmpfs("view/m/d"));
    need(chdir(at("view/m/d")), "chdir");
    printf(" rename=%d", move("over/m/d", "over/m/e", 0));
    path_of("cwd", -1);
    mounts("");
    need(chdir("/"), "chdir");
    printf("  umount=%d", unmount("view"));
    printf(" %d\n", unmount("over/m"));
    /* A mount in a bind of a directory, whose place a rename elsewhere takes
       out of that directory: no path from the root leads to its files. */
    directory("whole");
    directory("whole/in");
    directory("whole/in/d");
    child = elsewhere();
    if (child == 0) {
        printf("out of it bind=%d", bind_on("whole/in", "view"));
        printf(" mount=%d", tmpfs("view/d"));
        file("view/d/f");
        directory("view/d/e");
        int fd = open(at("view/d/f"), O_RDONLY);
        need(fd, "f");
        need(chdir(at("view/d/e")), "chdir");
        for (int i = 0; i < 2; i++) {
            path_of("file", fd);
            path_of("cwd", -1);
            char here[256];
            long length = syscall(SYS_getcwd, here, sizeof here);
            shown("getcwd", length < 0 ? strerror(errno) : here);
            printf("\n");
            if (!i) turn(1, 1);
        }
        fflush(stdout);
        _exit(0);
    }
    turn(0, 1);
    printf("  rename=%d\n", move("whole/in/d", "whole/d", 0));
    ended(child);
    need(rmdir(at("whole/d")), "d");
    need(rmdir(at("whole/in")), "in");
    need(rmdir(at("whole")), "whole");
    /* A bind of another directory on one with files open: a rename and a
       removal elsewhere change the names of the files on it alone, with a
       mount at the renamed directory or not. */
    for (int mounted = 0; mounted < 2; mounted++) {
        directory("shown");
        directory("shown/in");
        directory("whole");
        directory("whole/in");
        file("whole/in/f");
        file("whole/g");
        child = elsewhere();
        if (child == 0) {
            file("shown/in/f");
            file("shown/g");
            int under = open(at("shown/in/f"), O_RDONLY), gone = open(at("shown/g"), O_RDONLY);
            need(under, "f");
            need(gone, "g");
            printf("under a bind=%d", bind_on("whole", "shown"));
            if (mounted) {
                printf(" mount=%d", tmpfs("shown/in"));
                file("shown/in/f");
            }
            int over = open(at("shown/in/f"), O_RDONLY);
            need(over, "f on it");
            turn(1, 1);
            mapped("under", under);
            mapped("over", over);
            mapped("removed", gone);
            printf("\n");
            fflush(stdout);
            _exit(0);
        }
        turn(0, 1);
        printf("  rename=%d", move("whole/in", "whole/out", 0));
        printf(" unlink=%d\n", failed(unlink(at("whole/g"))));
        ended(child);
        need(unlink(at("whole/out/f")), "whole f");
        need(unlink(at("shown/in/f")), "shown f");
        need(unlink(at("shown/g")), "shown g");
        need(rmdir(at("whole/out")), "out");
        need(rmdir(at("whole")), "whole");
        need(rmdir(at("shown/in")), "shown in");
        need(rmdir(at("shown")), "shown");
    }
    /* A program under a mount made since it started. */
    directory("run");
    copy_program("run/program");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        execl(at("run/program"), "program", "from-under", base, NULL);
        exit(1);
    }
    waitpid(child, NULL, 0);
    /* A directory in one that lets nothing be removed. */
    directory("shut");
    directory("shut/d");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(chmod(base, 0755), "chmod");
        need(setuid(65534), "setuid");
        printf("refused unlink=%d", failed(unlink(at("shut/d"))));
        printf(" rmdir=%d\n", failed(rmdir(at("shut/d"))));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    need(unlink(at("run/program")), "program");
    const char *made[] = {"run", "shut/d", "shut", "over/m/d", "over/m", "over", "view", "p"};
    for (int i = 0; i < 8; i++) need(rmdir(at(made[i])), made[i]);
    mounts("own");

    printf("umounts=%d", unmount("b"));
    printf(" %d", unmount("c"));
    printf(" %d", unmount("u"));
    printf(" %d", unmount("t"));
    printf(" rmdir=%d", failed(rmdir(at("s/new"))));
    printf(" %d", failed(rmdir(at("s/sub"))));
    printf(" %d", failed(rmdir(at("s"))));
    printf(" %d", failed(rmdir(at("b"))));
    printf(" %d", failed(rmdir(at("c"))));
    printf(" %d", failed(rmdir(at("t"))));
    printf(" %d", failed(rmdir(at("u"))));
    printf(" unlink=%d", failed(unlink(at("file"))));
    printf(" rmdir=%d\n", failed(rmdir(base)));
    return 0;
}
