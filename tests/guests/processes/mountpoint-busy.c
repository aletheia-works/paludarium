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
    printf(" onto its link=%d", move(bf, link_, 0));
    printf(" directory onto=%d\n", move(other, bf, 0));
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
/* Waits for the other side, or lets it go on. */
static void wait_for(int fd) {
    char c;
    if (read(fd, &c, 1) != 1) exit(1);
}
static void go(int fd) {
    if (write(fd, "x", 1) != 1) exit(1);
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
/* The path of `fd`, or the working directory's for -1, from this program's
   directory on. */
static void path_of(const char *label, int fd) {
    char link_[64], path[512] = "", *from;
    if (fd >= 0)
        snprintf(link_, sizeof link_, "/proc/self/fd/%d", fd);
    else
        snprintf(link_, sizeof link_, "/proc/self/cwd");
    ssize_t n = readlink(link_, path, sizeof path - 1);
    path[n < 0 ? 0 : n] = 0;
    from = strstr(path, base);
    printf(" %s=%s%s", label, from ? "BASE" : "", from ? from + strlen(base) : path);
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
    path_of("below", held.below);
    path_of("cwd", -1);
    long n = syscall(SYS_getcwd, path, sizeof path);
    printf(" getcwd=%d", failed(n));
    printf(" %s\n", n < 0 ? "" : strstr(path, base) ? "in BASE" : path);
    int fd = open("new", O_CREAT | O_RDWR, 0644);
    printf("  held open=%d", failed(fd));
    printf(" type=%lx", type_of(fd));
    printf(" mkdir=%d", failed(mkdir("dir", 0755)));
    printf(" rename=%d", failed(rename("new", "dir/new")));
    printf(" stat=%d", failed(stat("held", &st)));
    printf(" create=%d", failed(open("made", O_CREAT | O_RDWR, 0644)));
    printf(" unlink=%d", failed(unlink("made")));
    printf(" below write=%d", failed(write(held.below, "x", 1)));
    printf(" in=%d", failed(stat("in", &st)));
    printf(" x=%d\n", failed(stat("in/x", &st)));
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

int main(void) {
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    if (!mkdtemp(base)) return 1;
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
    int to[2], from[2];
    need(pipe(to), "pipe");
    need(pipe(from), "pipe");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        printf("elsewhere mounts=%d", tmpfs("s/d"));
        printf(" %d", tmpfs("b/e"));
        printf(" %d", tmpfs("s/g"));
        printf(" %d", bind_on("file", "s/f"));
        int bound = open(at("s/f"), O_RDWR);
        printf(" open=%d\n", failed(bound));
        hold();
        mounts("  its");
        fflush(stdout);
        go(from[1]);
        wait_for(to[0]);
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
    wait_for(from[0]);
    printf("  rmdir=%d", failed(rmdir(at("s/d"))));
    printf(" through another=%d", failed(rmdir(at("s/e"))));
    printf(" rename=%d", move("s/g", "s/new", 0));
    printf(" unlink=%d\n", failed(unlink(at("s/f"))));
    fflush(stdout);
    go(to[1]);
    waitpid(child, NULL, 0);
    /* A directory renamed onto one that is mounted on elsewhere. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        printf("onto elsewhere mount=%d", tmpfs("s/new"));
        fflush(stdout);
        go(from[1]);
        wait_for(to[0]);
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    wait_for(from[0]);
    printf(" rename=%d", move("s/h", "s/new", 0));
    fflush(stdout);
    go(to[1]);
    waitpid(child, NULL, 0);
    /* One with a working directory on it, whose directory is renamed. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        printf("renamed elsewhere mount=%d", tmpfs("s/new"));
        directory("s/new/in");
        need(chdir(at("s/new/in")), "chdir");
        fflush(stdout);
        go(from[1]);
        wait_for(to[0]);
        path_of("cwd", -1);
        printf(" in=%d", there("s/last/in"));
        mounts("");
        fflush(stdout);
        _exit(0);
    }
    wait_for(from[0]);
    printf(" rename=%d", move("s/new", "s/last", 0));
    fflush(stdout);
    go(to[1]);
    waitpid(child, NULL, 0);
    need(rename(at("s/last"), at("s/new")), "back");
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
