/* What descriptors from before find in a mount of the kernel's own files (a proc, a
   devpts and a BPF file system, and binds of directories in /proc and /dev) once it is
   moved, goes to `put_old` with the old root, or is unmounted: names from them, `..`,
   their links in /proc, also as another process reads them, and the working directory. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define T "/tmp/moved-kernel-mounts"
#define COUNT(a) (sizeof(a) / sizeof *(a))

static const struct {
    const char *name, *source, *type, *data, *names[4];
} mounts[] = {
    {"proc", "proc", "proc", 0, {"uptime", "self/status", "sys/kernel", "self/cwd/f"}},
    {"devpts", "devpts", "devpts", "ptmxmode=0666", {"ptmx", "0", "1", "."}},
    {"bpf", "bpf", "bpf", 0, {"made", "made/..", "none", "."}},
    {"bind of /proc", "/proc", 0, 0, {"uptime", "self/status", "sys/kernel", "self/cwd/f"}},
    {"bind of /proc/self", "/proc/self", 0, 0, {"status", "fdinfo/0", "cwd/f", "ns/mnt"}},
    {"bind of /proc/sys", "/proc/sys", 0, 0, {"kernel/ostype", "kernel", "none", "."}},
    {"bind of a file", "/proc/uptime", 0, 0, {"", "", "", ""}},
};
static const char *const ways[] = {"as it was", "moved", "moved twice", "old root", "unmounted", "unmounted above"};
static int proc;

static void link_of(int dir, const char *name) {
    char to[256];
    ssize_t n = readlinkat(dir, name, to, sizeof to - 1);
    printf(" %s", n < 0 ? strerror(errno) : (to[n] = 0, to));
}
static void look(int dir, const char *name) {
    struct stat st;
    struct statfs fs;
    int flags = *name ? 0 : AT_EMPTY_PATH;
    printf(" %s", *name ? name : "itself");
    printf(" %d", fstatat(dir, name, &st, flags) ? errno : 0);
    if (!*name) return;
    int fd = openat(dir, name, O_RDONLY | O_NOCTTY | O_NONBLOCK);
    printf(" %d", fd < 0 ? errno : 0);
    if (fd < 0) return;
    printf(" %lx", fstatfs(fd, &fs) ? 0 : (long)fs.f_type);
    close(fd);
}
static void where(const char *what) {
    char at[256];
    printf(" %s %s", what, syscall(SYS_getcwd, at, sizeof at) < 0 ? "?" : at);
}
static int change(size_t way) {
    switch (way) {
    case 1: return mount(T "/m", T "/n", 0, MS_MOVE, 0);
    case 2: return mount(T "/m", T "/n", 0, MS_MOVE, 0) || mount(T "/n", T "/a/n", 0, MS_MOVE, 0);
    case 3: return syscall(SYS_pivot_root, T "/new", T "/new/old");
    case 4: return umount2(T "/m", MNT_DETACH);
    case 5: return umount2(T, MNT_DETACH);
    }
    return 0;
}
static void one(size_t i, size_t way) {
    if (unshare(CLONE_NEWNS) || mount("none", "/", 0, MS_REC | MS_PRIVATE, 0)) exit(1);
    mount("base", T, "tmpfs", 0, 0);
    const char *const dirs[] = {T "/m", T "/n", T "/a", T "/a/n", T "/new"};
    for (size_t d = 0; d < COUNT(dirs); d++) mkdir(dirs[d], 0755);
    mount("new", T "/new", "tmpfs", 0, 0);
    mkdir(T "/new/old", 0755);
    close(open(T "/new/f", O_WRONLY | O_CREAT, 0644)), close(open(T "/f", O_WRONLY | O_CREAT, 0644));
    int is_file = !*mounts[i].names[0];
    if (is_file)
        for (size_t d = 0; d < COUNT(dirs); d++)
            if (d != 2 && d != 4) rmdir(dirs[d]), close(open(dirs[d], O_WRONLY | O_CREAT, 0644));
    printf("%s, %s:", mounts[i].name, ways[way]);
    printf(" %d", mount(mounts[i].source, T "/m", mounts[i].type, mounts[i].type ? 0 : MS_BIND, mounts[i].data) ? errno : 0);
    int on = open(T "/m", O_RDONLY), named = open(T "/m", O_PATH), here = open(".", O_PATH);
    int master = openat(on, "ptmx", O_RDWR | O_NOCTTY);
    if (!strcmp(mounts[i].name, "bpf")) mkdirat(on, "made", 0755);
    proc = open("/proc/self", O_RDONLY | O_DIRECTORY);
    if (chdir(T)) exit(2);
    fflush(stdout);
    printf(" %d\n  from it:", change(way) ? errno : 0);
    char link[64];
    for (size_t n = 0; n < (is_file ? 1 : COUNT(mounts[i].names)); n++) look(on, mounts[i].names[n]);
    look(named, ""), look(named, is_file ? "" : mounts[i].names[0]);
    printf("\n  links:");
    sprintf(link, "fd/%d", on), link_of(proc, link);
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        /* The parent's, and its own, which it has from that one. */
        int parent = openat(proc, ".", O_PATH);
        link_of(parent, link);
        if (!is_file) look(on, mounts[i].names[0]);
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, 0, 0);
    if (!is_file) {
        sprintf(link, "fd/%d/%s", on, mounts[i].names[0]), printf(" by link:");
        struct stat st;
        printf(" %d", fstatat(proc, link, &st, 0) ? errno : 0);
        printf("\n  up:"), look(on, ".."), look(on, "../m"), look(on, "../f");
        printf("\n  in it: %d", fchdir(on) ? errno : 0), where("at"), look(AT_FDCWD, mounts[i].names[0]);
        printf(" up %d", chdir("..") ? errno : 0), where("at"), look(AT_FDCWD, "f");
    }
    printf("\n  by path:");
    struct stat st;
    printf(" %d", stat(T "/m/made", &st) ? errno : 0), printf(" %d\n", fchdir(here) ? errno : 0);
    close(master);
}
int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    mkdir(T, 0755);
    for (size_t i = 0; i < COUNT(mounts); i++)
        for (size_t way = 0; way < COUNT(ways); way++) {
            fflush(stdout);
            pid_t child = fork();
            if (!child) {
                one(i, way);
                fflush(stdout);
                _exit(0);
            }
            int status;
            waitpid(child, &status, 0);
            if (status) printf("status %x\n", status);
        }
    rmdir(T);
    return 0;
}
