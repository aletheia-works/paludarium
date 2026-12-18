// open_tree on the links in /proc and /dev/fd of files no path names: a
// memfd, a pipe, a removed file and a socket, and a directory and an O_PATH
// descriptor of one beside them. Without a copy it opens the file itself as
// O_PATH, whose status flags are O_PATH alone; OPEN_TREE_CLONE copies no
// internal mount (EINVAL), and OPEN_TREE_NAMESPACE needs a directory
// (ENOTDIR). A removed file's OPEN_TREE_CLONE is left out: Linux copies a
// mount of the file itself, which the emulator does not (limitations.md).
// Then mount's MS_BIND of the same links, in a mount namespace of its own:
// internal mounts bind none (EINVAL), the link of a file removed in that
// namespace is ENOENT, and that of one opened before is on a mount of the
// namespace left, which check_mnt refuses (EINVAL).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define OPEN_TREE_CLONE 1
#define OPEN_TREE_NAMESPACE 2

static void link_of(int fd, char *to, size_t size) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, to, size - 1);
    to[n > 0 ? n : 0] = 0;
}

// The descriptor open_tree gives: its type, status flags, close-on-exec,
// and whether its link reads as the original descriptor's own (`file`; the
// working directory for `from` -1), as the link it was reached through
// (`link`), as a mount namespace (`mnt`), or what else it reads.
static void tree(const char *what, int from, int dfd, const char *path, unsigned flags) {
    errno = 0;
    int t = syscall(SYS_open_tree, dfd, path, flags);
    if (t < 0) {
        printf("%s: errno %d\n", what, errno);
        return;
    }
    char to[256], original[256], via[64];
    struct stat st;
    link_of(t, to, sizeof to);
    if (from < 0)
        getcwd(original, sizeof original);
    else
        link_of(from, original, sizeof original);
    snprintf(via, sizeof via, "/proc/%d/fd/%d", getpid(), from);
    fstat(t, &st);
    int status = fcntl(t, F_GETFL);
    int cloexec = (fcntl(t, F_GETFD) & FD_CLOEXEC) != 0;
    printf("%s: type %o flags %o cloexec %d reads %s\n", what, st.st_mode & S_IFMT, status, cloexec,
           !strcmp(to, original)      ? "file"
           : !strcmp(to, via)          ? "link"
           : !strncmp(to, "mnt:[", 5) ? "mnt"
                                       : to);
    close(t);
}

static void each(const char *kind, int fd, int clone) {
    char self[64], dev[64], name[96];
    snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
    snprintf(dev, sizeof dev, "/dev/fd/%d", fd);
#define ROW(how, dfd, path, flags)                                  \
    snprintf(name, sizeof name, "%s %s", kind, how);                \
    tree(name, fd, dfd, path, flags)
    ROW("self", AT_FDCWD, self, 0);
    ROW("self cloexec", AT_FDCWD, self, O_CLOEXEC);
    ROW("self nofollow", AT_FDCWD, self, AT_SYMLINK_NOFOLLOW);
    ROW("dev", AT_FDCWD, dev, 0);
    ROW("empty", fd, "", AT_EMPTY_PATH);
    if (clone) {
        ROW("self clone", AT_FDCWD, self, OPEN_TREE_CLONE);
        ROW("empty clone", fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE);
    }
    ROW("self namespace", AT_FDCWD, self, OPEN_TREE_NAMESPACE);
#undef ROW
}

static void bound(const char *kind, int fd, const char *target) {
    char self[64];
    snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
    errno = 0;
    int r = mount(self, target, NULL, MS_BIND, NULL);
    printf("%s bind: %d errno %d\n", kind, r, r < 0 ? errno : 0);
    if (r == 0)
        umount(target);
}

int main(void) {
    int m = memfd_create("tree", 0);
    each("memfd", m, 1);
    int p[2];
    pipe(p);
    each("pipe", p[0], 1);
    char path[] = "/tmp/open-tree-links-XXXXXX";
    int f = mkstemp(path);
    unlink(path);
    each("removed", f, 0);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    each("socket", s, 1);
    each("dir", open("/tmp", O_RDONLY | O_DIRECTORY), 1);
    each("opath", open("/tmp", O_PATH), 1);
    tree("cwd empty", -1, AT_FDCWD, "", AT_EMPTY_PATH);
    tree("missing", 0, AT_FDCWD, "/tmp/open-tree-links-missing", 0);
    char target[] = "/tmp/open-tree-links-XXXXXX";
    close(mkstemp(target));
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("mount namespace: errno %d\n", errno);
    } else {
        bound("memfd", m, target);
        bound("pipe", p[0], target);
        char again[] = "/tmp/open-tree-links-XXXXXX";
        int g = mkstemp(again);
        unlink(again);
        bound("removed", g, target);
        bound("removed before", f, target);
        bound("socket", s, target);
    }
    unlink(target);
    return 0;
}
