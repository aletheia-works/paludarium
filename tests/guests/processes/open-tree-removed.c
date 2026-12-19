// open_tree(OPEN_TREE_CLONE) of a removed file and of a removed directory:
// the copy is a mount whose root is the removed file, in no tree. Its
// descriptor shows the same inode with no links, and its link and that of
// a file opened through it read "/ (deleted)"; an open through its link
// reaches the data, both ways. linkat from it is EXDEV, a copy of the copy
// is made the same way, and move_mount attaches it nowhere: ENOENT, or
// EINVAL onto a directory for a file. A removed directory's copy lists
// nothing, not even . and .., and makes no name (ENOENT). The kernel's
// internal mounts (memfd, pipe, socket) are still EINVAL.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define OPEN_TREE_CLONE 1
#define MOVE_MOUNT_F_EMPTY_PATH 4

static char base[] = "/tmp/open-tree-removed-XXXXXX";

static int err(long rc) { return rc < 0 ? errno : 0; }

static long copy_of(int dfd, const char *path, unsigned flags) {
    return syscall(SYS_open_tree, dfd, path, flags | OPEN_TREE_CLONE);
}

static long move_onto(long fd, const char *to) {
    return syscall(SYS_move_mount, (int)fd, "", AT_FDCWD, to, MOVE_MOUNT_F_EMPTY_PATH);
}

// The link of fd, with the directory this case made named "D".
static void link_of(const char *what, long fd) {
    char p[64], l[256];
    snprintf(p, sizeof p, "/proc/self/fd/%ld", fd);
    ssize_t n = readlink(p, l, sizeof l - 1);
    if (n < 0) {
        printf("%s link: errno %d\n", what, errno);
        return;
    }
    l[n] = 0;
    size_t bl = strlen(base);
    if (!strncmp(l, base, bl))
        printf("%s link: D%s\n", what, l + bl);
    else
        printf("%s link: %s\n", what, l);
}

static void status(const char *what, long fd, ino_t ino) {
    struct stat s;
    if (fstat((int)fd, &s)) {
        printf("%s fstat: errno %d\n", what, errno);
        return;
    }
    printf("%s: same %d nlink %lu type %o\n", what, s.st_ino == ino, (unsigned long)s.st_nlink,
           s.st_mode & S_IFMT);
}

static void file_rows(void) {
    char victim[64], target[64], dirtarget[64], path[64];
    snprintf(victim, sizeof victim, "%s/victim", base);
    snprintf(target, sizeof target, "%s/target", base);
    snprintf(dirtarget, sizeof dirtarget, "%s/dirtarget", base);
    int fd = open(victim, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (write(fd, "hello", 5) != 5) printf("write failed\n");
    struct stat s;
    fstat(fd, &s);
    unlink(victim);
    close(open(target, O_RDWR | O_CREAT | O_CLOEXEC, 0600));
    mkdir(dirtarget, 0700);
    long plain = syscall(SYS_open_tree, fd, "", AT_EMPTY_PATH);
    printf("file plain: %d\n", err(plain));
    link_of("file plain", plain);
    long deep = copy_of(fd, "", AT_EMPTY_PATH | AT_RECURSIVE);
    printf("file recursive: %d\n", err(deep));
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    long via = copy_of(AT_FDCWD, path, 0);
    printf("file via link: %d\n", err(via));
    link_of("file via link", via);
    long copy = copy_of(fd, "", AT_EMPTY_PATH);
    printf("file copy: %d\n", err(copy));
    if (copy < 0) return;
    status("file copy", copy, s.st_ino);
    link_of("file copy", copy);
    long again = copy_of((int)copy, "", AT_EMPTY_PATH);
    printf("file copy of copy: %d\n", err(again));
    link_of("file copy of copy", again);
    snprintf(path, sizeof path, "/proc/self/fd/%ld", copy);
    int opened = open(path, O_RDWR | O_CLOEXEC);
    printf("file open by link: %d\n", err(opened));
    if (opened >= 0) {
        char b[8] = {0};
        ssize_t got = pread(opened, b, 5, 0);
        printf("file read: %zd %s\n", got, b);
        pwrite(opened, "X", 1, 0);
        pread(fd, b, 5, 0);
        printf("first sees: %s\n", b);
        link_of("file open by link", opened);
        status("file open by link", opened, s.st_ino);
        close(opened);
    }
    printf("file linkat: %d\n", err(linkat((int)copy, "", AT_FDCWD, "relinked", AT_EMPTY_PATH)));
    printf("file onto dir: %d\n", err(move_onto(copy, dirtarget)));
    printf("file onto file: %d\n", err(move_onto(copy, target)));
    close(fd);
    unlink(target);
    rmdir(dirtarget);
}

static void dir_rows(void) {
    char dir[64], target[64];
    snprintf(dir, sizeof dir, "%s/gone", base);
    snprintf(target, sizeof target, "%s/dtarget", base);
    mkdir(dir, 0700);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    struct stat s;
    fstat(dfd, &s);
    rmdir(dir);
    mkdir(target, 0700);
    long copy = copy_of(dfd, "", AT_EMPTY_PATH);
    printf("dir copy: %d\n", err(copy));
    if (copy < 0) return;
    status("dir copy", copy, s.st_ino);
    link_of("dir copy", copy);
    printf("dir mkdirat: %d\n", err(mkdirat((int)copy, "x", 0700)));
    printf("dir creat: %d\n", err(openat((int)copy, "x", O_CREAT | O_WRONLY | O_CLOEXEC, 0600)));
    int listing = openat((int)copy, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    printf("dir open dot: %d\n", err(listing));
    if (listing >= 0) {
        DIR *d = fdopendir(listing);
        int n = 0;
        while (d && readdir(d)) n++;
        printf("dir entries: %d\n", n);
        if (d) closedir(d);
    }
    printf("dir onto dir: %d\n", err(move_onto(copy, target)));
    close(dfd);
    rmdir(target);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("mount namespace: errno %d\n", errno);
        return 1;
    }
    if (!mkdtemp(base)) return 2;
    file_rows();
    dir_rows();
    int m = memfd_create("copy", MFD_CLOEXEC), p[2], sv[2];
    if (pipe(p) || socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 3;
    int em = err(copy_of(m, "", AT_EMPTY_PATH));
    int ep = err(copy_of(p[0], "", AT_EMPTY_PATH));
    int es = err(copy_of(sv[0], "", AT_EMPTY_PATH));
    printf("memfd %d pipe %d socket %d\n", em, ep, es);
    printf("cleaned %d\n", rmdir(base) == 0);
    return 0;
}
