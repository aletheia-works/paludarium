/* Whether an open file keeps its mount in use: umount2 of it is EBUSY while
 * the file is open, and 0 once it is closed, for each way to open one. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
struct way {
    const char *name, *path;
    int flags;
    char then;
};
/* then: 'l' opens the file again by its descriptor's link and closes the
 * first, 'r' removes it. */
static const struct way ways[] = {
    {"a file", "m/f", O_RDONLY, 0},
    {"a file to write", "m/f", O_RDWR, 0},
    {"a file, neither read nor written", "m/f", 3, 0},
    {"a file made", "m/new", O_RDWR | O_CREAT, 0},
    {"a file made alone", "m/new", O_RDWR | O_CREAT | O_EXCL, 0},
    {"a file as a path", "m/f", O_PATH, 0},
    {"a file by a descriptor's link", "m/f", O_RDONLY, 'l'},
    {"a file by a path's link", "m/f", O_PATH, 'l'},
    {"a removed file", "m/f", O_RDONLY, 'r'},
    {"an unnamed file", "m", O_RDWR | O_TMPFILE, 0},
    {"a folder", "m", O_RDONLY | O_DIRECTORY, 0},
    {"a folder as a path", "m", O_PATH, 0},
    {"a fifo as a path", "m/fifo", O_PATH, 0},
    {"a socket as a path", "m/socket", O_PATH, 0},
    {"a symbolic link", "m/link", O_PATH | O_NOFOLLOW, 0},
    {"a symbolic link to nothing", "m/nothing", O_PATH | O_NOFOLLOW, 0},
    {"by a symbolic link", "m/link", O_RDONLY, 0},
    {"by a symbolic link elsewhere", "to-f", O_RDONLY, 0},
    {"made by a symbolic link elsewhere", "to-new", O_RDWR | O_CREAT, 0},
};
static void in_use(const struct way *way) {
    check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
    check("files", mknod("m/f", S_IFREG | 0644, 0) || mkfifo("m/fifo", 0644) || mknod("m/socket", S_IFSOCK | 0644, 0) ||
                       symlink("f", "m/link") || symlink("/none", "m/nothing"));
    int fd = open(way->path, way->flags, 0600);
    check("open", fd < 0);
    if (way->then == 'l') {
        char link[40];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        int again = open(link, way->flags & O_PATH ? O_RDONLY : O_PATH);
        check("open again", again < 0 || close(fd));
        fd = again;
    }
    if (way->then == 'r') check("remove", unlink(way->path));
    int open_ = umount2("m", 0) ? errno : 0;
    check("close", close(fd));
    int closed = open_ && umount2("m", 0) ? errno : 0;
    printf("%s: %d, closed %d\n", way->name, open_, closed);
}

int main(void) {
    char dir[] = "/tmp/mount-in-use-XXXXXX";
    alarm(60);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    check("folder", mkdir("m", 0755) || symlink("m/f", "to-f") || symlink("m/new", "to-new"));
    for (size_t i = 0; i < sizeof ways / sizeof *ways; i++) in_use(&ways[i]);
    if (unlink("to-f") || unlink("to-new") || rmdir("m") || chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    puts("done");
    return 0;
}
