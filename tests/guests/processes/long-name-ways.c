// A last name too long to make, after what is wrong on the way to it where the
// way goes by a symbolic link, a dot or two dots: link, mkdir, symlink, mknod
// and open tell of the way first, a name that is not there, one that is no
// directory, a link that leads nowhere or round, one on a mount that follows
// none, and a directory the caller may not search.
// As root, then as a user. All of it is on file systems of its own, gone with
// the process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MS_NOSYMFOLLOW
#define MS_NOSYMFOLLOW 256
#endif
#define COUNT(a) (sizeof(a) / sizeof *(a))

static void need(long r, const char *what) {
    if (r < 0) {
        fprintf(stderr, "cut short: %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

// The ways to a name of 256 bytes, which is put after each. s and to lead to b
// (to by a path from the root), gone to nothing, tofile to the file named
// file (b has no such name, so s/file is not there), round to itself, and l
// to /proc/self/cwd; closed and ns/b/shut are root's alone; ns
// follows no link, and closed/n leads to its link ns/s.
static const char *const ways[] = {
    "s/",
    "s/none/",
    "s/file/",
    "s/../none/",
    "s/../file/",
    "b/../b/",
    "b/../none/",
    "b/../file/",
    "b/./none/",
    "./none/",
    "./file/",
    "../tmp/none/",
    "none/../b/",
    "file/../b/",
    "to/",
    "to/none/",
    "gone/",
    "gone/none/",
    "tofile/",
    "round/",
    "round/none/",
    "closed/../none/",
    "closed/../b/",
    "s/../closed/none/",
    "closed/s/none/",
    "ns/s/",
    "ns/s/none/",
    "ns/b/../none/",
    "ns/none/",
    "l/none/",
    "l/s/none/",
    "s/none/../closed/",
    "b/../none/../closed/",
    "closed/none/../../b/",
    "s/../ns/s/none/",
    "ns/s/shut/",
    "ns/s/shut/none/",
    "ns/b/shut/",
    "closed/n/",
    "closed/n/none/",
};
// What comes after the name: nothing, or a slash.
static const char *const ends[] = {"", "/"};

static void undo(const char *name, int user) {
    need(seteuid(0), "seteuid to clean");
    if (unlink(name) < 0)
        need(rmdir(name), "remove the new name");
    if (user)
        need(seteuid(1000), "seteuid on");
}

static void rows(int user) {
    static const char *const calls[] = {"link", "mkdir", "symlink", "mknod", "open"};
    static char name[64 + 256 + 2];
    if (user)
        need(seteuid(1000), "seteuid");
    for (size_t c = 0; c < COUNT(calls); c++)
        for (size_t e = 0; e < COUNT(ends); e++) {
            printf("%s, %s%s:", user ? "user" : "root", calls[c], e ? ", slash" : "");
            for (size_t w = 0; w < COUNT(ways); w++) {
                size_t at = strlen(ways[w]);
                memcpy(name, ways[w], at);
                memset(name + at, 'x', 256);
                strcpy(name + at + 256, ends[e]);
                long r = c == 0   ? link("a/plain", name)
                         : c == 1 ? mkdir(name, 0755)
                         : c == 2 ? symlink("x", name)
                         : c == 3 ? mknod(name, S_IFIFO | 0644, 0)
                                  : open(name, O_CREAT | O_WRONLY, 0644);
                printf(" %d", r < 0 ? -errno : 0);
                if (r >= 0) {
                    if (c == 4)
                        close(r);
                    undo(name, user);
                }
            }
            printf("\n");
        }
    need(seteuid(0), "seteuid at the end");
    fflush(stdout);
}

int main(void) {
    int bad = 0;
    umask(0);
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "make private");
    need(mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755"), "mount /tmp");
    need(chdir("/tmp"), "chdir");
    need(mkdir("a", 0777), "mkdir a");
    need(mkdir("b", 0777), "mkdir b");
    need(mkdir("closed", 0700), "mkdir closed");
    need(symlink("../b", "closed/s"), "symlink closed/s");
    need(symlink("/proc/self/cwd", "l"), "symlink l");
    need(symlink("b", "s"), "symlink s");
    need(symlink("/tmp/b", "to"), "symlink to");
    need(symlink("nothing", "gone"), "symlink gone");
    need(symlink("file", "tofile"), "symlink tofile");
    need(symlink("round", "round"), "symlink round");
    int fd = open("file", O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, "file");
    close(fd);
    fd = open("a/plain", O_CREAT | O_EXCL | O_WRONLY, 0666);
    need(fd, "a/plain");
    need(fchown(fd, 1000, 0), "chown a/plain");
    close(fd);
    // A mount of this file system that follows no link.
    need(mkdir("ns", 0777), "mkdir ns");
    need(mkdir("ns/b", 0777), "mkdir ns/b");
    need(symlink("b", "ns/s"), "symlink ns/s");
    need(mkdir("ns/b/shut", 0700), "mkdir ns/b/shut");
    need(symlink("../ns/s", "closed/n"), "symlink closed/n");
    need(mount("ns", "ns", NULL, MS_BIND, NULL), "bind ns");
    need(mount("none", "ns", NULL, MS_REMOUNT | MS_BIND | MS_NOSYMFOLLOW, NULL), "nosymfollow");
    for (int user = 0; user < 2; user++) {
        fflush(stdout);
        pid_t child = fork();
        need(child, "fork");
        if (child == 0) {
            rows(user);
            _exit(0);
        }
        int status;
        need(waitpid(child, &status, 0), "waitpid");
        bad |= status != 0;
    }
    printf("end %d\n", bad);
    return bad;
}
