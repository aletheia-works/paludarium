// A last name too long to make: link, mkdir, symlink, mknod and open tell it
// before the mount is read-only, before the directory may not be written and
// before the file may not be linked, and after what is wrong on the way to it.
// And link asks the old name, then the new one alone, then of the file, one
// that has no name any more too.
// As root, then as a user. All of it is on file systems of its own, gone with
// the process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define GET_FLAGS _IOR('f', 1, long)
#define SET_FLAGS _IOW('f', 2, long)
#define COUNT(a) (sizeof(a) / sizeof *(a))

static void need(long r, const char *what) {
    if (r < 0) {
        fprintf(stderr, "cut short: %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

// New names of 256 bytes: in a directory, in one on a read-only mount, in one
// that is not there, below a file, in a directory only root may search, with a
// slash after it, and by l, a link to /proc/self/cwd; and a name that can be made
// beside each of the first two (the last two places).
static char in_b[2 + 256 + 1] = "b/", in_ro[3 + 256 + 1] = "ro/";
static char in_none[5 + 256 + 1] = "none/", in_file[5 + 256 + 1] = "file/";
static char in_closed[7 + 256 + 1] = "closed/", slash[2 + 256 + 2] = "b/";
static char by_link[4 + 256 + 1] = "l/b/";
// What is wrong on the way, after a symbolic link (s leads to b, f to the file,
// gone nowhere), a dot and two dots.
static char link_none[7 + 256 + 1] = "s/none/", link_file[2 + 256 + 1] = "f/";
static char link_gone[5 + 256 + 1] = "gone/", link_in[2 + 256 + 1] = "s/";
static char dot_none[7 + 256 + 1] = "./none/", dots_none[10 + 256 + 1] = "b/../none/";
static char dots_file[10 + 256 + 1] = "b/../file/", dots_in[7 + 256 + 1] = "b/../b/";
static char in_other[6 + 256 + 1] = "other/";
static const char *const places[] = {in_b,      in_ro,     in_none,   in_file,   in_closed, slash,
                                     by_link,   link_none, link_file, link_gone, link_in,   dot_none,
                                     dots_none, dots_file, dots_in,   "b/new",   "ro/new",
                                     // On another mount: a name that can be made, one in a
                                     // directory that is not there, one below a file.
                                     "other/new", "other/none/new", "other/file/new", in_other};

static void change(int fd, int flag) {
    int now = 0;
    need(ioctl(fd, GET_FLAGS, &now), "GETFLAGS");
    int then = (now & ~0x30) | flag;
    if (then != now)
        need(ioctl(fd, SET_FLAGS, &then), "SETFLAGS");
}

static void undo(const char *name, int user) {
    need(seteuid(0), "seteuid to clean");
    if (unlink(name) < 0)
        need(rmdir(name), "remove the new name");
    if (user)
        need(seteuid(1000), "seteuid on");
}

// The rows of one user and one state of b, in a child of their own: a link to a
// file, plain and immutable, by its path, by its descriptor and by the
// descriptor's link in /proc, to a FIFO of the user's and one of root's, then
// the other calls that make a name.
static void rows(int user, int shut) {
    // The last two are removed once they are open: by their paths they are
    // old names that are not there.
    static const char *const olds[] = {"a/plain", "a/fixed", "a/fifo", "a/roots", "a/gone", "a/lost"};
    need(chmod("b", shut ? 0755 : 0777), "chmod");
    int fds[COUNT(olds)];
    for (size_t o = 0; o < COUNT(olds); o++) {
        if (o < 2 || o == 4) {
            fds[o] = open(olds[o], O_CREAT | O_EXCL | O_RDWR, 0666);
            need(fds[o], olds[o]);
        } else {
            need(mkfifo(olds[o], 0666), olds[o]);
            fds[o] = open(olds[o], O_PATH);
            need(fds[o], "open the FIFO");
        }
        if (user && o != 3)
            need(chown(olds[o], 1000, 0), "chown");
    }
    change(fds[1], 0x10);
    need(unlink(olds[4]), "unlink the file");
    need(unlink(olds[5]), "unlink the FIFO");
    if (user)
        need(seteuid(1000), "seteuid");
    const char *who = user ? "user" : "root", *b = shut ? "shut" : "open";
    for (size_t o = 0; o < COUNT(olds); o++)
        for (int way = 0; way < 3; way++) {
            char link[64];
            snprintf(link, sizeof link, "/proc/self/fd/%d", fds[o]);
            printf("%s, b %s, %s, %s:", who, b, olds[o],
                   way == 0 ? "path" : way == 1 ? "empty" : "link");
            for (size_t p = 0; p < COUNT(places); p++) {
                long r = way == 0   ? linkat(AT_FDCWD, olds[o], AT_FDCWD, places[p], 0)
                         : way == 1 ? linkat(fds[o], "", AT_FDCWD, places[p], AT_EMPTY_PATH)
                                    : linkat(AT_FDCWD, link, AT_FDCWD, places[p], AT_SYMLINK_FOLLOW);
                printf(" %d", r < 0 ? -errno : 0);
                if (r == 0)
                    undo(places[p], user);
            }
            printf("\n");
        }
    static const char *const calls[] = {"mkdir", "symlink", "mknod", "open"};
    for (size_t c = 0; c < COUNT(calls); c++) {
        printf("%s, b %s, %s:", who, b, calls[c]);
        for (size_t p = 0; p < COUNT(places); p++) {
            long r = c == 0   ? mkdir(places[p], 0755)
                     : c == 1 ? symlink("x", places[p])
                     : c == 2 ? mknod(places[p], S_IFIFO | 0644, 0)
                              : open(places[p], O_CREAT | O_WRONLY, 0644);
            printf(" %d", r < 0 ? -errno : 0);
            if (r >= 0) {
                if (c == 3)
                    close(r);
                undo(places[p], user);
            }
        }
        printf("\n");
    }
    need(seteuid(0), "seteuid at the end");
    change(fds[1], 0);
    for (size_t o = 0; o < 4; o++)
        need(unlink(olds[o]), "unlink at the end");
    fflush(stdout);
}

// The test gives the emulator Linux's fs.protected_hardlinks as a further
// argument, the emulator's being 0 at first; Linux's own, the whole
// machine's, is never written.
int main(int argc, char **argv) {
    int bad = 0;
    umask(0);
    memset(in_b + 2, 'x', 256);
    memset(in_ro + 3, 'x', 256);
    memset(in_none + 5, 'x', 256);
    memset(in_file + 5, 'x', 256);
    memset(in_closed + 7, 'x', 256);
    memset(slash + 2, 'x', 256);
    slash[2 + 256] = '/';
    memset(by_link + 4, 'x', 256);
    memset(link_none + 7, 'x', 256);
    memset(link_file + 2, 'x', 256);
    memset(link_gone + 5, 'x', 256);
    memset(link_in + 2, 'x', 256);
    memset(dot_none + 7, 'x', 256);
    memset(dots_none + 10, 'x', 256);
    memset(dots_file + 10, 'x', 256);
    memset(dots_in + 7, 'x', 256);
    memset(in_other + 6, 'x', 256);
    if (argc > 3) {
        int protect = open("/proc/sys/fs/protected_hardlinks", O_WRONLY);
        need(protect, "open protected_hardlinks");
        need(write(protect, argv[3], strlen(argv[3])) > 0 ? 0 : -1, "write protected_hardlinks");
        close(protect);
    }
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "make private");
    need(mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755"), "mount /tmp");
    need(chdir("/tmp"), "chdir");
    need(mkdir("a", 0777), "mkdir a");
    need(mkdir("b", 0777), "mkdir b");
    need(mkdir("closed", 0700), "mkdir closed");
    need(symlink("/proc/self/cwd", "l"), "symlink l");
    need(symlink("b", "s"), "symlink s");
    need(symlink("file", "f"), "symlink f");
    need(symlink("nowhere", "gone"), "symlink gone");
    int fd = open("file", O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, "file");
    close(fd);
    // On this mount, so that its rows tell of no other mount.
    need(mkdir("ro", 0777), "mkdir ro");
    need(mount("ro", "ro", NULL, MS_BIND, NULL), "bind ro");
    need(mount("none", "ro", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), "read-only");
    need(mkdir("other", 0777), "mkdir other");
    need(mount("tmpfs", "other", "tmpfs", 0, "mode=777"), "mount other");
    fd = open("other/file", O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, "other/file");
    close(fd);
    for (int which = 0; which < 4; which++) {
        fflush(stdout);
        pid_t child = fork();
        need(child, "fork");
        if (child == 0) {
            rows(which / 2, which % 2);
            _exit(0);
        }
        int status;
        need(waitpid(child, &status, 0), "waitpid");
        bad |= status != 0;
    }
    printf("end %d\n", bad);
    return bad;
}
