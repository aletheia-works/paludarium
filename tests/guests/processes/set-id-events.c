/* What a change of a file's bytes tells the watches of the file and of its
 * folder where it takes the file's set-ID bits or its file capability too:
 * the events of each, in their order, then what the file has left. On a tmpfs
 * of its own, in a mount namespace of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
static const char *const ways[] = {
    "open to write",      "open to read",         "open by link",       "truncate shorter",
    "truncate to the same", "truncate longer",    "ftruncate",          "write",
    "pwrite",             "fallocate inside",     "fallocate longer",   "fallocate, size kept",
    "punch a hole",       "copy_file_range",      "sendfile",           "write nothing",
};
/* The change by way i; fd is of the file, open to read and write, and from
 * of another one. */
static long change(int i, int fd, int from) {
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    switch (i) {
    case 0: return open("d/f", O_WRONLY | O_TRUNC);
    case 1: return open("d/f", O_RDONLY | O_TRUNC);
    case 2: return open(link, O_WRONLY | O_TRUNC);
    case 3: return truncate("d/f", 2);
    case 4: return truncate("d/f", 5);
    case 5: return truncate("d/f", 9);
    case 6: return ftruncate(fd, 2);
    case 7: return write(fd, "x", 1);
    case 8: return pwrite(fd, "x", 1, 3);
    case 9: return fallocate(fd, 0, 0, 3);
    case 10: return fallocate(fd, 0, 0, 100);
    case 11: return fallocate(fd, FALLOC_FL_KEEP_SIZE, 0, 100);
    case 12: return fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 1, 2);
    case 13: return copy_file_range(from, NULL, fd, NULL, 3, 0);
    case 14: return sendfile(fd, from, NULL, 3);
    default: return write(fd, "x", 0);
    }
}
static void heard(const char *who, int fd) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t got = read(fd, events, sizeof events);
    printf(", %s", who);
    for (ssize_t at = 0; at < got;) {
        const struct inotify_event *event = (const void *)(events + at);
        printf(" %#x", event->mask);
        at += (ssize_t)(sizeof *event + event->len);
    }
}
static void one(int way, unsigned mode, int capable, unsigned who) {
    static const unsigned caps[5] = {0x02000000, 1};
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(20);
        int made = open("d/f", O_RDWR | O_CREAT | O_EXCL, 0600);
        check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made));
        check("chown", chown("d/f", 1000, 2000));
        check("chmod", chmod("d/f", mode));
        if (capable) check("setxattr", setxattr("d/f", "security.capability", caps, sizeof caps, 0));
        int fd = open("d/f", O_RDWR), from = open("from", O_RDONLY);
        int file = inotify_init1(IN_NONBLOCK), folder = inotify_init1(IN_NONBLOCK);
        check("open", fd < 0 || from < 0);
        check("watch", inotify_add_watch(file, "d/f", IN_ALL_EVENTS) < 0);
        check("watch", inotify_add_watch(folder, "d", IN_ALL_EVENTS) < 0);
        if (who) check("setresuid", setresgid(who, who, who) || setresuid(who, who, who));
        check("dumpable", prctl(PR_SET_DUMPABLE, 1));
        long got = change(way, fd, from);
        printf("  %04o%s by %u: %d", mode, capable ? " capable" : "", who, got < 0 ? errno : 0);
        heard("file", file);
        heard("folder", folder);
        struct stat s = {0};
        char value[20];
        check("fstat", fstat(fd, &s));
        printf(", left %04o %d", s.st_mode & 07777, fgetxattr(fd, "security.capability", value, 20) < 0 ? errno : 0);
        printf(" size %d\n", (int)s.st_size);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
    check("unlink", unlink("d/f"));
}
/* A change through the link l/k to the file o/f on another mount: the folder
 * of the file hears of it, the link's does not. */
static void across(int way, unsigned mode) {
    static const char *const names[] = {"open", "open to read", "truncate", "ftruncate", "fallocate", "write"};
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(20);
        int made = open("o/f", O_RDWR | O_CREAT | O_EXCL, 0600);
        check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made));
        check("chown", chown("o/f", 1000, 2000));
        check("chmod", chmod("o/f", mode));
        int file = inotify_init1(IN_NONBLOCK), folder = inotify_init1(IN_NONBLOCK), link = inotify_init1(IN_NONBLOCK);
        check("watch", inotify_add_watch(file, "o/f", IN_ALL_EVENTS) < 0);
        check("watch", inotify_add_watch(folder, "o", IN_ALL_EVENTS) < 0);
        check("watch", inotify_add_watch(link, "l", IN_ALL_EVENTS) < 0);
        check("setresuid", setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000));
        int fd = way < 3 ? -1 : open("l/k", O_RDWR);
        long got = way == 0 ? open("l/k", O_WRONLY | O_TRUNC)
                   : way == 1 ? open("l/k", O_RDONLY | O_TRUNC)
                   : way == 2 ? truncate("l/k", 2)
                   : way == 3 ? ftruncate(fd, 2)
                   : way == 4 ? fallocate(fd, 0, 0, 100)
                              : write(fd, "x", 1);
        printf("across mounts, %s %04o: %d", names[way], mode, got < 0 ? errno : 0);
        heard("file", file);
        heard("folder", folder);
        heard("the link's folder", link);
        printf("\n");
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
    check("unlink", unlink("o/f"));
}
int main(void) {
    char dir[] = "/tmp/set-id-events-XXXXXX";
    alarm(100);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || mount("t", dir, "tmpfs", 0, "mode=0755") || chdir(dir) || mkdir("d", 0755)) {
        printf("no tmpfs: %d\n", errno);
        return 1;
    }
    int from = open("from", O_WRONLY | O_CREAT, 0644);
    check("from", from < 0 || write(from, "other", 5) != 5 || close(from));
    static const unsigned modes[] = {0755, 06755, 02644};
    for (size_t way = 0; way < sizeof ways / sizeof *ways; way++) {
        printf("%s:\n", ways[way]);
        for (size_t i = 0; i < 6; i++) {
            one((int)way, modes[i / 2], i % 2, 1000);
            one((int)way, modes[i / 2], i % 2, 0);
        }
    }
    check("other mount", mkdir("o", 0755) || mount("o", "o", "tmpfs", 0, "mode=0755") || mkdir("l", 0755) ||
                             symlink("../o/f", "l/k"));
    for (int way = 0; way < 6; way++) {
        across(way, 0755);
        across(way, 06755);
    }
    check("clean", umount("o") || chdir("/") || umount(dir) || rmdir(dir));
    printf("the end\n");
    return 0;
}
