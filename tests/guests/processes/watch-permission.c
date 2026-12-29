/* Whether another user may watch (inotify) and mark (fanotify) the files of a
   process of root, as for reading them, compared with Linux: by their names, by
   a symbolic link to them, by the link of a descriptor root opened, and by that
   descriptor alone, with hidepid= 0, 1 and 2 of /proc; the files of another PID
   namespace's proc file system; two proc file systems at once; and settings,
   which capabilities over files do not open. And as root, which file a watch by
   the link of a descriptor is of: a file of a namespace the caller has left, and
   the names in its own `fd` and `fdinfo`. It has a mount namespace and a /tmp of
   its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const names[] = {"", "task", "task/%d", "task/%d/comm", "task/%d/fdinfo", "comm", "stat", "environ", "fd", "fdinfo", "fdinfo/0", "ns", "net"};
enum { NAMES = sizeof names / sizeof *names };

static int answer(long r) { return r < 0 ? errno : 0; }
/* Without a place of its own it does nothing, so that no file and no mount of
   another is met or changed. */
static void stops(const char *what) {
    printf("no place to work in, %s: %d\n", what, errno), fflush(stdout);
    _exit(1);
}
static int watched(const char *path) {
    int on = inotify_init1(IN_NONBLOCK), said = answer(inotify_add_watch(on, path, IN_ALL_EVENTS));
    close(on);
    return said;
}
static int marked(int at, const char *path) {
    int on = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_REPORT_FID, 0);
    if (on < 0) return -errno;
    int said = answer(fanotify_mark(on, FAN_MARK_ADD, FAN_OPEN, at, path));
    close(on);
    return said;
}
static void both(const char *how, const char *path) {
    int inotify = watched(path), fanotify = marked(AT_FDCWD, path);
    printf(" %s %d %d,", how, inotify, fanotify);
}
/* Of a link itself. */
static void both_of_link(const char *how, const char *path) {
    int on = inotify_init1(IN_NONBLOCK), inotify = answer(inotify_add_watch(on, path, IN_ALL_EVENTS | IN_DONT_FOLLOW));
    close(on), on = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_REPORT_FID, 0);
    int fanotify = answer(fanotify_mark(on, FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW, FAN_OPEN, AT_FDCWD, path));
    close(on), printf(" %s %d %d,", how, inotify, fanotify);
}
/* hidepid= hides nothing from group 0, which sudo leaves among the groups. */
static int asks_as_another_user(void) { return !(setgroups(0, NULL) || setgid(65534) || setuid(65534)); }
static void with(int hidden) {
    char path[96], link[64], options[16], b[1];
    int fds[NAMES], hold[2];
    printf("hidepid %d\n", hidden), fflush(stdout);
    if (pipe(hold)) stops("pipe");
    if (mount("none", "/proc", "proc", 0, NULL)) stops("/proc");
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    for (int i = 0; i < NAMES; i++) {
        int at = sprintf(path, "/proc/%d/", pid);
        sprintf(path + at, names[i], pid), fds[i] = open(path, O_RDONLY);
        sprintf(link, "/tmp/link%d", i), unlink(link), symlink(path, link);
    }
    sprintf(options, "hidepid=%d", hidden);
    int again = answer(mount("none", "/proc", NULL, MS_REMOUNT, options));
    printf("  mounted again %d\n", again), fflush(stdout);
    int other = fork();
    if (other < 0) stops("fork");
    if (other == 0) {
        printf("  not root %d\n", asks_as_another_user());
        for (int i = 0; i < NAMES; i++) {
            int at = sprintf(path, "/proc/%d/", pid);
            sprintf(path + at, names[i], pid);
            printf("  %s:", *names[i] ? names[i] : "its directory"), both("name", path);
            sprintf(link, "/tmp/link%d", i), both("symbolic link", link);
            sprintf(link, "/proc/self/fd/%d", fds[i]), both("descriptor's link", link);
            printf(" descriptor %d\n", marked(fds[i], NULL));
        }
        fflush(stdout), _exit(0);
    }
    waitpid(other, NULL, 0), close(hold[1]), close(hold[0]), waitpid(pid, NULL, 0);
    for (int i = 0; i < NAMES; i++) close(fds[i]);
    printf("  unmounted %d\n", answer(umount("/proc"))), fflush(stdout);
}
/* The files of a proc file system of another PID namespace, by a descriptor's
   link: through the caller's own number too, which a task of root has there.
   The descriptor of self is of that symbolic link itself. */
static void of_another_namespace(int hidden) {
    static const char *const files[] = {"1", "1/task", "1/fd", "1/fdinfo", "1/fdinfo/0", "1/stat", "1/comm", "1/net/unix", "1/ns/mnt", "self", "uptime", "sys/vm/drop_caches"};
    enum { FILES = sizeof files / sizeof *files };
    int ready[2], hold[2], go[2], fds[FILES], status, said = 0;
    char path[96], link[64], options[16], b[1];
    printf("another PID namespace, hidepid %d\n", hidden), fflush(stdout);
    if (pipe(ready) || pipe(hold) || pipe(go)) stops("pipe");
    if (mkdir("/tmp/at", 0755) && errno != EEXIST) stops("mkdir");
    sprintf(options, "hidepid=%d", hidden);
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) {
        close(hold[1]);
        int first = unshare(CLONE_NEWPID) ? -1 : fork();
        if (first < 0) said = errno, write(ready[1], &said, sizeof said);
        if (first) waitpid(first, &status, 0), _exit(0);
        said = answer(mount("none", "/tmp/at", "proc", 0, options));
        write(ready[1], &said, sizeof said);
        /* The number to give a task here. */
        if (read(hold[0], &said, sizeof said) != sizeof said) _exit(0);
        unsigned long long set[1] = {said}, args[11] = {[4] = SIGCHLD, [8] = (unsigned long)set, [9] = 1};
        int second = syscall(SYS_clone3, args, 88);
        if (second == 0) for (;;) pause();
        said = second < 0 ? errno : 0;
        write(ready[1], &said, sizeof said);
        read(hold[0], b, 1), _exit(0);
    }
    if (read(ready[0], &said, sizeof said) != sizeof said || said) errno = said, stops("a mount of another PID namespace");
    for (int i = 0; i < FILES; i++) sprintf(path, "/tmp/at/%s", files[i]), fds[i] = open(path, i == FILES - 1 ? O_WRONLY : *files[i] == 's' ? O_PATH | O_NOFOLLOW : O_RDONLY);
    fflush(stdout);
    int other = fork();
    if (other < 0) stops("fork");
    if (other == 0) {
        close(hold[1]), close(go[1]), read(go[0], b, 1);
        printf("  not root %d\n", asks_as_another_user());
        for (int i = 0; i < FILES; i++) {
            sprintf(path, "/tmp/at/%s", files[i]);
            printf("  %s:", files[i]), both("name", path);
            sprintf(link, "/proc/self/fd/%d", fds[i]), both("descriptor's link", link);
            sprintf(link, "/proc/%d/fd/%d", getpid(), fds[i]), both("by its number", link);
            both_of_link("the link", link);
            sprintf(link, "/proc/%d/fdinfo/%d", getpid(), fds[i]), both("its fdinfo", link);
            printf(" descriptor %d\n", marked(fds[i], NULL));
        }
        fflush(stdout), _exit(0);
    }
    write(hold[1], &other, sizeof other);
    if (read(ready[0], &said, sizeof said) != sizeof said) said = -1;
    printf("  a task of the number there %d\n", said), fflush(stdout);
    write(go[1], "", 1), waitpid(other, NULL, 0);
    close(ready[0]), close(ready[1]), close(hold[0]), close(hold[1]), close(go[0]), close(go[1]), waitpid(pid, NULL, 0);
    /* Root asks by what it holds, once the tasks and then the mount are gone. */
    for (int gone = 0; gone < 2; gone++) {
        if (gone) printf("  detached %d\n", answer(umount2("/tmp/at", MNT_DETACH)));
        for (int i = 0; i < FILES; i++) {
            printf("  %s, %s gone:", files[i], gone ? "its mount" : "its task");
            sprintf(link, "/proc/self/fd/%d", fds[i]), both("descriptor's link", link);
            printf(" descriptor %d\n", marked(fds[i], NULL));
        }
    }
    for (int i = 0; i < FILES; i++) close(fds[i]);
}
/* By the link of a descriptor of a namespace's file that the caller has left,
   beside a watch by the name, which leads to the one it is in now. */
static void of_left_namespace(void) {
    char link[64];
    printf("a mount namespace left\n"), fflush(stdout);
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) {
        sprintf(link, "/proc/self/fd/%d", open("/proc/self/ns/mnt", O_RDONLY));
        for (int left = 0; left < 2; left++) {
            if (left) printf("  unshare %d\n", answer(unshare(CLONE_NEWNS)));
            int on = inotify_init1(IN_NONBLOCK), name = inotify_add_watch(on, "/proc/self/ns/mnt", IN_ALL_EVENTS), linked = inotify_add_watch(on, link, IN_ALL_EVENTS);
            printf("  watched %d %d, one file %d\n", name > 0, linked > 0, name == linked);
        }
        fflush(stdout), _exit(0);
    }
    waitpid(pid, NULL, 0);
}
/* Of two proc file systems the one a path leads to is asked, and not the one
   that is on /proc. */
static void of_two(int first, int second) {
    static const char *const files[] = {"", "/task", "/fdinfo", "/stat"};
    char path[96], link[64], options[16], b[1];
    int hold[2];
    printf("hidepid %d on /proc, %d on another\n", first, second), fflush(stdout);
    if (pipe(hold) || (mkdir("/tmp/at", 0755) && errno != EEXIST)) stops("pipe");
    sprintf(options, "hidepid=%d", first);
    if (mount("none", "/proc", "proc", 0, options)) stops("mount");
    sprintf(options, "hidepid=%d", second);
    if (mount("none", "/tmp/at", "proc", 0, options)) stops("mount");
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    for (int i = 0; i < 4; i++) sprintf(path, "/tmp/at/%d%s", pid, files[i]), sprintf(link, "/tmp/two%d", i), unlink(link), symlink(path, link);
    int other = fork();
    if (other < 0) stops("fork");
    if (other == 0) {
        printf("  not root %d\n", asks_as_another_user());
        for (int i = 0; i < 4; i++) {
            printf("  %s:", i ? files[i] : "its directory");
            sprintf(path, "/proc/%d%s", pid, files[i]), both("on /proc", path);
            sprintf(path, "/tmp/at/%d%s", pid, files[i]), both("on the other", path);
            sprintf(link, "/tmp/two%d", i), both("symbolic link", link);
            printf("\n");
        }
        fflush(stdout), _exit(0);
    }
    waitpid(other, NULL, 0), close(hold[1]), close(hold[0]), waitpid(pid, NULL, 0);
    int no = answer(umount("/tmp/at"));
    printf("  unmounted %d", no), no = answer(umount("/proc"));
    printf(" %d\n", no), fflush(stdout);
}
/* <linux/capability.h>, which musl has not. */
struct head { unsigned version; int pid; };
struct sets { unsigned effective, permitted, inheritable; };
static void of_settings(const char *who, int user, unsigned capabilities) {
    static const char *const files[] = {"/proc/sys", "/proc/sys/vm", "/proc/sys/vm/drop_caches", "/proc/sys/kernel/random/poolsize", "/tmp/private"};
    char link[64];
    int fds[5];
    printf("settings: %s\n", who);
    close(open("/tmp/private", O_CREAT, 0600));
    /* No one opens drop_caches for reading. */
    for (int i = 0; i < 5; i++) fds[i] = open(files[i], i == 2 ? O_WRONLY : O_RDONLY);
    fflush(stdout);
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) {
        struct head head = {0x20080522, 0};
        struct sets sets[2] = {{capabilities, capabilities, 0}};
        int no = setgroups(0, NULL) || prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) || setresgid(user, user, user) || setresuid(user, user, user) || syscall(SYS_capset, &head, sets);
        printf("  set %d\n", !no);
        for (int i = 0; i < 5; i++) {
            printf("  %s:", files[i]), both("name", files[i]);
            sprintf(link, "/proc/self/fd/%d", fds[i]), both("descriptor's link", link);
            printf(" descriptor %d\n", marked(fds[i], NULL));
        }
        fflush(stdout), _exit(0);
    }
    waitpid(pid, NULL, 0);
    for (int i = 0; i < 5; i++) close(fds[i]);
}
/* An own `fd` and `fdinfo`, looked up and opened by name, are one file of the
   proc file system the name is in, whichever one the file their number holds
   is of, and stay it when their descriptor is opened again through another. */
static int same(const struct stat *a, const struct stat *b) { return a->st_dev == b->st_dev && a->st_ino == b->st_ino; }
static void own_names(int mounts) {
    static const char *const proc[] = {"/proc", "/tmp/own"}, *const files[] = {"/proc/uptime", "/tmp/own/uptime", "/tmp/own/version", "/dev/null"};
    int fds[4], on = inotify_init1(IN_NONBLOCK), links[2], watches[2];
    if (on < 0) stops("inotify_init1");
    for (int i = 0; i < 4; i++)
        if ((fds[i] = open(files[i], O_RDONLY)) < 0) stops("open");
    for (int i = 0; i < 4 * mounts * 2; i++) {
        int info = i % 2, held = i / 2 / mounts;
        const char *in = proc[i / 2 % mounts];
        char path[64], bytes[4096] __attribute__((aligned(8)));
        struct stat root, named, opened, again;
        sprintf(path, "%s/self/%s/%d", in, info ? "fdinfo" : "fd", fds[held]);
        printf("  %s in %s of %s:", info ? "fdinfo" : "link", in, files[held]);
        int heard = inotify_init1(IN_NONBLOCK);
        if (info) printf(" watched %d", answer(inotify_add_watch(heard, path, IN_ALL_EVENTS)));
        int no = answer(stat(in, &root)), look = answer(info ? stat(path, &named) : lstat(path, &named));
        int fd = open(path, info ? O_RDONLY : O_PATH | O_NOFOLLOW);
        printf(" %d %d %d, there %d", no, look, answer(fstat(fd, &opened)), root.st_dev == named.st_dev);
        printf(", opened the same %d", same(&named, &opened));
        if (info) {
            printf(", read %d, heard", read(fd, bytes, 64) > 0);
            ssize_t n = read(heard, bytes, sizeof bytes);
            for (ssize_t at = 0; at < n; at += sizeof(struct inotify_event) + ((struct inotify_event *)(bytes + at))->len)
                printf(" %#x", ((struct inotify_event *)(bytes + at))->mask);
        }
        for (int j = 0; j < mounts; j++) {
            sprintf(path, "%s/self/fd/%d", proc[j], fd);
            int seen = answer(stat(path, &named)), second = open(path, O_PATH), got = answer(fstat(second, &again));
            int by_stat = same(&named, &opened), by_open = same(&again, &opened);
            printf("; by %s %d %d, the same %d %d", proc[j], seen, got, by_stat, by_open);
            ssize_t n = info ? 0 : readlinkat(second, "", bytes, sizeof bytes - 1);
            if (!info) bytes[n < 0 ? 0 : n] = 0, printf(" to %s", n < 0 ? strerror(errno) : bytes);
            int first = inotify_add_watch(on, path, IN_ALL_EVENTS);
            sprintf(path, "/proc/self/fd/%d", second);
            printf(", one watch %d", first > 0 && first == inotify_add_watch(on, path, IN_ALL_EVENTS));
            close(second);
        }
        printf("\n"), close(fd), close(heard);
    }
    /* The links of two files of the other one are two files. */
    for (int i = 0; i < 2; i++) {
        char path[64];
        sprintf(path, "/proc/self/fd/%d", fds[1 + i]), links[i] = open(path, O_PATH | O_NOFOLLOW);
        sprintf(path, "/proc/self/fd/%d", links[i]), watches[i] = inotify_add_watch(on, path, IN_ALL_EVENTS);
    }
    printf("  two links watched %d %d, one watch %d\n", watches[0] > 0, watches[1] > 0, watches[0] == watches[1]);
    close(links[0]), close(links[1]);
    for (int i = 0; i < 4; i++) close(fds[i]);
    close(on);
}
/* What the link of an own descriptor leads to is the file it holds, for every
   call, by whichever proc file system and however the caller is written there. */
static void own_links(void) {
    static const char *const proc[] = {"/proc", "/tmp/own"}, *const files[] = {"/proc/self/oom_score_adj", "/tmp/own/self/oom_score_adj", "/proc/uptime", "/tmp/own/uptime", "/dev/null"};
    static const int flags[] = {O_RDONLY, O_WRONLY, O_RDWR, O_PATH, O_RDONLY | O_DIRECTORY, O_WRONLY | O_CREAT};
    for (int i = 0; i < 5 * 2 * 3; i++) {
        const char *file = files[i / 6], *in = proc[i / 3 % 2];
        char path[96], number[16] = "", from[32];
        struct stat held, st;
        struct statfs of, fs;
        int fd = open(file, O_RDONLY);
        if (fd < 0 || fstat(fd, &held) || fstatfs(fd, &of)) stops("open");
        sprintf(from, "%s/self", in);
        if (readlink(from, number, sizeof number - 1) < 0) stops("readlink");
        sprintf(path, "%s/%s/fd/%d", in, i % 3 == 0 ? "self" : i % 3 == 1 ? "thread-self" : number, fd);
        int no = answer(stat(path, &st));
        printf("  %s by %s's %s: stat %d %d", file, in, i % 3 == 0 ? "self" : i % 3 == 1 ? "thread-self" : "number", no, same(&st, &held));
        no = answer(access(path, F_OK)), printf(", access %d", no);
        no = answer(access(path, W_OK)), printf(" %d", no);
        no = answer(statfs(path, &fs)), printf(", statfs %d %d %d", no, fs.f_type == of.f_type, !memcmp(&fs.f_fsid, &of.f_fsid, sizeof fs.f_fsid));
        no = watched(path), printf(", watched %d, opened", no);
        for (int j = 0; j < 6; j++) {
            int again = open(path, flags[j], 0600);
            no = answer(again), printf(" %d", no);
            if (again >= 0) no = fstat(again, &st), printf("=%d", !no && same(&st, &held)), close(again);
        }
        printf("\n"), close(fd);
    }
}
static void of_own_names(void) {
    int ready[2], hold[2], said = 0;
    char b[1];
    printf("own names, beside a second /proc\n"), fflush(stdout);
    if (mkdir("/tmp/own", 0755) && errno != EEXIST) stops("mkdir");
    if (mount("none", "/tmp/own", "proc", 0, NULL)) stops("mount");
    own_names(2), own_links();
    int no = answer(umount("/tmp/own"));
    printf("  unmounted %d\n", no);
    printf("own names, beside the /proc of the caller's own PID namespace\n"), fflush(stdout);
    if (pipe(ready) || pipe(hold)) stops("pipe");
    int pid = fork();
    if (pid < 0) stops("fork");
    if (pid == 0) {
        /* Not in the parent: once the first task of a namespace has ended, no
           other can be made in it. */
        close(hold[1]), close(ready[0]);
        int first = unshare(CLONE_NEWPID) ? -1 : fork();
        if (first < 0) said = errno, write(ready[1], &said, sizeof said);
        if (first) close(ready[1]), waitpid(first, NULL, 0), _exit(0);
        said = answer(mount("none", "/tmp/own", "proc", 0, NULL));
        if (!said) own_names(2), own_links(), fflush(stdout);
        write(ready[1], &said, sizeof said);
        read(hold[0], b, 1), _exit(0);
    }
    close(ready[1]), close(hold[0]);
    if (read(ready[0], &said, sizeof said) != sizeof said || said) errno = said, stops("a mount of another PID namespace");
    /* The caller has no number, and so no `self`, in that one. */
    printf("own names, a file of another PID namespace's /proc\n");
    own_names(1);
    close(ready[0]), close(hold[1]), waitpid(pid, NULL, 0);
    no = answer(umount("/tmp/own"));
    printf("  unmounted %d\n", no);
}
int main(void) {
    if (unshare(CLONE_NEWNS)) stops("unshare");
    if (mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL)) stops("private mounts");
    if (mount("none", "/tmp", "tmpfs", 0, "mode=1777")) stops("/tmp");
    /* Whether hidepid=4 finds a task it hides is a matter of who has looked it
       up before. */
    for (int hidden = 0; hidden < 3; hidden++) with(hidden);
    for (int hidden = 0; hidden < 3; hidden++) of_another_namespace(hidden);
    of_two(2, 0), of_two(1, 0), of_two(0, 2), of_two(0, 1);
    /* A container's /proc/sys may be read-only. */
    if (mount("none", "/proc", "proc", 0, NULL)) stops("/proc");
    of_own_names();
    of_left_namespace();
    of_settings("another user", 65534, 0);
    /* CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH. */
    of_settings("another user with capabilities over files", 65534, 1 << 1 | 1 << 2);
    of_settings("root without capabilities", 0, 0);
    puts("done");
    return 0;
}
