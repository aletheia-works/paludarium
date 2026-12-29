/* Whether another user may watch (inotify) and mark (fanotify) the files of a
   process of root, as for reading them, compared with Linux: by their names, by
   a symbolic link to them, by the link of a descriptor root opened, and by that
   descriptor alone, with hidepid= 0, 1 and 2 of /proc; the files of another PID
   namespace's proc file system; two proc file systems at once; and settings,
   which capabilities over files do not open. It has a mount namespace and a /tmp of its own. */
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
/* An own `fd` and `fdinfo`, looked up and opened by name, are the same file
   whichever proc file system the file their number holds is of. */
static void of_own_names(int other) {
    static const char *const files[] = {"uptime", "version"};
    int hold[2], fds[2], links[2], at[2], on = inotify_init1(IN_NONBLOCK);
    char path[64], bytes[4096] __attribute__((aligned(8)));
    struct stat named, held;
    pid_t child = 0;
    printf("own names, a file of %s\n", other ? "another PID namespace's /proc" : "a second /proc");
    fflush(stdout);
    if (on < 0 || pipe(hold) || (mkdir("/tmp/own", 0755) && errno != EEXIST)) stops("pipe");
    if (other) {
        int ready[2];
        if (pipe(ready) || (child = fork()) < 0) stops("fork");
        if (!child) {
            /* Not here: once the first task of a namespace has ended, no other
               can be made in it. */
            int first = unshare(CLONE_NEWPID) ? -1 : fork();
            if (first) close(ready[1]), close(hold[1]), waitpid(first, NULL, 0), _exit(0);
            char said = mount("none", "/tmp/own", "proc", 0, NULL) ? 'n' : 'y';
            close(hold[1]);
            if (write(ready[1], &said, 1) != 1) _exit(1);
            _exit(read(hold[0], &said, 1) != 0);
        }
        char said = 0;
        close(ready[1]);
        if (read(ready[0], &said, 1) != 1 || said != 'y') stops("mount");
        close(ready[0]);
    } else if (mount("none", "/tmp/own", "proc", 0, NULL)) stops("mount");
    for (int i = 0; i < 2; i++) {
        sprintf(path, "/tmp/own/%s", files[i]), fds[i] = open(path, O_RDONLY);
        if (fds[i] < 0) stops("open");
        sprintf(path, "/proc/self/fd/%d", fds[i]);
        links[i] = open(path, O_PATH | O_NOFOLLOW);
        int no = lstat(path, &named) || fstat(links[i], &held);
        printf("  link of %s: %d, same device %d, inode %d\n", files[i], no, named.st_dev == held.st_dev, named.st_ino == held.st_ino);
        sprintf(path, "/proc/self/fd/%d", links[i]), at[i] = inotify_add_watch(on, path, IN_ALL_EVENTS);
        printf("  watched by its descriptor: %d\n", answer(at[i]));
    }
    printf("  one watch for both: %d\n", at[0] == at[1]);
    sprintf(path, "/proc/self/fdinfo/%d", fds[0]);
    printf("  fdinfo watched: %d\n", watched(path));
    int info = inotify_init1(IN_NONBLOCK);
    if (inotify_add_watch(info, path, IN_ALL_EVENTS) < 0) stops("fdinfo");
    int fd = open(path, O_RDONLY), no = stat(path, &named) || fstat(fd, &held);
    printf("  fdinfo: %d, same device %d, inode %d\n", no, named.st_dev == held.st_dev, named.st_ino == held.st_ino);
    printf("  read: %d\n", read(fd, bytes, 64) > 0);
    close(fd);
    ssize_t n = read(info, bytes, sizeof bytes);
    for (ssize_t i = 0; i < n; i += sizeof(struct inotify_event) + ((struct inotify_event *)(bytes + i))->len)
        printf("  heard %#x\n", ((struct inotify_event *)(bytes + i))->mask);
    for (int i = 0; i < 2; i++) close(links[i]), close(fds[i]);
    close(on), close(info), close(hold[0]), close(hold[1]);
    if (child) waitpid(child, NULL, 0);
    printf("  unmounted %d\n", answer(umount("/tmp/own")));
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
    of_own_names(0), of_own_names(1);
    of_left_namespace();
    of_settings("another user", 65534, 0);
    /* CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH. */
    of_settings("another user with capabilities over files", 65534, 1 << 1 | 1 << 2);
    of_settings("root without capabilities", 0, 0);
    puts("done");
    return 0;
}
