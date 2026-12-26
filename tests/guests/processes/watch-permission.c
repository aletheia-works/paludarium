/* Whether another user may watch (inotify) and mark (fanotify) the files of a
   process of root, as for reading them, compared with Linux: by their names, by
   a symbolic link to them, by the link of a descriptor root opened, and by that
   descriptor alone, with each hidepid= of /proc; the files of another PID
   namespace's process; and settings, which capabilities over files do not
   open. It has a mount namespace and a /tmp of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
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
static void with(int hidden) {
    char path[96], link[64], options[16], b[1];
    int fds[NAMES], hold[2];
    printf("hidepid %d\n", hidden), fflush(stdout);
    pipe(hold);
    int no = answer(mount("none", "/proc", "proc", 0, NULL));
    int pid = fork();
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    for (int i = 0; i < NAMES; i++) {
        int at = sprintf(path, "/proc/%d/", pid);
        sprintf(path + at, names[i], pid), fds[i] = open(path, O_RDONLY);
        sprintf(link, "/tmp/link%d", i), unlink(link), symlink(path, link);
    }
    sprintf(options, "hidepid=%d", hidden);
    int again = answer(mount("none", "/proc", NULL, MS_REMOUNT, options));
    printf("  mounted %d, again %d\n", no, again), fflush(stdout);
    int other = fork();
    if (other == 0) {
        /* hidepid= hides nothing from group 0, which sudo leaves among the groups. */
        no = setgroups(0, NULL) || setgid(65534) || setuid(65534), printf("  not root %d\n", !no);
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
/* The files of the init of another PID namespace, by a descriptor's link. */
static void of_another_namespace(void) {
    static const char *const files[] = {"", "task", "fd", "fdinfo", "fdinfo/0", "stat", "comm", "net/unix"};
    enum { FILES = sizeof files / sizeof *files };
    int ready[2], hold[2], fds[FILES], status;
    char path[96], link[64], b[1] = {0};
    puts("another PID namespace"), fflush(stdout);
    pipe(ready), pipe(hold), mkdir("/tmp/at", 0755);
    int pid = fork();
    if (pid == 0) {
        close(hold[1]);
        int first = unshare(CLONE_NEWPID) ? -1 : fork();
        if (first) waitpid(first, &status, 0), _exit(0);
        b[0] = answer(mount("none", "/tmp/at", "proc", 0, NULL));
        write(ready[1], b, 1), read(hold[0], b, 1), _exit(0);
    }
    close(ready[1]), read(ready[0], b, 1), printf("  mounted %d\n", b[0]);
    for (int i = 0; i < FILES; i++) sprintf(path, "/tmp/at/1/%s", files[i]), fds[i] = open(path, O_RDONLY);
    fflush(stdout);
    int other = fork();
    if (other == 0) {
        int no = setgroups(0, NULL) || setgid(65534) || setuid(65534);
        printf("  not root %d\n", !no);
        for (int i = 0; i < FILES; i++) {
            sprintf(path, "/tmp/at/1/%s", files[i]);
            printf("  %s:", *files[i] ? files[i] : "its directory"), both("name", path);
            sprintf(link, "/proc/self/fd/%d", fds[i]), both("descriptor's link", link);
            printf(" descriptor %d\n", marked(fds[i], NULL));
        }
        fflush(stdout), _exit(0);
    }
    waitpid(other, NULL, 0);
    for (int i = 0; i < FILES; i++) close(fds[i]);
    close(ready[0]), close(hold[0]), close(hold[1]), waitpid(pid, NULL, 0);
    printf("  unmounted %d\n", answer(umount("/tmp/at")));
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
int main(void) {
    int no = answer(unshare(CLONE_NEWNS));
    if (!no) no = answer(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
    if (!no) no = answer(mount("none", "/tmp", "tmpfs", 0, "mode=1777"));
    printf("a mount namespace %d\n", no);
    for (int hidden = 0; hidden < 3; hidden++) with(hidden);
    of_another_namespace();
    of_settings("another user", 65534, 0);
    /* CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH. */
    of_settings("another user with capabilities over files", 65534, 1 << 1 | 1 << 2);
    of_settings("root without capabilities", 0, 0);
    puts("done");
    return 0;
}
