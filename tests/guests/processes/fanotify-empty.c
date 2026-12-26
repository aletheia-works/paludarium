#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* When an open with O_TRUNC empties its file, where a fanotify group is asked
 * of the open (FAN_OPEN_PERM): by the file's path, by the link of a descriptor
 * and by that of a descriptor an event gave, each open let through, denied,
 * refused before or after anybody is asked, or its file's name changed or its
 * mount made read-only as the group decides. Each row has what the group saw, the open's error, what the
 * file has left, and the events a watch heard. On a tmpfs of its own. */

enum { BY_PATH, BY_LINK, BY_EVENT, ROADS };
static const char *const roads[] = {"path", "link", "event's link"};
enum { ALLOWED, DENIED, REFUSED, RUNNING, READ_ONLY, RENAMED, REMOVED, REMOUNTED, SITUATIONS };
static const char *const situations[] = {"allowed",   "denied",  "no permission", "running",
                                         "read-only", "renamed", "removed", "remounted"};
static const struct {
    const char *name;
    int flags;
} opens[] = {
    {"read", O_RDONLY},
    {"write", O_WRONLY},
    {"read, empty", O_RDONLY | O_TRUNC},
    {"write, empty", O_WRONLY | O_TRUNC},
    {"both, empty", O_RDWR | O_TRUNC},
    {"append, empty", O_WRONLY | O_APPEND | O_TRUNC},
};

static void need(int bad, const char *what) {
    if (!bad) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
static int make(const char *name, const char *bytes) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    size_t n = strlen(bytes);
    if (fd < 0 || write(fd, bytes, n) != (ssize_t)n) return -1;
    return close(fd);
}
/* `name` as a copy of this program, running until it is killed. */
static pid_t run(const char *name) {
    static char buf[65536];
    int from = open("/proc/self/exe", O_RDONLY), to = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0755), gate[2];
    ssize_t n;
    need(from < 0 || to < 0 || pipe2(gate, O_CLOEXEC), "copy");
    while ((n = read(from, buf, sizeof buf)) > 0) need(write(to, buf, (size_t)n) != n, "copy");
    close(from);
    close(to);
    pid_t pid = fork();
    if (!pid) {
        execl(name, name, "pause", (char *)NULL);
        _exit(1);
    }
    close(gate[1]);
    need(read(gate[0], buf, 1) != 0, "run");
    close(gate[0]);
    return pid;
}
/* A child of user 1000 that opens `path`: its exit status is the error. */
static pid_t opener(const char *path, int flags, int fan, int *over) {
    int ends[2];
    need(pipe2(ends, O_CLOEXEC), "pipe");
    pid_t pid = fork();
    if (!pid) {
        close(fan);
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000) || prctl(PR_SET_DUMPABLE, 1)) _exit(255);
        int fd = open(path, flags);
        _exit(fd < 0 ? errno : 0);
    }
    close(ends[1]);
    *over = ends[0];
    return pid;
}
/* The descriptor of the event the group `fan` has, or -1 when the child whose
 * end `over` tells of ends with none. */
static int asked(int fan, int over) {
    struct pollfd both[2] = {{.fd = fan, .events = POLLIN}, {.fd = over}};
    need(poll(both, 2, 20000) < 1, "poll");
    struct fanotify_event_metadata event;
    if (!(both[0].revents & POLLIN)) return -1;
    need(read(fan, &event, sizeof event) != sizeof event, "event");
    return event.fd;
}
static void answer(int fan, int fd, uint32_t response) {
    struct fanotify_response r = {.fd = fd, .response = response};
    need(write(fan, &r, sizeof r) != sizeof r, "answer");
}
static int result(pid_t pid) {
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static const char *left(const struct stat *s) { return s->st_size ? "kept" : "emptied"; }

static void row(int road, int kind, int situation) {
    char path[64], buf[4096] __attribute__((aligned(8)));
    struct stat s;
    int over, event = -1;
    pid_t running = 0;
    if (situation == RUNNING) running = run("t");
    else need(make("t", "bytes"), "make");
    if (situation != REFUSED) need(chown("t", 1000, 1000), "chown");
    need(chmod("t", situation == REFUSED ? 0444 : situation == RUNNING ? 0755 : 06755), "chmod");
    int f = open("t", O_RDONLY);
    int fan = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY), watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    need(f < 0 || fan < 0 || watch < 0, "open");
    need(fanotify_mark(fan, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, "t"), "mark");
    if (road == BY_EVENT) {
        pid_t first = opener("t", O_RDONLY, fan, &over);
        event = asked(fan, over);
        need(event < 0, "first event");
        answer(fan, event, FAN_ALLOW);
        need(result(first), "first open");
        close(over);
    }
    if (road == BY_PATH) strcpy(path, "t");
    else snprintf(path, sizeof path, "/proc/self/fd/%d", road == BY_LINK ? f : event);
    if (situation == READ_ONLY) need(mount(NULL, ".", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), "read-only");
    need(inotify_add_watch(watch, "t", IN_ALL_EVENTS) < 0, "watch");

    pid_t pid = opener(path, opens[kind].flags, fan, &over);
    int times = 0;
    printf("  %s:", situations[situation]);
    for (int fd; (fd = asked(fan, over)) >= 0; times++) {
        need(fstat(fd, &s), "stat");
        printf(" asked, %s;", left(&s));
        if (situation == RENAMED) need(rename("t", "u") || make("t", "other"), "rename");
        if (situation == REMOVED) need(unlink("t"), "remove");
        if (situation == REMOUNTED) {
            int bad = mount(NULL, ".", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
            printf(" remount %d;", bad ? errno : 0);
        }
        answer(fan, fd, situation == DENIED ? FAN_DENY : FAN_ALLOW);
        close(fd);
    }
    if (!times) printf(" not asked;");
    printf(" %d,", result(pid));
    need(fstat(f, &s), "stat");
    printf(" %s %04o, heard", left(&s), s.st_mode & 07777);
    long n = read(watch, buf, sizeof buf);
    for (long i = 0; i < n;) {
        struct inotify_event *heard = (void *)(buf + i);
        printf(" %#x", heard->mask);
        i += (long)sizeof *heard + heard->len;
    }
    if (situation == RENAMED && !stat("u", &s)) printf(", the other %s", stat("t", &s) ? "gone" : left(&s));
    printf("\n");
    if (situation == READ_ONLY || situation == REMOUNTED)
        need(mount(NULL, ".", NULL, MS_REMOUNT | MS_BIND, NULL), "writable");
    close(over);
    close(watch);
    close(fan);
    close(f);
    if (event >= 0) close(event);
    if (running) {
        kill(running, SIGKILL);
        waitpid(running, NULL, 0);
    }
    unlink("t");
    unlink("u");
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "pause")) {
        pause();
        return 0;
    }
    char dir[] = "/tmp/empty-XXXXXX";
    setvbuf(stdout, NULL, _IONBF, 0);
    need(unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "no mount namespace");
    need(!mkdtemp(dir) || mount("t", dir, "tmpfs", 0, "mode=0755") || chdir(dir), "no tmpfs");
    for (int road = 0; road < ROADS; road++)
        for (size_t kind = 0; kind < sizeof opens / sizeof *opens; kind++) {
            printf("%s, by %s:\n", opens[kind].name, roads[road]);
            for (int situation = 0; situation < SITUATIONS; situation++) row(road, (int)kind, situation);
        }
    need(chdir("/") || umount(dir) || rmdir(dir), "clean");
    printf("the end\n");
    return 0;
}
