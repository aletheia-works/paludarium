/* /proc/sys/user/max_inotify_* and max_fanotify_*, and what counts towards
   them, compared with Linux. Every part runs in a new user namespace of its
   own, whose limits it writes itself: the first one's marks and watches start
   from the machine's memory, so nothing here shows them. The case runs as root,
   so that a system that keeps other users' new namespaces without capabilities
   lets it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef FAN_REPORT_FID
#define FAN_REPORT_FID 0x200
#endif

static char dir[] = "/tmp/notify-limits-XXXXXX";
static char paths[3][64];

/* 0, or the errno of the open or the write. */
static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    int error = write(fd, text, strlen(text)) < 0 ? errno : 0;
    close(fd);
    return error;
}

static const char *file(const char *name) {
    static char path[64];
    snprintf(path, sizeof path, "/proc/sys/user/max_%s", name);
    return path;
}

static int limit(const char *name, const char *text) {
    return put(file(name), text);
}

static const char *value(const char *name) {
    static char text[32];
    int fd = open(file(name), O_RDONLY);
    if (fd < 0) return "none";
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n > 0 ? n : 0] = 0;
    text[strcspn(text, "\n")] = 0;
    return text;
}

/* A new instance (or group), or minus the errno. */
static int instance(int fan) {
    int fd = fan ? syscall(SYS_fanotify_init, FAN_REPORT_FID | FAN_NONBLOCK, O_RDONLY) : inotify_init1(IN_NONBLOCK);
    return fd < 0 ? -errno : fd;
}

static int made(int fd) {
    return fd < 0 ? -fd : 0;
}

/* Watches (or marks) file `i`: 0 or the errno. */
static int watch(int fan, int fd, int i) {
    int r = fan ? fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, paths[i]) : inotify_add_watch(fd, paths[i], IN_OPEN);
    return r < 0 ? errno : 0;
}

/* Stops watching file `i`, whose watch descriptor is `i` + 1. */
static int leave(int fan, int fd, int i) {
    int r = fan ? fanotify_mark(fd, FAN_MARK_REMOVE, FAN_OPEN, AT_FDCWD, paths[i]) : inotify_rm_watch(fd, i + 1);
    return r < 0 ? errno : 0;
}

static void enter_user(void) {
    int own = unshare(CLONE_NEWUSER) ? errno : 0;
    int denied = put("/proc/self/setgroups", "deny");
    int users = put("/proc/self/uid_map", "0 0 1");
    int groups = put("/proc/self/gid_map", "0 0 1");
    if (own || denied || users || groups)
        printf("user namespace: %d %d %d %d\n", own, denied, users, groups);
}

/* Runs `part` for inotify, then for fanotify, each in a process and a user
   namespace of its own. */
static void run(const char *name, void (*part)(int, const char *, const char *)) {
    for (int fan = 0; fan < 2; fan++) {
        printf("%s %s\n", fan ? "fanotify" : "inotify", name);
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            enter_user();
            part(fan, fan ? "fanotify_groups" : "inotify_instances", fan ? "fanotify_marks" : "inotify_watches");
            fflush(stdout);
            _exit(0);
        }
        int status = -1;
        waitpid(pid, &status, 0);
        if (status) printf("status %x\n", status);
    }
}

static void files(int fan, const char *instances, const char *watches) {
    const char *const names[] = {instances, watches};
    static const char *const texts[] = {"12\n", "-1", "2147483648", "x"};
    (void)fan;
    for (int i = 0; i < 2; i++) {
        struct stat st = {0};
        int got = stat(file(names[i]), &st);
        printf(" %s %d %o %u:%u: %s\n", names[i], got, st.st_mode, st.st_uid, st.st_gid, value(names[i]));
        for (size_t t = 0; t < sizeof texts / sizeof *texts; t++) {
            int error = limit(names[i], texts[t]);
            printf(" write %zu: %d %s\n", t, error, value(names[i]));
        }
    }
    /* The machine's limits are the first user namespace's. */
    const char *path = fan ? "/proc/sys/fs/fanotify/max_user_groups" : "/proc/sys/fs/inotify/max_user_instances";
    int fd = open(path, O_RDONLY);
    char text[32] = "";
    ssize_t n = read(fd, text, sizeof text - 1);
    printf(" the machine's: %s\n", n > 0 && strcmp(text, "12\n") ? "other" : "the same");
    close(fd);
}

static void refused(int fan, const char *instances, const char *watches) {
    printf(" none %d", limit(instances, "0"));
    printf(" %d", made(instance(fan)));
    printf(" one %d", limit(instances, "1"));
    int fd = instance(fan);
    printf(" %d", made(fd));
    printf(" %d", made(instance(fan)));
    int twin = dup(fd);
    close(fd);
    printf(" twin %d", made(instance(fan)));
    close(twin);
    fd = instance(fan);
    printf(" closed %d\n", made(fd));

    printf(" watches %d", limit(watches, "0"));
    printf(" %d", watch(fan, fd, 0));
    close(fd);
    fd = instance(fan);
    printf(" two %d", limit(watches, "2"));
    printf(" %d", watch(fan, fd, 0));
    printf(" %d", watch(fan, fd, 1));
    printf(" %d", watch(fan, fd, 2));
    printf(" again %d", watch(fan, fd, 1));
    printf(" left %d", leave(fan, fd, 0));
    printf(" %d", watch(fan, fd, 2));
    printf(" %d\n", watch(fan, fd, 0));

    /* Those of every instance count together, and go with it. */
    printf(" second %d", limit(instances, "2"));
    int other = instance(fan);
    printf(" %d", made(other));
    printf(" %d", watch(fan, other, 0));
    close(fd);
    printf(" closed %d", watch(fan, other, 0));
    printf(" %d", watch(fan, other, 1));
    printf(" %d", watch(fan, other, 2));
    /* A file that goes takes its watch along. */
    printf(" deleted %d", unlink(paths[1]) ? errno : 0);
    printf(" %d\n", watch(fan, other, 2));
    close(other);
    close(open(paths[1], O_CREAT | O_WRONLY, 0600));
}

/* A nested user namespace has its own limits, and its maker's above it count
   its instances and watches too. */
static void nested(int fan, const char *instances, const char *watches) {
    printf(" set %d", limit(instances, "2"));
    printf(" %d", limit(watches, "2"));
    int outer = instance(fan);
    printf(" %d\n", made(outer));
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        enter_user();
        printf(" inner %s", value(instances));
        int fd = instance(fan);
        printf(" %d", made(fd));
        printf(" %d", made(instance(fan)));
        printf(" set %d", limit(watches, "0"));
        printf(" %d", watch(fan, fd, 0));
        /* One made outside counts for its maker. */
        printf(" outer's %d", watch(fan, outer, 0));
        printf(" set %d", limit(watches, "9"));
        printf(" %d", watch(fan, fd, 0));
        printf(" %d\n", watch(fan, fd, 1));
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    printf(" after %d", made(instance(fan)));
    printf(" %d", watch(fan, outer, 1));
    printf(" %d\n", watch(fan, outer, 2));
}

static int user_child(void) {
    long pid = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) _exit(0);
    if (pid < 0) return errno;
    waitpid(pid, NULL, 0);
    return 0;
}

/* An instance keeps the user namespace it was made in, and its count, after the
   last task there has gone. */
static void kept(int fan, const char *instances, const char *watches) {
    (void)instances;
    (void)watches;
    int ends[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, ends)) return;
    char byte = 0, space[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec part = {&byte, 1};
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof space};
    printf(" set %d", put("/proc/sys/user/max_user_namespaces", "1"));
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        enter_user();
        int fd = instance(fan);
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(header), &fd, sizeof fd);
        _exit(sendmsg(ends[1], &message, 0) != 1);
    }
    ssize_t got = recvmsg(ends[0], &message, 0);
    int fd = -1;
    if (got == 1) memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&message)), sizeof fd);
    waitpid(pid, NULL, 0);
    printf(" got %d", fd >= 0);
    usleep(200000);
    printf(" held %d", user_child());
    close(fd);
    /* Linux lets go of a user namespace some time after its last user. */
    int error = ENOSPC;
    for (int i = 0; i < 1000 && error == ENOSPC; i++) {
        error = user_child();
        if (error == ENOSPC) usleep(10000);
    }
    printf(" closed %d\n", error);
}

int main(void) {
    if (!mkdtemp(dir)) return 1;
    for (int i = 0; i < 3; i++) {
        snprintf(paths[i], sizeof paths[i], "%s/%c", dir, 'a' + i);
        close(open(paths[i], O_CREAT | O_WRONLY, 0600));
    }
    run("files", files);
    run("refused", refused);
    run("nested", nested);
    run("kept", kept);
    for (int i = 0; i < 3; i++) unlink(paths[i]);
    rmdir(dir);
    return 0;
}
