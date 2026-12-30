/* Which namespaces `listns` gives once no task is in them, by what still holds
   them. A line for each kind of namespace and each holder, with processes of
   its own: a child makes the namespace, alone or with a user namespace of its
   own that owns it, and ends; its parent holds the namespace by an open file
   of its link in /proc, one opened with O_PATH, a mount of that link, or by
   what the child opened in it and sent: a file, whose credentials have the
   user namespace, a socket, or a directory. The line tells whether the
   namespace is listed while the child lives, once it has ended, and once the
   holder has let go, and the same of the user namespace that owns it. A
   namespace goes a while after its last holder, so each answer is the one that
   stays. No ID is printed. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#define SYS_listns 470
/* `NS_GET_ID`. */
#define GET_ID 0x8008b70dul

static const struct { const char *name, *link; int flag; } kinds[] = {
    {"net", "net", CLONE_NEWNET},
    {"uts", "uts", CLONE_NEWUTS},
    {"ipc", "ipc", CLONE_NEWIPC},
    {"pid", "pid_for_children", CLONE_NEWPID},
    {"user", "user", CLONE_NEWUSER},
    {"mnt", "mnt", CLONE_NEWNS},
    {"cgroup", "cgroup", CLONE_NEWCGROUP},
    {"time", "time_for_children", CLONE_NEWTIME},
};
enum { NOTHING, OPENED, PATH, MOUNTED, A_FILE, A_SOCKET, A_DIRECTORY, HOLDERS };
static const char *const holders[] = {"nothing", "its file",  "its file with O_PATH", "its mount",
                                      "a file",  "a socket", "a directory"};
/* What the child tells of the namespace it made. */
struct told {
    unsigned long id, owner;
    int error;
};

/* The row cannot be told: nothing is compared with it. */
static void fail(const char *what) {
    dprintf(2, "cut short: %s: %s\n", what, strerror(errno));
    _exit(1);
}
static int check(int result, const char *what) {
    if (result < 0) fail(what);
    return result;
}
static unsigned long id_of(const char *link) {
    char path[64];
    unsigned long id = 0;
    snprintf(path, sizeof path, "/proc/self/ns/%s", link);
    int fd = check(open(path, O_RDONLY), path);
    check((int)syscall(SYS_ioctl, fd, GET_ID, &id), "NS_GET_ID");
    close(fd);
    return id;
}
/* Whether `listns` gives the namespace of `kind` and `id`: what it answers
   for the longest, as one that is let go of is there a while yet. */
static int listed(int kind, unsigned long id) {
    int found = 0;
    for (int i = 0; i < 60; i++) {
        unsigned long request[4] = {32, id - 1, (unsigned)kind, 0}, first = 0;
        long r = syscall(SYS_listns, request, &first, 1, 0);
        if (r < 0 && errno != ENOENT) return -errno;
        found = r == 1 && first == id;
        if (!found) return 0;
        usleep(10000);
    }
    return found;
}
static void send_told(int to, const struct told *told, int fd) {
    char control[CMSG_SPACE(sizeof fd)] = {0};
    struct iovec part = {(void *)told, sizeof *told};
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1};
    if (fd >= 0) {
        message.msg_control = control;
        message.msg_controllen = sizeof control;
        struct cmsghdr *c = CMSG_FIRSTHDR(&message);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof fd);
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    check((int)sendmsg(to, &message, 0), "sendmsg");
}
static int take_told(int from, struct told *told) {
    char control[CMSG_SPACE(sizeof(int))] = {0};
    struct iovec part = {told, sizeof *told};
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = control,
                             .msg_controllen = sizeof control};
    int fd = -1;
    if (recvmsg(from, &message, 0) != (long)sizeof *told) fail("recvmsg");
    struct cmsghdr *c = CMSG_FIRSTHDR(&message);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}
/* The child: makes the namespace, tells of it, and lives until it is told. */
static void maker(int k, int holder, int owned, int to) {
    struct told told = {0, 0, 0};
    int init[2] = {-1, -1}, sent = -1, first = 0;
    char byte;
    /* It would wait on for ever after a row that is cut short. */
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    int flags = kinds[k].flag | (owned ? CLONE_NEWUSER : 0);
    if (unshare(flags)) {
        told.error = errno;
        send_told(to, &told, -1);
        _exit(0);
    }
    if (kinds[k].flag == CLONE_NEWPID) {
        /* A PID namespace is there with its first task. */
        check(pipe(init), "pipe");
        first = check(fork(), "fork");
        if (!first) {
            close(init[1]);
            close(to);
            (void)!read(init[0], &byte, 1);
            _exit(0);
        }
        close(init[0]);
    }
    told.id = id_of(kinds[k].link);
    if (owned) told.owner = id_of("user");
    if (holder == A_FILE) sent = check(open("/dev/null", O_RDONLY), "/dev/null");
    if (holder == A_SOCKET) sent = check(socket(AF_INET, SOCK_DGRAM, 0), "socket");
    if (holder == A_DIRECTORY) sent = check(open("/", O_RDONLY | O_DIRECTORY), "/");
    send_told(to, &told, sent);
    (void)!read(to, &byte, 1);
    if (first) {
        close(init[1]);
        waitpid(first, NULL, 0);
    }
    _exit(0);
}
static void one(int k, int holder, int owned, int row) {
    int pair[2], kept = -1;
    char link[64], target[64], line[160];
    struct told told;
    check(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair), "socketpair");
    if (holder == MOUNTED) {
        /* Mounts of its own, that no other row sees. */
        check(unshare(CLONE_NEWNS), "unshare");
        check(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
        /* And a /tmp of its own, so that it makes no file of the machine's. */
        check(mount("none", "/tmp", "tmpfs", 0, NULL), "tmpfs");
    }
    int pid = check(fork(), "fork");
    if (!pid) {
        close(pair[0]);
        maker(k, holder, owned, pair[1]);
    }
    close(pair[1]);
    int sent = take_told(pair[0], &told);
    const char *with = owned ? " of a user namespace of its own" : "";
    if (told.error) {
        printf("%s%s, held by %s: not made, %d\n", kinds[k].name, with, holders[holder], told.error);
        waitpid(pid, NULL, 0);
        return;
    }
    snprintf(link, sizeof link, "/proc/%d/ns/%s", pid, kinds[k].link);
    snprintf(target, sizeof target, "/tmp/listns-held.%d", row);
    int n = snprintf(line, sizeof line, "%s%s, held by %s:", kinds[k].name, with, holders[holder]);
    if (holder == OPENED) kept = check(open(link, O_RDONLY), link);
    if (holder == PATH) kept = check(open(link, O_RDONLY | O_PATH), link);
    if (holder >= A_FILE) kept = sent;
    if (holder == MOUNTED) {
        close(check(open(target, O_WRONLY | O_CREAT, 0600), target));
        if (mount(link, target, NULL, MS_BIND, NULL)) {
            n += snprintf(line + n, sizeof line - (size_t)n, " mount %d,", errno);
            holder = NOTHING;
        }
    }
    int kind = kinds[k].flag;
    n += snprintf(line + n, sizeof line - (size_t)n, " alive %d", listed(kind, told.id));
    check((int)write(pair[0], "g", 1), "write");
    check(waitpid(pid, NULL, 0), "waitpid");
    n += snprintf(line + n, sizeof line - (size_t)n, ", ended %d", listed(kind, told.id));
    if (owned) n += snprintf(line + n, sizeof line - (size_t)n, " owner %d", listed(CLONE_NEWUSER, told.owner));
    if (holder != NOTHING) {
        if (holder == MOUNTED) check(umount2(target, MNT_DETACH), "umount2");
        else close(kept);
        n += snprintf(line + n, sizeof line - (size_t)n, ", let go %d", listed(kind, told.id));
        if (owned) n += snprintf(line + n, sizeof line - (size_t)n, " owner %d", listed(CLONE_NEWUSER, told.owner));
    }
    printf("%s\n", line);
}
/* Whether the row is one: what a child sends holds one kind alone. */
static int is_row(int k, int holder) {
    if (holder == A_FILE) return kinds[k].flag == CLONE_NEWUSER;
    if (holder == A_SOCKET) return kinds[k].flag == CLONE_NEWNET;
    if (holder == A_DIRECTORY) return kinds[k].flag == CLONE_NEWNS;
    return 1;
}
int main(void) {
    static struct { int pid, from; } rows[COUNT(kinds) * HOLDERS * 2];
    static char text[4096];
    int started = 0, ended = 0, failed = 0;
    for (int k = 0; k < COUNT(kinds); k++) {
        for (int at = 0; at < HOLDERS * 2; at++) {
            int holder = at / 2, owned = at % 2;
            if (!is_row(k, holder)) continue;
            /* A user namespace is asked about as the owner of the others. */
            if (kinds[k].flag == CLONE_NEWUSER && owned) continue;
            /* At most 40 at a time. */
            for (; started - ended >= 40; ended++) {
                long n = read(rows[ended].from, text, sizeof text);
                if (n <= 0) failed = 1;
                else fwrite(text, 1, (size_t)n, stdout);
                close(rows[ended].from);
                waitpid(rows[ended].pid, NULL, 0);
            }
            int to[2];
            check(pipe(to), "pipe");
            fflush(stdout);
            int pid = fork();
            if (pid < 0) fail("fork");
            if (!pid) {
                dup2(to[1], 1);
                one(k, holder, owned, started);
                fflush(stdout);
                _exit(0);
            }
            close(to[1]);
            rows[started].pid = pid;
            rows[started++].from = to[0];
        }
    }
    for (; ended < started; ended++) {
        long n = read(rows[ended].from, text, sizeof text);
        if (n <= 0) failed = 1;
        else fwrite(text, 1, (size_t)n, stdout);
        waitpid(rows[ended].pid, NULL, 0);
    }
    return failed;
}
