/* What a poll of /proc/<pid>/mountinfo and mounts tells: POLLERR and
   POLLPRI once after the mounts of the namespace the file was opened in
   changed, for each open file apart.

   mount-poll: the changes every Linux 7.0 tells of too.
   mount-poll-types: a propagation type or a peer group given by mount(2)
   and MOVE_MOUNT_SET_GROUP, which Linux tells of since 0ae44a20835e. No case
   runs it while only some of the CI runners' kernels have that change.

   Runs as root, in a mount namespace of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mount.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { OPEN_TREE = 428, MOVE_MOUNT, FSOPEN, FSCONFIG, FSMOUNT, FSPICK, MOUNT_SETATTR = 442 };
enum { EVERY = POLLIN | POLLOUT | POLLPRI | POLLRDNORM | POLLWRNORM };
struct attributes {
    unsigned long long set, clear, propagation, userns;
};

static char root[] = "/tmp/mount-poll-XXXXXX";
static int info, mounts;

/* A path in the case's directory. */
static const char *at(const char *name) {
    static char paths[4][128];
    static int next;
    char *path = paths[next++ % 4];
    snprintf(path, sizeof paths[0], "%s/%s", root, name);
    return path;
}

static int polled(int fd, int events) {
    struct pollfd one = {.fd = fd, .events = events};
    int ready = poll(&one, 1, 0);
    return ready < 0 ? -errno : one.revents;
}

/* What a call gave, and two polls of each file after it. */
static void row(const char *name, long result) {
    int error = result < 0 ? errno : 0;
    int first = polled(info, EVERY), again = polled(info, EVERY);
    int other = polled(mounts, EVERY), settled = polled(mounts, EVERY);
    printf("%s=%d mountinfo=%#x %#x mounts=%#x %#x\n", name, error, first, again, other, settled);
}

static long set_attributes(const char *path, unsigned flags, struct attributes attributes) {
    return syscall(MOUNT_SETATTR, AT_FDCWD, path, flags, &attributes, sizeof attributes);
}

static int opened(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("open %s: %d\n", path, errno);
        exit(1);
    }
    return fd;
}

/* How many mounts below the case's directory a file lists from its start. */
static int listed(int fd) {
    static char text[1 << 16];
    size_t length = 0;
    ssize_t n;
    lseek(fd, 0, SEEK_SET);
    while (length < sizeof text - 1 && (n = read(fd, text + length, sizeof text - 1 - length)) > 0)
        length += n;
    text[length] = 0;
    int count = 0;
    for (char *from = text; (from = strstr(from, root)); from += strlen(root)) count++;
    return count;
}

static void directory(const char *name) {
    if (mkdir(at(name), 0755) != 0) {
        printf("mkdir %s: %d\n", name, errno);
        exit(1);
    }
}

static void start(void) {
    if (!mkdtemp(root) || unshare(CLONE_NEWNS) != 0 ||
        mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0 || mount("base", root, "tmpfs", 0, NULL) != 0) {
        printf("start: %d\n", errno);
        exit(1);
    }
    directory("a");
    directory("b");
    directory("c");
    directory("d");
    info = opened("/proc/self/mountinfo");
    mounts = opened("/proc/self/mounts");
}

static void finish(void) {
    umount2(root, MNT_DETACH);
    rmdir(root);
}

/* Each of an epoll's reports, a wait of no time after another. */
static void epoll_rows(const char *name, unsigned events) {
    int fd = opened("/proc/self/mountinfo"), epoll = epoll_create1(0);
    struct epoll_event event = {.events = events}, got;
    printf("%s add=%d", name, epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) ? errno : 0);
    for (int i = 0; i < 2; i++) {
        int n = epoll_wait(epoll, &got, 1, 0);
        printf(" %#x", n == 1 ? got.events : 0);
    }
    int error = mount("e", at("d"), "tmpfs", 0, NULL) ? errno : 0;
    printf(" mount=%d", error);
    for (int i = 0; i < 2; i++) {
        int n = epoll_wait(epoll, &got, 1, 0);
        printf(" %#x", n == 1 ? got.events : 0);
    }
    error = umount(at("d")) ? errno : 0;
    int n = epoll_wait(epoll, &got, 1, -1);
    printf(" umount=%d %#x\n", error, n == 1 ? got.events : 0);
    close(epoll);
    close(fd);
}

/* A poll that waits, in a child, while this process mounts. */
static void waiting(void) {
    int ready[2], done[2];
    if (pipe(ready) || pipe(done)) exit(1);
    pid_t child = fork();
    if (child == 0) {
        int fd = opened("/proc/self/mounts");
        struct pollfd one = {.fd = fd, .events = POLLPRI};
        if (write(ready[1], "r", 1) != 1) _exit(1);
        int n = poll(&one, 1, -1), result = n == 1 ? one.revents : -1;
        _exit(write(done[1], &result, sizeof result) != sizeof result);
    }
    char c;
    int result = 0, status;
    if (read(ready[0], &c, 1) != 1) exit(1);
    usleep(20000);
    int error = mount("w", at("d"), "tmpfs", 0, NULL) ? errno : 0;
    if (read(done[0], &result, sizeof result) != sizeof result) exit(1);
    waitpid(child, &status, 0);
    printf("waiting mount=%d poll=%#x status=%d\n", error, result, status);
    umount(at("d"));
}

/* The mounts of a child's namespace, through its files of /proc, as this
   process changes its own and as the child does. `type` is what the child
   makes its copy of the shared mount, or 0 for `mount --make-rslave /`. */
static void elsewhere(const char *name, unsigned long long type) {
    int ready[2], go[2];
    if (pipe(ready) || pipe(go)) exit(1);
    pid_t child = fork();
    if (child == 0) {
        char c = 'x';
        if (unshare(CLONE_NEWNS) == 0 &&
            (type ? set_attributes(at("a"), 0, (struct attributes){.propagation = type})
                  : mount(NULL, "/", NULL, MS_REC | MS_SLAVE, NULL)) == 0)
            c = 'r';
        if (write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        c = mount("own", at("c"), "tmpfs", 0, NULL) == 0 ? 'm' : 'x';
        if (write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    char c = 0, path[64];
    if (read(ready[0], &c, 1) != 1 || c != 'r') {
        printf("%s: child %c %d\n", name, c, errno);
        exit(1);
    }
    snprintf(path, sizeof path, "/proc/%d/mountinfo", child);
    int theirs = opened(path);
    polled(info, EVERY);
    int error = mount("s", at("a/in"), "tmpfs", 0, NULL) ? errno : 0;
    int there = polled(theirs, EVERY), here = polled(info, EVERY), count = listed(theirs);
    printf("%s mount=%d there=%#x here=%#x listed=%d", name, error, there, here, count);
    error = umount(at("a/in")) ? errno : 0;
    there = polled(theirs, EVERY);
    here = polled(info, EVERY);
    printf(" umount=%d there=%#x here=%#x", error, there, here);
    if (write(go[1], "g", 1) != 1 || read(ready[0], &c, 1) != 1) exit(1);
    there = polled(theirs, EVERY);
    here = polled(info, EVERY);
    printf(" child's %c there=%#x here=%#x", c, there, here);
    int status;
    if (write(go[1], "g", 1) != 1) exit(1);
    waitpid(child, &status, 0);
    printf(" ended there=%#x status=%d\n", polled(theirs, EVERY), status);
    close(theirs);
    polled(mounts, EVERY);
}

static int changes(void) {
    start();
    int stats = opened("/proc/self/mountstats"), writable = open("/proc/self/mounts", O_RDWR);
    int one = polled(info, EVERY), two = polled(mounts, EVERY), three = polled(stats, EVERY);
    int four = polled(writable, EVERY);
    printf("open mountinfo=%#x mounts=%#x mountstats=%#x writable=%#x\n", one, two, three, four);
    close(writable);

    int same = dup(info), apart = opened("/proc/self/mountinfo");
    int error = mount("t", at("a"), "tmpfs", 0, NULL) ? errno : 0;
    int late = opened("/proc/self/mountinfo");
    int first = polled(info, EVERY), through = polled(same, EVERY), own = polled(apart, EVERY);
    int after = polled(late, EVERY), statistics = polled(stats, EVERY);
    printf("mount=%d first=%#x dup=%#x apart=%#x late=%#x mountstats=%#x listed=%d\n", error, first, through, own,
           after, statistics, listed(info));
    polled(mounts, EVERY);
    umount(at("a"));
    int only = polled(info, POLLIN), rest = polled(info, POLLPRI);
    printf("asked for input=%#x then=%#x\n", only, rest);
    polled(mounts, EVERY);

    directory("b/sub");
    row("mkdir", 0);
    row("refused mount", mount("t", at("missing"), "tmpfs", 0, NULL));
    row("refused option", mount("t", at("a"), "tmpfs", 0, "bogus"));
    row("refused umount", umount(at("a")));
    row("tmpfs", mount("t", at("a"), "tmpfs", 0, NULL));
    row("bind", mount(at("b"), at("c"), NULL, MS_BIND, NULL));
    row("move", mount(at("c"), at("d"), NULL, MS_MOVE, NULL));
    row("remount bind", mount(NULL, at("d"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
    row("remount bind same", mount(NULL, at("d"), NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL));
    row("remount", mount(NULL, at("a"), NULL, MS_REMOUNT, "size=1m"));
    row("remount same", mount(NULL, at("a"), NULL, MS_REMOUNT, "size=1m"));
    row("remount refused", mount(NULL, at("a"), NULL, MS_REMOUNT, "bogus"));
    row("rename", rename(at("b"), at("moved")));
    row("rename back", rename(at("moved"), at("b")));

    row("setattr flags", set_attributes(at("a"), 0, (struct attributes){.set = 1}));
    row("setattr same", set_attributes(at("a"), 0, (struct attributes){.set = 1}));
    row("setattr clear", set_attributes(at("a"), 0, (struct attributes){.clear = 1}));
    row("setattr shared", set_attributes(at("a"), 0, (struct attributes){.propagation = MS_SHARED}));
    row("setattr nothing", set_attributes(at("a"), 0, (struct attributes){0}));
    row("setattr refused", set_attributes(at("b/sub"), 0, (struct attributes){.set = 1}));

    int tree = syscall(OPEN_TREE, AT_FDCWD, at("d"), 1 | O_CLOEXEC);
    row("open_tree", tree);
    row("setattr detached", syscall(MOUNT_SETATTR, tree, "", AT_EMPTY_PATH, &(struct attributes){.set = 2}, sizeof(struct attributes)));
    row("move_mount", syscall(MOVE_MOUNT, tree, "", AT_FDCWD, at("c"), 4));
    close(tree);
    row("close", 0);
    tree = syscall(OPEN_TREE, AT_FDCWD, at("d"), 1 | O_CLOEXEC);
    close(tree);
    row("open_tree closed", tree);

    int context = syscall(FSOPEN, "tmpfs", 0);
    row("fsconfig create", syscall(FSCONFIG, context, 6, NULL, NULL, 0));
    int made = syscall(FSMOUNT, context, 0, 0);
    row("fsmount", made);
    close(made);
    close(context);
    row("fsmount closed", 0);
    context = syscall(FSPICK, AT_FDCWD, at("a"), 0);
    syscall(FSCONFIG, context, 1, "size", "2m", 0);
    row("fspick reconfigure", syscall(FSCONFIG, context, 7, NULL, NULL, 0));
    close(context);

    row("expire mark", umount2(at("c"), MNT_EXPIRE));
    row("expire", umount2(at("c"), MNT_EXPIRE));
    row("umount", umount(at("d")));

    directory("a/in");
    elsewhere("peer", MS_SHARED);
    elsewhere("slave", MS_SLAVE);
    elsewhere("make-rslave", 0);
    elsewhere("private", MS_PRIVATE);

    row("detach", umount2(at("a"), MNT_DETACH));

    epoll_rows("epoll input", EPOLLIN);
    epoll_rows("epoll priority", EPOLLPRI);
    epoll_rows("epoll edge", EPOLLIN | EPOLLPRI | EPOLLET);
    int epoll = epoll_create1(0);
    struct epoll_event event = {.events = EPOLLIN};
    printf("epoll mountstats=%d\n", epoll_ctl(epoll, EPOLL_CTL_ADD, stats, &event) ? errno : 0);
    waiting();
    polled(info, EVERY);

    for (int i = 0; i < 2; i++) {
        fd_set in, out, except;
        FD_ZERO(&in);
        FD_ZERO(&out);
        FD_ZERO(&except);
        FD_SET(info, &in);
        FD_SET(info, &out);
        FD_SET(info, &except);
        mount("t", at("a"), "tmpfs", 0, NULL);
        if (i == 1) polled(info, EVERY);
        struct timeval none = {0};
        int n = select(info + 1, &in, &out, &except, &none);
        int readable = !!FD_ISSET(info, &in), writes = !!FD_ISSET(info, &out), excepted = !!FD_ISSET(info, &except);
        printf("select=%d in=%d out=%d except=%d\n", n, readable, writes, excepted);
        umount(at("a"));
        polled(info, EVERY);
    }
    polled(mounts, EVERY);

    /* The root of a namespace moves: a child's, whose files this holds. */
    pid_t child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWNS) != 0) _exit(1);
        info = opened("/proc/self/mountinfo");
        mounts = opened("/proc/self/mounts");
        mkdir(at("old"), 0755);
        row("pivot_root", syscall(SYS_pivot_root, root, at("old")));
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    row("child pivoted", status);
    finish();
    return 0;
}

/* Only rows that need that change. */
static int types(void) {
    start();
    if (mount("t", at("a"), "tmpfs", 0, NULL) || mkdir(at("a/in"), 0755) || mount("t", at("a/in"), "tmpfs", 0, NULL) ||
        mount(at("b"), at("b"), NULL, MS_BIND, NULL) || mount(at("b"), at("c"), NULL, MS_BIND, NULL)) {
        printf("mounts: %d\n", errno);
        return 1;
    }
    polled(info, EVERY);
    polled(mounts, EVERY);
    row("shared", mount(NULL, at("a"), NULL, MS_SHARED, NULL));
    row("shared again", mount(NULL, at("a"), NULL, MS_SHARED, NULL));
    row("shared below", mount(NULL, at("a"), NULL, MS_SHARED | MS_REC, NULL));
    row("slave", mount(NULL, at("a"), NULL, MS_SLAVE, NULL));
    row("unbindable", mount(NULL, at("a"), NULL, MS_UNBINDABLE, NULL));
    row("private", mount(NULL, at("a"), NULL, MS_PRIVATE | MS_REC, NULL));
    row("source shared", mount(NULL, at("b"), NULL, MS_SHARED, NULL));
    row("set group", syscall(MOVE_MOUNT, AT_FDCWD, at("b"), AT_FDCWD, at("c"), 0x100));
    finish();
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    return argc > 1 && !strcmp(argv[1], "mount-poll-types") ? types() : changes();
}
