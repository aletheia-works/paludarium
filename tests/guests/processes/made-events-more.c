/* What inotify's watches hear of files the kernel makes in /proc and /dev, and
   of ordinary ones beside them, compared with Linux: by a bind mount, of a
   descriptor closed while a call waits on it, with IN_EXCL_UNLINK of names that
   are gone, of reads of no bytes, of files opened or watched by a descriptor's
   link, and of the sysctls of other namespaces. It has a mount namespace and a
   /tmp of its own. Another program that opens one of the other files in the
   moment it is watched would be heard too: those here are its own processes'
   or ones that programs seldom open, unlike /proc/uptime, /dev/null and a process's
   stat, which ps reads. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/aio_abi.h>, which musl has not. */
struct iocb {
    unsigned long long data;
    unsigned key, rw_flags;
    unsigned short opcode;
    short priority;
    unsigned fd;
    unsigned long long buf, bytes, offset, reserved;
    unsigned flags, resfd;
};

static int watches[6], count, common;
static char shown[64];
static int rising(const void *a, const void *b) {
    unsigned x = *(const unsigned *)a, y = *(const unsigned *)b;
    return (x > y) - (x < y);
}
/* The events in the order they came, or by their masks; with `named` those
   of a directory's files alone. */
static void heard(int from, int sorted, int named) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t n = read(from, events, sizeof events);
    unsigned masks[256];
    int any = 0;
    for (char *at = events; n > 0 && at < events + n;) {
        struct inotify_event *e = (struct inotify_event *)at;
        if (e->len ? strcmp(e->name, shown) == 0 : !named) masks[any++] = e->mask;
        at += sizeof *e + e->len;
    }
    if (sorted) qsort(masks, any, sizeof *masks, rising);
    for (int i = 0; i < any; i++) printf(" %#x", masks[i]);
    if (!any) printf(" -");
}
static void row(const char *what, long r, int sorted) {
    printf("  %s %d:", what, r < 0 ? -errno : 0);
    for (int i = 0; i < count; i++) printf(i ? " |" : ""), heard(watches[i], sorted, common && (i == 2 || i == 3));
    puts("");
}
static void told(const char *what, long r) { row(what, r, 0); }
static void watch(const char *path, unsigned mask) {
    int fd = inotify_init1(IN_NONBLOCK);
    if (inotify_add_watch(fd, path, mask) < 0) printf("no watch of %s: %d\n", path, errno);
    watches[count++] = fd;
}
/* On the file and its directory, and each with IN_EXCL_UNLINK. */
static void both(const char *title, const char *path) {
    char directory[128];
    strcpy(directory, path);
    char *last = strrchr(directory, '/');
    strcpy(shown, last + 1), *last = 0;
    /* Which other programs list. */
    common = !strcmp(directory, "/proc") || !strcmp(directory, "/dev");
    puts(title);
    watch(path, IN_ALL_EVENTS), watch(path, IN_ALL_EVENTS | IN_EXCL_UNLINK);
    watch(directory, IN_ALL_EVENTS), watch(directory, IN_ALL_EVENTS | IN_EXCL_UNLINK);
}
static void unwatch(void) {
    while (count) close(watches[--count]);
}
static void used(const char *path) {
    char b[4];
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY);
    told("open", fd);
    long r = read(fd, b, 1);
    told("read", r);
    r = close(fd), told("closed", r);
}

struct waiting { int fd, how; long result; int error; _Atomic int tid; };
static void *waits(void *of) {
    struct waiting *w = of;
    char b[8];
    struct iovec part = {b, sizeof b};
    struct pollfd ready = {w->fd, POLLIN, 0};
    w->tid = gettid();
    fd_set in;
    FD_ZERO(&in);
    FD_SET(w->fd, &in);
    switch (w->how) {
    case 0: w->result = read(w->fd, b, sizeof b); break;
    case 1: w->result = readv(w->fd, &part, 1); break;
    case 2: w->result = syscall(SYS_poll, &ready, 1L, -1L); break;
    case 3: w->result = syscall(SYS_ppoll, &ready, 1L, NULL, NULL, 0L); break;
    case 4: w->result = syscall(SYS_select, w->fd + 1L, &in, NULL, NULL, NULL); break;
    default: w->result = syscall(SYS_pselect6, w->fd + 1L, &in, NULL, NULL, NULL, NULL);
    }
    w->error = errno;
    return NULL;
}
/* Whether the thread sleeps in its call, within ten seconds. */
static int asleep(struct waiting *w) {
    char path[64], b[256];
    for (int i = 0; i < 10000; i++, usleep(1000)) {
        if (!w->tid) continue;
        sprintf(path, "/proc/self/task/%d/stat", w->tid);
        int fd = open(path, O_RDONLY);
        ssize_t n = read(fd, b, sizeof b - 1);
        close(fd);
        if (n <= 0) return 0;
        if (b[n] = 0, strstr(b, ") S ")) return 1;
    }
    return 0;
}
/* The thread that will sleep, once it says which it is. */
static int tid_of(_Atomic int *of) {
    while (!*of) usleep(1000);
    return *of;
}
static void closed_while_waited(int fd, int by, const char *text) {
    static const char *const names[] = {"read", "readv", "poll", "ppoll", "select", "pselect6"};
    for (int how = 0; how < 6; how++) {
        struct waiting w = {.fd = fcntl(fd, F_DUPFD, 0), .how = how};
        char path[64], what[64];
        pthread_t thread;
        sprintf(path, "/proc/self/fd/%d", fd);
        close(w.fd);
        w.fd = open(path, O_RDONLY | O_NOCTTY);
        told("open again", w.fd);
        int error = pthread_create(&thread, NULL, waits, &w);
        if (error) {
            printf("  no thread: %d\n", error);
            close(w.fd);
            continue;
        }
        if (!asleep(&w)) printf("  the %s does not wait\n", names[how]);
        long r = close(w.fd);
        sprintf(what, "closed while a %s waits", names[how]), told(what, r);
        /* All at once and by their masks: the write wakes the other thread
           before it tells of itself, so either may tell first. */
        write(by, text, strlen(text));
        pthread_join(thread, NULL);
        errno = w.error, sprintf(what, "written, and the %s ended", names[how]), row(what, w.result, 1);
        if (how >= 2) { char b[8]; r = read(fd, b, sizeof b), told("read by the other", r); }
    }
}
static void of_no_bytes(const char *path, int flags) {
    char b[4];
    struct iovec none = {b, 0}, part = {b, 1};
    both(path, path);
    int fd = open(path, flags | O_NONBLOCK | O_NOCTTY);
    told("open", fd);
    long r;
    r = read(fd, b, 0), told("read", r);
    r = pread(fd, b, 0, 0), told("pread", r);
    r = readv(fd, &none, 1), told("readv", r);
    r = readv(fd, &none, 0), told("readv of no buffers", r);
    r = preadv(fd, &none, 1, 0), told("preadv", r);
    r = syscall(SYS_preadv2, fd, &none, 1L, 0L, 0L, 0L), told("preadv2", r);
    r = syscall(SYS_preadv2, fd, &none, 1L, -1L, 0L, 0L), told("preadv2 at the position", r);
    r = preadv(fd, &part, 1, 1 << 20), told("preadv past the end", r);
    r = pread(fd, b, 1, 1 << 20), told("pread past the end", r);
    lseek(fd, 1 << 20, SEEK_SET);
    r = readv(fd, &part, 1), told("readv past the end", r);
    r = readv(fd, NULL, 1), told("readv from nowhere", r);
    if (flags == O_RDWR) {
        r = writev(fd, &none, 1), told("writev", r);
        r = pwritev(fd, &none, 1, 0), told("pwritev", r);
    }
    r = close(fd), told("closed", r);
    unwatch();
}
/* The file of a descriptor opened again: by its link, and a directory by `.`. */
static void again(int fd) {
    char link[64];
    sprintf(link, "/proc/self/fd/%d", fd);
    int other = open(link, O_RDONLY);
    told("opened again by its link", other);
    if (other >= 0) close(other), told("closed", 0);
    other = openat(fd, ".", O_RDONLY), told("opened again by .", other);
    if (other >= 0) close(other), told("closed", 0);
    int fresh = inotify_init1(IN_NONBLOCK), wd = inotify_add_watch(fresh, link, IN_ALL_EVENTS);
    printf("  watched by its link %d\n", wd < 0 ? errno : 0);
    close(fresh);
}
/* What a group hears of a read of `fd`, whose link `path` it marks. */
static void marked(const char *path, int fd) {
    char b[1], events[512] __attribute__((aligned(8)));
    int group = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_REPORT_FID, O_RDONLY);
    long r = fanotify_mark(group, FAN_MARK_ADD, FAN_ACCESS, AT_FDCWD, path);
    printf("  marked by its link %d", r < 0 ? errno : 0);
    r = pread(fd, b, 1, 0);
    ssize_t n = read(group, events, sizeof events);
    printf(", heard %#llx\n", n > 0 ? (unsigned long long)((struct fanotify_event_metadata *)events)->mask : 0);
    close(group), told("read for the group", r);
}
/* An open file while another proc file system covers /proc. */
static void covered(const char *path) {
    char b[4], title[64], link[64];
    struct stat before, after;
    sprintf(title, "%s, covered", path);
    both(title, path);
    int fd = open(path, O_RDONLY);
    told("open", fd);
    fstat(fd, &before);
    sprintf(link, "/proc/self/fd/%d", fd);
    long r = mount("none", "/proc", "proc", 0, NULL);
    told("another mounted there", r);
    watch(link, IN_ALL_EVENTS);
    r = read(fd, b, 1), told("read", r);
    r = fstat(fd, &after), printf("  the same device: %d\n", before.st_dev == after.st_dev);
    int other = open(link, O_RDONLY);
    told("opened again by its link", other);
    r = fstat(other, &after), printf("  the same device: %d\n", before.st_dev == after.st_dev);
    r = close(other), told("closed", r);
    if (S_ISREG(before.st_mode)) marked(link, fd);
    r = close(fd), told("closed", r);
    r = umount("/proc"), told("unmounted", r);
    unwatch();
}
/* A process's file, used and opened again once the process is gone. */
static void of_gone(const char *name) {
    char b[4], path[64], title[64];
    int hold[2];
    pipe(hold);
    int pid = fork();
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    sprintf(path, "/proc/%d%s%s", pid, *name ? "/" : "", name);
    sprintf(title, "a process's %s, which ends", *name ? name : "directory");
    both(title, path);
    int fd = open(path, O_RDONLY);
    told("open", fd);
    close(hold[0]), close(hold[1]);
    waitpid(pid, NULL, 0), told("ended", 0);
    long r = pread(fd, b, 1, 0);
    told("pread", r);
    again(fd);
    r = access(path, F_OK), told("looked up", r);
    again(fd);
    r = close(fd), told("closed", r);
    unwatch();
}
/* A file by the kernel's own /proc on another place, while /proc is covered. */
static void covered_by_bind(void) {
    struct stat before, after;
    mkdir("/tmp/made-events/proc", 0755);
    long r = mount("/proc", "/tmp/made-events/proc", NULL, MS_BIND, NULL);
    printf("a bind of /proc, whose place is covered %d\n", r < 0 ? errno : 0);
    both("/proc/sysvipc/sem", "/proc/sysvipc/sem");
    stat("/proc/sysvipc/sem", &before);
    mount("none", "/proc", "proc", 0, NULL);
    r = stat("/tmp/made-events/proc/sysvipc/sem", &after);
    printf("  the same device: %d %d\n", before.st_dev == after.st_dev, before.st_ino == after.st_ino);
    used("/tmp/made-events/proc/sysvipc/sem"), used("/proc/sysvipc/sem");
    umount("/proc"), unwatch();
    umount("/tmp/made-events/proc"), rmdir("/tmp/made-events/proc");
}
/* A watch by a descriptor's link alone, and opens by the link and the name. */
static void by_link(const char *path) {
    char b[4], link[64];
    int fd = open(path, O_RDONLY);
    printf("%s, watched by a link\n", path);
    sprintf(link, "/proc/self/fd/%d", fd);
    watch(link, IN_ALL_EVENTS);
    long r = read(fd, b, 1);
    told("read", r), used(link), used(path);
    r = close(fd), told("closed", r);
    unwatch();
}
/* An O_PATH descriptor's file, opened by its link once its process is gone. */
static void path_only(const char *name) {
    char path[64], link[64], title[96], b[1];
    int hold[2];
    pipe(hold);
    int pid = fork();
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    sprintf(path, "/proc/%d/%s", pid, name);
    sprintf(title, "a process's %s by O_PATH", name);
    both(title, path);
    int fd = open(path, O_PATH);
    told("open", fd);
    close(hold[0]), close(hold[1]), waitpid(pid, NULL, 0), told("ended", 0);
    sprintf(link, "/proc/self/fd/%d", fd);
    used(link);
    long r = close(fd);
    told("closed", r), unwatch();
}
/* What a watch hears of `path` in other namespaces, as `flags` makes them. */
static void elsewhere(const char *path, int flags) {
    struct stat here, there;
    int to[2];
    pipe(to);
    char title[96];
    sprintf(title, "%s, in another namespace", path);
    both(title, path);
    stat(path, &here);
    int pid = fork();
    if (pid == 0) {
        int fd = unshare(flags) ? -1 : open(path, O_RDONLY);
        fstat(fd, &there), write(to[1], &there, sizeof there);
        _exit(fd < 0 ? 1 : 0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    read(to[0], &there, sizeof there);
    close(to[0]), close(to[1]);
    printf("  failed %d, the same inode %d\n", status != 0, here.st_ino == there.st_ino && here.st_dev == there.st_dev);
    told("opened there", 0), used(path), unwatch();
}
/* The working directory in a process that is gone, with its device. */
static void in_gone(const char *name) {
    char b[1], path[64], title[64];
    struct stat before, after = {0};
    int hold[2];
    pipe(hold);
    int pid = fork();
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    sprintf(path, "/proc/%d/%s", pid, name);
    sprintf(title, "the working directory in a process's %s, which ends", name);
    both(title, path);
    long r = chdir(path);
    stat(".", &before), told("there", r);
    close(hold[0]), close(hold[1]), waitpid(pid, NULL, 0), told("ended", 0);
    r = stat(".", &after), printf("  stat %d, the same file %d %d\n", r < 0 ? errno : 0, before.st_dev == after.st_dev, before.st_ino == after.st_ino);
    int fd = open(".", O_RDONLY);
    told("open", fd);
    r = fstat(fd, &after), printf("  fstat %d, the same file %d %d\n", r < 0 ? errno : 0, before.st_dev == after.st_dev, before.st_ino == after.st_ino);
    r = close(fd), told("closed", r);
    r = chdir("/"), told("left", r), unwatch();
}
/* Whether another user may watch the files of a process that root opened, by
   the links of its descriptors: of a live process, of one that hidepid= hides
   since, and of one that is gone. hidepid= hides nothing from group 0, which
   sudo leaves among the groups. */
static void by_links_of_another(int hidden, int gone) {
    static const char *const names[] = {"", "task", "task/%d", "task/%d/comm", "comm", "stat", "environ", "fd", "fdinfo", "fdinfo/0", "task/%d/fdinfo", "task/%d/fdinfo/0", "ns", "net", "net/unix"};
    enum { NAMES = sizeof names / sizeof *names };
    char b[1], path[96], link[64], options[16];
    int fds[NAMES], hold[2];
    printf("another's files by links, hidepid %d%s\n", hidden, gone ? ", gone" : "");
    fflush(stdout), pipe(hold);
    long r = mount("none", "/proc", "proc", 0, NULL);
    int pid = fork();
    if (pid == 0) close(hold[1]), read(hold[0], b, 1), _exit(0);
    for (int i = 0; i < NAMES; i++) {
        int at = sprintf(path, "/proc/%d/", pid);
        sprintf(path + at, names[i], pid), fds[i] = open(path, O_RDONLY);
    }
    sprintf(options, "hidepid=%d", hidden);
    r = mount("none", "/proc", NULL, MS_REMOUNT, options), printf("  remounted %d\n", r < 0 ? errno : 0);
    if (gone) close(hold[1]), waitpid(pid, NULL, 0);
    fflush(stdout);
    int other = fork();
    if (other == 0) {
        int no = setgroups(0, NULL) || setgid(65534) || setuid(65534), on = inotify_init1(IN_NONBLOCK);
        printf("  not root %d\n", !no);
        for (int i = 0; i < NAMES; i++) {
            sprintf(link, "/proc/self/fd/%d", fds[i]);
            r = inotify_add_watch(on, link, IN_ALL_EVENTS);
            printf("  %s: opened %d, watched %d\n", *names[i] ? names[i] : "its directory", fds[i] >= 0, r < 0 ? errno : 0);
        }
        fflush(stdout), _exit(0);
    }
    waitpid(other, NULL, 0);
    if (!gone) close(hold[1]), waitpid(pid, NULL, 0);
    close(hold[0]);
    for (int i = 0; i < NAMES; i++) close(fds[i]);
    r = umount("/proc"), printf("  unmounted %d\n", r < 0 ? errno : 0);
}
/* The same where the numbers of /proc are those of a PID namespace. */
static void in_a_pid_namespace(void) {
    puts("in a PID namespace"), fflush(stdout);
    int pid = fork(), status = 0;
    if (pid == 0) {
        int no = unshare(CLONE_NEWPID), first = no ? -1 : fork();
        if (first) waitpid(first, &status, 0), _exit(no != 0 || status != 0);
        for (int hidden = 0; hidden < 3; hidden++) by_links_of_another(hidden, 0);
        by_links_of_another(0, 1);
        fflush(stdout), _exit(0);
    }
    waitpid(pid, &status, 0), printf("  ended %d\n", status);
}
/* By the links of files of another PID namespace's proc file system. */
static void of_a_pid_namespace(void) {
    static const char *const names[] = {"", "stat", "task", "fdinfo", "fdinfo/0", "comm", "ns/mnt", "ns/pid"};
    char path[96], link[64], b[1] = {0};
    int ready[2], hold[2], status;
    puts("another PID namespace's files by links"), fflush(stdout);
    pipe(ready), pipe(hold);
    int pid = fork();
    if (pid == 0) {
        close(hold[1]);
        int first = unshare(CLONE_NEWPID) ? -1 : fork();
        if (first) waitpid(first, &status, 0), _exit(0);
        b[0] = mount("none", "/tmp/made-events/at", "proc", 0, NULL) ? errno : 0;
        write(ready[1], b, 1), read(hold[0], b, 1), _exit(0);
    }
    close(ready[1]), read(ready[0], b, 1), printf("  mounted %d\n", b[0]);
    for (int i = 0; i < 8; i++) {
        int on = inotify_init1(IN_NONBLOCK);
        sprintf(path, "/tmp/made-events/at/1/%s", names[i]);
        int fd = open(path, O_RDONLY);
        sprintf(link, "/proc/self/fd/%d", fd);
        long r = inotify_add_watch(on, link, IN_ALL_EVENTS);
        printf("  %s: opened %d, watched %d\n", *names[i] ? names[i] : "its directory", fd >= 0, r < 0 ? errno : 0);
        close(fd), close(on);
    }
    int seen = open("/tmp/made-events/at/1/net/unix", O_RDONLY);
    sprintf(link, "/proc/self/fd/%d", seen), shown[0] = 0;
    watch(link, IN_ALL_EVENTS);
    long got = read(seen, b, 1);
    told("a file of its net, read", got);
    got = close(seen), told("closed", got), unwatch();
    close(ready[0]), close(hold[0]), close(hold[1]), waitpid(pid, NULL, 0);
    long r = umount("/tmp/made-events/at");
    printf("  unmounted %d\n", r < 0 ? errno : 0);
}
/* The process's own `fd` by the number of another of its threads, after it gave up root. */
static void *stays(void *of) {
    struct waiting *w = of;
    char b[1];
    w->tid = gettid();
    read(w->fd, b, 1);
    return NULL;
}
static void of_own_thread(void) {
    static const char *const names[] = {"fd", "map_files"};
    int ends[2], held[2];
    char path[64];
    puts("a thread's own directories, after setuid"), fflush(stdout);
    int pid = fork();
    if (pid) {
        waitpid(pid, NULL, 0);
        return;
    }
    pthread_t thread;
    pipe(ends);
    struct waiting w = {.fd = ends[0]};
    if (pthread_create(&thread, NULL, stays, &w)) _exit(1);
    for (int i = 0; i < 2; i++) sprintf(path, "/proc/%d/%s", tid_of(&w.tid), names[i]), held[i] = open(path, O_RDONLY);
    setgroups(0, NULL), setresgid(65534, 65534, 65534), setresuid(65534, 65534, 65534);
    for (int i = 0; i < 2; i++) {
        prctl(PR_SET_DUMPABLE, 0);
        sprintf(path, "/proc/self/fd/%d", held[i]);
        int on = inotify_init1(IN_NONBLOCK);
        long r = inotify_add_watch(on, path, IN_ALL_EVENTS);
        printf("  %s: opened %d, watched %d\n", names[i], held[i] >= 0, r < 0 ? errno : 0);
    }
    fflush(stdout), _exit(0);
}
static void terminal_gone(void) {
    common = 0;
    char path[64], b[4];
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(master), unlockpt(master);
    strcpy(path, ptsname(master));
    int slave = open(path, O_RDWR | O_NOCTTY);
    /* Of its directory alone, and not of the removal of its name, which Linux
       tells of (IN_DELETE, and IN_DELETE_SELF and IN_IGNORED for the slave's own
       watch at its last close): being implemented, limitations.md. */
    strcpy(shown, strrchr(path, '/') + 1);
    puts("a terminal whose master goes");
    watch("/dev/pts", IN_ACCESS | IN_CLOSE), watch("/dev/pts", IN_ACCESS | IN_CLOSE | IN_EXCL_UNLINK);
    long r = close(master);
    told("the master closed", r);
    struct iovec part = {b, 1};
    r = readv(slave, &part, 1), told("readv", r);
    r = close(slave), told("closed", r);
    unwatch();
}
/* A poll of the file keeps it once its descriptor is closed. */
static void polled(const char *path) {
    unsigned long ring = 0;
    char title[64];
    sprintf(title, "%s, polled", path);
    both(title, path);
    int fd = open(path, O_RDONLY);
    /* IOCB_CMD_POLL of what it never has. */
    struct iocb one = {.opcode = 5, .fd = fd, .buf = POLLRDHUP}, *all[] = {&one};
    syscall(SYS_io_setup, 1L, &ring);
    long r = syscall(SYS_io_submit, ring, 1L, all);
    printf("  submitted %ld\n", r < 0 ? -(long)errno : r);
    told("open", fd);
    r = close(fd), told("closed", r);
    syscall(SYS_io_destroy, ring);
    /* The poll is cancelled at once, its file let go of a little later. */
    struct pollfd heard_of = {watches[0], POLLIN, 0};
    poll(&heard_of, 1, 10000), usleep(1000);
    told("the poll ended", 0), unwatch();
}
/* It keeps the mount of the file in use as well. */
static void polled_on_a_mount(void) {
    unsigned long ring = 0;
    static const char at[] = "/tmp/made-events/at", path[] = "/tmp/made-events/at/self/mounts";
    long r = mount("none", at, "proc", 0, NULL);
    printf("a file polled on a mount of its own %ld\n", r);
    shown[0] = 0, watch(path, IN_CLOSE);
    int fd = open(path, O_RDONLY);
    struct iocb one = {.opcode = 5, .fd = fd, .buf = POLLRDHUP}, *all[] = {&one};
    syscall(SYS_io_setup, 1L, &ring);
    r = syscall(SYS_io_submit, ring, 1L, all);
    printf("  submitted %ld\n", r < 0 ? -(long)errno : r);
    r = close(fd), told("closed", r);
    r = umount(at), told("unmounted while it waits", r);
    syscall(SYS_io_destroy, ring);
    struct pollfd heard_of = {watches[0], POLLIN, 0};
    poll(&heard_of, 1, 10000), told("the poll ended", 0), unwatch();
    /* The mount is let go of a little after the close is told. */
    for (int i = 0; i < 1000 && (r = umount(at)) < 0 && errno == EBUSY; i++) usleep(1000);
    printf("  unmounted %d\n", r < 0 ? errno : 0);
}
/* The order in which the end of a process closes its files, of one watch each. */
static void ended(void) {
    static const char *const files[] = {"/tmp/made-events/a", "/dev/full", "/tmp/made-events/b", "/proc/sysvipc/sem", "/tmp/made-events/c"};
    int from = inotify_init1(IN_NONBLOCK);
    for (int i = 0; i < 5; i++) {
        if (i % 2 == 0) close(open(files[i], O_CREAT, 0600));
        inotify_add_watch(from, files[i], IN_CLOSE);
    }
    int pid = fork();
    if (pid == 0) {
        for (int i = 0; i < 5; i++) open(files[i], O_RDONLY);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    /* An exiting task's closes may come a little after it is waited for. */
    usleep(200000);
    char events[4096] __attribute__((aligned(8)));
    ssize_t n = read(from, events, sizeof events);
    printf("the files of a process that ends:");
    for (char *at = events; n > 0 && at < events + n; at += sizeof(struct inotify_event) + ((struct inotify_event *)at)->len)
        printf(" %d", ((struct inotify_event *)at)->wd);
    puts("");
    close(from);
}
/* The directory a FIFO's open starts from, closed while the open waits. */
static void *opens_fifo(void *of) {
    struct waiting *w = of;
    w->tid = gettid();
    w->result = openat(w->fd, "fifo", O_RDONLY);
    return NULL;
}
static void started_from(void) {
    struct waiting w = {0};
    pthread_t thread;
    both("the directory of a FIFO's open", "/tmp/made-events");
    w.fd = open("/tmp/made-events", O_RDONLY | O_DIRECTORY);
    told("open", w.fd);
    if (pthread_create(&thread, NULL, opens_fifo, &w)) return;
    if (!asleep(&w)) puts("  the open does not wait");
    long r = close(w.fd);
    told("closed while the open waits", r);
    int fd = open("/tmp/made-events/fifo", O_WRONLY);
    pthread_join(thread, NULL);
    close(fd), close(w.result), unwatch();
}
/* A terminal's slave that a request of a ring closes, with the threads of
   the process sharing the descriptors: what a read of its master, the next
   request of the same call, finds. */
static void closed_by_a_ring(void) {
    /* struct io_uring_params and struct io_uring_sqe, by their offsets. */
    unsigned params[30] = {0};
    char name[64], b[4];
    pthread_t thread;
    int hold[2], ring = syscall(SYS_io_uring_setup, 4L, params);
    printf("a ring %d\n", ring < 0 ? errno : 0);
    if (ring < 0) return;
    char *rings = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    char *entries = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    int master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    grantpt(master), unlockpt(master);
    strcpy(name, ptsname(master));
    both("a terminal that a ring closes", name);
    int slave = open(name, O_RDWR | O_NOCTTY);
    told("open", slave);
    pipe(hold);
    struct waiting w = {.fd = hold[0]};
    if (pthread_create(&thread, NULL, waits, &w)) return;
    asleep(&w);
    char *one = entries, *two = entries + 64;
    memset(entries, 0, 128);
    /* IORING_OP_CLOSE, then IORING_OP_READ of a byte. */
    one[0] = 19, *(int *)(one + 4) = slave;
    two[0] = 22, *(int *)(two + 4) = master, *(char **)(two + 16) = b, *(unsigned *)(two + 24) = 1;
    unsigned *array = (unsigned *)(rings + params[16]);
    array[0] = 0, array[1] = 1;
    __atomic_store_n((unsigned *)(rings + params[11]), 2, __ATOMIC_RELEASE);
    long r = syscall(SYS_io_uring_enter, ring, 2L, 0L, 0L, NULL, 0L);
    printf("  submitted %ld:", r < 0 ? -(long)errno : r);
    unsigned done = __atomic_load_n((unsigned *)(rings + params[21]), __ATOMIC_ACQUIRE);
    for (unsigned i = 0; i < done; i++) printf(" %d", *(int *)(rings + params[25] + 16 * i + 8));
    puts("");
    told("closed by the ring", 0);
    write(hold[1], "x", 1), pthread_join(thread, NULL);
    close(hold[0]), close(hold[1]), close(master), close(ring), unwatch();
    munmap(rings, 4096), munmap(entries, 4096);
}
/* A file whose request of an io_submit is done, closed while the next waits. */
struct submitting { int fd, from; long result; _Atomic int tid; };
static void *submits(void *of) {
    struct submitting *w = of;
    unsigned long ring = 0;
    char b[2];
    /* IOCB_CMD_PREAD of a byte each. */
    struct iocb one = {.fd = w->fd, .buf = (unsigned long)b, .bytes = 1}, two = {.fd = w->from, .buf = (unsigned long)(b + 1), .bytes = 1}, *all[] = {&one, &two};
    syscall(SYS_io_setup, 2L, &ring);
    w->tid = gettid();
    w->result = syscall(SYS_io_submit, ring, 2L, all);
    syscall(SYS_io_destroy, ring);
    return NULL;
}
static void submitted(void) {
    int hold[2];
    pthread_t thread;
    both("a file read by an io_submit that goes on", "/dev/full");
    pipe(hold);
    struct submitting w = {.fd = open("/dev/full", O_RDONLY), .from = hold[0]};
    told("open", w.fd);
    if (pthread_create(&thread, NULL, submits, &w)) return;
    if (!asleep(&(struct waiting){.tid = tid_of(&w.tid)})) puts("  the io_submit does not wait");
    told("read", 0);
    long r = close(w.fd);
    told("closed while the next request waits", r);
    write(hold[1], "x", 1), pthread_join(thread, NULL);
    told("submitted", w.result), printf("  requests %ld\n", w.result);
    close(hold[0]), close(hold[1]), unwatch();
}
/* A file that the first message of a sendmmsg gave, closed by all while the
   second waits for room. */
static char bulk[1 << 20];
static void *sends(void *of) {
    struct submitting *w = of;
    char b[1] = "a";
    struct iovec first = {b, 1}, second = {bulk, sizeof bulk};
    union { struct cmsghdr head; char room[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct mmsghdr all[2] = {{.msg_hdr = {.msg_iov = &first, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control}}, {.msg_hdr = {.msg_iov = &second, .msg_iovlen = 1}}};
    control.head.cmsg_len = CMSG_LEN(sizeof(int)), control.head.cmsg_level = SOL_SOCKET, control.head.cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(&control.head), &w->fd, sizeof(int));
    w->tid = gettid();
    w->result = syscall(SYS_sendmmsg, w->from, all, 2L, 0L);
    return NULL;
}
static void sent(void) {
    int ends[2], given = -1;
    char b[1];
    pthread_t thread;
    both("a file sent by a sendmmsg that goes on", "/dev/full");
    socketpair(AF_UNIX, SOCK_STREAM, 0, ends);
    struct submitting w = {.fd = open("/dev/full", O_RDONLY), .from = ends[0]};
    told("open", w.fd);
    if (pthread_create(&thread, NULL, sends, &w)) return;
    if (!asleep(&(struct waiting){.tid = tid_of(&w.tid)})) puts("  the sendmmsg does not wait");
    struct iovec part = {b, 1};
    union { struct cmsghdr head; char room[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct msghdr message = {.msg_iov = &part, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control};
    long r = recvmsg(ends[1], &message, 0);
    memcpy(&given, CMSG_DATA(&control.head), sizeof given), told("received", r);
    r = close(w.fd), told("closed by the sender", r);
    r = close(given), told("closed by the receiver", r);
    for (size_t left = sizeof bulk; left && (r = read(ends[1], bulk, left)) > 0;) left -= (size_t)r;
    pthread_join(thread, NULL);
    printf("  messages %ld\n", w.result);
    told("sent", w.result), close(ends[0]), close(ends[1]), unwatch();
}
/* A file that takes a polled number once the poll waits, and leaves it. */
static void *polls(void *of) {
    struct submitting *w = of;
    struct pollfd both_of[] = {{w->fd, POLLIN, 0}, {w->from, POLLIN, 0}};
    w->tid = gettid();
    w->result = poll(both_of, 2, -1);
    return NULL;
}
/* An ordinary file and a device that a poll or a select only looks at, whose number another
   file takes while it waits. */
static void *looks(void *of) {
    struct submitting *w = of;
    struct pollfd both_of[] = {{w->fd, POLLPRI, 0}, {w->from, POLLIN, 0}};
    w->tid = gettid();
    w->result = poll(both_of, 2, -1);
    return NULL;
}
static void *selects(void *of) {
    struct submitting *w = of;
    fd_set in, except;
    FD_ZERO(&in);
    FD_ZERO(&except);
    FD_SET(w->from, &in);
    FD_SET(w->fd, &except);
    w->tid = gettid();
    w->result = syscall(SYS_select, FD_SETSIZE, &in, NULL, &except, NULL);
    return NULL;
}
static void *pselects(void *of) {
    struct submitting *w = of;
    fd_set in, except;
    FD_ZERO(&in);
    FD_ZERO(&except);
    FD_SET(w->from, &in);
    FD_SET(w->fd, &except);
    w->tid = gettid();
    w->result = syscall(SYS_pselect6, FD_SETSIZE, &in, NULL, &except, NULL, NULL);
    return NULL;
}
static void looked_at(const char *path, const char *how, void *(*call)(void *)) {
    int one[2], two[2];
    char title[96];
    pthread_t thread;
    pipe(one), pipe(two);
    sprintf(title, "%s, looked at by a %s", path, how);
    both(title, path);
    struct submitting w = {.fd = open(path, O_RDONLY), .from = two[0]};
    told("open", w.fd);
    if (pthread_create(&thread, NULL, call, &w)) return;
    if (!asleep(&(struct waiting){.tid = tid_of(&w.tid)})) puts("  the call does not wait");
    long r = dup2(one[0], w.fd) < 0 ? -1 : 0;
    told("another at the number", r);
    write(two[1], "x", 1), pthread_join(thread, NULL);
    told("polled", 0), close(w.fd), close(one[0]), close(one[1]), close(two[0]), close(two[1]), unwatch();
}
static void polled_later(void) {
    int one[2], two[2];
    char path[64];
    pthread_t thread;
    pipe(one), pipe(two);
    int master = posix_openpt(O_RDWR | O_NOCTTY), kept = dup(one[0]);
    grantpt(master), unlockpt(master), strcpy(path, ptsname(master));
    both("a terminal at a polled number", path);
    int slave = open(path, O_RDWR | O_NOCTTY);
    told("open", slave);
    struct submitting w = {.fd = one[0], .from = two[0]};
    if (pthread_create(&thread, NULL, polls, &w)) return;
    if (!asleep(&(struct waiting){.tid = tid_of(&w.tid)})) puts("  the poll does not wait");
    long r = dup2(slave, one[0]);
    close(slave), told("at the number", r);
    /* The poll waits on the pipe yet, and looks at all of them again. */
    write(one[1], "x", 1), usleep(50000);
    r = dup2(kept, one[0]) < 0 ? -1 : 0, told("another at the number", r);
    write(two[1], "x", 1), pthread_join(thread, NULL);
    told("polled", 0), close(kept), close(one[0]), close(one[1]), close(two[0]), close(two[1]), close(master), unwatch();
}
/* A vmsplice that waits for room in a FIFO whose descriptor is closed. */
static void *splices(void *of) {
    struct waiting *w = of;
    char b[8] = "abcdefg";
    struct iovec part = {b, sizeof b};
    w->tid = gettid();
    w->result = vmsplice(w->fd, &part, 1, 0);
    w->error = errno;
    return NULL;
}
static void vmspliced(void) {
    static char room[1 << 16];
    pthread_t thread;
    int from = open("/tmp/made-events/fifo", O_RDWR);
    fcntl(from, F_SETPIPE_SZ, 4096), write(from, room, 4096);
    both("a FIFO closed while a vmsplice waits", "/tmp/made-events/fifo");
    struct waiting w = {.fd = open("/tmp/made-events/fifo", O_WRONLY)};
    told("open", w.fd);
    if (pthread_create(&thread, NULL, splices, &w)) return;
    if (!asleep(&w)) puts("  the vmsplice does not wait");
    long r = close(w.fd);
    told("closed while it waits", r);
    read(from, room, 4096), pthread_join(thread, NULL);
    errno = w.error, row("read by the other, and it ended", w.result, 1);
    close(from), unwatch();
}
/* A watch and an open by a descriptor's link, of a file whose mode no longer
   lets the caller read. It has the mode it had again at the end. */
static void not_readable(void) {
    const char *path = "/proc/sysvipc/sem";
    char link[64];
    struct stat before;
    int fd = open(path, O_RDONLY);
    fstat(fd, &before);
    long r = chmod(path, 0400);
    printf("a file no longer readable %d\n", r < 0 ? errno : 0);
    fflush(stdout);
    int pid = fork();
    if (pid == 0) {
        sprintf(link, "/proc/self/fd/%d", fd);
        int no = setgroups(0, NULL) || setgid(65534) || setuid(65534), on = inotify_init1(IN_NONBLOCK);
        errno = 0;
        r = inotify_add_watch(on, path, IN_ALL_EVENTS), printf("  not root %d, watched %d", !no, r < 0 ? errno : 0);
        r = inotify_add_watch(on, link, IN_ALL_EVENTS), printf(", by its link %d", r < 0 ? errno : 0);
        r = open(link, O_RDONLY), printf(", opened by its link %d\n", r < 0 ? errno : 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    chmod(path, before.st_mode & 07777), close(fd);
}
int main(void) {
    char path[128], b[16];
    long r;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (unshare(CLONE_NEWNS | CLONE_NEWNET) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || mount("own", "/tmp", "tmpfs", 0, NULL)) {
        printf("no namespace of its own: %d\n", errno);
        return 1;
    }
    mkdir("/tmp/made-events", 0755), mkdir("/tmp/made-events/at", 0755), close(open("/tmp/made-events/file", O_CREAT, 0600));

    r = mount("/proc/sys/kernel/random", "/tmp/made-events/at", NULL, MS_BIND, NULL);
    printf("bind %d\n", r < 0 ? errno : 0);
    both("watched by its own name", "/proc/sys/kernel/random/poolsize");
    used("/proc/sys/kernel/random/poolsize"), used("/tmp/made-events/at/poolsize");
    unwatch();
    both("watched by the bind", "/tmp/made-events/at/poolsize");
    used("/proc/sys/kernel/random/poolsize"), used("/tmp/made-events/at/poolsize");
    unwatch();
    umount("/tmp/made-events/at");
    r = mount("/dev/full", "/tmp/made-events/file", NULL, MS_BIND, NULL);
    printf("bind of a device %d\n", r < 0 ? errno : 0);
    both("watched by its own name", "/dev/full"), used("/dev/full"), used("/tmp/made-events/file"), unwatch();
    both("watched by the bind", "/tmp/made-events/file"), used("/dev/full"), used("/tmp/made-events/file"), unwatch();
    umount("/tmp/made-events/file");
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(master), unlockpt(master);
    strcpy(path, ptsname(master));
    int slave = open(path, O_RDWR | O_NOCTTY);
    both("a terminal", path), closed_while_waited(slave, master, "a\n"), unwatch();
    strcpy(path, "/tmp/made-events/fifo");
    mkfifo(path, 0600);
    int fifo = open(path, O_RDWR);
    both("a FIFO", path), closed_while_waited(fifo, fifo, "a\n"), unwatch();
    close(fifo);

    strcpy(path, "/tmp/made-events/gone");
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    write(fd, "abcd", 4);
    both("an ordinary file, unlinked", path);
    r = unlink(path), told("unlink", r);
    r = pread(fd, b, 1, 0), told("pread", r);
    r = close(fd), told("closed", r);
    unwatch();
    for (int look = 0; look < 2; look++) {
        int of = open("/dev/null", O_RDONLY);
        sprintf(path, "/proc/self/fdinfo/%d", of);
        both(look ? "an fdinfo, its name looked up once it is closed" : "an fdinfo, closed", path);
        fd = open(path, O_RDONLY), told("open", fd);
        r = read(fd, b, 1), told("read", r);
        r = close(of), told("its descriptor closed", r);
        if (look) r = access(path, F_OK), told("looked up", r);
        r = pread(fd, b, 1, 0), told("pread", r);
        r = close(fd), told("closed", r);
        unwatch();
    }
    static const char *const names[] = {"oom_score", "comm", "fd", "net/unix", "task", ""};
    for (int i = 0; i < 6; i++) of_gone(names[i]);
    r = mount("none", "/proc", "proc", 0, NULL), printf("another /proc %ld\n", r);
    of_gone("oom_score"), of_gone("fd"), of_gone("net/unix");
    in_gone("net"), in_gone("ns");
    r = umount("/proc"), printf("the first /proc %ld\n", r);
    covered("/proc/sysvipc/sem"), covered("/proc/self/oom_score"), covered("/proc/self/fd");
    covered_by_bind();
    by_link("/proc/self/net/unix"), by_link("/proc/self/oom_score"), by_link("/dev/full");
    path_only("net/unix"), path_only("oom_score"), path_only("fd");
    /* Not of a sysctl that each namespace has its own of: limitations.md. */
    elsewhere("/proc/sys/net", CLONE_NEWNET), elsewhere("/proc/sys/kernel/domainname", CLONE_NEWUTS), elsewhere("/proc/sys/user", CLONE_NEWUSER);
    terminal_gone(), polled("/proc/self/mounts"), polled_on_a_mount(), ended(), started_from();
    in_gone("net"), in_gone("ns");
    both("/proc/self/net, by its name and a slash", "/proc/self/net"), used("/proc/self/net/"), used("/proc/self/net"), unwatch();
    for (int hidden = 0; hidden < 3; hidden++) by_links_of_another(hidden, 0);
    by_links_of_another(0, 1);
    in_a_pid_namespace(), of_a_pid_namespace(), of_own_thread();
    closed_by_a_ring(), submitted(), sent(), polled_later(), looked_at("/dev/full", "poll", looks), vmspliced(), not_readable();

    int file = open("/tmp/made-events/ordinary", O_RDWR | O_CREAT, 0600);
    write(file, "abcd", 4), close(file);
    looked_at("/tmp/made-events/ordinary", "poll", looks);
    looked_at("/tmp/made-events/ordinary", "select", selects);
    looked_at("/tmp/made-events/ordinary", "pselect6", pselects);
    of_no_bytes("/tmp/made-events/ordinary", O_RDWR);
    of_no_bytes("/tmp/made-events/fifo", O_RDWR);
    of_no_bytes("/dev/zero", O_RDWR);
    of_no_bytes("/dev/full", O_RDONLY);
    of_no_bytes("/proc/self/oom_score", O_RDONLY);
    of_no_bytes("/proc/self/comm", O_RDWR);
    of_no_bytes("/proc/sys/kernel/random/poolsize", O_RDONLY);
    of_no_bytes("/tmp/made-events", O_RDONLY);
    unlink("/tmp/made-events/ordinary"), unlink("/tmp/made-events/fifo"), unlink("/tmp/made-events/file");
    rmdir("/tmp/made-events/at"), rmdir("/tmp/made-events");
    puts("end");
    return 0;
}
