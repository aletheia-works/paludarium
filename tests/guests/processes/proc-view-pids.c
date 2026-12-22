/* The proc-view-pids case, as root: whose PID namespace numbers the
   processes in /proc/locks and in the `lock:`, `Pid:` and `NSpid:` lines of
   fdinfo. Four proc file systems are read, that of the first namespace and
   those mounted in a namespace within it (a), in one within that (g) and in
   one beside it (b), each by processes in every one of them. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef F_OFD_SETLK
#define F_OFD_SETLK 37
#define F_OFD_SETLKW 38
#endif

static void die(const char *what) {
    printf("%s failed: %d\n", what, errno);
    fflush(stdout);
    _exit(99);
}

/* The processes that hold locks: the case's own, two in namespace a, one in
   g and one in b. Those waiting are named w0, w1 and so on. */
enum { OUTER, A1, A2, G1, B1, ACTORS };
static const char *names[ACTORS] = {"outer", "a1", "a2", "g1", "b1"};
static pid_t actors[ACTORS];
static pid_t waiting[16];
static int waits;

/* The files locked, and the proc file systems, by the actor that mounts
   each; the first namespace's is /proc. */
enum { FILES = 12 };
static char dir[] = "/tmp/proc-view-XXXXXX";
static char files[FILES][64];
static struct stat stats[FILES];
static const char *views[] = {"/proc", "a", "g", "b"};
static char mounts[4][64];

/* What an actor is asked to do, and its answer: a process as the first
   namespace numbers it, or a descriptor, or a negative error. */
struct order {
    char what;
    int file;
};
static int orders[ACTORS][2], answers[ACTORS][2], hold[2];

static int set_lock(int fd, int command, short type) {
    struct flock lock = {.l_type = type, .l_whence = SEEK_SET, .l_start = 0, .l_len = 10};
    return fcntl(fd, command, &lock) < 0 ? -errno : fd;
}
/* The caller, as the first namespace's /proc numbers it. */
static int own_number(void) {
    char link[32] = "";
    return readlink("/proc/self", link, sizeof link - 1) < 0 ? -errno : atoi(link);
}
/* A child that does `what` and stays (it waits for a lock, or for the byte
   that ends it), by its number in the first namespace. */
static int child_of(struct order o) {
    int told[2];
    if (pipe(told)) die("pipe");
    pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        int number = own_number();
        if (write(told[1], &number, sizeof number) != sizeof number) _exit(1);
        char byte;
        if (o.what == 'z') _exit(read(hold[0], &byte, 1) != 1);
        int fd = open(files[o.file], o.what == 'B' ? O_WRONLY : O_RDWR);
        if (o.what == 'P') set_lock(fd, F_SETLKW, F_WRLCK);
        if (o.what == 'O') set_lock(fd, F_OFD_SETLKW, F_WRLCK);
        if (o.what == 'F') flock(fd, LOCK_EX);
        for (;;) pause();
    }
    int number = -1;
    if (read(told[0], &number, sizeof number) != sizeof number) die("child");
    close(told[0]);
    close(told[1]);
    return number;
}
static void actor(int who);
static int act(struct order o) {
    int fd;
    switch (o.what) {
    case 'p': return set_lock(open(files[o.file], O_RDWR), F_SETLK, F_WRLCK);
    case 'o': return set_lock(open(files[o.file], O_RDWR), F_OFD_SETLK, F_WRLCK);
    case 'f':
        fd = open(files[o.file], O_RDWR);
        return flock(fd, LOCK_EX) ? -errno : fd;
    case 'l':
        fd = open(files[o.file], O_RDONLY);
        return fcntl(fd, F_SETLEASE, F_RDLCK) ? -errno : fd;
    case 'd': { /* a flock lock whose taker has ended */
        fd = open(files[o.file], O_RDWR);
        pid_t child = fork();
        if (child == 0) _exit(flock(fd, LOCK_EX) != 0);
        int status = -1;
        waitpid(child, &status, 0);
        return status ? -1 : fd;
    }
    case 'r': return waitpid(-1, NULL, 0) < 0 ? -errno : 0;
    case 'm': return mount("proc", mounts[o.file], "proc", 0, NULL) ? -errno : 0;
    case '+': { /* another actor, in a new PID namespace unless it is a2 */
        long flags = SIGCHLD | (o.file == A2 ? 0 : CLONE_NEWPID);
        long child = syscall(SYS_clone, flags, 0, 0, 0, 0);
        if (child == 0) actor(o.file);
        return child < 0 ? -errno : 0;
    }
    default: return child_of(o);
    }
}
static void actor(int who) {
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    signal(SIGIO, SIG_IGN);
    int answer = own_number();
    struct order o;
    do {
        if (write(answers[who][1], &answer, sizeof answer) != sizeof answer) _exit(1);
        if (read(orders[who][0], &o, sizeof o) != sizeof o) _exit(0);
        answer = act(o);
    } while (1);
}
static int answer_of(int who) {
    int answer;
    struct pollfd p = {.fd = answers[who][0], .events = POLLIN};
    if (poll(&p, 1, 20000) != 1 || read(p.fd, &answer, sizeof answer) != sizeof answer) die(names[who]);
    return answer;
}
static int ask(int who, char what, int file) {
    struct order o = {what, file};
    if (who == OUTER) return act(o);
    if (write(orders[who][1], &o, sizeof o) != sizeof o) die("order");
    return answer_of(who);
}
static void start(int parent, int who) {
    int result = ask(parent, '+', who);
    if (result < 0) {
        errno = -result;
        die("clone");
    }
    actors[who] = answer_of(who);
}

/* What a reader found, for the case to print or compare. */
static char *found;
enum { ROOM = 1 << 16 };
static void say(const char *format, ...) {
    size_t used = strlen(found);
    va_list list;
    va_start(list, format);
    vsnprintf(found + used, ROOM - used, format, list);
    va_end(list);
}
/* A process by its number in view `view`: its name in the first
   namespace's, whose numbers differ between runs, else the number. */
static const char *who_is(int view, long number) {
    static char text[32];
    if (view == 0 && number > 0) {
        for (int i = 0; i < ACTORS; i++)
            if (actors[i] == number) return names[i];
        for (int i = 0; i < waits; i++)
            if (waiting[i] == number) {
                snprintf(text, sizeof text, "w%d", i);
                return text;
            }
        return "other";
    }
    snprintf(text, sizeof text, "%ld", number);
    return text;
}
/* A lock's line of one of the case's files, or of one waiting for it. */
static int ours;
static void lock_line(int view, const char *line) {
    char class[16], mode[16], kind[16], file[64];
    long number;
    const char *at = strchr(line, ':');
    if (!at) return;
    at++;
    at += strspn(at, " ");
    int waiter = !strncmp(at, "-> ", 3);
    if (waiter) at += 3;
    if (sscanf(at, "%15s %15s %15s %ld %63s", class, mode, kind, &number, file) != 5) return;
    if (!waiter) {
        ours = -1;
        unsigned high, low;
        unsigned long inode;
        if (sscanf(file, "%x:%x:%lu", &high, &low, &inode) == 3)
            for (int i = 0; i < FILES; i++)
                if (stats[i].st_ino == inode && major(stats[i].st_dev) == high && minor(stats[i].st_dev) == low) ours = i;
    }
    if (ours >= 0) say("  %s%d %s %s %s\n", waiter ? "  -> " : "f", ours, class, mode, who_is(view, number));
}
static void read_locks(int view, FILE *list) {
    char line[256];
    ours = -1;
    if (!list) say("  open=%d\n", errno);
    while (list && fgets(line, sizeof line, list)) lock_line(view, line);
    if (list) fclose(list);
}
static void show_locks(int view, long argument) {
    (void)argument;
    char path[96];
    snprintf(path, sizeof path, "%s/locks", mounts[view]);
    read_locks(view, fopen(path, "r"));
}
/* The same by a descriptor of the directory. */
static void show_locks_at(int view, long argument) {
    int at = open(mounts[view], O_PATH | O_DIRECTORY);
    int fd = openat(at, argument ? "../a/locks" : "locks", O_RDONLY);
    read_locks(view, fd < 0 ? NULL : fdopen(fd, "r"));
}
static void read_info(int view, const char *process, int fd) {
    char path[128], line[256];
    snprintf(path, sizeof path, "%s/%s/fdinfo/%d", mounts[view], process, fd);
    FILE *info = fopen(path, "r");
    if (!info) say("  open=%d\n", errno);
    while (info && fgets(line, sizeof line, info)) {
        if (!strncmp(line, "lock:\t", 6)) lock_line(view, line + 6);
        if (strncmp(line, "Pid:", 4) && strncmp(line, "NSpid:", 6)) continue;
        char *at = strchr(line, ':') + 1;
        int first = 1;
        say("  %.*s", (int)(at - line), line);
        while (*at == '\t') {
            long number = strtol(at + 1, &at, 10);
            say(" %s", first ? who_is(view, number) : who_is(-1, number));
            first = 0;
        }
        say(*at == '\n' ? "\n" : "?\n");
    }
    if (info) fclose(info);
}
/* Descriptor `argument` of the reader. */
static void show_own(int view, long argument) { read_info(view, "self", (int)argument); }
/* Descriptor `argument` % 1000 of the process numbered by the rest. */
static void show_other(int view, long argument) {
    char process[32];
    snprintf(process, sizeof process, "%ld", argument / 1000);
    read_info(view, process, (int)(argument % 1000));
}

/* `show` by a process in the PID namespace of actor `who`. */
static void read_in(int who, void (*show)(int, long), int view, long argument) {
    *found = 0;
    fflush(stdout);
    pid_t enters = fork();
    if (enters == 0) {
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/ns/pid", actors[who]);
        int ns = open(path, O_RDONLY);
        if (who != OUTER && syscall(SYS_setns, ns, CLONE_NEWPID)) die("setns");
        pid_t reads = fork();
        if (reads == 0) {
            show(view, argument);
            _exit(0);
        }
        int status = -1;
        if (reads < 0 || waitpid(reads, &status, 0) < 0) die("reader");
        _exit(status != 0);
    }
    int status = -1;
    waitpid(enters, &status, 0);
    if (status) say("  reader status=%x\n", status);
}
/* What each reader finds: the first one's, and any that differs. */
static const int readers[] = {OUTER, A1, G1, B1};
static void compare(const char *label, void (*show)(int, long), int view, long argument, const char *only) {
    static char before[ROOM];
    int shown = 0;
    for (int i = 0; i < 4; i++) {
        if (only && !strchr(only, "oagb"[i])) continue;
        read_in(readers[i], show, view, argument);
        if (shown && !strcmp(before, found)) {
            printf("  same to %s\n", names[readers[i]]);
            continue;
        }
        printf("%s of %s to %s:\n%s", label, views[view], names[readers[i]], found);
        strcpy(before, found);
        shown = 1;
    }
}
/* Waits until `count` wait for a lock of the case's. */
static void until_waiting(int count) {
    for (int tries = 0; tries < 2000; tries++) {
        *found = 0;
        show_locks(0, 0);
        int seen = 0;
        for (const char *at = found; (at = strstr(at, "-> ")); at++) seen++;
        if (seen == count) return;
        usleep(5000);
    }
    die("waiters");
}
static void wait_for(int who, char what, int file) {
    waiting[waits++] = ask(who, what, file);
    until_waiting(waits);
}
static int pidfd_of(pid_t pid) {
    int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (fd < 0) die("pidfd_open");
    return fd;
}
static void ended(int pidfd) {
    struct pollfd p = {.fd = pidfd, .events = POLLIN};
    if (poll(&p, 1, 20000) != 1) die("end");
}
/* A pidfd's lines in each view, to each reader that is in it. */
static void show_pidfd(const char *label, int fd) {
    compare(label, show_own, 0, fd, NULL);
    compare(label, show_own, 1, fd, "ag");
    compare(label, show_own, 2, fd, "g");
    compare(label, show_own, 3, fd, "b");
}

int main(void) {
    /* The list is by CPU, the latest first on each. */
    cpu_set_t one, allowed;
    CPU_ZERO(&one);
    if (sched_getaffinity(0, sizeof allowed, &allowed)) die("affinity");
    for (int i = 0; i < CPU_SETSIZE; i++)
        if (CPU_ISSET(i, &allowed)) {
            CPU_SET(i, &one);
            break;
        }
    if (sched_setaffinity(0, sizeof one, &one)) die("affinity");
    signal(SIGIO, SIG_IGN);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) die("unshare");
    found = mmap(NULL, ROOM, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (found == MAP_FAILED || !mkdtemp(dir) || pipe(hold)) die("start");
    for (int i = 0; i < FILES; i++) {
        snprintf(files[i], sizeof files[i], "%s/f%d", dir, i);
        close(open(files[i], O_RDWR | O_CREAT, 0600));
        if (stat(files[i], &stats[i])) die("file");
    }
    strcpy(mounts[0], "/proc");
    for (int i = 1; i < 4; i++) {
        snprintf(mounts[i], sizeof mounts[i], "%s/%s", dir, views[i]);
        if (mkdir(mounts[i], 0700)) die("mkdir");
    }
    for (int i = 1; i < ACTORS; i++)
        if (pipe(orders[i]) || pipe(answers[i])) die("pipe");
    /* A descriptor of the case's that every actor has, with a flock lock. */
    int shared = act((struct order){'f', 11});
    actors[OUTER] = own_number();
    start(OUTER, A1);
    start(A1, A2);
    start(A1, G1);
    start(OUTER, B1);
    int a_mount = ask(A1, 'm', 1), g_mount = ask(G1, 'm', 2), b_mount = ask(B1, 'm', 3);
    printf("mounts %d %d %d\n", a_mount, g_mount, b_mount);

    int outer_fd = ask(OUTER, 'p', 0);
    ask(OUTER, 'f', 1);
    int a_fd = ask(A2, 'p', 2);
    int flock_fd = ask(A1, 'f', 3);
    int ofd_fd = ask(A2, 'o', 4);
    int lease_fd = ask(A2, 'l', 5);
    int g_fd = ask(G1, 'p', 6);
    ask(B1, 'p', 7);
    int dead_fd = ask(A1, 'd', 8);
    ask(OUTER, 'p', 9);
    ask(OUTER, 'o', 10);
    for (int i = 0; i < 4; i++) compare("locks", show_locks, i, 0, NULL);
    /* Those waiting, in and out of their lock's namespace. */
    wait_for(OUTER, 'P', 2);
    wait_for(B1, 'P', 2);
    wait_for(A2, 'F', 3);
    wait_for(G1, 'O', 4);
    wait_for(OUTER, 'B', 5);
    wait_for(A1, 'P', 9);
    wait_for(A1, 'P', 10);
    for (int i = 0; i < 4; i++) compare("waited for", show_locks, i, 0, NULL);
    compare("locks at", show_locks_at, 1, 0, "ob");
    compare("locks at", show_locks_at, 3, 1, "ob");

    /* The locks in fdinfo, by the numbers a process has in each view. */
    const struct {
        const char *label;
        int view;
        long process;
        int fd;
    } infos[] = {
        {"outer posix", 0, actors[OUTER], outer_fd}, {"a2 posix", 0, actors[A2], a_fd}, {"a2 posix", 1, 2, a_fd},
        {"a1 flock", 1, 1, flock_fd},                {"a2 ofd", 1, 2, ofd_fd},          {"a2 lease", 0, actors[A2], lease_fd},
        {"a2 lease", 1, 2, lease_fd},                {"g1 posix", 0, actors[G1], g_fd}, {"g1 posix", 1, 3, g_fd},
        {"g1 posix", 2, 1, g_fd},                    {"dead flock", 0, actors[A1], dead_fd}, {"dead flock", 1, 1, dead_fd},
        {"outer flock", 0, actors[A1], shared},      {"outer flock", 1, 1, shared},     {"outer flock", 3, 1, shared},
    };
    for (unsigned i = 0; i < sizeof infos / sizeof *infos; i++)
        compare(infos[i].label, show_other, infos[i].view, infos[i].process * 1000 + infos[i].fd, "oab");

    /* pidfds, which every reader has from the case. */
    int pidfds[ACTORS];
    for (int i = 0; i < ACTORS; i++) pidfds[i] = pidfd_of(actors[i]);
    for (int i = 0; i < ACTORS; i++) {
        char label[32];
        snprintf(label, sizeof label, "pidfd %s", names[i]);
        show_pidfd(label, pidfds[i]);
    }
    const int parents[] = {OUTER, G1};
    for (int i = 0; i < 2; i++) {
        int parent = parents[i];
        pid_t child = ask(parent, 'z', 0);
        int fd = pidfd_of(child);
        waiting[waits++] = child;
        printf("child of %s\n", names[parent]);
        show_pidfd("running", fd);
        if (write(hold[1], "x", 1) != 1) die("hold");
        ended(fd);
        show_pidfd("zombie", fd);
        if (parent == OUTER)
            waitpid(child, NULL, 0);
        else
            ask(parent, 'r', 0);
        show_pidfd("reaped", fd);
    }
    /* Namespace g, once it has ended, and what its proc file system shows. */
    kill(actors[G1], SIGKILL);
    ended(pidfds[G1]);
    ask(A1, 'r', 0);
    compare("ended g1", show_own, 0, pidfds[G1], "oa");
    compare("ended g1", show_own, 1, pidfds[G1], "a");
    until_waiting(waits - 3);
    compare("after g", show_locks, 2, 0, "oab");
    compare("after g", show_locks, 1, 0, "oa");

    kill(actors[A1], SIGKILL);
    kill(actors[B1], SIGKILL);
    /* Those the case itself started; the others go with their namespaces. */
    kill(waiting[0], SIGKILL);
    kill(waiting[4], SIGKILL);
    while (waitpid(-1, NULL, 0) > 0) {}
    for (int i = 1; i < 4; i++) {
        umount2(mounts[i], MNT_DETACH);
        rmdir(mounts[i]);
    }
    for (int i = 0; i < FILES; i++) unlink(files[i]);
    printf("rmdir=%d\n", rmdir(dir) ? errno : 0);
    return 0;
}
