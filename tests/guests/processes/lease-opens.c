/* The opens that break a file's lease besides open(2)'s: those execve makes
 * of a program, a script and their interpreters, and that of the descriptor
 * a fanotify event is read with. Then what comes before a break and what
 * after it: FAN_OPEN_PERM's answer and Landlock's check of a truncate.
 *
 * The parent holds the lease and a child opens, so that the parent sees the
 * break (SIGIO) while the child waits, and lets it go on. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef FAN_REPORT_FD_ERROR
#define FAN_REPORT_FD_ERROR 0x2000
#endif

static char dir[] = "/tmp/lease-opens-XXXXXX";

static void in_dir(char *out, const char *name) {
    snprintf(out, 96, "%s/%s", dir, name);
}

static void write_file(const char *path, const void *bytes, size_t len, int mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, bytes, len) != (ssize_t)len || fchmod(fd, mode) || close(fd)) {
        printf("cannot write %s: %d\n", path, errno);
        exit(1);
    }
}

/* An ELF program at address at that exits with code, or hands over to the
 * interpreter it names. */
static void write_program(const char *path, uint64_t at, int code, const char *interpreter) {
    unsigned char image[512] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    uint16_t half[] = {2, 62};
    uint32_t version = 1;
    uint64_t text = 0x180, name = 0x100, headers = 64;
    uint64_t entry = at + text;
    uint16_t sizes[] = {64, 56, interpreter ? 2 : 1, 64, 0, 0};
    memcpy(image + 16, half, sizeof half);
    memcpy(image + 20, &version, 4);
    memcpy(image + 24, &entry, 8);
    memcpy(image + 32, &headers, 8);
    memcpy(image + 52, sizes, sizeof sizes);
    unsigned char *header = image + 64;
    if (interpreter) {
        uint64_t len = strlen(interpreter) + 1;
        uint32_t kind[] = {3, 4};
        uint64_t rest[] = {name, at + name, at + name, len, len, 1};
        memcpy(header, kind, sizeof kind);
        memcpy(header + 8, rest, sizeof rest);
        memcpy(image + name, interpreter, len);
        header += 56;
    }
    uint32_t kind[] = {1, 5};
    uint64_t rest[] = {0, at, at, sizeof image, sizeof image, 0x1000};
    memcpy(header, kind, sizeof kind);
    memcpy(header + 8, rest, sizeof rest);
    /* mov edi, code; mov eax, exit_group; syscall */
    unsigned char run[] = {0xbf, (unsigned char)code, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05};
    memcpy(image + text, run, sizeof run);
    write_file(path, image, sizeof image, 0755);
}

static int lease(int fd, int kind) {
    return fcntl(fd, F_SETLEASE, kind) < 0 ? -errno : 0;
}

static void on_alarm(int signal) {
    (void)signal;
}

static void alarm_soon(void) {
    struct sigaction act;
    memset(&act, 0, sizeof act);
    act.sa_handler = on_alarm;
    sigaction(SIGALRM, &act, NULL);
    struct itimerval once = {{0, 0}, {0, 100000}};
    setitimer(ITIMER_REAL, &once, NULL);
}

/* Whether a break is signalled before the child at the other end of from
 * tells what came of its open. */
static int broken_first(int from) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGIO);
    for (;;) {
        struct timespec moment = {0, 10000000};
        if (sigtimedwait(&set, NULL, &moment) == SIGIO) return 1;
        struct pollfd p = {from, POLLIN, 0};
        if (poll(&p, 1, 0) != 0) {
            moment.tv_nsec = 0;
            return sigtimedwait(&set, NULL, &moment) == SIGIO;
        }
    }
}

static int waiting(int from) {
    struct pollfd p = {from, POLLIN, 0};
    return poll(&p, 1, 50) == 0;
}

/* How many opens the inotify descriptor has heard of. */
static int opens_heard(int watch) {
    _Alignas(8) char buf[4096];
    int count = 0;
    ssize_t n;
    while ((n = read(watch, buf, sizeof buf)) > 0)
        for (char *at = buf; at < buf + n;) {
            struct inotify_event *event = (struct inotify_event *)at;
            count += (event->mask & IN_OPEN) != 0;
            at += sizeof *event + event->len;
        }
    return count;
}

struct exec {
    const char *what;
    /* What runs, by its path or by a descriptor of it (O_PATH). */
    const char *program;
    int by_descriptor;
    /* The file with the lease, how its holder opened it, and the lease. */
    const char *leased;
    int access, kind;
    /* What the holder makes of the lease once it is broken. */
    int answer;
    int unlink, alarm;
};

static void exec_case(const struct exec *e) {
    int fd = open(e->program, O_PATH);
    int held = open(e->leased, e->access);
    if (e->unlink) unlink(e->leased);
    int watch = inotify_init1(IN_NONBLOCK);
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", held);
    inotify_add_watch(watch, link, IN_OPEN);
    int taken = lease(held, e->kind);
    int ends[2];
    fflush(stdout);
    if (pipe2(ends, O_CLOEXEC)) exit(2);
    pid_t child = fork();
    if (child == 0) {
        char *argv[] = {"program", NULL};
        char *envp[] = {NULL};
        close(ends[0]);
        if (e->alarm) alarm_soon();
        if (e->by_descriptor)
            syscall(SYS_execveat, fd, "", argv, envp, AT_EMPTY_PATH);
        else
            execve(e->program, argv, envp);
        int error = -errno;
        _exit(write(ends[1], &error, sizeof error) == sizeof error ? 0 : 1);
    }
    close(ends[1]);
    int broken = broken_first(ends[0]);
    printf("exec %s: lease=%d broken=%d", e->what, taken, broken);
    if (broken) {
        if (!e->alarm) {
            int waits = waiting(ends[0]);
            int heard = opens_heard(watch);
            printf(" waits=%d heard=%d", waits, heard);
        }
        int get = fcntl(held, F_GETLEASE);
        printf(" get=%d", get);
        if (!e->alarm) {
            int answered = lease(held, e->answer);
            printf(" answered=%d", answered);
        }
    }
    int error = 0, status = 0;
    ssize_t n = read(ends[0], &error, sizeof error);
    waitpid(child, &status, 0);
    int heard = opens_heard(watch);
    int get = fcntl(held, F_GETLEASE);
    printf(" result=%d exit=%d heard=%d get=%d\n", n > 0 ? error : 0, WEXITSTATUS(status), heard, get);
    close(ends[0]);
    close(watch);
    close(held);
    close(fd);
}

static void execs(void) {
    char program[96], plain[96], script[96], linked[96], loader[96], removed[96], line[128];
    in_dir(program, "program");
    in_dir(plain, "plain");
    in_dir(script, "script");
    in_dir(linked, "linked");
    in_dir(loader, "loader");
    in_dir(removed, "removed");
    write_program(program, 0x10000000, 7, NULL);
    write_program(plain, 0x10000000, 7, NULL);
    chmod(plain, 0644);
    write_program(loader, 0x20000000, 9, NULL);
    write_program(linked, 0x10000000, 8, loader);
    write_program(removed, 0x10000000, 6, NULL);
    snprintf(line, sizeof line, "#!%s\n", program);
    write_file(script, line, strlen(line), 0755);
    struct exec cases[] = {
        {"program", program, 0, program, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"program given back", program, 0, program, O_RDONLY, F_WRLCK, F_UNLCK, 0, 0},
        {"read lease", program, 0, program, O_RDONLY, F_RDLCK, F_UNLCK, 0, 0},
        {"descriptor", program, 1, program, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"not executable", plain, 0, plain, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"open for writing", program, 0, program, O_RDWR, F_WRLCK, F_UNLCK, 0, 0},
        {"script", script, 0, script, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"script's interpreter", script, 0, program, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"linked program", linked, 0, linked, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"its loader", linked, 0, loader, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"interrupted", program, 0, program, O_RDONLY, F_WRLCK, F_RDLCK, 0, 1},
        {"interrupted loader", linked, 0, loader, O_RDONLY, F_WRLCK, F_RDLCK, 0, 1},
        {"removed", removed, 1, removed, O_RDONLY, F_WRLCK, F_RDLCK, 1, 0},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) exec_case(&cases[i]);
}

/* Reads the group's events, each told by what came of its descriptor. */
static void read_group(int group, int result[4]) {
    _Alignas(8) char buf[4096];
    ssize_t n = read(group, buf, sizeof buf);
    result[0] = n < 0 ? -errno : 0;
    result[1] = 0;
    result[2] = result[3] = 1000;
    struct fanotify_event_metadata *event = (void *)buf;
    for (; n > 0 && FAN_EVENT_OK(event, n); event = FAN_EVENT_NEXT(event, n)) {
        int fd = event->fd;
        if (result[1] < 2) result[2 + result[1]] = fd < 0 ? fd : (fcntl(fd, F_GETFL) & O_ACCMODE);
        result[1]++;
        if (fd >= 0) close(fd);
    }
}

struct event {
    const char *what;
    unsigned group, flags;
    int kind, answer;
    /* Whether an event of a file without a lease comes first. */
    int before, alarm;
};

static void event_case(const struct event *e) {
    char leased[96], other[96];
    in_dir(leased, "watched");
    in_dir(other, "other");
    write_file(leased, "x", 1, 0644);
    write_file(other, "x", 1, 0644);
    int group = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK | e->group, e->flags);
    if (group < 0) {
        printf("event %s: no group %d\n", e->what, -errno);
        return;
    }
    fanotify_mark(group, FAN_MARK_ADD, FAN_MODIFY, AT_FDCWD, leased);
    fanotify_mark(group, FAN_MARK_ADD, FAN_MODIFY, AT_FDCWD, other);
    if (e->before) write_file(other, "y", 1, 0644);
    write_file(leased, "y", 1, 0644);
    int held = open(leased, O_RDONLY);
    int taken = lease(held, e->kind);
    int ends[2];
    fflush(stdout);
    if (pipe(ends)) exit(3);
    pid_t child = fork();
    if (child == 0) {
        int result[4];
        close(ends[0]);
        if (e->alarm) alarm_soon();
        read_group(group, result);
        _exit(write(ends[1], result, sizeof result) == sizeof result ? 0 : 1);
    }
    close(ends[1]);
    int broken = broken_first(ends[0]);
    printf("event %s: lease=%d broken=%d", e->what, taken, broken);
    if (broken && !e->alarm && !(e->flags & O_NONBLOCK)) {
        int waits = waiting(ends[0]);
        int get = fcntl(held, F_GETLEASE);
        int answered = lease(held, e->answer);
        printf(" waits=%d get=%d answered=%d", waits, get, answered);
    }
    int result[4] = {-1000, 0, 0, 0};
    if (read(ends[0], result, sizeof result) != sizeof result) printf(" told nothing");
    waitpid(child, NULL, 0);
    int get = fcntl(held, F_GETLEASE);
    printf(" result=%d events=%d fds=%d %d get=%d", result[0], result[1], result[2], result[3], get);
    lease(held, F_UNLCK);
    /* Whether an event whose file could not be opened is still there. */
    read_group(group, result);
    printf(" then=%d events=%d fds=%d %d\n", result[0], result[1], result[2], result[3]);
    close(ends[0]);
    close(held);
    close(group);
}

static void events(void) {
    struct event cases[] = {
        {"to read", 0, O_RDONLY, F_WRLCK, F_RDLCK, 0, 0},
        {"to read beside a reader", 0, O_RDONLY, F_RDLCK, F_UNLCK, 0, 0},
        {"to write", 0, O_RDWR, F_RDLCK, F_UNLCK, 0, 0},
        {"without waiting", 0, O_RDONLY | O_NONBLOCK, F_WRLCK, F_RDLCK, 0, 0},
        {"without waiting, error told", FAN_REPORT_FD_ERROR, O_RDONLY | O_NONBLOCK, F_WRLCK, F_RDLCK, 0, 0},
        {"after another", 0, O_RDONLY | O_NONBLOCK, F_WRLCK, F_RDLCK, 1, 0},
        {"interrupted", 0, O_RDONLY, F_WRLCK, F_RDLCK, 0, 1},
        {"interrupted, error told", FAN_REPORT_FD_ERROR, O_RDONLY, F_WRLCK, F_RDLCK, 0, 1},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) event_case(&cases[i]);
}

/* A child that opens path to write it, or truncates it, perhaps where
 * Landlock lets it truncate nothing. */
static pid_t writer(const char *path, int truncates, int confined, int *from) {
    int ends[2];
    fflush(stdout);
    if (pipe(ends)) exit(4);
    pid_t child = fork();
    if (child == 0) {
        close(ends[0]);
        int error = 0;
        if (confined) {
            uint64_t handled = 1 << 14; /* LANDLOCK_ACCESS_FS_TRUNCATE */
            int rules = syscall(444, &handled, sizeof handled, 0);
            prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            if (rules < 0 || syscall(446, rules, 0)) error = -1000 - errno;
        }
        if (error == 0) {
            int done = truncates ? truncate(path, 0) : open(path, O_WRONLY);
            error = done < 0 ? -errno : 0;
        }
        _exit(write(ends[1], &error, sizeof error) == sizeof error ? 0 : 1);
    }
    close(ends[1]);
    *from = ends[0];
    return child;
}

static void told(pid_t child, int from) {
    int error = -1000;
    if (read(from, &error, sizeof error) != sizeof error) printf(" told nothing");
    waitpid(child, NULL, 0);
    close(from);
    printf(" result=%d", error);
}

static void permission(const char *what, unsigned answer) {
    char path[96];
    in_dir(path, "asked");
    write_file(path, "x", 1, 0644);
    int held = open(path, O_RDONLY);
    int taken = lease(held, F_RDLCK);
    int group = fanotify_init(FAN_CLASS_CONTENT, O_RDONLY);
    fanotify_mark(group, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, path);
    int from;
    pid_t child = writer(path, 0, 0, &from);
    _Alignas(8) char buf[256];
    struct fanotify_event_metadata *event = (void *)buf;
    struct pollfd p = {group, POLLIN, 0};
    /* Neither the question nor the break, were it first, waits forever. */
    int asked = poll(&p, 1, 2000);
    int get = fcntl(held, F_GETLEASE);
    printf("permission %s: lease=%d asked=%d get=%d", what, taken, asked, get);
    if (asked == 1 && read(group, buf, sizeof buf) > 0) {
        struct fanotify_response response = {event->fd, answer};
        if (write(group, &response, sizeof response) != sizeof response) printf(" unanswered");
        close(event->fd);
    }
    int broken = broken_first(from);
    get = fcntl(held, F_GETLEASE);
    printf(" broken=%d get=%d", broken, get);
    lease(held, F_UNLCK);
    /* Closed first, so that an open that asks again is let through. */
    close(group);
    told(child, from);
    printf("\n");
    close(held);
}

static void truncates(const char *what, int confined) {
    char path[96];
    in_dir(path, "truncated");
    write_file(path, "xyz", 3, 0644);
    int held = open(path, O_RDONLY);
    int taken = lease(held, F_RDLCK);
    int from;
    pid_t child = writer(path, 1, confined, &from);
    int broken = broken_first(from);
    int get = fcntl(held, F_GETLEASE);
    printf("truncate %s: lease=%d broken=%d get=%d", what, taken, broken, get);
    lease(held, F_UNLCK);
    told(child, from);
    struct stat st;
    fstat(held, &st);
    printf(" size=%ld\n", (long)st.st_size);
    close(held);
}

int main(void) {
    static const char *const names[] = {"program", "plain", "script", "linked", "loader",
                                        "watched", "other", "asked", "truncated"};
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGIO);
    sigprocmask(SIG_BLOCK, &set, NULL);
    if (!mkdtemp(dir)) return 1;
    execs();
    events();
    permission("given", FAN_ALLOW);
    permission("denied", FAN_DENY);
    truncates("free", 0);
    truncates("confined", 1);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char path[96];
        in_dir(path, names[i]);
        unlink(path);
    }
    rmdir(dir);
    return 0;
}
