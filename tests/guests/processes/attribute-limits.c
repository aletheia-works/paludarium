/* How many extended attributes, and how large, each kind of file keeps, and
   how long a pidfd keeps those of its process. A second case asks this of
   files that the whole machine uses, and leaves them with what they had. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { LARGEST = 65536, MANY = 3000, LARGE = 40 };
static char value[LARGEST + 1], back[LARGEST + 1], name[300];

static int told(long r) { return r < 0 ? -errno : (int)r; }
static int put(int fd, const char *n, size_t size, int flags) {
    return told(syscall(SYS_fsetxattr, fd, n, value, size, flags));
}
static int get(int fd, const char *n, size_t size) { return told(syscall(SYS_fgetxattr, fd, n, back, size)); }
static int drop(int fd, const char *n) { return told(syscall(SYS_fremovexattr, fd, n)); }
static int list(int fd, size_t size) { return told(syscall(SYS_flistxattr, fd, back, size)); }
static void say(const char *what, int answer) { printf(" %s %d", what, answer); }
static const char *numbered(const char *space, unsigned i) {
    snprintf(name, sizeof name, "%s.%u", space, i);
    return name;
}
/* As many as are taken of `size` bytes each, up to `most`. */
static unsigned fill(int fd, const char *space, size_t size, unsigned most, int *stopped) {
    unsigned n = 0;
    for (*stopped = 0; n < most; n++)
        if ((*stopped = put(fd, numbered(space, n), size, 0)) < 0) break;
    return n;
}
static void empty(int fd, const char *space, unsigned n) {
    while (n--) drop(fd, numbered(space, n));
}

static void limits(const char *kind, int fd, const char *space) {
    int stopped, before = list(fd, 0);
    printf("%s %s: here %d", kind, space, before);
    if (put(fd, numbered(space, 0), 0, 0) < 0) {
        printf(" none %d\n", put(fd, name, 0, 0));
        return;
    }
    printf(" none %d", get(fd, name, 0));
    printf(" largest %d", put(fd, name, LARGEST, 0));
    say("more", put(fd, name, LARGEST + 1, 0));
    say("get", get(fd, name, LARGEST));
    say("short", get(fd, name, 9));
    drop(fd, name);
    /* The longest name, 255 bytes, and one more. */
    memset(name, 'n', sizeof name), memcpy(name, space, strlen(space)), name[strlen(space)] = '.';
    name[256] = 0;
    printf(" name %d", put(fd, name, 1, 0));
    name[255] = 0;
    printf(" %d", put(fd, name, 1, 0));
    drop(fd, name);
    printf("\n%s %s small:", kind, space);
    unsigned n = fill(fd, space, 1, MANY, &stopped);
    printf(" %u %d", n, stopped);
    say("replace", put(fd, numbered(space, 0), 1, 0));
    say("list", list(fd, 0));
    say("in", list(fd, LARGEST));
    printf(" drop %d", drop(fd, numbered(space, 0)));
    printf(" again %d", put(fd, numbered(space, 0), 1, 0));
    empty(fd, space, n);
    printf(" left %d\n%s %s large:", list(fd, 0) - before, kind, space);
    n = fill(fd, space, LARGEST, LARGE, &stopped);
    printf(" %u %d", n, stopped);
    say("replace", put(fd, numbered(space, 0), LARGEST, 0));
    say("smaller", put(fd, name, 1, 0));
    printf(" one %d", put(fd, numbered(space, LARGE), 1, 0));
    drop(fd, name);
    empty(fd, space, n);
    printf(" left %d\n", list(fd, 0) - before);
    /* A list longer than a call gives. */
    memset(name, 'n', sizeof name), memcpy(name, space, strlen(space)), name[strlen(space)] = '.', name[255] = 0;
    for (n = 0; n < 300; n++) {
        name[252] = '0' + n / 100, name[253] = '0' + n / 10 % 10, name[254] = '0' + n % 10;
        if ((stopped = put(fd, name, 0, 0)) < 0) break;
    }
    printf("%s %s names: %u %d", kind, space, n, stopped);
    say("list", list(fd, 0));
    say("in", list(fd, LARGEST));
    say("short", list(fd, 9));
    while (n--) {
        name[252] = '0' + n / 100, name[253] = '0' + n / 10 % 10, name[254] = '0' + n % 10;
        drop(fd, name);
    }
    printf(" left %d\n", list(fd, 0) - before);
}

static int opened(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }

/* What two descriptors of one process, one of another and one of a process
   that has ended show. */
static void process(void) {
    int hold[2];
    if (pipe(hold)) return;
    pid_t child = fork();
    if (!child) {
        close(hold[1]);
        read(hold[0], back, 1);
        _exit(0);
    }
    int one = opened(child), two = opened(child), other = opened(getpid());
    printf("process: set %d", put(one, "trusted.t", 3, 0));
    say("same", get(two, "trusted.t", 9));
    say("other", get(other, "trusted.t", 9));
    close(one), close(two);
    one = opened(child);
    printf(" closed %d", get(one, "trusted.t", 9));
    close(one);
    one = opened(child);
    put(one, "trusted.t", 3, 0);
    close(hold[1]);
    siginfo_t info;
    waitid(P_PID, child, &info, WEXITED | WNOWAIT);
    say("ended", get(one, "trusted.t", 9));
    say("set", put(one, "trusted.u", 1, 0));
    waitpid(child, NULL, 0);
    say("waited", get(one, "trusted.t", 9));
    say("set", put(one, "trusted.v", 1, 0));
    say("list", list(one, 0));
    say("drop", drop(one, "trusted.t"));
    /* Another process of the same number has none of them, whether or not a
       descriptor of the first is still open. */
    for (int open = 1; open >= 0; open--) {
        if (!open) close(one);
        unsigned long args[11] = {[4] = SIGCHLD, [8] = (unsigned long)&child, [9] = 1};
        long next = syscall(SYS_clone3, args, sizeof args);
        if (!next) _exit(0);
        int fd = next == child ? opened(child) : -1;
        printf(" again %d", get(fd, "trusted.u", 9));
        if (next > 0) waitpid((pid_t)next, NULL, 0);
        close(fd);
    }
    printf("\n");
    close(hold[0]), close(other);
}
/* As a process sees its own, and its child neither as its own. */
static void nested(void) {
    pid_t child = fork();
    if (!child) {
        int own = opened(getpid());
        printf("own: set %d", put(own, "trusted.t", 3, 0));
        fflush(stdout);
        pid_t below = fork();
        if (!below) {
            int parent = opened(getppid()), me = opened(getpid());
            say("child's", get(me, "trusted.t", 9));
            say("parent's", get(parent, "trusted.t", 9));
            printf("\n");
            fflush(stdout);
            _exit(0);
        }
        waitpid(below, NULL, 0);
        _exit(0);
    }
    waitpid(child, NULL, 0);
}

int main(int argc, char **argv) {
    char base[] = "/dev/shm/attribute-limits-XXXXXX";
    int ends[2], machine = argc > 1 && !strcmp(argv[1], "attribute-limits-machine");
    if (!mkdtemp(base) || chdir(base) || mkfifo("fifo", 0600) || socketpair(AF_UNIX, SOCK_STREAM, 0, ends)) return 1;
    memset(value, 'v', sizeof value);
    setvbuf(stdout, NULL, _IOLBF, 0);
    const struct { const char *kind; int fd; } files[] = {
        {"shm", open("file", O_CREAT | O_RDWR, 0600)}, {"fifo", open("fifo", O_RDWR)},
        {"memfd", (int)syscall(SYS_memfd_create, "limits", 0)}, {"pidfd", opened(getpid())},
        /* Those of the second case, which the newest kernel alone runs. */
        {"socket", ends[0]}, {"null", open("/dev/null", O_RDONLY)},
        {"ptmx", open("/dev/ptmx", O_RDONLY)}, {"dev", open("/dev", O_RDONLY)}, {"sys", open("/sys", O_RDONLY)},
        {"sys file", open("/sys/devices/system/cpu/online", O_RDONLY)},
    };
    static const char *const spaces[] = {"user", "trusted", "security"};
    for (unsigned i = machine ? 4 : 0; i < (machine ? COUNT(files) : 4); i++)
        for (unsigned j = 0; j < COUNT(spaces); j++) limits(files[i].kind, files[i].fd, spaces[j]);
    fflush(stdout);
    if (!machine) {
        process();
        fflush(stdout);
        nested();
    }
    unlink("file"), unlink("fifo"), chdir("/"), rmdir(base);
    printf("the end\n");
    return 0;
}
