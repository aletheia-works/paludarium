/* Who may open the file of a task again by the link to a descriptor of it, the
   first time and the second, and whose the file is then: after the task's user
   or the file's owner changed, in either order, and after its name was looked
   up, in a way that succeeds or not. Then what the times of such a file are
   after each kind of change. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *const names[] = {
    "environ", "comm", "oom_score_adj", "stat", "maps", "coredump_filter", "fd", "fdinfo", "task",
};
enum { NAMES = sizeof names / sizeof *names };
/* U: the task takes the reader's user; F: the file's owner is the reader;
   R: it is root; L: its name is looked up; O: the reader opens the name to
   write, which it may not unless the file is its; -: nothing. */
static const char *const orders[] = {
    "-", "U", "F", "UL", "FL", "UF", "FU", "UR", "FUL", "UFL", "UFR", "FR", "UO", "FO", "URO",
    "FULR", "ULF", "ULR",
};
static const struct {
    const char *name;
    int flags;
} ways[] = {
    {"read", O_RDONLY}, {"write", O_WRONLY}, {"both", O_RDWR}, {"append", O_WRONLY | O_APPEND},
    {"directory", O_RDONLY | O_DIRECTORY}, {"place", O_PATH},
};
enum { READER = 1000, WAYS = sizeof ways / sizeof *ways };

static int ask[2], done[2];
static long failed(long r) { return r < 0 ? -(long)errno : r; }
static void owner(int fd) {
    struct stat s;
    if (fstat(fd, &s)) printf(" (%d)", -errno);
    else printf(" (%d:%d)", s.st_uid, s.st_gid);
}
static void become(int user) {
    if (setgroups(0, NULL) || setresgid(user, user, user) || setresuid(user, user, user)) _exit(9);
    prctl(PR_SET_DUMPABLE, 1);
}
/* A process that shares the descriptors and runs `what` as the reader. */
static void as_reader(void (*what)(int, const char *), int held, const char *path) {
    fflush(stdout);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) {
        become(READER);
        what(held, path);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}
static void open_name(int held, const char *path) {
    int fd = open(path, O_WRONLY);
    printf(" name %ld", failed(fd) < 0 ? failed(fd) : 0);
    owner(held);
    if (fd >= 0) close(fd);
}
static void opens(int held, const char *path) {
    char by[32];
    sprintf(by, "/proc/self/fd/%d", held);
    for (int w = 0; w < WAYS; w++) {
        printf("  %s", ways[w].name);
        for (int time = 0; time < 2; time++) {
            int fd = open(by, ways[w].flags);
            printf(" %ld", failed(fd) < 0 ? failed(fd) : 0);
            owner(held);
            if (fd >= 0) {
                owner(fd);
                close(fd);
            }
        }
        printf("\n");
    }
    printf("  access %ld", failed(access(by, R_OK)));
    printf(" %ld", failed(access(by, W_OK)));
    owner(held);
    printf(" enter %ld", failed(fchdir(held)));
    owner(held);
    printf(" by the link %ld", failed(chdir(by)));
    owner(held);
    printf(" chmod %ld", failed(chmod(by, 0777)));
    owner(held);
    printf(" chown %ld", failed(chown(by, -1, READER)));
    owner(held);
    printf("\n");
}
static void by_owners(int name, const char *order) {
    char path[64], own[64], byte;
    pipe(ask);
    pipe(done);
    fflush(stdout);
    int first = dup(0);
    close(first);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) {
        sprintf(own, "/proc/self/%s", names[name]);
        open(own, O_RDONLY);
        write(done[1], "", 1);
        while (read(ask[0], &byte, 1) == 1 && byte == 'U') {
            become(READER);
            write(done[1], "", 1);
        }
        _exit(0);
    }
    read(done[0], &byte, 1);
    sprintf(path, "/proc/%d/%s", pid, names[name]);
    printf("%s %s:", names[name], order);
    owner(first);
    for (const char *step = order; *step; step++) {
        struct stat s;
        switch (*step) {
        case 'U':
            write(ask[1], "U", 1);
            read(done[0], &byte, 1);
            break;
        case 'F': printf(" chown %ld", failed(fchown(first, READER, READER))); break;
        case 'R': printf(" chown %ld", failed(fchown(first, 0, 0))); break;
        case 'L': printf(" look %ld", failed(lstat(path, &s))); break;
        case 'O': as_reader(open_name, first, path); break;
        }
        owner(first);
    }
    printf("\n");
    as_reader(opens, first, path);
    write(ask[1], "E", 1);
    waitpid(pid, NULL, 0);
    close(first);
    for (int i = 0; i < 2; i++) {
        close(ask[i]);
        close(done[i]);
    }
}
static const char *when(struct timespec t) {
    if (t.tv_sec == 5 || t.tv_sec == 6) return "before";
    if (t.tv_sec == 1 || t.tv_sec == 2) return "given";
    if (t.tv_sec == 0) return "zero";
    return "now";
}
/* The times each kind of `utimensat` gives: `all` tells of the access and
   change times too, and of the modification time of a process's directory,
   which takes none: on Linux it is when the inode was made. They are 0 here,
   as limitations.md says, so the comparison leaves them out. */
static void times(const char *path, int all) {
    static const long given[] = {0, UTIME_NOW, UTIME_OMIT};
    static const char *const called[] = {"given", "now", "left"};
    char by[32];
    int fd = open(path, O_RDONLY | (path[1] == 't' ? O_CREAT : 0), 0600);
    sprintf(by, "/proc/self/fd/%d", fd);
    for (int a = 0; a < 3; a++)
        for (int m = 0; m < 3; m++)
            for (int way = 0; way < 3; way++) {
                struct timespec before[2] = {{5, 0}, {6, 0}};
                struct timespec new[2] = {{1, given[a]}, {2, given[m]}};
                struct stat s;
                futimens(fd, before);
                long r = way == 0 ? futimens(fd, new)
                         : way == 1 ? utimensat(AT_FDCWD, by, new, 0)
                                    : utimensat(fd, "", new, AT_EMPTY_PATH);
                printf("%s %s %s way %d: %ld", path, called[a], called[m], way, failed(r));
                if (fstat(fd, &s)) printf(" %d", -errno);
                else if (r == 0) {
                    if (all || strcmp(path, "/proc/self")) printf(" mtime %s", when(s.st_mtim));
                    if (all) printf(" atime %s", when(s.st_atim));
                    if (all) printf(" ctime %s", when(s.st_ctim));
                }
                printf("\n");
            }
    printf("%s none: %ld\n", path, failed(futimens(fd, NULL)));
    close(fd);
}
int main(int argc, char **argv) {
    static const char *const timed[] = {
        "/proc/self/stat", "/proc/self/environ", "/proc/self/maps", "/proc/self/pagemap",
        "/proc/self/task", "/proc/self/fd", "/proc/self/ns", "/proc/self",
    };
    int all = argc > 1 && strcmp(argv[1], "all") == 0;
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    prctl(PR_SET_DUMPABLE, 1);
    for (int name = 0; name < NAMES; name++)
        for (unsigned i = 0; i < sizeof orders / sizeof *orders; i++) by_owners(name, orders[i]);
    for (unsigned i = 0; i < sizeof timed / sizeof *timed; i++) times(timed[i], all);
    if (all) times("/tmp/proc-owners", 1);
    printf("end\n");
    return 0;
}
