/* Descriptors of /proc/self in another process: a child's of its parent, and a
   process's of a child that shared its table and has ended. A process is
   named by a letter: P the parent, C the child, E the ended one. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int parent = -1, child = -1, ended = -1;

static char letter(int pid) {
    return pid == parent ? 'P' : pid == child ? 'C' : pid == ended ? 'E' : '?';
}
/* `text` with the number of each process as its letter. */
static void show(const char *what, const char *text, ssize_t length) {
    printf("  %s ", what);
    if (length < 0) {
        printf("errno %d\n", errno);
        return;
    }
    for (ssize_t i = 0; i < length;) {
        int used = 0, pid = 0;
        if (text[i] >= '0' && text[i] <= '9' && sscanf(text + i, "%d%n", &pid, &used) == 1
            && letter(pid) != '?') {
            putchar(letter(pid));
            i += used;
        } else {
            putchar(text[i++]);
        }
    }
    putchar('\n');
}
/* Whose `stat` a file is: its first number. */
static void whose(const char *what, int fd) {
    char text[512] = "";
    if (fd < 0) {
        printf("  %s errno %d\n", what, errno);
        return;
    }
    ssize_t length = pread(fd, text, sizeof text - 1, 0);
    if (length < 0) printf("  %s read errno %d\n", what, errno);
    else printf("  %s %c\n", what, letter(atoi(text)));
    close(fd);
}
/* What the descriptor `fd` leads to in this process. */
static void look(const char *name, int fd) {
    char again_by[64], text[512], names[4096];
    struct stat now = {0}, other = {0};
    printf("%c %s\n", letter(getpid()), name);
    sprintf(again_by, "/proc/self/fd/%d", fd);
    show("link", text, readlink(again_by, text, sizeof text));
    show("itself", text, readlinkat(fd, "", text, sizeof text));
    int r = fstat(fd, &now) ? errno : 0;
    printf("  fstat %d\n", r);
    if (!r && S_ISREG(now.st_mode)) {
        whose("again", open(again_by, O_RDONLY));
        return;
    }
    if (!r && S_ISLNK(now.st_mode)) return;
    r = fstatat(fd, ".", &other, 0) ? errno : 0;
    printf("  . %d %d\n", r, !r && other.st_ino == now.st_ino);
    r = fstatat(fd, "..", &other, 0) ? errno : 0;
    printf("  .. %d %d\n", r, !r && other.st_ino == now.st_ino);
    /* Linux's `net` has a directory of that name. */
    if (!strstr(name, "/net")) whose("stat", openat(fd, "stat", O_RDONLY));
    whose("../stat", openat(fd, "../stat", O_RDONLY));
    whose("self/stat", openat(fd, "../self/stat", O_RDONLY));
    int again = open(again_by, O_RDONLY | O_DIRECTORY);
    printf("  again %d\n", again < 0 ? errno : 0);
    if (again >= 0) {
        whose("again's ../stat", openat(again, "../stat", O_RDONLY));
        close(again);
    }
    long listed = syscall(SYS_getdents64, fd, names, sizeof names);
    printf("  listing %d\n", listed < 0 ? errno : listed > 0);
    lseek(fd, 0, SEEK_SET);
    if (fchdir(fd)) {
        printf("  fchdir errno %d\n", errno);
        return;
    }
    show("cwd", text, syscall(SYS_getcwd, text, sizeof text) - 1);
    if (chdir("/")) printf("  chdir errno %d\n", errno);
}
static off_t size(int fd) {
    struct stat s;
    return fstat(fd, &s) ? -errno : s.st_size;
}

static const struct { const char *path; int flags; } opened[] = {
    {"/proc/self", O_RDONLY}, {"/proc/self/", O_PATH}, {"/proc/thread-self", O_RDONLY},
    {"/proc/self/fd", O_RDONLY}, {"/proc/self/fdinfo", O_RDONLY}, {"/proc/self/task", O_RDONLY},
    {"/proc/self/ns", O_RDONLY}, {"/proc/net", O_RDONLY}, {"/proc/self/net", O_RDONLY},
    {"/proc/self/stat", O_RDONLY}, {"/proc/self/status", O_RDONLY},
    {"/proc/thread-self/stat", O_RDONLY},
    {"/proc/net/dev", O_RDONLY}, {"/proc/mounts", O_RDONLY},
    {"/proc/self", O_PATH | O_NOFOLLOW}, {"/proc/thread-self", O_PATH | O_NOFOLLOW},
    {"/proc/net", O_PATH | O_NOFOLLOW}, {"/proc/mounts", O_PATH | O_NOFOLLOW},
    {"/proc/self/cwd", O_PATH | O_NOFOLLOW}, {"/proc/thread-self/cwd", O_PATH | O_NOFOLLOW},
};
#define OPENED (int)(sizeof opened / sizeof *opened)
static int held[OPENED];

static void open_all(void) {
    for (int i = 0; i < OPENED; i++) {
        held[i] = open(opened[i].path, opened[i].flags);
        if (held[i] < 0) printf("%s: errno %d\n", opened[i].path, errno);
    }
}
static void look_at_all(void) {
    for (int i = 0; i < OPENED; i++) look(opened[i].path, held[i]);
}
static int wait_for(int pid) {
    int how = 0;
    if (waitpid(pid, &how, 0) != pid) return -1;
    return WIFEXITED(how) ? WEXITSTATUS(how) : -2;
}

int main(void) {
    setbuf(stdout, NULL);
    if (chdir("/")) return 1;
    parent = getpid();
    open_all();
    look_at_all();
    /* `fd`'s size is of the opener's descriptors now, whoever asks. */
    int own = open("/proc/self/fd", O_RDONLY);
    off_t first = size(own);
    int more = dup(0);
    printf("own fd: %d then %d more\n", first > OPENED, (int)(size(own) - first));
    int go[2], done[2];
    if (pipe(go) || pipe(done)) return 1;
    first = size(own);
    int forked = fork();
    if (forked < 0) {
        perror("no child");
        exit(2);
    }
    if (forked == 0) {
        char byte;
        child = getpid();
        look_at_all();
        close(more);
        printf("the child closes one: %d more\n", (int)(size(own) - first));
        if (write(done[1], "x", 1) != 1 || read(go[0], &byte, 1) != 1) return 1;
        printf("the parent opened two: %d more\n", (int)(size(own) - first));
        return 0;
    }
    char byte;
    if (read(done[0], &byte, 1) != 1) return 1;
    int two[2] = {dup(0), dup(0)};
    if (write(go[1], "x", 1) != 1) return 1;
    printf("the child: %d\n", wait_for(forked));
    close(two[0]);
    close(two[1]);
    for (int i = 0; i < OPENED; i++) close(held[i]);
    /* One that shares the table opens them, and ends. */
    int sharing = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (sharing < 0) printf("clone: errno %d\n", errno);
    if (sharing == 0) {
        /* The same numbers, as they are the lowest free ones here too. */
        open_all();
        _exit(0);
    }
    ended = sharing;
    printf("the one that shares: %d\n", wait_for(sharing));
    look_at_all();
    return 0;
}
