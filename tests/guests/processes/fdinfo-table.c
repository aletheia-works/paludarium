/* An fdinfo file by how it was opened, whose descriptor it is of and what
   became of that one: its inode, reads and seeks. Of the process itself, of
   another that shares its descriptors, of that one reaped and its number
   given to a new one, and by a thread whose descriptors are its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* The descriptor shown, and the numbers of the files that show it. */
enum { TARGET = 20, HELD = 30, NEW = 31 };
enum { OPEN, CLOSED, LOOKED_UP, REUSED, LOOKED_UP_REUSED, STATES };
static const char *const states[STATES] = {
    "open", "closed", "closed, looked up", "reused", "closed, looked up, reused",
};
enum { KEPT, BY_LINK, BY_LINK_PATH, BY_NAME, BY_NAME_PATH, WAYS };
static const char *const ways[WAYS] = {
    "held", "by its link", "by its link, O_PATH", "by name", "by name, O_PATH",
};

static void need(int right, const char *what) {
    if (right) return;
    printf("%s: errno %d\n", what, errno);
    fflush(stdout);
    _exit(1);
}
/* A file of 100 bytes at `position` as descriptor TARGET. */
static void target(int position) {
    int fd = memfd_create("shown", 0);
    need(fd >= 0 && !ftruncate(fd, 100) && lseek(fd, position, SEEK_SET) == position, "a file");
    need(fd == TARGET || (dup2(fd, TARGET) == TARGET && !close(fd)), "the target");
}
static void text(const char *what, ssize_t got, const char *bytes) {
    printf(" %s", what);
    if (got < 0) {
        printf(" %d", -errno);
        return;
    }
    putchar('"');
    for (ssize_t i = 0; i < got; i++) {
        if (bytes[i] == '\n')
            printf("\\n");
        else if (bytes[i] == '\t')
            printf("\\t");
        else
            putchar(bytes[i]);
    }
    putchar('"');
}
static void at(int fd) {
    long r = lseek(fd, 0, SEEK_CUR);
    printf(" at %ld", r < 0 ? -(long)errno : r);
}
static ino_t number(int fd) {
    struct stat s;
    return fstat(fd, &s) ? 0 : s.st_ino;
}
/* What can be asked of `fd`; `inode` is the held file's. */
static void ask(int fd, ino_t inode, const char *path) {
    char b[64];
    struct stat s;
    if (fd < 0) {
        printf(" %d\n", -errno);
        return;
    }
    need(!fstat(fd, &s), "fstat");
    printf(" %#o links %d %s", s.st_mode, (int)s.st_nlink, s.st_ino == inode ? "same" : "another");
    int there = stat(path, &s);
    printf(", its name %s", there ? "gone" : s.st_ino == number(fd) ? "its" : "another's");
    at(fd);
    /* Reads elsewhere leave it where it is, one that fails too. */
    text("pread 0 at 0", pread(fd, b, 0, 0), b);
    text("pread 0 at 5", pread(fd, b, 0, 5), b);
    text("pread 3 at 5", pread(fd, b, 3, 5), b);
    at(fd);
    text("pread 5 at 0", pread(fd, b, 5, 0), b);
    at(fd);
    text("read 0", read(fd, b, 0), b);
    text("read 3", read(fd, b, 3), b);
    at(fd);
    text("read 3", read(fd, b, 3), b);
    text("pread 3 at 999", pread(fd, b, 3, 999), b);
    at(fd);
    long r = lseek(fd, 4, SEEK_SET);
    printf(" to 4 %ld", r < 0 ? -(long)errno : r);
    at(fd);
    text("read 3", read(fd, b, 3), b);
    r = lseek(fd, 0, SEEK_SET);
    printf(" to 0 %ld", r < 0 ? -(long)errno : r);
    text("read 5", read(fd, b, 5), b);
    at(fd);
    puts("");
}
static int put(int fd, int as) {
    if (fd < 0) return -1;
    need(dup2(fd, as) == as && !close(fd), "dup2");
    return as;
}
/* A file at `path`, held: opened with `flags` and read in part. */
static ino_t hold(const char *path, int flags) {
    char b[8];
    need(put(open(path, flags), HELD) == HELD, path);
    if (!(flags & O_PATH)) need(read(HELD, b, 6) == 6, "a read in part");
    return number(HELD);
}
static void by(int way, const char *path, ino_t inode) {
    char link[64];
    sprintf(link, "/proc/self/fd/%d", HELD);
    int fd = HELD;
    if (way == BY_LINK) fd = open(link, O_RDONLY);
    if (way == BY_LINK_PATH) fd = open(link, O_PATH);
    if (way == BY_NAME) fd = open(path, O_RDONLY);
    if (way == BY_NAME_PATH) fd = open(path, O_PATH);
    ask(fd, inode, path);
    if (fd >= 0 && fd != HELD) close(fd);
}
static void go_to(int state, const char *path) {
    if (state == OPEN) {
        need(lseek(TARGET, 9, SEEK_SET) == 9, "a seek");
        return;
    }
    need(!close(TARGET), "close");
    if (state == LOOKED_UP || state == LOOKED_UP_REUSED) need(access(path, F_OK) < 0, "a lookup");
    if (state == REUSED || state == LOOKED_UP_REUSED) target(8);
}
static void each(const char *who, const char *path) {
    for (int held = 0; held < 2; held++)
        for (int state = 0; state < STATES; state++)
            for (int way = 0; way < WAYS; way++) {
                target(7);
                ino_t inode = hold(path, held ? O_PATH : O_RDONLY);
                go_to(state, path);
                printf("%s, %s, %s, %s:", who, held ? "O_PATH" : "read", states[state], ways[way]);
                by(way, path, inode);
                close(HELD);
            }
}
/* struct clone_args. */
struct arguments {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};
/* A process that shares the descriptors, of the number `as` if not 0. */
static int another(pid_t as) {
    struct arguments a = {.flags = CLONE_FILES, .exit_signal = SIGCHLD};
    if (as) a.set_tid = (uintptr_t)&as, a.set_tid_size = 1;
    int pid = syscall(SYS_clone3, &a, sizeof a);
    need(pid >= 0, "clone3");
    if (pid == 0)
        for (;;) pause();
    return pid;
}
static void end(int pid) { need(!kill(pid, SIGKILL) && waitpid(pid, NULL, 0) == pid, "its end"); }
/* The other gone, or its number a new one's. */
static void without(int reused) {
    char path[64];
    for (int held = 0; held < 2; held++)
        for (int way = 0; way < WAYS; way++) {
            target(7);
            int pid = another(0);
            sprintf(path, "/proc/%d/fdinfo/%d", pid, TARGET);
            ino_t inode = hold(path, held ? O_PATH : O_RDONLY);
            end(pid);
            if (reused) need(another(pid) == pid, "the number again");
            printf("%s, %s, %s:", reused ? "its number a new one's" : "reaped", held ? "O_PATH" : "read", ways[way]);
            by(way, path, inode);
            close(HELD);
            if (reused) end(pid);
        }
}
/* The thread's own descriptors, and what the first one's TARGET is. */
static pthread_barrier_t turn;
static int in_first, in_thread;
static void *threads(void *unused) {
    (void)unused;
    need(!unshare(CLONE_FILES), "unshare");
    for (in_first = 0; in_first < 2; in_first++)
        for (in_thread = 0; in_thread < 2; in_thread++) {
            pthread_barrier_wait(&turn);
            pthread_barrier_wait(&turn);
            close(TARGET);
            if (in_thread) target(3);
            char names[5][64];
            int pid = getpid(), tid = gettid();
            sprintf(names[0], "/proc/self/");
            sprintf(names[1], "/proc/%d/", pid);
            sprintf(names[2], "/proc/thread-self/");
            sprintf(names[3], "/proc/%d/", tid);
            sprintf(names[4], "/proc/self/task/%d/", tid);
            static const char *const shown[] = {"self", "the process", "thread-self", "the thread", "its task"};
            for (int i = 0; i < 5; i++) {
                char path[128], b[8];
                struct stat s;
                printf("in the first %d, in the thread %d, %s:", in_first, in_thread, shown[i]);
                sprintf(path, "%sfdinfo/%d", names[i], TARGET);
                printf(" stat %d", stat(path, &s) ? -errno : 0);
                int fd = open(path, O_PATH);
                printf(" O_PATH %d", fd < 0 ? -errno : 0);
                close(fd);
                fd = open(path, O_RDONLY);
                printf(" open %d", fd < 0 ? -errno : 0);
                if (fd >= 0) text("read 6", read(fd, b, 6), b);
                close(fd);
                sprintf(path, "%sfd/%d", names[i], TARGET);
                printf(" fd: lstat %d", lstat(path, &s) ? -errno : 0);
                printf(" stat %d", stat(path, &s) ? -errno : 0);
                ssize_t length = readlink(path, b, sizeof b);
                printf(" readlink %zd", length < 0 ? -(ssize_t)errno : length);
                fd = open(path, O_RDONLY);
                printf(" open %d\n", fd < 0 ? -errno : 0);
                close(fd);
            }
        }
    pthread_barrier_wait(&turn);
    return NULL;
}
int main(void) {
    char path[64];
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    each("self", "/proc/self/fdinfo/20");
    int pid = another(0);
    sprintf(path, "/proc/%d/fdinfo/%d", pid, TARGET);
    each("another", path);
    end(pid);
    without(0);
    without(1);
    pthread_t thread;
    need(!pthread_barrier_init(&turn, NULL, 2) && !pthread_create(&thread, NULL, threads, NULL), "a thread");
    for (int i = 0; i < 4; i++) {
        pthread_barrier_wait(&turn);
        close(TARGET);
        if (in_first) target(7);
        pthread_barrier_wait(&turn);
        /* The first holds still while the thread looks. */
    }
    pthread_barrier_wait(&turn);
    need(!pthread_join(thread, NULL), "join");
    puts("end");
    return 0;
}
