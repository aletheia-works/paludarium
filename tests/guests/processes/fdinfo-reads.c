/* An fdinfo file held open: what it reads by what its descriptor is at the
   time, of the process itself, of one that shares its descriptors, and of
   that one as a zombie and reaped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* The descriptors: the one shown, and the files that show it, of this
   process and of the other: one never read, one read in part, one read whole. */
enum { TARGET = 20, OWN = 30, OTHER = 40, KINDS = 3 };
static const char *const kinds[KINDS] = {"unread", "in part", "whole"};
static int other;

static int at(int fd, int number) {
    if (fd < 0) return fd;
    if (dup3(fd, number, 0) < 0) return -1;
    close(fd);
    return number;
}
/* The lines but those of the mount and the inode, and an eventfd's number,
   which differ by machine. */
static void lines(char *text) {
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        if (!strncmp(line, "mnt_id", 6) || !strncmp(line, "ino", 3)) continue;
        if (!strncmp(line, "eventfd-id", 10)) continue;
        /* Without a lock's owner and its file. */
        char *read_lock = strstr(line, "READ");
        if (read_lock) read_lock[4] = 0;
        for (char *c = line; *c; c++)
            if (*c == '\t') *c = ' ';
        printf(" [%s]", line);
    }
}
static void whole(int fd) {
    char text[1024];
    ssize_t got = pread(fd, text, sizeof text - 1, 0);
    if (got < 0) {
        printf(" errno %d", errno);
        return;
    }
    text[got] = 0;
    lines(text);
}
static void look(const char *when) {
    printf("%s\n", when);
    for (int i = 0; i < 2 * KINDS; i++) {
        int fd = (i < KINDS ? OWN : OTHER) + i % KINDS;
        printf("  %s %s:", i < KINDS ? "own" : "other", kinds[i % KINDS]);
        whole(fd);
        puts("");
    }
}
static void name_of(int fd) {
    char path[64], text[128], own[32], others[32];
    struct stat s;
    if (fstat(fd, &s)) printf("fstat %d ", errno);
    sprintf(path, "/proc/self/fd/%d", fd);
    ssize_t length = readlink(path, text, sizeof text - 1);
    if (length < 0) {
        printf("errno %d", errno);
        return;
    }
    text[length] = 0;
    sprintf(own, "/proc/%d/", getpid());
    sprintf(others, "/proc/%d/", other);
    if (!strncmp(text, own, strlen(own)))
        printf("/proc/P/%s", text + strlen(own));
    else if (!strncmp(text, others, strlen(others)))
        printf("/proc/O/%s", text + strlen(others));
    else
        printf("%s", text);
}
/* Opened again by the link to it, and by its path. */
static void again(const char *when) {
    static const int flags[] = {O_RDONLY, O_WRONLY, O_RDONLY | O_DIRECTORY, O_PATH};
    printf("again %s\n", when);
    for (int i = 0; i < 2; i++) {
        char path[64];
        printf("  %s: ", i ? "other" : "own");
        name_of(i ? OTHER : OWN);
        for (unsigned j = 0; j < sizeof flags / sizeof *flags; j++) {
            sprintf(path, "/proc/self/fd/%d", i ? OTHER : OWN);
            int fd = open(path, flags[j]);
            printf(", %#o %d", flags[j], fd < 0 ? -errno : 0);
            if (fd >= 0 && !flags[j]) {
                whole(fd);
                printf(" as ");
                name_of(fd);
            }
            if (fd >= 0) close(fd);
        }
        sprintf(path, "/proc/%d/fdinfo/%d", i ? other : getpid(), TARGET);
        int fd = open(path, O_RDONLY);
        printf(", by path %d, then ", fd < 0 ? -errno : 0);
        if (fd >= 0) close(fd);
        name_of(i ? OTHER : OWN);
        puts("");
    }
}
/* From where the read in part left off, and after a seek. */
static void go_on(const char *when, int fd) {
    char text[256];
    printf("%s goes on", when);
    ssize_t got = read(fd, text, sizeof text - 1);
    printf(" %d", got < 0 ? -errno : got > 0);
    got = read(fd, text, sizeof text - 1);
    printf(" %d", got < 0 ? -errno : got > 0);
    printf(", to 5 %ld", lseek(fd, 5, SEEK_SET) < 0 ? -(long)errno : 5);
    got = read(fd, text, 1);
    printf(" %d", got < 0 ? -errno : text[0]);
    printf(", to 0 %ld", (long)lseek(fd, 0, SEEK_SET));
    got = read(fd, text, 4);
    printf(" %d\n", got < 0 ? -errno : (int)got);
}
/* Its own descriptor under the number it shows, from where it is. */
static void itself(void) {
    char text[1024];
    if (dup2(OWN, TARGET) != TARGET) printf("dup2 %d ", errno);
    for (int from = 0; from < 6; from += 5) {
        lseek(OWN, from, SEEK_SET);
        printf("itself, read from %d:", from);
        ssize_t got = read(OWN, text, sizeof text - 1);
        text[got < 0 ? 0 : got] = 0;
        if (got < 0) printf(" errno %d", errno);
        lines(text);
        lseek(OWN, from, SEEK_SET);
        printf(", then all:");
        whole(OWN);
        printf(", at %ld\n", (long)lseek(OWN, 0, SEEK_CUR));
    }
    lseek(OWN, 0, SEEK_SET);
}
static int open_three(int first) {
    char text[1024];
    for (int i = 0; i < KINDS; i++) {
        sprintf(text, "/proc/self/fdinfo/%d", TARGET);
        if (at(open(text, O_RDONLY), first + i) < 0) return 1;
    }
    if (read(first + 1, text, 4) != 4) return 1;
    while (read(first + 2, text, sizeof text) > 0) {}
    return 0;
}
int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    int file = memfd_create("shown", 0);
    if (file < 0 || ftruncate(file, 100) || at(file, TARGET) < 0) return 1;
    int ready[2], go[2];
    if (pipe(ready) || pipe(go) || open_three(OWN)) return 2;
    other = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (other < 0) return 3;
    char byte;
    if (other == 0) {
        /* The parent holds the pipe too, so it is told of a failure. */
        int failed = open_three(OTHER);
        if (write(ready[1], failed ? "f" : "x", 1) != 1 || failed || read(go[0], &byte, 1) != 1) _exit(1);
        _exit(0);
    }
    if (read(ready[0], &byte, 1) != 1 || byte != 'x') return 4;
    look("as opened");
    lseek(TARGET, 7, SEEK_SET);
    look("moved to 7");
    go_on("own", OWN + 1);
    go_on("other", OTHER + 1);
    fcntl(TARGET, F_SETFL, O_APPEND | O_NONBLOCK);
    fcntl(TARGET, F_SETFD, FD_CLOEXEC);
    look("with other flags");
    flock(TARGET, LOCK_SH);
    look("locked");
    again("open");
    close(TARGET);
    look("closed");
    go_on("own", OWN + 1);
    go_on("other", OTHER + 1);
    again("closed");
    again("closed and looked up");
    at(eventfd(5, 0), TARGET);
    look("an eventfd's");
    uint64_t more = 3;
    if (write(TARGET, &more, sizeof more) != sizeof more) return 5;
    look("an eventfd's, of 8");
    again("an eventfd's");
    at(open("/dev/null", O_WRONLY), TARGET);
    look("a device's");
    itself();
    look("one of its own");
    if (write(go[1], "x", 1) != 1) return 6;
    siginfo_t gone;
    if (waitid(P_PID, other, &gone, WEXITED | WNOWAIT)) return 7;
    look("the other a zombie");
    go_on("other", OTHER + 1);
    again("with a zombie");
    if (waitpid(other, NULL, 0) != other) return 8;
    look("the other reaped");
    go_on("other", OTHER + 1);
    again("with none");
    puts("end");
    return 0;
}
