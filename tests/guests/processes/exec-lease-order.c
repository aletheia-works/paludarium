/* The order in which execve breaks the leases of the files it runs and asks
 * their fanotify permission events: each file's opens before its lease, its
 * reads after, and one file after another. The parent holds the leases and lets the
 * child go on, one wait at a time. */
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
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK 0x10000

static char dir[] = "/tmp/exec-lease-order-XXXXXX";
static const char *names[] = {"program", "script", "outer", "linked", "loader"};
enum { FILES = sizeof names / sizeof *names };
static int held[FILES];

static void put(const char *name, const void *bytes, size_t len) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, bytes, len) != (ssize_t)len || fchmod(fd, 0755) || close(fd)) {
        printf("cannot write %s: %d\n", name, errno);
        exit(1);
    }
}

/* A program at address at that exits with code, or names an interpreter. */
static void put_program(const char *name, uint64_t at, int code, const char *interpreter) {
    unsigned char image[512] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    uint64_t text = 0x180, where = 0x100, headers = 64, entry = at + text;
    uint16_t half[] = {2, 62}, sizes[] = {64, 56, interpreter ? 2 : 1, 64, 0, 0};
    uint32_t version = 1;
    memcpy(image + 16, half, sizeof half);
    memcpy(image + 20, &version, 4);
    memcpy(image + 24, &entry, 8);
    memcpy(image + 32, &headers, 8);
    memcpy(image + 52, sizes, sizeof sizes);
    unsigned char *header = image + 64;
    if (interpreter) {
        uint64_t len = strlen(interpreter) + 1;
        uint32_t kind[] = {3, 4};
        uint64_t rest[] = {where, at + where, at + where, len, len, 1};
        memcpy(header, kind, sizeof kind);
        memcpy(header + 8, rest, sizeof rest);
        memcpy(image + where, interpreter, len);
        header += 56;
    }
    uint32_t kind[] = {1, 5};
    uint64_t rest[] = {0, at, at, sizeof image, sizeof image, 0x1000};
    memcpy(header, kind, sizeof kind);
    memcpy(header + 8, rest, sizeof rest);
    /* mov edi, code; mov eax, exit_group; syscall */
    unsigned char run[] = {0xbf, (unsigned char)code, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05};
    memcpy(image + text, run, sizeof run);
    put(name, image, sizeof image);
}

/* Runs path, with a write lease of each file and one file's permission event
 * asked. The event is seen by poll only, as reading it would open the file
 * and break its lease; closing the group then lets the child go on. */
static void one(const char *what, const char *path, int flags, int by_descriptor, int marked, uint64_t mask) {
    printf("%s, 0x%llx of %s:", what, (unsigned long long)mask, names[marked]);
    int group = fanotify_init(FAN_CLASS_CONTENT | FAN_NONBLOCK, O_RDONLY);
    for (int i = 0; i < FILES; i++) {
        held[i] = open(names[i], O_RDONLY);
        fcntl(held[i], F_SETSIG, SIGRTMIN);
        if (fcntl(held[i], F_SETLEASE, F_WRLCK)) printf(" no lease of %s", names[i]);
    }
    if (fanotify_mark(group, FAN_MARK_ADD, mask, AT_FDCWD, names[marked])) printf(" no mark: %d", errno);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        /* The group ends, and lets the child go on, with its last copy. */
        close(group);
        char *args[] = {"run", NULL}, *env[] = {NULL};
        int at = by_descriptor ? open(path, O_PATH) : AT_FDCWD;
        syscall(SYS_execveat, at, by_descriptor ? "" : path, args, env, flags | (by_descriptor ? AT_EMPTY_PATH : 0));
        _exit(100 + errno);
    }
    int status = 0, done = 0;
    sigset_t breaks;
    sigemptyset(&breaks);
    sigaddset(&breaks, SIGRTMIN);
    while (!done) {
        /* What the child did before it ended or waited is all there. */
        done = waitpid(child, &status, WNOHANG) == child;
        siginfo_t info;
        struct timespec none = {0, 0};
        while (sigtimedwait(&breaks, &info, &none) == SIGRTMIN)
            for (int i = 0; i < FILES; i++)
                if (held[i] == info.si_fd) {
                    printf(" break(%s)", names[i]);
                    fcntl(held[i], F_SETLEASE, F_UNLCK);
                }
        struct pollfd ready = {group, POLLIN, 0};
        if (group >= 0 && poll(&ready, 1, 0) == 1) {
            printf(" asked");
            close(group);
            group = -1;
        }
        if (!done) usleep(500);
    }
    if (WIFEXITED(status)) printf(" = %d\n", WEXITSTATUS(status));
    else printf(" = signal %d\n", WTERMSIG(status));
    for (int i = 0; i < FILES; i++) close(held[i]);
    if (group >= 0) close(group);
}

int main(void) {
    alarm(20);
    sigset_t breaks;
    sigemptyset(&breaks);
    sigaddset(&breaks, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &breaks, NULL);
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    char path[96], line[128];
    put_program("program", 0x400000, 7, NULL);
    put_program("loader", 0x10000000, 9, NULL);
    snprintf(path, sizeof path, "%s/loader", dir);
    put_program("linked", 0x400000, 8, path);
    int len = snprintf(line, sizeof line, "#!%s/program\n", dir);
    put("script", line, (size_t)len);
    len = snprintf(line, sizeof line, "#!%s/script\n", dir);
    put("outer", line, (size_t)len);
    /* The files each run opens, as bits of their places in names. */
    const struct { const char *what, *path; int flags, by_descriptor, files; } runs[] = {
        {"program", "program", 0, 0, 1},       {"by descriptor", "program", 0, 1, 1},
        {"checked", "program", CHECK, 0, 1},   {"script", "script", 0, 0, 3},
        {"outer", "outer", 0, 0, 7},           {"linked", "linked", 0, 0, 24},
    };
    const uint64_t masks[] = {FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_ACCESS_PERM};
    for (size_t r = 0; r < sizeof runs / sizeof *runs; r++)
        for (int file = 0; file < FILES; file++)
            for (int m = 0; runs[r].files >> file & 1 && m < 3; m++)
                one(runs[r].what, runs[r].path, runs[r].flags, runs[r].by_descriptor, file, masks[m]);
    for (int i = 0; i < FILES; i++) unlink(names[i]);
    if (chdir("/") || rmdir(dir)) printf("left something behind: %d\n", errno);
    return 0;
}
