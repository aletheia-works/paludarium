/* fchroot, new in Linux master (20370a5f5d9b): the root becomes the
   directory a descriptor holds, an O_PATH one too, as chroot makes a path's
   the root. Its flags must be 0, then the descriptor must be open and a
   directory, then searchable, then the caller needs CAP_SYS_CHROOT. The
   directory is the one the descriptor holds, renamed since, and the working
   directory stays. Each root is changed in a child; one child runs as
   nobody. It needs CAP_SYS_CHROOT. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { FCHROOT = 472, NOBODY = 65534 };

static char base[64];

/* 0, or the error of the call that gave `result`. */
static int failed(long result) { return result < 0 ? errno : 0; }

static long fchroot(int fd, unsigned flags) { return syscall(FCHROOT, fd, flags); }

/* `name` under the test's own directory, in one of two buffers in turn,
   so that a call may take two. */
static const char *at(const char *name) {
    static char paths[2][128];
    static int turn;
    char *path = paths[turn ^= 1];
    snprintf(path, sizeof paths[0], "%s/%s", base, name);
    return path;
}

/* What the file at `path` holds, or its error. */
static void show(const char *label, const char *path) {
    char text[16] = "";
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        printf("%s errno=%d\n", label, errno);
        return;
    }
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n > 0 ? n : 0] = 0;
    printf("%s %s\n", label, text);
}

/* Runs `body` in a child and waits for it. */
static void child(void (*body)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        body();
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
}

/* The order of the checks before the root changes. */
static void refusals(void) {
    int jail = open(at("jail"), O_PATH | O_DIRECTORY);
    int file = open(at("jail/f"), O_RDONLY);
    printf("flags=%d\n", failed(fchroot(jail, 1)));
    printf("flags, no descriptor=%d\n", failed(fchroot(1000, 1)));
    printf("no descriptor=%d\n", failed(fchroot(1000, 0)));
    printf("negative=%d\n", failed(fchroot(-1, 0)));
    printf("file=%d\n", failed(fchroot(file, 0)));
}

/* A directory opened for reading, and what its root shows. */
static void reading(void) {
    int jail = open(at("jail"), O_RDONLY | O_DIRECTORY);
    printf("reading=%d\n", failed(fchroot(jail, 0)));
    show("reading /f", "/f");
    show("reading /../f", "/../f");
}

/* Without CAP_SYS_CHROOT, after the descriptor's checks. */
static void as_nobody(void) {
    int file = open(at("jail/f"), O_RDONLY);
    int locked = open(at("jail/locked"), O_PATH | O_DIRECTORY);
    int d = open(at("jail/d"), O_PATH | O_DIRECTORY);
    if (setgid(NOBODY) || setuid(NOBODY)) {
        printf("nobody setuid errno=%d\n", errno);
        return;
    }
    printf("nobody file=%d\n", failed(fchroot(file, 0)));
    printf("nobody locked=%d\n", failed(fchroot(locked, 0)));
    printf("nobody d=%d\n", failed(fchroot(d, 0)));
}

/* The directory the descriptor holds, renamed since; the working directory
   stays where it is. */
static void renamed(void) {
    char cwd[128] = "";
    int jail = open(at("jail"), O_PATH | O_DIRECTORY);
    if (rename(at("jail"), at("cell")) || chdir(at("cell/d"))) {
        printf("renamed setup errno=%d\n", errno);
        return;
    }
    printf("renamed=%d\n", failed(fchroot(jail, 0)));
    printf("renamed cwd=%s\n", getcwd(cwd, sizeof cwd) ? cwd : strerror(errno));
    show("renamed /f", "/f");
    show("renamed ../f", "../f");
    show("renamed /../../f", "/../../f");
}

int main(void) {
    snprintf(base, sizeof base, "/tmp/fchroot-%d", (int)getpid());
    if (mkdir(base, 0755) || mkdir(at("jail"), 0755) || mkdir(at("jail/d"), 0755) ||
        mkdir(at("jail/locked"), 0700)) {
        printf("setup errno=%d\n", errno);
        return 1;
    }
    const char *files[][2] = {{"jail/f", "in"}, {"f", "out"}};
    for (int i = 0; i < 2; i++) {
        int fd = open(at(files[i][0]), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0 || write(fd, files[i][1], strlen(files[i][1])) < 0) {
            printf("setup errno=%d\n", errno);
            return 1;
        }
        close(fd);
    }
    child(refusals);
    child(reading);
    child(as_nobody);
    child(renamed);
    const char *gone[] = {"jail/f", "cell/f", "f"};
    for (int i = 0; i < 3; i++) unlink(at(gone[i]));
    const char *dirs[] = {"jail/d", "jail/locked", "jail", "cell/d", "cell/locked", "cell", ""};
    for (int i = 0; i < 7; i++) rmdir(at(dirs[i]));
    return 0;
}
