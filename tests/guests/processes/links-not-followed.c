/* What an open answers for a symbolic link that it does not follow
   (O_NOFOLLOW): a plain one, those of /proc and of a process's directory, and
   those in /dev, with and without O_DIRECTORY and O_PATH, and with a slash after
   the name. Then the links and the directories of processes that the caller may
   and may not look at. Runs as root, and asks as a user too. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
#define BASE "/tmp/links-not-followed"
enum { NO_MAGICLINKS = 2, NO_SYMLINKS = 4 };

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static int closed(long fd) {
    if (fd < 0) return errno;
    close((int)fd);
    return 0;
}
static int opens(const char *path, int flags) {
    return closed(open(path, flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0600));
}
static int opens2(const char *path, uint64_t flags, uint64_t resolve) {
    uint64_t how[3] = {flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0, resolve};
    return closed(syscall(SYS_openat2, AT_FDCWD, path, how, sizeof how));
}

static void links(const char *map) {
    static const char *const names[] = {
        "l-directory",      "l-none",           "l-file",       "/proc/self",        "/proc/thread-self",
        "/proc/mounts",     "/proc/net",        "/proc/self/cwd", "/proc/self/root", "/proc/self/exe",
        "/proc/self/fd/50", "/proc/self/fd/51", "/proc/self/fd/99", "/proc/self/ns/mnt", "/proc/self/ns/none",
        NULL,               "/dev/fd",          "/dev/stdin",   "/dev/fd/50"};
    static const int flags[] = {O_RDONLY, O_DIRECTORY, O_PATH, O_PATH | O_DIRECTORY, O_RDWR, O_RDWR | O_DIRECTORY,
                                O_WRONLY | O_TRUNC, O_CREAT};
    for (unsigned i = 0; i < COUNT(names); i++) {
        const char *name = names[i] ? names[i] : map;
        char slash[128];
        snprintf(slash, sizeof slash, "%s/", name);
        printf("%s:", names[i] ? name : "a mapping");
        for (unsigned f = 0; f < COUNT(flags); f++) printf(" %d", opens(name, flags[f] | O_NOFOLLOW));
        /* Not one that may be made in /dev/fd: no name there is. */
        if (strncmp(name, "/dev/fd/", 8)) printf(" new %d", opens(name, O_CREAT | O_EXCL | O_NOFOLLOW));
        printf(" tmpfile %d; slash", names[i] && !strcmp(name, "/dev/fd/50") ? 0 : opens(name, O_TMPFILE | O_RDWR | O_NOFOLLOW));
        for (unsigned f = 0; f < COUNT(flags); f++) printf(" %d", opens(slash, flags[f] | O_NOFOLLOW));
        printf("; none %d", opens2(name, O_RDONLY, NO_SYMLINKS));
        printf(" %d", opens2(name, O_DIRECTORY, NO_SYMLINKS));
        printf(", no magic %d", opens2(name, O_NOFOLLOW, NO_MAGICLINKS));
        printf(" %d; followed", opens2(name, O_NOFOLLOW | O_DIRECTORY, NO_MAGICLINKS));
        printf(" %d", opens(name, O_DIRECTORY));
        printf(" %d\n", opens(name, O_PATH | O_DIRECTORY));
    }
}

/* A process of user `id` that sleeps, one that may be looked at by its like or
   not, which has the file 50 open and mapped. */
static pid_t sleeps(uid_t id, int dumpable) {
    int ready[2];
    char c;
    need(pipe2(ready, O_CLOEXEC), "pipe");
    pid_t child = (pid_t)need(fork(), "fork");
    if (!child) {
        need(prctl(PR_SET_PDEATHSIG, SIGKILL), "death signal");
        if (id) {
            need(setgroups(0, NULL), "groups");
            need(setresgid(id, id, id), "gid");
            need(setresuid(id, id, id), "uid");
        }
        need(prctl(PR_SET_DUMPABLE, dumpable), "dumpable");
        need(write(ready[1], "r", 1), "ready");
        for (;;) pause();
    }
    need(read(ready[0], &c, 1), "ready");
    close(ready[0]);
    close(ready[1]);
    return child;
}

static void looks(const char *as, const pid_t *others, const char *map) {
    static const char *const whose[] = {"root's", "its own", "one not dumpable"};
    static const char *const names[] = {"cwd",  "root",      "exe",  "ns/mnt", "ns/none", "fd/50",  "fd/99", "fdinfo/50",
                                        "fdinfo/99", "map", "fd",   "fdinfo", "ns",      "map_files", "task", "."};
    static const int flags[] = {O_RDONLY | O_NOFOLLOW, O_DIRECTORY | O_NOFOLLOW, O_PATH | O_NOFOLLOW, O_RDONLY, O_PATH};
    for (unsigned o = 0; o < 3; o++)
        for (unsigned n = 0; n < COUNT(names); n++) {
            char path[128];
            const char *name = strcmp(names[n], "map") ? names[n] : map + strlen("/proc/self/");
            snprintf(path, sizeof path, "/proc/%d/%s", others[o], name);
            printf("%s, %s %s:", as, whose[o], names[n]);
            for (unsigned f = 0; f < COUNT(flags); f++) printf(" %d", opens(path, flags[f]));
            printf("\n");
        }
}

int main(void) {
    char map[96];
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(mkdir(BASE, 0755), BASE);
    need(chdir(BASE), BASE);
    need(symlink("/tmp", "l-directory"), "l-directory");
    need(symlink("none", "l-none"), "l-none");
    need(symlink("file", "l-file"), "l-file");
    int file = (int)need(open("file", O_CREAT | O_RDWR, 0644), "file");
    need(write(file, "some", 4), "file");
    need(dup2((int)need(open("/tmp", O_RDONLY), "/tmp"), 50), "50");
    need(dup2(file, 51), "51");
    int null = (int)need(open("/dev/null", O_RDWR), "null");
    need(dup2(null, 0), "0");
    char *at = mmap(NULL, 4096, PROT_READ, MAP_SHARED, file, 0);
    need(at == MAP_FAILED ? -1 : 0, "map");
    snprintf(map, sizeof map, "/proc/self/map_files/%lx-%lx", (unsigned long)at, (unsigned long)at + 4096);
    links(map);
    pid_t others[] = {sleeps(0, 1), sleeps(1000, 1), sleeps(1000, 0)};
    looks("root", others, map);
    fflush(stdout);
    pid_t child = (pid_t)need(fork(), "fork");
    if (!child) {
        need(setgroups(0, NULL), "groups");
        need(setresgid(1000, 1000, 1000), "gid");
        need(setresuid(1000, 1000, 1000), "uid");
        looks("a user", others, map);
        exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "wait");
    printf("child %d\n", status);
    for (unsigned i = 0; i < COUNT(others); i++) {
        need(kill(others[i], SIGKILL), "kill");
        need(waitpid(others[i], &status, 0), "wait");
    }
    static const char *const made[] = {"l-directory", "l-none", "l-file", "file"};
    for (unsigned i = 0; i < COUNT(made); i++) need(unlink(made[i]), made[i]);
    need(chdir("/"), "/");
    need(rmdir(BASE), BASE);
    puts("end");
    return 0;
}
