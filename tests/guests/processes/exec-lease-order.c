/* The order in which execve breaks the leases of the files it runs and asks
 * their fanotify permission events: each file's opens before its lease, its
 * reads after, and one file after another. The parent holds the leases and lets the
 * child go on, one wait at a time. It may take the file's name away while the
 * child waits: what was opened runs, with the rights its mount leaves it and
 * the name it lost. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK 0x10000

static char dir[] = "/tmp/exec-lease-order-XXXXXX";
static const char *names[] = {"program", "script", "outer", "linked", "loader", "by-link", "/proc/self/fd/60"};
enum { FILES = sizeof names / sizeof *names, UNNAMED = FILES - 1, LINK = 60 };
enum { KEPT, REPLACED, MOVED, REMOVED, CHANGES, RELINKED = CHANGES };
static const char *changes[] = {"", ", replaced", ", moved", ", removed", ", removed and linked again"};
static int held[FILES];

static void put(const char *name, const void *bytes, size_t len) {
    unlink(name);
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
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

/* Every file anew, and one that only a descriptor holds. */
static void make(void) {
    char path[96], line[128];
    put_program("program", 0x400000, 7, NULL);
    put_program("loader", 0x10000000, 9, NULL);
    snprintf(path, sizeof path, "%s/loader", dir);
    put_program("linked", 0x400000, 8, path);
    put_program("by-link", 0x400000, 8, names[UNNAMED]);
    int len = snprintf(line, sizeof line, "#!%s/program\n", dir);
    put("script", line, (size_t)len);
    len = snprintf(line, sizeof line, "#!%s/script\n", dir);
    put("outer", line, (size_t)len);
    /* What takes a name: of a loader, at the loader's address. */
    put_program("other", 0x400000, 5, NULL);
    put_program("other-loader", 0x10000000, 6, NULL);
    put_program("unnamed", 0x10000000, 9, NULL);
    int fd = open("unnamed", O_PATH);
    if (fd < 0 || dup2(fd, LINK) != LINK || close(fd) || unlink("unnamed")) printf("no file without a name: %d\n", errno);
}

/* Takes the name of a file away. */
static void change(int file, int how) {
    int bad = how == REPLACED ? rename(!strcmp(names[file], "loader") ? "other-loader" : "other", names[file])
            : how == MOVED    ? rename(names[file], "moved")
                              : unlink(names[file]);
    if (bad) printf(" no change: %d", errno);
}

/* Runs path, with a write lease of each file and one file's permission event
 * asked. The event is seen by poll only, as reading it would open the file
 * and break its lease; closing the group then lets the child go on. */
static void one(const char *what, const char *path, int flags, int by_descriptor, int marked, uint64_t mask, int how) {
    make();
    printf("%s, 0x%llx of %s%s:", what, (unsigned long long)mask, names[marked], changes[how]);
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
        long failed = syscall(SYS_execveat, at, by_descriptor ? "" : path, args, env, flags | (by_descriptor ? AT_EMPTY_PATH : 0));
        /* A check that lets the file run comes back too. */
        _exit(failed ? 100 + errno : 99);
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
            if (how != KEPT) change(marked, how);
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

/* What a program that was opened by name is once it runs: whose rights it
 * has, and what its link and its first mapping show of the file numbered
 * inode. Being implemented, so not shown: the file its link leads to once
 * that has no name, and the name of one on a detached mount. */
static int report(const char *inode, int detached) {
    char link[128] = "", line[256] = "", device[16] = "", *name;
    unsigned long long shown = 0;
    if (readlink("/proc/self/exe", link, sizeof link - 1) < 0) printf(" no link: %d", errno);
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps || !fgets(line, sizeof line, maps)) printf(" no maps: %d", errno);
    sscanf(line, "%*s %*s %*s %15s %llu", device, &shown);
    line[strcspn(line, "\n")] = 0;
    name = strchr(line, '/');
    int same = shown == strtoull(inode, NULL, 10), named = name && !strcmp(name, link);
    int placed = strcmp(device, "00:00") != 0;
    int user = (int)geteuid(), group = (int)getegid();
    name = strrchr(link, '/');
    printf(" user %d group %d, \"%s\", mapped as that %d, inode %d, device %d\n", user, group,
        detached ? "" : name ? name : link, named, same, placed);
    return 0;
}
static void copy_self(const char *name) {
    static char bytes[1 << 20];
    int from = open("/proc/self/exe", O_RDONLY), to = open(name, O_WRONLY | O_CREAT | O_EXCL, 0700);
    for (ssize_t n; (n = read(from, bytes, sizeof bytes)) > 0;)
        if (write(to, bytes, (size_t)n) != n) printf("cannot copy: %d\n", errno);
    if (fchown(to, 5, 6) || fchmod(to, 06755)) printf("no set-ID bits: %d\n", errno);
    close(from);
    close(to);
}
static void take(int how) {
    int bad = how == REPLACED ? rename("other", "self") : how == MOVED ? rename("self", "moved") : 0;
    if (how == RELINKED) bad = link("self", "second");
    if (how == REMOVED || how == RELINKED) bad |= unlink("self");
    if (how == RELINKED) bad |= link("second", "self");
    if (bad) printf(" no change: %d", errno);
}
/* A set-ID program, or a script's interpreter, whose name goes: while exec
 * waits for its lease, or before the event of its open is read. */
static void taken(int how, int quiet, int script, int leased) {
    char line[160], inode[32];
    if (mount("t", "m", "tmpfs", quiet ? MS_NOSUID : 0, NULL) || chdir("m")) printf("no mount: %d\n", errno);
    copy_self("self");
    put("other", "nothing", 7);
    int len = snprintf(line, sizeof line, "#!%s/m/self report\n", dir);
    put("script", line, (size_t)len);
    int fd = open("self", O_RDONLY), group = fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, O_RDONLY);
    struct stat s = {0}, t = {0};
    fstat(fd, &s);
    if (fanotify_mark(group, FAN_MARK_ADD, FAN_OPEN_EXEC, AT_FDCWD, "self")) printf("no mark: %d\n", errno);
    fcntl(fd, F_SETSIG, SIGRTMIN);
    if (leased && fcntl(fd, F_SETLEASE, F_WRLCK)) printf("no lease: %d\n", errno);
    snprintf(inode, sizeof inode, "%llu", (unsigned long long)s.st_ino);
    printf("%s, nosuid %d, leased %d%s:", script ? "an interpreter" : "a program", quiet, leased, changes[how]);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        char *args[] = {"self", "report", "", inode, NULL}, *given[] = {"script", inode, NULL}, *env[] = {NULL};
        if (script) execve("script", given, env);
        else execve("self", args, env);
        printf(" failed: %d\n", errno);
        fflush(stdout);
        _exit(1);
    }
    if (leased) {
        sigset_t breaks;
        sigemptyset(&breaks);
        sigaddset(&breaks, SIGRTMIN);
        struct timespec limit = {10, 0};
        if (sigtimedwait(&breaks, NULL, &limit) != SIGRTMIN) printf(" no break: %d", errno);
        take(how);
        fflush(stdout);
        fcntl(fd, F_SETLEASE, F_UNLCK);
    }
    waitpid(child, NULL, 0);
    if (!leased) take(how);
    struct fanotify_event_metadata event = {0};
    int got = read(group, &event, sizeof event) < 0 ? errno : 0;
    if (!got) fstat(event.fd, &t);
    printf("  its event %d, its file %d\n", got, t.st_ino == s.st_ino && t.st_dev == s.st_dev);
    if (!got) close(event.fd);
    close(group);
    close(fd);
    if (chdir("..") || umount2("m", 0)) printf("still mounted: %d\n", errno);
}
/* A set-ID file that only a descriptor leads to. */
static void descriptor_only(int way) {
    static const char *const ways[] = {"a memfd", "a file", "a removed file", "a removed file, nosuid",
        "a file of a detached mount", "a removed file of a detached mount", "a removed file below a nosuid mount",
        "a removed file, in a new mount namespace", "one of no mount made here, in a new mount namespace"};
    const char *at = way == 8 ? "self-here" : "m/self";
    char inode[32];
    struct stat s = {0};
    if (mount("t", "m", "tmpfs", way == 3 ? MS_NOSUID : 0, NULL)) printf("no mount: %d\n", errno);
    copy_self(at);
    int fd = open(at, O_RDONLY | O_CLOEXEC);
    if (way == 0) {
        static char bytes[1 << 20];
        int to = (int)syscall(SYS_memfd_create, "self", MFD_CLOEXEC);
        for (ssize_t n; (n = read(fd, bytes, sizeof bytes)) > 0;)
            if (write(to, bytes, (size_t)n) != n) printf("cannot copy: %d\n", errno);
        if (fchown(to, 5, 6) || fchmod(to, 06755)) printf("no set-ID bits: %d\n", errno);
        char link[40];
        snprintf(link, sizeof link, "/proc/self/fd/%d", to);
        close(fd);
        fd = open(link, O_RDONLY | O_CLOEXEC);
        close(to);
    }
    if (way != 1 && way != 4) unlink(at);
    if ((way == 4 || way == 5) && umount2("m", MNT_DETACH)) printf("no detach: %d\n", errno);
    if (way == 6 && mount("t", "m", "tmpfs", MS_NOSUID, NULL)) printf("no mount over it: %d\n", errno);
    fstat(fd, &s);
    snprintf(inode, sizeof inode, "%llu", (unsigned long long)s.st_ino);
    printf("%s:", ways[way]);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        char *args[] = {"self", "report", "", inode, way == 4 ? "detached" : NULL, NULL}, *env[] = {NULL};
        if (way > 6 && unshare(CLONE_NEWNS)) printf(" no namespace: %d", errno);
        syscall(SYS_execveat, fd, "", args, env, AT_EMPTY_PATH);
        printf(" failed: %d\n", errno);
        fflush(stdout);
        _exit(1);
    }
    waitpid(child, NULL, 0);
    close(fd);
    if (way == 6 && umount2("m", 0)) printf("still covered: %d\n", errno);
    if (way != 4 && way != 5 && umount2("m", 0)) printf("still mounted: %d\n", errno);
}

int main(int argc, char **argv) {
    if (argc > 3 && !strcmp(argv[1], "report")) return report(argv[3], argc > 4);
    alarm(60);
    sigset_t breaks;
    sigemptyset(&breaks);
    sigaddset(&breaks, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &breaks, NULL);
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    /* The files each run opens, as bits of their places in names. */
    const struct { const char *what, *path; int flags, by_descriptor, files; } runs[] = {
        {"program", "program", 0, 0, 1},       {"by descriptor", "program", 0, 1, 1},
        {"checked", "program", CHECK, 0, 1},   {"script", "script", 0, 0, 3},
        {"outer", "outer", 0, 0, 7},           {"linked", "linked", 0, 0, 24},
        {"by link", "by-link", 0, 0, 96},
    };
    const uint64_t masks[] = {FAN_OPEN_EXEC_PERM, FAN_OPEN_PERM, FAN_ACCESS_PERM};
    for (int how = KEPT; how < CHANGES; how++)
        for (size_t r = 0; r < sizeof runs / sizeof *runs; r++)
            for (int file = 0; file < FILES; file++)
                for (int m = 0; runs[r].files >> file & 1 && m < 3; m++) {
                    if (how != KEPT && file == UNNAMED) continue;
                    one(runs[r].what, runs[r].path, runs[r].flags, runs[r].by_descriptor, file, masks[m], how);
                }
    for (int i = 0; i < UNNAMED; i++) unlink(names[i]);
    unlink("other");
    unlink("other-loader");
    unlink("moved");
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) printf("no namespace: %d\n", errno);
    mkdir("m", 0755);
    for (int leased = 0; leased < 2; leased++)
        for (int script = 0; script < 2; script++)
            for (int quiet = 0; quiet < 2; quiet++)
                for (int how = KEPT; how <= RELINKED; how++) taken(how, quiet, script, leased);
    for (int way = 0; way < 9; way++) descriptor_only(way);
    rmdir("m");
    if (chdir("/") || rmdir(dir)) printf("left something behind: %d\n", errno);
    return 0;
}
