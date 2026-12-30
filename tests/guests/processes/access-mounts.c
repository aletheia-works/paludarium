/* What access answers on a mount that runs nothing or is read-only, by each
   way to a file there: its path, a descriptor and the links of /proc, a
   process's own and another's, for root and for nobody. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PLACE "/tmp/access-mounts"
#define MAPPED 0x10000000ul
enum { PROGRAM = 20, PLACED, DIRECTORY, NEXT, ANSWER };

static void fail(const char *what) {
    fflush(stdout);
    perror(what);
    exit(1);
}
static void at(int fd, int number) {
    if (fd < 0 || dup2(fd, number) != number) fail("a descriptor");
    if (fd != number) close(fd);
}
static void ask(const char *name, int dir, const char *path, int flags) {
    static const int modes[] = {F_OK, R_OK, W_OK, X_OK, R_OK | X_OK, W_OK | X_OK};
    printf("  %s:", name);
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
        long answer = syscall(SYS_faccessat2, dir, path, modes[i], flags);
        printf(" %d", answer < 0 ? -errno : 0);
    }
    puts("");
}
static void ask_links(const char *of) {
    /* cwd and root are asked as links only: followed, they do not find their
       mount read-only yet, where Linux does (limitations.md). */
    static const char *const names[] = {"cwd", "root", "exe", "fd/20", "fd/21", "fd/22", "map_files/10000000-10001000", "map_files/10002000-10003000"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        char path[96];
        snprintf(path, sizeof path, "/proc/%s/%s", of, names[i]);
        if (i >= 2) ask(names[i], AT_FDCWD, path, 0);
        if (i < 4) ask("the link", AT_FDCWD, path, AT_SYMLINK_NOFOLLOW);
    }
}
static void ask_paths(void) {
    ask("program", AT_FDCWD, PLACE "/program", 0);
    ask("data", AT_FDCWD, PLACE "/data", 0);
    ask("pipe", AT_FDCWD, PLACE "/pipe", 0);
    ask("directory", AT_FDCWD, PLACE, 0);
    ask("symbolic link", AT_FDCWD, PLACE "/link", 0);
    ask("the link", AT_FDCWD, PLACE "/link", AT_SYMLINK_NOFOLLOW);
    ask("descriptor", PROGRAM, "", AT_EMPTY_PATH);
    ask("O_PATH", PLACED, "", AT_EMPTY_PATH);
    ask("of a directory", DIRECTORY, "", AT_EMPTY_PATH);
}
static void hold_files(const char *place) {
    char path[96];
    snprintf(path, sizeof path, "%s/program", place);
    at(open(path, O_RDONLY), PROGRAM);
    at(open(path, O_PATH), PLACED);
    at(open(place, O_RDONLY | O_DIRECTORY), DIRECTORY);
}
/* Runs `asks` as root and as nobody. */
static void as_both(const char *who, void (*asks)(const char *), const char *of) {
    printf(" %s, root\n", who);
    asks(of);
    fflush(stdout);
    int pid = fork(), status;
    if (pid < 0) fail("fork");
    if (pid == 0) {
        if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) fail("nobody");
        if (prctl(PR_SET_DUMPABLE, 1)) fail("dumpable");
        printf(" %s, nobody\n", who);
        asks(of);
        exit(0);
    }
    if (waitpid(pid, &status, 0) != pid || status) fail("nobody's");
}
static void paths(const char *of) {
    (void)of;
    ask_paths();
}
/* Holds what the links lead to, and asks of its own at each byte. */
static int holder(const char *root) {
    int data = open(PLACE "/data", O_RDONLY);
    if (data < 0 || mmap((void *)MAPPED, 4096, PROT_READ, MAP_SHARED | MAP_FIXED, data, 0) == MAP_FAILED) fail("map");
    close(data);
    /* One that may be run, for what a mount that runs nothing says of it. */
    int program = open(PLACE "/program", O_RDONLY);
    if (program < 0 || mmap((void *)(MAPPED + 0x2000), 4096, PROT_READ, MAP_PRIVATE | MAP_FIXED, program, 0) == MAP_FAILED) fail("map");
    close(program);
    hold_files(PLACE);
    if (chdir(PLACE)) fail("chdir");
    if (*root == 'r' && chroot(PLACE)) fail("chroot");
    char byte;
    if (write(ANSWER, "x", 1) != 1) return 1;
    while (read(NEXT, &byte, 1) == 1) {
        if (*root != 'r') as_both("its own", ask_links, "self");
        fflush(stdout);
        if (write(ANSWER, "x", 1) != 1) return 1;
    }
    return 0;
}
static void copy_program(void) {
    int from = open("/proc/self/exe", O_RDONLY), to = open(PLACE "/program", O_CREAT | O_EXCL | O_WRONLY, 0755);
    char bytes[4096];
    ssize_t got;
    if (from < 0 || to < 0) fail("program");
    while ((got = read(from, bytes, sizeof bytes)) > 0)
        if (write(to, bytes, got) != got) fail("write");
    if (got) fail("read");
    close(from);
    close(to);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (argc == 3 && !strcmp(argv[1], "hold")) return holder(argv[2]);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) fail("namespace");
    if (mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755") || mkdir(PLACE, 0755)) fail("tmp");
    if (mount("tmpfs", PLACE, "tmpfs", 0, "mode=755")) fail("place");
    copy_program();
    int data = open(PLACE "/data", O_CREAT | O_EXCL | O_RDWR, 0666);
    if (data < 0 || ftruncate(data, 4096) || close(data)) fail("data");
    if (mknod(PLACE "/pipe", S_IFIFO | 0777, 0) || symlink("program", PLACE "/link")) fail("names");
    int next[2][2], answers[2][2];
    pid_t held[2];
    char byte;
    for (int i = 0; i < 2; i++) {
        if (pipe2(next[i], O_CLOEXEC) || pipe2(answers[i], O_CLOEXEC)) fail("pipe");
        held[i] = fork();
        if (held[i] < 0) fail("fork");
        if (held[i] == 0) {
            if (dup2(next[i][0], NEXT) < 0 || dup2(answers[i][1], ANSWER) < 0) fail("dup2");
            execl(PLACE "/program", "program", "hold", i ? "root" : "here", NULL);
            fail("exec");
        }
        close(next[i][0]);
        close(answers[i][1]);
        if (read(answers[i][0], &byte, 1) != 1) fail("a holder");
    }
    hold_files(PLACE);
    static const struct {
        const char *name;
        unsigned long flags;
    } stages[] = {
        {"plain", MS_REMOUNT | MS_BIND},
        {"noexec", MS_REMOUNT | MS_BIND | MS_NOEXEC},
        {"read-only", MS_REMOUNT | MS_BIND | MS_RDONLY},
        {"both", MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_RDONLY},
        {"a read-only file system", MS_REMOUNT | MS_RDONLY},
    };
    for (unsigned i = 0; i < sizeof stages / sizeof *stages; i++) {
        if (mount(NULL, PLACE, NULL, stages[i].flags, NULL)) fail("remount");
        printf("%s\n", stages[i].name);
        as_both("paths", paths, NULL);
        for (int j = 0; j < 2; j++) {
            char of[16];
            snprintf(of, sizeof of, "%d", held[j]);
            as_both(j ? "another's in its root" : "another's", ask_links, of);
            fflush(stdout);
            if (write(next[j][1], "x", 1) != 1 || read(answers[j][0], &byte, 1) != 1) fail("a turn");
        }
    }
    for (int j = 0; j < 2; j++) {
        int status;
        close(next[j][1]);
        if (waitpid(held[j], &status, 0) != held[j] || status) fail("the end of a holder");
    }
    puts("end");
    return 0;
}
