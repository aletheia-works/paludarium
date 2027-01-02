/* What a Landlock domain says of an open, a truncate and an open that may make
   the file by a symbolic link that leads through a link of a process's
   directory (/proc/self/fd/N, cwd, root), to the file itself or to a name past
   it: it asks for the file the path comes to. A row is a rule on one place and
   a path. Runs as root, in a mount namespace of its own.

   Left out, as the emulator differs there (docs/guide/limitations.md): a path
   that ends in the link of /proc, where no rule lets that through. And a
   truncate by one, which landlock-truncate-links has. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { WRITE_FILE = 1 << 1, READ_FILE = 1 << 2, READ_DIR = 1 << 3, MAKE_REG = 1 << 8, TRUNCATE = 1 << 14 };
static const uint64_t all = WRITE_FILE | READ_FILE | READ_DIR | MAKE_REG | TRUNCATE;

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    _exit(1);
}
static void beneath(int rules, const char *path) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {all, open(path, O_PATH | O_CLOEXEC)};
    struct stat is;
    need(rule.fd, path);
    need(fstat(rule.fd, &is), path);
    if (!S_ISDIR(is.st_mode)) rule.access &= ~(uint64_t)(READ_DIR | MAKE_REG);
    need(syscall(445 /* landlock_add_rule */, rules, 1, &rule, 0), path);
    close(rule.fd);
}
static int opens(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}
static void make(const char *path) {
    int fd = (int)need(open(path, O_CREAT | O_RDWR, 0644), path);
    need(write(fd, "some", 4), path);
    close(fd);
}

/* Links in "b", and where each leads: a directory's descriptor is 10, the
   file's 11, and the working directory is "a". */
static const struct {
    const char *name, *to;
    int ends_in_proc;
} links[] = {
    {"file", "/proc/self/fd/11", 1},
    {"directory", "/proc/self/fd/10", 1},
    {"cwd", "/proc/self/cwd", 1},
    {"root", "/proc/self/root", 1},
    {"relative", "../../../proc/self/fd/11", 1},
    {"twice", "file", 1},
    {"past-directory", "/proc/self/fd/10/f", 0},
    {"past-cwd", "/proc/self/cwd/f", 0},
    {"past-root", "/proc/self/root/tmp/llpl/a/f", 0},
    {"up", "/proc/self/fd/10/../a/f", 0},
    {"up-cwd", "/proc/self/cwd/../a/f", 0},
    {"past-link", "directory/f", 0},
    {"back", "/proc/self/cwd/../b/f", 0},
    {"new", "/proc/self/cwd/new", 0},
    {"to-none", "/proc/self/cwd/none/new", 0},
};
enum { LINKS = sizeof links / sizeof *links };

static void row(const char *place, int lets_links, int i) {
    char path[64];
    need(mount("t", "/tmp/llpl", "tmpfs", 0, NULL), "tmpfs");
    need(chdir("/tmp/llpl"), "chdir");
    mkdir("a", 0755), mkdir("b", 0755);
    make("a/f"), make("b/f");
    need(dup2((int)need(open("a", O_PATH), "a"), 10), "10");
    need(dup2((int)need(open("a/f", O_RDWR), "a/f"), 11), "11");
    for (int j = 0; j < LINKS; j++) {
        snprintf(path, sizeof path, "b/%s", links[j].name);
        need(symlink(links[j].to, path), path);
    }
    int rules = (int)need(syscall(444 /* landlock_create_ruleset */, &all, sizeof all, 0), "ruleset");
    if (place) beneath(rules, place);
    if (lets_links) beneath(rules, "/proc");
    need(chdir("a"), "a");
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(446 /* landlock_restrict_self */, rules, 0), "restrict");
    snprintf(path, sizeof path, "/tmp/llpl/b/%s", links[i].name);
    int reads = opens(path, O_RDONLY), writes = opens(path, O_RDWR), empties = opens(path, O_WRONLY | O_TRUNC);
    struct stat is;
    int directory = !stat(path, &is) && S_ISDIR(is.st_mode);
    printf(" %d %d %d", reads, writes, empties);
    if (!directory && !links[i].ends_in_proc) printf(", truncate %d", truncate(path, 1) ? errno : 0);
    printf(", makes %d;", opens(path, O_RDWR | O_CREAT));
}

int main(void) {
    static const char *const places[] = {NULL, "/", "a", "a/f", "b"};
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    mkdir("/tmp/llpl", 0755);
    for (int i = 0; i < LINKS; i++) {
        for (int j = 0; j < 5; j++) {
            printf("%s, a rule on %s:", links[i].name, places[j] ? places[j] : "nothing");
            for (int lets_links = links[i].ends_in_proc; lets_links < 2; lets_links++) {
                fflush(stdout);
                pid_t child = fork();
                if (!child) {
                    alarm(20);
                    need(unshare(CLONE_NEWNS), "unshare");
                    row(places[j], lets_links, i);
                    fflush(stdout);
                    _exit(0);
                }
                int status;
                need(waitpid(child, &status, 0), "wait");
                if (status) fprintf(stderr, "cut short: a row ended with %x\n", status);
            }
            putchar('\n');
        }
    }
    rmdir("/tmp/llpl");
    puts("the end");
    return 0;
}
