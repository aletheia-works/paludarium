/* What a Landlock domain says of truncate by a link to an open file
   (/proc/self/fd/N), and of an open and a truncate by a link of map_files: it
   asks for the file the link leads to, where that is by now, and not for the
   link. A row is a rule on one place, without and with one that lets the links
   through. Runs as root, in a mount namespace of its own.

   Left out, as the emulator differs there (docs/guide/limitations.md): a file
   whose name was removed or whose mount was detached, and an open by a link
   that no rule lets through. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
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

enum { WRITE_FILE = 1 << 1, READ_FILE = 1 << 2, TRUNCATE = 1 << 14, ALL = WRITE_FILE | READ_FILE | TRUNCATE };

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    _exit(1);
}
static void beneath(int rules, const char *path, uint64_t access) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {access, open(path, O_PATH | O_CLOEXEC)};
    need(rule.fd, path);
    need(syscall(445 /* landlock_add_rule */, rules, 1, &rule, 0), path);
    close(rule.fd);
}
static int ruleset(void) {
    uint64_t handled = ALL;
    return (int)need(syscall(444 /* landlock_create_ruleset */, &handled, sizeof handled, 0), "ruleset");
}
static void enforce(int rules) {
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(446 /* landlock_restrict_self */, rules, 0), "restrict");
}
static int failed(long r) { return r < 0 ? errno : 0; }
static int opens(const char *path, int flags) {
    int fd = open(path, flags), error = failed(fd);
    if (fd >= 0) close(fd);
    return error;
}
static void make(const char *path) {
    int fd = (int)need(open(path, O_CREAT | O_RDWR, 0644), path);
    need(write(fd, "some", 4), path);
    close(fd);
}

enum state { THERE, MOVED, COVERED, BOUND, READ_ONLY, STATES };
static const char *const states[] = {"there", "moved to b", "covered", "on a bind mount", "on a read-only one"};
static const char *const places[] = {NULL, "/", "a", "b", "the file"};

static void row(enum state state, const char *place, int lets_links, uint64_t rights) {
    int itself = place && !strcmp(place, "the file"), rules = ruleset();
    const char *at = "a/f";
    need(mount("t", "/tmp/llt", "tmpfs", 0, NULL), "tmpfs");
    need(chdir("/tmp/llt"), "chdir");
    mkdir("a", 0755), mkdir("b", 0755), mkdir("m", 0755);
    make("a/f");
    if (state == BOUND || state == READ_ONLY) {
        need(mount("a", "m", NULL, MS_BIND, NULL), "bind");
        at = "m/f";
    }
    int path_only = (int)need(open(at, O_PATH), at), writes = (int)need(open(at, state == READ_ONLY ? O_RDONLY : O_RDWR), at);
    char *map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, writes, 0);
    if (map == MAP_FAILED) need(-1, "mmap");
    if (itself) beneath(rules, "a/f", rights);
    if (state == MOVED) need(rename("a/f", "b/f"), "rename");
    if (state == COVERED) need(mount("t", "a", "tmpfs", 0, NULL), "cover");
    if (state == READ_ONLY) need(mount(NULL, "m", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), "read-only");
    if (place && !itself) beneath(rules, place, rights);
    if (lets_links) beneath(rules, "/proc", ALL);
    char link[3][80];
    snprintf(link[0], sizeof link[0], "/proc/self/fd/%d", path_only);
    snprintf(link[1], sizeof link[1], "/proc/self/fd/%d", writes);
    snprintf(link[2], sizeof link[2], "/proc/self/map_files/%lx-%lx", (unsigned long)map, (unsigned long)map + 4096);
    need(symlink(link[0], "b/link"), "symlink");
    enforce(rules);
    int results[] = {failed(truncate(link[0], 3)), failed(truncate(link[1], 2)), failed(truncate("b/link", 1)), failed(truncate(link[2], 1))};
    printf(" %d %d %d, mapped %d", results[0], results[1], results[2], results[3]);
    if (lets_links) {
        int reads = opens(link[2], O_RDONLY), changes = opens(link[2], O_RDWR), empties = opens(link[2], O_WRONLY | O_TRUNC);
        printf(", opened %d %d %d", reads, changes, empties);
    }
    putchar(';');
}
/* Files in no hierarchy, and the running program. */
static void others(int lets_links) {
    int rules = ruleset(), memory = (int)need(memfd_create("m", 0), "memfd");
    char link[80];
    snprintf(link, sizeof link, "/proc/self/fd/%d", memory);
    if (lets_links) beneath(rules, "/proc", ALL);
    enforce(rules);
    int emptied = failed(truncate(link, 1)), program = failed(truncate("/proc/self/exe", 1));
    printf(" a memfd %d, the program %d;", emptied, program);
}

int main(void) {
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    mkdir("/tmp/llt", 0755);
    for (int i = 0; i <= STATES * 10; i++) {
        enum state state = (enum state)(i / 10);
        const char *place = places[i / 2 % 5];
        uint64_t rights = i % 2 ? ALL & ~TRUNCATE : ALL;
        if (i == STATES * 10) printf("others:");
        else printf("%s, a rule on %s%s:", states[state], place ? place : "nothing", i % 2 ? " but to truncate" : "");
        for (int lets_links = 0; lets_links < 2; lets_links++) {
            fflush(stdout);
            pid_t child = fork();
            if (!child) {
                alarm(20);
                need(unshare(CLONE_NEWNS), "unshare");
                if (i == STATES * 10) others(lets_links);
                else row(state, place, lets_links, rights);
                fflush(stdout);
                _exit(0);
            }
            int status;
            need(waitpid(child, &status, 0), "wait");
            if (status) fprintf(stderr, "cut short: a row ended with %x\n", status);
        }
        putchar('\n');
    }
    rmdir("/tmp/llt");
    puts("the end");
    return 0;
}
