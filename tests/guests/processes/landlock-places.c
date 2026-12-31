// Which directories a Landlock rule has to be on for an open file to be opened
// again by its link in /proc/self/fd: those above it on the mount it was opened
// on, and those above that mount, by where each is now. Each row is what became of
// the file or its mount, with the error under a rule on each of some places.
// Mounts file systems, as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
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

#define ALL ((1ull << 1) | (1ull << 2) | (1ull << 3) | (1ull << 14))

static void need(long r, const char *what) {
    if (r < 0) {
        printf(" SETUP %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

static int opened(const char *path, int flags) {
    int fd = open(path, flags | O_NONBLOCK, 0600);
    need(fd, path);
    return fd;
}

static void make(const char *path) { close(opened(path, O_CREAT | O_RDWR)); }
static void dir(const char *path) { need(mkdir(path, 0755), path); }
static void moved(const char *from, const char *to) { need(rename(from, to), from); }
static void tmpfs(const char *at) { need(mount("none", at, "tmpfs", 0, ""), at); }
static void bound(const char *from, const char *at, unsigned long more) {
    need(mount(from, at, NULL, MS_BIND | more, NULL), at);
}
static void shifted(const char *from, const char *to) { need(mount(from, to, NULL, MS_MOVE, NULL), from); }
static void apart(void) { need(unshare(CLONE_NEWNS), "unshare"); }

static int tree(const char *of, int more) {
    int fd = (int)syscall(SYS_open_tree, AT_FDCWD, of, 1 | O_CLOEXEC | more);
    need(fd, "open_tree");
    return fd;
}
static int in(int at, const char *name) {
    int fd = openat(at, name, O_RDONLY);
    need(fd, name);
    return fd;
}

// The directory of the row.
static char base[4096];

// The states. Each gives the descriptor to open again.
static int there(void) { return opened("a/d/f", O_RDONLY); }
static int covered(void) {
    int fd = there();
    bound("b", "a", 0);
    return fd;
}
static int by_a_bind(void) {
    bound("a", "m", 0);
    return opened("m/d/f", O_RDONLY);
}
static int renamed(void) {
    int fd = there();
    moved("a/d/f", "b/f");
    return fd;
}
static int directory_renamed(void) {
    int fd = there();
    moved("a/d", "b/d");
    return fd;
}
static int mount_moved(void) {
    int fd = by_a_bind();
    shifted("m", "y/n");
    return fd;
}
static int root_renamed(void) {
    int fd = by_a_bind();
    moved("a", "b/a");
    return fd;
}
static int of_a_tree(void) { return in(tree("a", 0), "d/f"); }
static int below_in_a_tree(void) {
    tmpfs("a/e");
    make("a/e/f");
    return in(tree("a", AT_RECURSIVE), "e/f");
}
static int mount_in(const char *at) {
    char path[64];
    tmpfs(at);
    snprintf(path, sizeof path, "%s/f", at);
    make(path);
    return opened(path, O_RDONLY);
}
static int below_renamed(void) {
    int fd = mount_in("x/m");
    moved("x", "y/x");
    return fd;
}
static int tree_attached(void) {
    int fd = mount_in("x/m");
    int from = tree("x/m", 0);
    need(syscall(SYS_move_mount, from, "", AT_FDCWD, "y/n", 4), "move_mount");
    return fd;
}
// A child holds the mount namespace that the file was opened in.
static void hold(int move) {
    int tell[2];
    char byte;
    need(pipe(tell), "pipe");
    pid_t child = fork();
    need(child, "fork");
    if (!child) {
        alarm(20);
        need(prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0), "death signal");
        if (move)
            shifted("x/m", "y/n");
        need(write(tell[1], "", 1), "write");
        for (;;)
            pause();
    }
    need(read(tell[0], &byte, 1) - 1, "the child");
    close(tell[0]);
    close(tell[1]);
}
static int namespace_left(void) {
    int fd = mount_in("x/m");
    hold(0);
    apart();
    return fd;
}
static int copy_moved(void) {
    int fd = namespace_left();
    shifted("x/m", "y/n");
    return fd;
}
static int moved_where_left(void) {
    int fd = mount_in("x/m");
    apart(); // A copy of the namespace, where the file is opened once more.
    close(fd);
    fd = opened("x/m/f", O_RDONLY);
    int back = opened("/proc/self/ns/mnt", O_RDONLY);
    apart();
    need(setns(back, CLONE_NEWNS), "setns");
    close(back);
    return fd;
}
static int device(void) {
    bound("/dev", "x/m", 0);
    return opened("x/m/null", O_RDONLY);
}
static int proc_covered(void) {
    int fd = opened("/proc/version", O_RDONLY);
    need(mount("none", "/proc", "proc", 0, ""), "proc");
    return fd;
}
static const struct {
    const char *what;
    int (*make)(void);
    const char *rules[8];
} states[] = {
    {"there", there, {".", "a", "a/d", "a/d/f", "b"}},
    {"covered", covered, {".", "a", "a/d", "b"}},
    {"by a bind mount", by_a_bind, {".", "a", "a/d", "m", "b"}},
    {"renamed", renamed, {".", "a", "a/d", "b", "b/f"}},
    {"its directory renamed", directory_renamed, {".", "a", "a/d", "b", "b/d"}},
    {"its mount moved", mount_moved, {".", "a", "m", "y", "y/n", "b"}},
    {"the root of its mount renamed", root_renamed, {".", "a", "m", "b", "b/a"}},
    {"in a tree", of_a_tree, {".", "a", "a/d", "b"}},
    {"on a mount in a tree", below_in_a_tree, {".", "a", "a/e", "b"}},
    {"what its mount is on renamed", below_renamed, {".", "x", "x/m", "y", "y/x", "b"}},
    {"a copy of its mount attached", tree_attached, {".", "x", "x/m", "y", "y/n", "b"}},
    {"its mount namespace left", namespace_left, {".", "x", "x/m", "b"}},
    {"the copy of its mount moved", copy_moved, {".", "x", "y", "y/n", "b"}},
    {"back in its mount namespace", moved_where_left, {".", "x", "x/m", "b"}},
    {"a device in a bind mount", device, {".", "x", "/dev", "/dev/null", "b"}},
    {"of a covered /proc", proc_covered, {"/", "/proc", "/proc/version", "b"}},
};

static void begin(const char *name) {
    static const char *const dirs[] = {"a", "a/d", "a/e", "b", "m", "x", "x/m", "y", "y/n"};
    alarm(20);
    dir(name);
    apart();
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    tmpfs(name);
    need(chdir(name), name);
    if (!getcwd(base, sizeof base))
        need(-1, "getcwd");
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++)
        dir(dirs[i]);
    make("a/d/f");
}

static int ruleset(void) {
    uint64_t handled = ALL;
    int fd = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    need(fd, "ruleset");
    return fd;
}
// Has `ruleset` allow all on and beneath `place`.
static void allow(int ruleset, int place) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {ALL, place};
    struct stat s;
    need(fstat(place, &s), "fstat");
    if (!S_ISDIR(s.st_mode))
        rule.access &= ~(1ull << 3);
    need(syscall(SYS_landlock_add_rule, ruleset, 1, &rule, 0), "add_rule");
}

// The rule is on what `place` was before the state, or with `after` is since.
static void row(int state, const char *place, int after) {
    char link[64];
    int rules = ruleset(), before = -1;
    if (place && !after)
        before = open(place, O_PATH);
    int fd = before < 0 && place && !after ? -1 : states[state].make();
    char since[4200];
    if (place)
        snprintf(since, sizeof since, "%s%s%s", *place == '/' ? "" : base, *place == '/' ? "" : "/", place);
    if (place && after)
        before = open(since, O_PATH);
    if (place && before < 0) {
        printf(" -");
        fflush(stdout);
        _exit(0);
    }
    if (before >= 0)
        allow(rules, before);
    // The links themselves.
    allow(rules, opened("/proc", O_PATH));
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(SYS_landlock_restrict_self, rules, 0), "restrict");
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int again = open(link, O_RDONLY | O_NONBLOCK);
    printf(" %d", again < 0 ? errno : 0);
    fflush(stdout);
    _exit(0);
}

int main(void) {
    int count = 0;
    char name[32];
    char top[] = "/tmp/landlock-places-XXXXXX";
    if (!mkdtemp(top))
        need(-1, top);
    apart();
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    tmpfs(top);
    need(chdir(top), top);
    for (size_t s = 0; s < sizeof states / sizeof *states; s++) {
        for (int after = 0; after < 2; after++) {
            printf("%s, a rule %s:", states[s].what, after ? "since" : "before");
            for (int r = -1; r < 7 && (r < 0 || states[s].rules[r]); r++) {
                const char *place = r < 0 ? NULL : states[s].rules[r];
                int status;
                printf(" %s", place ? place : "none");
                fflush(stdout);
                snprintf(name, sizeof name, "row%d", count++);
                pid_t child = fork();
                need(child, "fork");
                if (!child) {
                    begin(name);
                    row((int)s, place, after);
                }
                need(waitpid(child, &status, 0), "waitpid");
                if (status)
                    printf(" ended with %x", status);
            }
            putchar('\n');
        }
    }
    need(chdir("/"), "/");
    need(umount2(top, MNT_DETACH), top);
    need(rmdir(top), top);
    puts("done");
    return 0;
}
