// What linkat asks before it gives an open file a name: a file O_TMPFILE made
// is asked what any other is. The rules of a Landlock domain, the permissions
// of the directory, the flags of the file and what is at the name, in every
// combination, tell which of them comes first. As root, then as a user.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXECUTE (1ull << 0)
#define MAKE_REG (1ull << 8)
#define REFER (1ull << 13)
#define GET_FLAGS _IOR('f', 1, long)
#define SET_FLAGS _IOW('f', 2, long)
#define COUNT(a) (sizeof(a) / sizeof *(a))

static char top[] = "/tmp/unnamed-XXXXXX";
static char shm[64];

static void need(long r, const char *what) {
    if (r < 0) {
        fprintf(stderr, "cut short: %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

// What is allowed beneath the directories a and b; none is no domain at all.
static const struct domain {
    const char *name;
    int none;
    uint64_t a, b;
} domains[] = {
    {"none", 1, 0, 0},
    {"-/-", 0, 0, 0},
    {"make/-", 0, MAKE_REG, 0},
    {"make/make", 0, MAKE_REG, MAKE_REG},
    {"make+refer/make+refer", 0, MAKE_REG | REFER, MAKE_REG | REFER},
    {"make+refer/all", 0, MAKE_REG | REFER, MAKE_REG | REFER | EXECUTE},
    {"refer/refer", 0, REFER, REFER},
};
static const struct {
    const char *name;
    int flag;
} flags[] = {{"plain", 0}, {"immutable", 0x10}, {"append-only", 0x20}};
static const char *const kinds[] = {"named", "unnamed", "exclusive", "removed"};
// Where the new name is; the last is on another mount.
static const char *const places[] = {"a/new", "b/new", "b/there", "none/new", "file/new", ""};

static void allow(int rules, const char *dir, uint64_t rights) {
    struct __attribute__((packed)) {
        uint64_t rights;
        int32_t fd;
    } rule = {rights, open(dir, O_PATH | O_CLOEXEC)};
    if (!rights)
        return;
    need(rule.fd, dir);
    need(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0), "add_rule");
    close(rule.fd);
}

static void restrict_to(const struct domain *d) {
    if (d->none)
        return;
    uint64_t handled = MAKE_REG | REFER | EXECUTE;
    int rules = syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    need(rules, "create_ruleset");
    allow(rules, "a", d->a);
    allow(rules, "b", d->b);
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(SYS_landlock_restrict_self, rules, 0), "restrict_self");
    close(rules);
}

static int make(const char *kind, const char *name) {
    int fd;
    if (kind[0] == 'u' || kind[0] == 'e')
        fd = open("a", O_TMPFILE | O_RDWR | (kind[0] == 'e' ? O_EXCL : 0), 0600);
    else
        fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    need(fd, kind);
    if (kind[0] == 'r')
        need(unlink(name), "unlink");
    return fd;
}

// Gives the file the one of the two flags, or none, and leaves its others.
static void change(int fd, int flag) {
    int now = 0;
    need(ioctl(fd, GET_FLAGS, &now), "GETFLAGS");
    int then = (now & ~0x30) | flag;
    if (then != now)
        need(ioctl(fd, SET_FLAGS, &then), "SETFLAGS");
}

// The rows of one domain, user and way to name the file, in a child of their own.
static void rows(const struct domain *d, int user, int shut, int f, int by_link) {
    int fds[COUNT(kinds)][COUNT(places)];
    char name[64], old[64];
    need(chmod("b", shut ? 0755 : 0777), "chmod");
    if (user)
        need(seteuid(1000), "seteuid");
    for (size_t k = 0; k < COUNT(kinds); k++)
        for (size_t p = 0; p < COUNT(places); p++) {
            snprintf(name, sizeof name, "a/%zu-%zu", k, p);
            fds[k][p] = make(kinds[k], name);
        }
    if (user)
        need(seteuid(0), "seteuid back");
    for (size_t k = 0; k < COUNT(kinds); k++)
        for (size_t p = 0; p < COUNT(places); p++)
            change(fds[k][p], flags[f].flag);
    restrict_to(d);
    if (user)
        need(seteuid(1000), "seteuid again");
    for (size_t k = 0; k < COUNT(kinds); k++) {
        printf("%s, b %s, %s, %s, %s, %s:", user ? "user" : "root", shut ? "shut" : "open",
               by_link ? "link" : "empty", flags[f].name, d->name, kinds[k]);
        for (size_t p = 0; p < COUNT(places); p++) {
            snprintf(old, sizeof old, "/proc/self/fd/%d", fds[k][p]);
            const char *to = places[p][0] ? places[p] : shm;
            long r = linkat(by_link ? AT_FDCWD : fds[k][p], by_link ? old : "", AT_FDCWD, to,
                            by_link ? AT_SYMLINK_FOLLOW : AT_EMPTY_PATH);
            printf(" %d", r < 0 ? -errno : 0);
            // The name is free again for the next file.
            if (r == 0) {
                need(seteuid(0), "seteuid to clean");
                change(fds[k][p], 0);
                need(unlink(to), "unlink the new name");
                if (user)
                    need(seteuid(1000), "seteuid on");
            }
        }
        printf("\n");
    }
    need(seteuid(0), "seteuid at the end");
    for (size_t p = 0; p < COUNT(places); p++) {
        change(fds[0][p], 0);
        snprintf(name, sizeof name, "a/0-%zu", p);
        need(unlink(name), "unlink at the end");
    }
    fflush(stdout);
}

int main(void) {
    int bad = 0;
    umask(0);
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    need(chmod(top, 0755), "chmod top");
    need(chdir(top), "chdir");
    snprintf(shm, sizeof shm, "/dev/shm/%s", top + 5);
    need(mkdir("a", 0777), "mkdir a");
    need(mkdir("b", 0777), "mkdir b");
    int there = open("b/there", O_CREAT | O_WRONLY, 0644), file = open("file", O_CREAT | O_WRONLY, 0644);
    need(there, "b/there");
    need(file, "file");
    printf("to %s %s %s %s %s /dev/shm\n", places[0], places[1], places[2], places[3], places[4]);
    // As root by both ways; as a user, whose open file has other credentials
    // once it changed them, by the link alone.
    for (int way = 0; way < 3; way++)
        for (int shut = 0; shut < 2; shut++)
            for (size_t f = 0; f < COUNT(flags); f++)
                for (size_t d = 0; d < COUNT(domains); d++) {
                    fflush(stdout);
                    pid_t child = fork();
                    need(child, "fork");
                    if (child == 0) {
                        rows(&domains[d], way == 2, shut, f, way > 0);
                        _exit(0);
                    }
                    int status;
                    need(waitpid(child, &status, 0), "waitpid");
                    bad |= status != 0;
                }
    need(unlink("b/there"), "unlink there");
    need(unlink("file"), "unlink file");
    need(rmdir("a"), "rmdir a");
    need(rmdir("b"), "rmdir b");
    need(rmdir(top), "rmdir top");
    printf("end %d\n", bad);
    return bad;
}
