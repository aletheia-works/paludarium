// What linkat asks before it gives an open file a name: a file O_TMPFILE made
// is asked what any other is. The rules of a Landlock domain, the permissions
// of the directory, the flags of the file and what is at the name, in every
// combination, tell which of them comes first. As root, then as a user. Then
// what became of the directory the file was made in before it gets its name.
// All of it is on file systems of its own, gone with the process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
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

static void need(long r, const char *what) {
    if (r < 0) {
        fprintf(stderr, "cut short: %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

// Six domains by what is allowed beneath the directories a and b, and no domain.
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
// Where the new name is: on this mount, on another and on a read-only one.
static char long_name[2 + 256 + 1] = "b/", long_read_only[3 + 256 + 1] = "ro/";
static const char *const places[] = {
    "a/new",     "b/new",      "b/there",  "none/new",       "file/new",       "b/there/",
    "b/new/",    "b/dangling/", "b/.",     long_name,        "other/new",      "other/there",
    "other/none/new", "other/file/new", "ro/new", "ro/there", "ro/none/new",
    long_read_only,
};

static void allow_file(int rules, int fd, uint64_t rights) {
    struct __attribute__((packed)) {
        uint64_t rights;
        int32_t fd;
    } rule = {rights, fd};
    need(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0), "add_rule");
}

static void allow(int rules, const char *dir, uint64_t rights) {
    if (!rights)
        return;
    int fd = open(dir, O_PATH | O_CLOEXEC);
    need(fd, dir);
    allow_file(rules, fd, rights);
    close(fd);
}

static int ruleset(void) {
    uint64_t handled = MAKE_REG | REFER | EXECUTE;
    int rules = syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    need(rules, "create_ruleset");
    return rules;
}

static void enforce(int rules) {
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(SYS_landlock_restrict_self, rules, 0), "restrict_self");
    close(rules);
}

static void restrict_to(const struct domain *d) {
    if (d->none)
        return;
    int rules = ruleset();
    allow(rules, "a", d->a);
    allow(rules, "b", d->b);
    enforce(rules);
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
            const char *to = places[p];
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

// A directory is refused only after its new name was looked at.
static void directory_rows(const struct domain *d) {
    restrict_to(d);
    printf("directory, %s:", d->name);
    for (size_t p = 0; p < COUNT(places); p++)
        printf(" %d", link("a", places[p]) < 0 ? -errno : 0);
    printf("\n");
    fflush(stdout);
}

// Other calls that make a name find one too long as early as a link does.
static void long_rows(int user, int shut) {
    const char *const names[] = {long_name, long_read_only};
    need(chmod("b", shut ? 0755 : 0777), "chmod");
    if (user)
        need(seteuid(1000), "seteuid");
    printf("%s, b %s, too long:", user ? "user" : "root", shut ? "shut" : "open");
    for (size_t p = 0; p < COUNT(names); p++) {
        printf(" mkdir %d", mkdir(names[p], 0755) < 0 ? -errno : 0);
        printf(" symlink %d", symlink("x", names[p]) < 0 ? -errno : 0);
        printf(" mknod %d", mknod(names[p], S_IFIFO | 0644, 0) < 0 ? -errno : 0);
        printf(" open %d", open(names[p], O_CREAT | O_WRONLY, 0644) < 0 ? -errno : 0);
    }
    printf("\n");
    fflush(stdout);
}

// What becomes of the directory x/a a file was made in, and of x.
static const char *const fates[] = {"stays",   "moved",      "above moved", "removed",
                                    "both gone", "made again", "replaced"};
// What the rules allow on x, on x/a as the file is made there, on what is at
// x/a later, beneath b and on the file.
static const struct {
    const char *name;
    uint64_t x, made, later, b, file;
} rules_of[] = {
    {"nothing", 0, 0, 0, 0, 0},
    {"a/make", 0, MAKE_REG, 0, 0, 0},
    {"a,b", 0, MAKE_REG | REFER, 0, MAKE_REG | REFER, 0},
    {"a,b more", 0, MAKE_REG | REFER, 0, MAKE_REG | REFER | EXECUTE, 0},
    {"a,b more,file", 0, MAKE_REG | REFER, 0, MAKE_REG | REFER | EXECUTE, EXECUTE},
    {"x,b", MAKE_REG | REFER, 0, 0, MAKE_REG | REFER, 0},
    {"b", 0, 0, 0, MAKE_REG | REFER, 0},
    {"later/make", 0, 0, MAKE_REG, 0, 0},
    {"a,later", 0, MAKE_REG | REFER, MAKE_REG | REFER, 0, 0},
    {"later,b", 0, 0, MAKE_REG | REFER, MAKE_REG | REFER, 0},
};
static const char *const after[] = {"b/new", "c/new", "c/a/new", "x/a/new"};

// By another process, so that only the kernel can tell this one.
static void befall(size_t fate) {
    pid_t child = fork();
    need(child, "fork a mover");
    if (child == 0) {
        switch (fate) {
        case 1: need(rename("x/a", "c"), "move a"); break;
        case 2: need(rename("x", "c"), "move x"); break;
        case 3: need(rmdir("x/a"), "remove a"); break;
        case 4:
            need(rmdir("x/a"), "remove a");
            need(rmdir("x"), "remove x");
            break;
        case 5:
            need(rmdir("x/a"), "remove a");
            need(mkdir("x/a", 0755), "make a again");
            break;
        case 6:
            need(mkdir("e", 0755), "mkdir e");
            need(rename("e", "x/a"), "replace a");
            break;
        }
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "wait for the mover");
    need(status ? -1 : 0, "the mover");
}

static void fate_rows(size_t fate, size_t r, int removed) {
    int fds[COUNT(after)];
    need(mkdir("x", 0755), "mkdir x");
    need(mkdir("x/a", 0755), "mkdir x/a");
    for (size_t p = 0; p < COUNT(after); p++) {
        fds[p] = open(removed ? "x/a/f" : "x/a", (removed ? O_CREAT | O_EXCL : O_TMPFILE) | O_RDWR, 0600);
        need(fds[p], "a file in x/a");
        if (removed)
            need(unlink("x/a/f"), "unlink f");
    }
    int rules = ruleset();
    allow(rules, "x", rules_of[r].x);
    allow(rules, "x/a", rules_of[r].made);
    allow(rules, "b", rules_of[r].b);
    for (size_t p = 0; p < COUNT(after) && rules_of[r].file; p++)
        allow_file(rules, fds[p], rules_of[r].file);
    befall(fate);
    if (rules_of[r].later && access("x/a", F_OK) == 0)
        allow(rules, "x/a", rules_of[r].later);
    enforce(rules);
    printf("%s, %s, %s:", removed ? "removed file" : "unnamed file", fates[fate], rules_of[r].name);
    for (size_t p = 0; p < COUNT(after); p++)
        printf(" %d", linkat(fds[p], "", AT_FDCWD, after[p], AT_EMPTY_PATH) < 0 ? -errno : 0);
    printf("\n");
    fflush(stdout);
}

// Leaves the directory with none of what fate_rows made there.
static void clean(void) {
    static const char *const files[] = {"b/new", "c/new", "c/a/new", "x/a/new"};
    static const char *const dirs[] = {"c/a", "c", "x/a", "x"};
    for (size_t i = 0; i < COUNT(files); i++)
        unlink(files[i]);
    for (size_t i = 0; i < COUNT(dirs); i++)
        rmdir(dirs[i]);
}

static int ended(pid_t child) {
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    return status != 0;
}

static pid_t started(void) {
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    return child;
}

static void file(const char *name) {
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, name);
    close(fd);
}

int main(void) {
    int bad = 0;
    umask(0);
    memset(long_name + 2, 'x', 256);
    memset(long_read_only + 3, 'x', 256);
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "make private");
    need(mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755"), "mount /tmp");
    need(chdir("/tmp"), "chdir");
    need(mkdir("a", 0777), "mkdir a");
    need(mkdir("b", 0777), "mkdir b");
    file("b/there");
    file("file");
    need(symlink("nowhere", "b/dangling"), "symlink");
    static const char *const others[] = {"other", "ro"};
    for (size_t i = 0; i < COUNT(others); i++) {
        need(mkdir(others[i], 0755), others[i]);
        need(mount("tmpfs", others[i], "tmpfs", 0, "mode=777"), "mount another");
    }
    file("other/there");
    file("other/file");
    file("ro/there");
    need(mount("none", "ro", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), "read-only");
    printf("to");
    for (size_t p = 0; p < COUNT(places); p++)
        printf(" %.9s", places[p]);
    printf("\n");
    // As root by both ways; as a user, whose open file has other credentials
    // once it changed them, by the link alone.
    for (int way = 0; way < 3; way++)
        for (int shut = 0; shut < 2; shut++)
            for (size_t f = 0; f < COUNT(flags); f++)
                for (size_t d = 0; d < COUNT(domains); d++) {
                    pid_t child = started();
                    if (child == 0) {
                        rows(&domains[d], way == 2, shut, f, way > 0);
                        _exit(0);
                    }
                    bad |= ended(child);
                }
    for (size_t d = 0; d < COUNT(domains); d++) {
        pid_t child = started();
        if (child == 0) {
            directory_rows(&domains[d]);
            _exit(0);
        }
        bad |= ended(child);
    }
    for (int which = 0; which < 4; which++) {
        pid_t child = started();
        if (child == 0) {
            long_rows(which / 2, which % 2);
            _exit(0);
        }
        bad |= ended(child);
    }
    printf("to");
    for (size_t p = 0; p < COUNT(after); p++)
        printf(" %s", after[p]);
    printf("\n");
    for (int removed = 0; removed < 2; removed++)
        for (size_t fate = 0; fate < COUNT(fates); fate++)
            for (size_t r = 0; r < COUNT(rules_of); r++) {
                pid_t child = started();
                if (child == 0) {
                    fate_rows(fate, r, removed);
                    _exit(0);
                }
                bad |= ended(child);
                clean();
            }
    printf("end %d\n", bad);
    return bad;
}
