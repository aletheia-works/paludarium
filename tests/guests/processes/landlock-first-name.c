/* What a Landlock domain says of the first name of a file that O_TMPFILE made,
   in the directory it was made in, in one below that and in another: what it
   says of a link to a file with a name in that directory. Each row is the rights
   on each directory, and the errors: of the unnamed file by its link in
   /proc/self/fd, by AT_EMPTY_PATH, and of the named one. Runs as root, for
   AT_EMPTY_PATH and a mount namespace. */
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

#define WRITE_FILE (1ull << 1)
#define MAKE_REG (1ull << 8)
#define REFER (1ull << 13)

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
    if (access) need(syscall(445 /* landlock_add_rule */, rules, 1, &rule, 0), path);
    close(rule.fd);
}

/* What there is on the directory "a", on "b" and on the file itself. */
struct rights {
    const char *what;
    uint64_t handled, a, b, itself;
};
static const struct rights rows[] = {
    {"handled to make, none", MAKE_REG, 0, 0, 0},
    {"handled to make, a may", MAKE_REG, MAKE_REG, 0, 0},
    {"handled to make, b may", MAKE_REG, 0, MAKE_REG, 0},
    {"handled to make, both may", MAKE_REG, MAKE_REG, MAKE_REG, 0},
    {"both may make", MAKE_REG | REFER, MAKE_REG, MAKE_REG, 0},
    {"a may refer, b both", MAKE_REG | REFER, REFER, MAKE_REG | REFER, 0},
    {"a may both, b make", MAKE_REG | REFER, MAKE_REG | REFER, MAKE_REG, 0},
    {"both may both", MAKE_REG | REFER, MAKE_REG | REFER, MAKE_REG | REFER, 0},
    {"handled to refer alone", REFER, 0, 0, 0},
    {"handled to refer alone, both may", REFER, REFER, REFER, 0},
    {"b may write too", MAKE_REG | REFER | WRITE_FILE, REFER, MAKE_REG | REFER | WRITE_FILE, 0},
    {"b and the file may write too", MAKE_REG | REFER | WRITE_FILE, REFER, MAKE_REG | REFER | WRITE_FILE, WRITE_FILE},
    {"both may write too", MAKE_REG | REFER | WRITE_FILE, REFER | WRITE_FILE, MAKE_REG | REFER | WRITE_FILE, 0},
};
enum state { THERE, MOVED, NAMED, BY_LINK, STATES };
static const char *const states[] = {"", ", a moved into b", ", named in b before", ", made by a link to a"};

static int linked(const struct rights *row, enum state state, int how, const char *to) {
    char link[64];
    struct stat is;
    int file = (int)need(open(state == BY_LINK ? "b/to-a/." : "a", O_TMPFILE | O_RDWR, 0644), "O_TMPFILE");
    int named = (int)need(open("a/named", O_CREAT | O_RDWR, 0644), "a/named");
    int rules = (int)need(syscall(444 /* landlock_create_ruleset */, &row->handled, 8, 0), "ruleset");
    snprintf(link, sizeof link, "/proc/self/fd/%d", how == 2 ? named : file);
    if (state == NAMED) need(linkat(AT_FDCWD, link, AT_FDCWD, "b/before", AT_SYMLINK_FOLLOW), "b/before");
    beneath(rules, "a", row->a);
    beneath(rules, "b", row->b);
    beneath(rules, link, row->itself);
    if (state == MOVED) {
        need(rename("a", "b/a"), "rename");
        need(mkdir("a", 0755), "a");
        need(mkdir("a/below", 0755), "a/below");
    }
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(446 /* landlock_restrict_self */, rules, 0), "restrict");
    long r = how == 1 ? linkat(file, "", AT_FDCWD, to, AT_EMPTY_PATH) : linkat(AT_FDCWD, how ? (state == MOVED ? "b/a/named" : "a/named") : link, AT_FDCWD, to, how ? 0 : AT_SYMLINK_FOLLOW);
    int error = r < 0 ? errno : 0;
    /* It is there when the call says so, and only then. */
    if (!stat(to, &is) != !error) return -1;
    return error;
}

/* The directory that the link of such a file shows, up to its number. */
static void shown(void) {
    static const char *const ways[] = {"a", "a/", "b/to-a", "b/to-a/below/..", "b/to-a/../b", "/proc/self/cwd/b/to-a"};
    need(mount("t", "/tmp/llfn", "tmpfs", 0, NULL), "tmpfs");
    need(chdir("/tmp/llfn"), "chdir");
    mkdir("a", 0755), mkdir("a/below", 0755), mkdir("b", 0755);
    need(symlink("../a", "b/to-a"), "b/to-a");
    for (unsigned i = 0; i < sizeof ways / sizeof *ways; i++) {
        char link[64], name[200];
        int file = (int)need(open(ways[i], O_TMPFILE | O_RDWR, 0644), ways[i]);
        snprintf(link, sizeof link, "/proc/self/fd/%d", file);
        long n = need(readlink(link, name, sizeof name - 1), link);
        name[n] = 0;
        printf("made in %s: %.*s\n", ways[i], (int)strcspn(name, "#"), name);
        close(file);
    }
    need(chdir("/"), "chdir");
    need(umount("/tmp/llfn"), "umount");
}

int main(void) {
    static const char *const names[] = {"a/new", "a/below/new", "b/new"};
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    mkdir("/tmp/llfn", 0755);
    for (enum state state = THERE; state < STATES; state++) {
        for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
            printf("%s%s:", rows[i].what, states[state]);
            for (int at = 0; at < 3; at++) {
                printf(" %s", names[at]);
                for (int how = 0; how < 3; how++) {
                    if (state == NAMED && how == 2) continue;
                    fflush(stdout);
                    pid_t child = fork();
                    if (!child) {
                        alarm(20);
                        need(unshare(CLONE_NEWNS), "unshare");
                        need(mount("t", "/tmp/llfn", "tmpfs", 0, NULL), "tmpfs");
                        need(chdir("/tmp/llfn"), "chdir");
                        mkdir("a", 0755), mkdir("a/below", 0755), mkdir("b", 0755);
                        need(symlink("../a", "b/to-a"), "b/to-a");
                        printf(" %d", linked(&rows[i], state, how, names[at]));
                        fflush(stdout);
                        _exit(0);
                    }
                    int status;
                    need(waitpid(child, &status, 0), "wait");
                    if (status) fprintf(stderr, "cut short: a row ended with %x\n", status);
                }
                printf(at < 2 ? "," : "\n");
            }
        }
    }
    shown();
    rmdir("/tmp/llfn");
    puts("the end");
    return 0;
}
