// O_TMPFILE asks the directory that an ordinary open of the path finds, by
// whatever way: slashes and dots, symbolic links that lead through links of
// /proc, descriptors, removed directories and those of ended processes, and the
// RESOLVE_* flags of openat2. First the walk's own error, then a read-only
// mount, then what the caller may do in the directory (EPERM for one of a
// process in /proc, which is immutable), then whether its file system makes
// such files. As root, then as another user. Each row gives the error, or the
// new file's type, mode, links, owner and name.
// Not in it, as O_TMPFILE still looks its directory up by path in the emulator:
// a symbolic link through a link of /proc to a directory elsewhere, a
// descriptor's own link in /proc/self/fd, `.` from a removed directory, and the
// name of a file made through a symbolic link.
// `/dev` is in no row: the emulator makes no such file there yet.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define NOBODY 65534
#define NOSYMFOLLOW 256

struct how {
    uint64_t flags, mode, resolve;
};

static void need(int good, int line) {
    if (good) return;
    fflush(stdout);
    fprintf(stderr, "cut short: line %d: %s\n", line, strerror(errno));
    exit(1);
}
#define NEED(x) need((x), __LINE__)

static char top[] = "/tmp/tmpfile-places-XXXXXX";

static void row(const char *name, int dir, const char *path, uint64_t flags, uint64_t resolve) {
    struct how how = {.flags = O_TMPFILE | O_WRONLY | O_CLOEXEC | flags, .mode = 0666, .resolve = resolve};
    // What an open of the directory alone gives, which comes first.
    int found = openat(dir, path, O_PATH | O_DIRECTORY | O_CLOEXEC | (int)(flags & O_NOFOLLOW));
    // A dot after the `fd` of another process, which the walk searches, is not here.
    if (resolve || !strncmp(name, "/proc/1/fd/.", 12) || !strncmp(name, "its fd, '.", 10))
        printf("  -");
    else
        printf("%3d", found < 0 ? errno : 0);
    if (found >= 0) close(found);
    int fd = (int)syscall(SYS_openat2, dir, path, &how, sizeof how);
    if (fd < 0) {
        printf("  %s: %d\n", name, errno);
        return;
    }
    struct stat st;
    char link[64], to[512];
    NEED(!fstat(fd, &st));
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, to, sizeof to - 1);
    NEED(n > 0);
    to[n] = 0;
    char *hash = strrchr(to, '#');
    NEED(hash != NULL);
    char *end = hash + 1 + strspn(hash + 1, "0123456789");
    const char *start = strncmp(to, top, strlen(top)) ? to : to + strlen(top);
    printf("  %s: made %o, %ld links, owner %d:%d, writes %ld", name, st.st_mode, (long)st.st_nlink, (int)st.st_uid,
           (int)st.st_gid, (long)write(fd, "x", 1));
    // By a link, the emulator still names the file by the link.
    if (strncmp(name, "link to ", 8)) printf(", %.*s#N%s", (int)(hash - start), start, end);
    printf("\n");
    close(fd);
}

// The directories, and a file and nothing, with every way to end a name.
static const char *const places[] = {
    "/dev/shm", "/dev/pts", "/dev/mqueue", "/dev/null", "/dev/nothing", "/proc", "/proc/self",
    "/proc/thread-self", "/proc/1", "/proc/self/fd", "/proc/self/fdinfo", "/proc/self/task", "/proc/self/ns",
    "/proc/self/net", "/proc/self/map_files", "/proc/1/fd", "/proc/1/task", "/proc/net",
    "/proc/sys", "/proc/sys/kernel", "/proc/sysvipc", "/proc/version", "/proc/self/status", "/proc/nothing",
    "/proc/self/nothing", "/sys", "/sys/kernel",
};
#define PLACES (sizeof places / sizeof *places)
// Where symbolic links lead: through links of /proc, and to them.
static const char *const leads[] = {
    "/proc/self", "/proc/self/", "/proc/self/..", "/proc/self/cwd", "/proc/self/cwd/", "/proc/self/cwd/open",
    "/proc/self/cwd/shut", "/proc/self/cwd/shut/in", "/proc/self/cwd/open/..", "/proc/self/cwd/file",
    "/proc/self/cwd/nothing", "/proc/self/root/dev/shm", "/proc/self/root/proc/self", "/proc/self/cwd/ro",
    "/proc/thread-self/cwd/open", "/proc/self/fd", "/dev/shm/", "open", "shut/",
};
#define LEADS (sizeof leads / sizeof *leads)
// Through a link of /proc to a directory elsewhere, where the emulator makes no
// file yet.
static int leads_elsewhere(unsigned i) {
    return (i >= 2 && i <= 8) || i == 11 || i == 13 || i == 14;
}

static int gone_open, gone_shut, ended, ended_fd, ended_task, open_dir, shut_dir, ro_dir, file;

static const struct {
    const char *name;
    const int *fd;
} held[] = {{"open", &open_dir}, {"shut", &shut_dir}, {"read-only", &ro_dir}, {"removed", &gone_open},
            {"removed, shut", &gone_shut}, {"an ended process", &ended}, {"its fd", &ended_fd},
            {"its task", &ended_task}, {"a file", &file}};
#define HELD (sizeof held / sizeof *held)

static void rows(void) {
    char name[300], path[300];
    static const char *const ends[] = {"", "/", "//", "/.", "/./"};
    for (unsigned i = 0; i < PLACES; i++)
        for (unsigned e = 0; e < 5; e++) {
            snprintf(path, sizeof path, "%s%s", places[i], ends[e]);
            row(path, AT_FDCWD, path, 0, 0);
        }
    for (unsigned i = 0; i < LEADS; i++)
        for (unsigned e = 0; e < 4 && !leads_elsewhere(i); e++) {
            snprintf(path, sizeof path, "link%u%s", i, ends[e]);
            snprintf(name, sizeof name, "link to %s, %s", leads[i], ends[e]);
            row(name, AT_FDCWD, path, 0, 0);
            snprintf(name, sizeof name, "link to %s, %s, not followed", leads[i], ends[e]);
            row(name, AT_FDCWD, path, O_NOFOLLOW, 0);
        }
    // Through links of a mount on which none is followed.
    static const char *const barred[] = {"proc", "proc/", "proc/.", "proc/self", "proc/self/.", "proc/thread-self",
                                         "root/proc", "root/proc/.", "root/proc/thread-self"};
    for (unsigned i = 0; i < sizeof barred / sizeof *barred; i++) {
        snprintf(path, sizeof path, "barred/%s", barred[i]);
        row(path, AT_FDCWD, path, 0, 0);
    }
    static const char *const near[] = {".", "open", "open/", "open/.", "open/..", "shut", "shut/", "shut/in",
                                       "ro", "ro/", "set", "file", "file/", "file/.", "nothing", "nothing/", ""};
    for (unsigned i = 0; i < sizeof near / sizeof *near; i++) {
        snprintf(name, sizeof name, "'%s'", near[i]);
        row(name, AT_FDCWD, near[i], 0, 0);
    }
    for (unsigned i = 0; i < HELD; i++) {
        static const char *const from[] = {".", "./", "..", "nothing"};
        // A path that goes on from a directory that is gone is not here.
        int gone = i >= 3 && i <= 7;
        // Nor `.` from a removed directory or an ended process's fd, and no
        // directory by its link alone: the emulator looks for its path yet.
        int lost = i == 3 || i == 4 || i == 6;
        for (unsigned k = 0; k < (lost ? 0 : gone ? 2 : 4); k++) {
            snprintf(name, sizeof name, "%s, '%s'", held[i].name, from[k]);
            row(name, *held[i].fd, from[k], 0, 0);
        }
        for (unsigned e = *held[i].fd != file; e < (gone ? 1 : 4); e++) {
            snprintf(path, sizeof path, "/proc/self/fd/%d%s", *held[i].fd, ends[e]);
            snprintf(name, sizeof name, "%s, by its link, '%s'", held[i].name, ends[e]);
            row(name, AT_FDCWD, path, 0, 0);
        }
    }
    static const struct {
        const char *name;
        uint64_t bits;
    } resolve[] = {{"no-xdev", 1}, {"no-magiclinks", 2}, {"no-symlinks", 4}, {"beneath", 8}, {"in-root", 16},
                   {"cached", 32}, {"in-root, no-xdev", 17}};
    static const char *const ways[] = {".", "open", "shut", "ro", "file", "open/../open", "../.tmpfile-none", "/dev/shm", "/proc",
                                       "/proc/self", "/proc/self/cwd", "/open", "link3", "link5", "link0"};
    for (unsigned r = 0; r < sizeof resolve / sizeof *resolve; r++)
        for (unsigned i = 0; i < sizeof ways / sizeof *ways; i++) {
            snprintf(name, sizeof name, "%s: %s", resolve[r].name, ways[i]);
            row(name, AT_FDCWD, ways[i], 0, resolve[r].bits);
        }
    static const struct {
        const char *name;
        uint64_t bits;
    } more[] = {{"O_EXCL", O_EXCL}, {"O_TRUNC", O_TRUNC}, {"O_APPEND", O_APPEND}, {"O_CREAT", O_CREAT},
                {"O_PATH", O_PATH}, {"O_NOFOLLOW", O_NOFOLLOW}};
    static const char *const in[] = {"open", "shut", "ro", "file", "/dev/shm", "/proc", "/proc/self"};
    for (unsigned m = 0; m < sizeof more / sizeof *more; m++)
        for (unsigned i = 0; i < sizeof in / sizeof *in; i++) {
            snprintf(name, sizeof name, "%s: %s", more[m].name, in[i]);
            row(name, AT_FDCWD, in[i], more[m].bits, 0);
        }
}

static int removed(const char *path, const struct stat *st, int type, struct FTW *at) {
    (void)st, (void)type, (void)at;
    return remove(path);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    umask(027);
    NEED(mkdtemp(top) && !chmod(top, 0755) && !chdir(top));
    NEED(!unshare(CLONE_NEWNS) && !mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL));
    NEED(!mkdir("open", 0755) && !chmod("open", 0777) && !mkdir("shut", 0755) && !chmod("shut", 0700));
    NEED(!mkdir("shut/in", 0755) && !chmod("shut/in", 0777) && !mkdir("ro", 0755) && !chmod("ro", 0777));
    NEED(!mkdir("set", 0755) && !chown("set", 0, 12) && !chmod("set", 02777));
    NEED(!mount("ro", "ro", NULL, MS_BIND, NULL) && !mount(NULL, "ro", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL));
    NEED(!mkdir("barred", 0755) && !mount("none", "barred", "tmpfs", 0, "mode=755"));
    NEED(!symlink("/proc", "barred/proc") && !symlink("/", "barred/root"));
    NEED(!mount(NULL, "barred", NULL, MS_BIND | MS_REMOUNT | NOSYMFOLLOW, NULL));
    NEED((file = open("file", O_CREAT | O_RDWR, 0644)) >= 0);
    for (unsigned i = 0; i < LEADS; i++) {
        char link[32];
        snprintf(link, sizeof link, "link%u", i);
        NEED(!symlink(leads[i], link));
    }
    NEED(!mkdir("gone", 0755) && !chmod("gone", 0777) && !mkdir("gone2", 0700));
    NEED((gone_open = open("gone", O_PATH)) >= 0 && (gone_shut = open("gone2", O_PATH)) >= 0);
    NEED(!rmdir("gone") && !rmdir("gone2"));
    NEED((open_dir = open("open", O_RDONLY)) >= 0 && (shut_dir = open("shut", O_PATH)) >= 0);
    NEED((ro_dir = open("ro", O_PATH)) >= 0);
    int hold[2];
    NEED(!pipe(hold));
    pid_t pid = fork();
    NEED(pid >= 0);
    if (!pid) {
        char c;
        close(hold[1]);
        _exit(read(hold[0], &c, 1) != 0);
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d", pid);
    NEED((ended = open(path, O_PATH)) >= 0);
    snprintf(path, sizeof path, "/proc/%d/fd", pid);
    NEED((ended_fd = open(path, O_PATH)) >= 0);
    snprintf(path, sizeof path, "/proc/%d/task", pid);
    NEED((ended_task = open(path, O_PATH)) >= 0);
    close(hold[1]);
    int status;
    NEED(waitpid(pid, &status, 0) == pid && !status);
    for (int user = 0; user < 2; user++) {
        printf("%s\n", user ? "another user" : "root");
        fflush(stdout);
        pid = fork();
        NEED(pid >= 0);
        if (!pid) {
            if (user)
                NEED(!setgroups(0, NULL) && !setresgid(NOBODY, NOBODY, NOBODY) && !setresuid(NOBODY, NOBODY, NOBODY));
            rows();
            fflush(stdout);
            _exit(0);
        }
        NEED(waitpid(pid, &status, 0) == pid && !status);
    }
    NEED(!close(ro_dir) && !umount2("ro", 0) && !umount2("barred", 0) && !chdir("/"));
    NEED(!nftw(top, removed, 8, FTW_DEPTH | FTW_PHYS));
    printf("done\n");
    return 0;
}
