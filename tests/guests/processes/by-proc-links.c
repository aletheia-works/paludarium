/* Files reached through the links of /proc (fd, cwd, root), written out and by
   a symbolic link that leads into them: who may open, empty or run them, with
   each owner, group and mode, below directories that may be read, searched
   only, or neither. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static const int below[] = {0755, 0711, 0700};
static const struct {
    int user, group, mode;
} files[] = {
    {0, 0, 0600},    {0, 0, 0644},    {0, 0, 0622},    {0, 0, 0711},    {1000, 0, 0400},
    {1000, 0, 0077}, {0, 1000, 0640}, {0, 1000, 0604}, {0, 1000, 0110},
};
static const int flags[] = {
    O_RDONLY, O_WRONLY, O_RDWR, O_PATH, O_RDONLY | O_TRUNC, O_WRONLY | O_TRUNC,
    O_RDONLY | O_CREAT, O_WRONLY | O_CREAT,
};
static const char *const ways[] = {
    "path", "/proc/self/fd/N", "/proc/PID/fd/N", "/proc/self/cwd", "/proc/self/root", "its own fd",
};
#define COUNT(a) (sizeof(a) / sizeof *(a))

static int error(long r) { return r < 0 ? errno : 0; }

/* Where the file is by a way, from the directory `top`, open as `at`. */
static void where(char *to, size_t way, const char *top, int at, const char *name, int own) {
    switch (way) {
    case 0: sprintf(to, "%s/%s", top, name); break;
    case 1: sprintf(to, "/proc/self/fd/%d/%s", at, name); break;
    case 2: sprintf(to, "/proc/%d/fd/%d/%s", getpid(), at, name); break;
    case 3: sprintf(to, "/proc/self/cwd/%s", name); break;
    case 4: sprintf(to, "/proc/self/root%s/%s", top, name); break;
    default: sprintf(to, "/proc/self/fd/%d", own); break;
    }
}
static int runs(const char *path) {
    int status;
    pid_t child = fork();
    if (!child) {
        char *const none[] = {NULL};
        execve(path, none, none);
        _exit(errno);
    }
    return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static void row(const char *path) {
    for (size_t i = 0; i < COUNT(flags); i++) {
        int fd = open(path, flags[i], 0600);
        printf(" %d", error(fd));
        if (fd >= 0) close(fd);
    }
    int cut = error(truncate(path, 0));
    printf(" %d %d", cut, runs(path));
}

/* What else a path is given to, by each way to a directory, or to what is in
   it, that `user` may write (0777), only read and search (0755), search only
   (0711) or neither (0700). Root makes the names anew for each call. */
static const int modes[] = {0777, 0755, 0711, 0700};
static const char *const calls[] = {
    "stat",     "lstat",   "access",  "chmod",   "chown",    "utimensat", "readlink", "getxattr",
    "setxattr", "statfs",  "chdir",   "unlink",  "rmdir",    "mkdir",     "mknod",    "symlink",
    "link to",  "link of", "rename",  "rename to", "open tree", "bind",   "connect",  "O_CREAT",
    "O_EXCL",   "read",
};
/* The ways of `others` to the directory T, named B in its own, open as N, of
   process P; `!` has T for the root. T/proc is /proc at another place. By some
   of them paludarium does not find each name yet (ENOENT,
   docs/guide/limitations.md), which are left out: the calls in `without`, and,
   `unwritten`, any by the path written out, or, `unlinked`, from a link. */
struct way {
    const char *to, *without;
    int unwritten, unlinked;
};
static const char elsewhere[] = ",chdir,rename,rename to,open tree,O_CREAT,O_EXCL,read,";
static const char below_root[] =
    ",chdir,unlink,rmdir,mkdir,mknod,symlink,link to,rename,rename to,open tree,bind,"
    "O_CREAT,O_EXCL,read,";
static const struct way plain[] = {
    {.to = "T"},
    {.to = "/proc/self/fd/N"},
    {.to = "/proc/P/fd/N"},
    {.to = "/proc/self/cwd"},
    {.to = "/proc/self/rootT"},
    {.to = "T/proc/self/fd/N", .without = elsewhere},
    {.to = "!/proc/self/fd/N", .without = below_root, .unwritten = 1},
};
/* With dots in the directories that the kernel makes. */
static const struct way dotted[] = {
    {.to = "/proc/..T"},
    {.to = "/proc/./..T"},
    {.to = "/proc//..T"},
    {.to = "/proc/self/../..T"},
    {.to = "/proc/thread-self/../../../..T"},
    {.to = "/proc/sys/kernel/../../..T"},
    {.to = "/proc/self/fd/../../..T"},
    {.to = "/dev/..T"},
    {.to = "/dev/./..T"},
    {.to = "/dev/pts/../..T"},
    {.to = "/dev/shm/../..T"},
    {.to = "/dev/fd/../../../..T"},
    {.to = "/sys/..T"},
    {.to = "/proc/./self/fd/N", .unwritten = 1},
    {.to = "/proc/self/./fd/N/."},
    {.to = "/proc/self/fd/../fd/N", .unwritten = 1},
    {.to = "/proc/../proc/self/fd/N", .unwritten = 1},
    {.to = "/dev/./fd/N", .unwritten = 1},
    {.to = "T/proc/self/../self/fd/N", .without = elsewhere},
    {.to = "/proc/self/fd/N/../B"},
    {.to = "/proc/self/cwd/../B"},
    {.to = "/proc/self/root/..T"},
    {.to = "T/proc/self/fd/N/../B", .unlinked = 1},
    {.to = "T/proc/self/cwd/../B", .unlinked = 1},
    {.to = "T/proc/self/root/..T", .unlinked = 1},
};
/* How many of them, the first, go up to the root from /proc, /dev or /sys. */
enum { UP = 13 };
/* From a working directory of the kernel's, before the `:`. */
static const struct way from[] = {
    {.to = "/proc:..T"},
    {.to = "/proc/self:../..T"},
    {.to = "/proc/self/fd:./../../..T"},
    {.to = "/proc/self:fd/N"},
    {.to = "/dev:..T"},
    {.to = "/dev/pts:.././..T"},
    {.to = "T/proc/self:../../../..T"},
};
/* Where T is /dev/shm. */
static const struct way shared[] = {
    {.to = "/dev/shm"},
    {.to = "/dev//shm"},
    {.to = "/dev/./shm"},
    {.to = "/dev/shm/."},
    {.to = "/dev/./shm/."},
    {.to = "/dev/pts/../shm"},
    {.to = "/dev/shm/../shm"},
    {.to = "/proc/../dev/shm"},
    {.to = "/proc/self/fd/N"},
    {.to = "/dev/./shm/./at0/.."},
};
static const char *const shapes[] = {"", ", from a link", ", relative"};
static void spell(char *to, const char *way, const char *top, int at) {
    for (; *way; way++) {
        if (*way == 'T') to += sprintf(to, "%s", top);
        else if (*way == 'N') to += sprintf(to, "%d", at);
        else if (*way == 'P') to += sprintf(to, "%d", getpid());
        else if (*way == 'B') to += sprintf(to, "%s", strrchr(top, '/') + 1);
        else if (*way != '!') *to++ = *way;
    }
    *to = 0;
}
static long call(size_t which, const char *in, const char *mine) {
    char ours[64], linked[64], moved[64];
    char file[128], dir[128], link_[128], new[128], buf[64];
    struct stat st;
    struct statfs fs;
    struct sockaddr_un at = {.sun_family = AF_UNIX};
    sprintf(ours, "%s/mine/ours", mine);
    sprintf(linked, "%s/mine/linked", mine);
    sprintf(moved, "%s/mine/moved", mine);
    sprintf(file, "%s/file", in);
    sprintf(dir, "%s/dir", in);
    sprintf(link_, "%s/link", in);
    sprintf(new, "%s/new", in);
    switch (which) {
    case 0: return stat(file, &st);
    case 1: return lstat(link_, &st);
    case 2: return access(file, F_OK);
    case 3: return chmod(file, 0666);
    case 4: return chown(file, 1000, 1000);
    case 5: return utimensat(AT_FDCWD, file, NULL, 0);
    case 6: return readlink(link_, buf, sizeof buf);
    case 7: return getxattr(file, "user.none", buf, sizeof buf);
    case 8: return setxattr(file, "user.new", "1", 1, 0);
    case 9: return statfs(file, &fs);
    case 10: return chdir(dir);
    case 11: return unlink(file);
    case 12: return rmdir(dir);
    case 13: return mkdir(new, 0755);
    case 14: return mknod(new, S_IFIFO | 0644, 0);
    case 15: return symlink("to", new);
    case 16: return link(ours, new);
    case 17: return link(file, linked);
    case 18: return rename(file, moved);
    case 19: return rename(ours, new);
    case 20: return open(dir, O_RDONLY | O_DIRECTORY);
    case 21:
    case 22: {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        strcpy(at.sun_path, which == 21 ? new : file);
        return which == 21 ? bind(s, (void *)&at, sizeof at) : connect(s, (void *)&at, sizeof at);
    }
    case 23: return open(new, O_WRONLY | O_CREAT, 0600);
    case 24: return open(new, O_WRONLY | O_CREAT | O_EXCL, 0600);
    default: sprintf(file, "%s/secret", in); return open(file, O_RDONLY);
    }
}
static void remake(const char *in, int own) {
    char name[64];
    static const char *const names[] = {"file", "secret", "dir", "link", "new"};
    for (size_t i = 0; i < COUNT(names); i++) {
        sprintf(name, "%s/%s", in, names[i]);
        if (unlink(name)) rmdir(name);
    }
    sprintf(name, "%s/file", in);
    close(open(name, O_WRONLY | O_CREAT, 0600));
    chmod(name, 0666);
    if (chown(name, own, own)) printf("  chown\n");
    sprintf(name, "%s/secret", in);
    close(open(name, O_WRONLY | O_CREAT, 0600));
    if (chown(name, own, own)) printf("  chown\n");
    sprintf(name, "%s/dir", in);
    mkdir(name, 0755);
    sprintf(name, "%s/link", in);
    if (symlink("file", name)) printf("  symlink\n");
}
static void others(const char *top, int at, const struct way *ways, size_t count, int all) {
    char in[16], to[128], relative[140];
    mkdir("mine", 0777);
    chmod("mine", 0777);
    for (size_t m = 0; m < COUNT(modes); m++) {
        sprintf(in, "at%zu", m);
        mkdir(in, 0755);
        chmod(in, modes[m]);
    }
    for (size_t way = 0; way < count; way++)
        for (size_t shape = 0; shape < COUNT(shapes); shape++) {
            const char *by_way = ways[way].to, *starts = strchr(by_way, ':');
            if (starts && shape) break;
            if (ways[way].unwritten && !shape) continue;
            if (ways[way].unlinked && shape == 1) continue;
            printf("calls by %s%s\n", by_way, shapes[shape]);
            for (size_t which = 0; which < COUNT(calls); which++) {
                /* stat, access, chmod, chdir, unlink, mkdir, link of, rename, O_CREAT, read */
                if (!all && !(0x2862c0d >> which & 1)) continue;
                char named[16];
                sprintf(named, ",%s,", calls[which]);
                if (ways[way].without && strstr(ways[way].without, named)) continue;
                printf("  %s:", calls[which]);
                for (size_t m = 0; m < COUNT(modes); m++) {
                    int status, made;
                    sprintf(in, "at%zu", m);
                    remake(in, m % 2 ? 1000 : 0);
                    unlink("mine/linked");
                    unlink("mine/moved");
                    unlink("mine/ours");
                    made = open("mine/ours", O_WRONLY | O_CREAT, 0600);
                    if (fchown(made, 1000, 1000)) printf(" chown");
                    close(made);
                    fflush(stdout);
                    pid_t child = fork();
                    if (!child) {
                        /* /proc/<pid>/fd/N is the caller's own. */
                        char start[128];
                        spell(start, by_way, top, at);
                        spell(to, starts ? starts + 1 : by_way, top, at);
                        sprintf(to + strlen(to), "/%s", in);
                        /* Up from `top` to the root. */
                        sprintf(relative, "../..%s", to);
                        unlink("mine/by");
                        if (symlink(to, "mine/by")) _exit(99);
                        if (by_way[0] == '!' && chroot(".")) _exit(97);
                        const char *const by[] = {to, "mine/by", relative};
                        if (setgid(1000) || setuid(1000) || prctl(PR_SET_DUMPABLE, 1)) _exit(98);
                        if (starts) {
                            *strchr(start, ':') = 0;
                            if (chdir(start)) _exit(96);
                        }
                        _exit(error(call(which, by[shape], by_way[0] == '!' ? "" : top)));
                    }
                    waitpid(child, &status, 0);
                    printf(" %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
                }
                printf("\n");
            }
        }
    fflush(stdout);
}

/* A `..` after a link of /proc goes up from where the link leads: here to what
   the user made beside the working directory, laid out as the machine is from
   its root, and never to the closed file that `root` of /proc/self leads to. */
static void beside(const char *top, const char *proc) {
    char closed[64], made[200] = "mine", path[200];
    struct stat hidden, st;
    int status;
    sprintf(closed, "%s/at3/secret", top);
    remake("at3", 0);
    if (stat(closed, &hidden)) printf("  stat\n");
    mkdir("mine/a", 0777);
    sprintf(path, "/root%s/at3/", top);
    for (char *end = path + 1; (end = strchr(end, '/')); end++) {
        *end = 0;
        sprintf(made + 4, "%s", path);
        mkdir(made, 0777);
        *end = '/';
    }
    sprintf(made, "mine%ssecret", path);
    close(open(made, O_WRONLY | O_CREAT, 0666));
    printf("beside the link in %s:", *proc ? "T/proc" : "/proc");
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (chdir("mine/a") || setgid(1000) || setuid(1000)) _exit(98);
        sprintf(path, "%s/proc/self/cwd/../root%s", proc, closed);
        int fd = open(path, O_RDONLY), same = 0;
        same |= fd >= 0 && !fstat(fd, &st) && st.st_ino == hidden.st_ino;
        same |= (!stat(path, &st) && st.st_ino == hidden.st_ino) << 1;
        unlink(path);
        _exit(same);
    }
    waitpid(child, &status, 0);
    printf(" %d, %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1, error(stat(closed, &st)));
    fflush(stdout);
}

/* What a `..` after each name of /proc gives in another mount of it, by where
   the name is and whether that mount's links are followed: a directory of
   /proc's is no link, whatever its name. */
static void named(const char *top) {
    static const char *const names[] = {
        "%d/net", "%d/ns", "%d/fd", "%d/task/%d/net", "sys/net", "net", "thread-self", "self/net",
        "%d/cwd", "%d/root", "%d/task/%d/cwd", "%d/exe", "%d/ns/mnt", "%d/fd/99", "self/fd/99",
    };
    static const char *const after[] = {"/..", "/./..", "/../"};
    char path[128], name[64];
    struct stat st;
    int pid = getpid(), here = open(".", O_RDONLY | O_DIRECTORY);
    /* In a network namespace of its own, where the emulator has /proc/sys/net. */
    if (unshare(CLONE_NEWNET)) printf("unshare\n");
    static const char *const own[] = {"/proc/sys/net/..", "/proc/sys/net/../.", "/proc/sys/net/../.."};
    for (size_t i = 0; i < COUNT(own); i++) {
        printf("%s: %d", own[i], error(stat(own[i], &st)));
        printf(" %d", error(mkdir(own[i], 0755)));
        printf(" %d\n", error(unlink(own[i])));
    }
    for (int followed = 1; followed >= 0; followed--) {
        if (!followed && mount(NULL, "proc", NULL, MS_REMOUNT | MS_BIND | 256 /* MS_NOSYMFOLLOW */, NULL)) printf("remount\n");
        for (size_t n = 0; n < COUNT(names); n++) {
            printf("%s, %s:", names[n], followed ? "links followed" : "none followed");
            for (size_t i = 0; i < COUNT(after); i++) {
                sprintf(name, names[n], pid, pid);
                sprintf(path, "%s/proc/%s%s", top, name, after[i]);
                printf(" %d", error(stat(path, &st)));
                printf(" %d", error(access(path, F_OK)));
                printf(" %d", error(chdir(path)));
                if (fchdir(here)) printf(" back");
                printf(" %d", error(mkdir(path, 0755)));
                printf(" %d,", error(unlink(path)));
            }
            printf("\n");
        }
    }
    close(here);
    fflush(stdout);
}

/* The error of making `path` a directory, of moving it to `to` and of
   removing it there, and of a file made at `path`, if that is to be `opened`
   (the emulator does not make one past a link of the mounted /proc). */
static void made(const char *path, const char *to, int opened) {
    struct stat st;
    printf(" %d", error(stat(path, &st)));
    printf(" %d", error(mkdir(path, 0755)));
    printf(" %d", error(stat(path, &st)));
    printf(" %d", error(rename(path, to)));
    printf(" %d", error(rmdir(to)));
    if (opened) {
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        printf(" %d", error(fd));
        if (fd >= 0) close(fd);
    }
    printf(" %d", error(symlink("x", to)));
    printf(" %d", error(unlink(to)));
    printf(" %d,", error(unlink(path)));
}

/* Ways that go up from a link of the mounted /proc and on by a second link, of
   the kernel's own /proc or of the mounted one. */
static void second(const char *top, int at) {
    char links[3][64], path[256], to[256];
    strcpy(links[0], "cwd");
    sprintf(links[1], "root%s", top);
    sprintf(links[2], "fd/%d", at);
    for (int relative = 0; relative < 2; relative++)
        for (int own = 0; own < 2; own++)
            for (int i = 0; i < 3; i++) {
                printf("second, %s, %s %d:", relative ? "relative" : "absolute", own ? "/proc" : "proc", i);
                for (int up = 1; up < 3; up++) {
                    sprintf(path, "%s%sproc/self/cwd%s%s%s/self/%s/%s", relative ? "" : top, relative ? "" : "/",
                            up == 1 ? "/deep/.." : "/deep/../deep/..", own ? "/../.." : "", "/proc", links[i], "new");
                    sprintf(to, "%s-moved", path);
                    made(path, to, own);
                }
                printf("\n");
            }
}

/* Which comes first by a way up from a link of the mounted /proc: a link that
   the mount refuses, a directory the user may not search before it or after
   it, or that no descriptor is free. */
static void first(const char *top) {
    static const char *const from[] = {
        "proc/self/cwd/deep/..", "shut/../proc/self/cwd/deep/..", "proc/self/cwd/shut/..", "proc/self/exe/..",
        "proc/self/none/..", "proc/self/cwd/../none/..", "proc/self/cwd/deep/../proc/self/cwd/deep/..",
    };
    static const char *const on[] = {"", "/none", "/open", "/shut/in", "/none/x"};
    static const int opens[] = {O_RDONLY, O_PATH, O_WRONLY | O_CREAT, O_WRONLY | O_CREAT | O_EXCL};
    char path[256];
    struct stat st;
    struct rlimit all, none;
    getrlimit(RLIMIT_NOFILE, &all);
    none = all;
    none.rlim_cur = 0;
    for (int relative = 0; relative < 2; relative++)
        for (size_t f = 0; f < COUNT(from); f++) {
            /* After a name that is not there, the emulator does not give ENOENT to these. */
            int all_calls = !strstr(from[f], "self/none");
            printf("first, %s%s:", relative ? "" : "/", from[f]);
            for (size_t n = 0; n < COUNT(on); n++) {
                sprintf(path, "%s%s%s%s", relative ? "" : top, relative ? "" : "/", from[f], on[n]);
                printf(" %d", error(stat(path, &st)));
                printf(" %d", error(access(path, F_OK)));
                printf(" %d", error(chdir(path)));
                if (chdir(top)) printf(" back");
                printf(" %d", error(mkdir(path, 0755)));
                printf(" %d", error(unlink(path)));
                /* Not of a last `..`: the emulator does not give EBUSY. */
                if (*on[n] && all_calls) printf(" %d", error(rename(path, "deep/x")));
                printf(" opens");
                for (size_t i = 0; i < (all_calls ? COUNT(opens) : 2); i++) {
                    int fd = open(path, opens[i], 0644);
                    printf(" %d", error(fd));
                    if (fd >= 0) close(fd);
                    setrlimit(RLIMIT_NOFILE, &none);
                    fd = open(path, opens[i], 0644);
                    printf("/%d", error(fd));
                    setrlimit(RLIMIT_NOFILE, &all);
                }
                printf(",");
            }
            printf("\n");
        }
    /* Where the path starts from, or none, with no descriptor free. */
    setrlimit(RLIMIT_NOFILE, &none);
    for (size_t i = 0; i < COUNT(opens); i++) {
        printf("none free: %d", error(openat(99, "x", opens[i], 0644)));
        printf(" %d", error(openat(99, ".", opens[i], 0644)));
        printf(" %d", error(openat(AT_FDCWD, "", opens[i], 0644)));
        printf(" %d", error(open("/proc/self/exe/x", opens[i], 0644)));
        printf(" %d\n", error(open("/proc/self/fd/99/x", opens[i], 0644)));
    }
    static const char *const past[] = {"/proc/self/exe/x", "/proc/self/fd/99/x", "none/x", "../x"};
    for (size_t i = 0; i < COUNT(past); i++) {
        printf("none free, %s:", past[i]);
        /* RESOLVE_NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH, IN_ROOT */
        for (unsigned long resolve = 0; resolve < 17; resolve = resolve ? resolve * 2 : 1) {
            unsigned long long how[3] = {O_RDONLY, 0, resolve};
            printf(" %d", error(syscall(437 /* openat2 */, AT_FDCWD, past[i], how, sizeof how)));
        }
        printf("\n");
    }
    setrlimit(RLIMIT_NOFILE, &all);
    fflush(stdout);
}

/* [`first`] of a user, with the links of the mount followed and refused. */
static int first_of(const char *top) {
    if (chdir(top) || mkdir("deep", 0755) || mkdir("shut", 0755) || mkdir("shut/in", 0755) || chmod("shut", 0700)) return 1;
    close(open("open", O_WRONLY | O_CREAT, 0644));
    int at = open(".", O_RDONLY | O_DIRECTORY);
    second(top, at);
    fflush(stdout);
    for (int refused = 0; refused < 2; refused++) {
        if (refused && mount(NULL, "proc", NULL, MS_REMOUNT | MS_BIND | 256 /* MS_NOSYMFOLLOW */, NULL)) return 2;
        printf("links %s\n", refused ? "refused" : "followed");
        fflush(stdout);
        int status = 1;
        pid_t child = fork();
        if (!child) {
            if (setgid(1000) || setuid(1000) || prctl(PR_SET_DUMPABLE, 1)) _exit(3);
            first(top);
            _exit(0);
        }
        waitpid(child, &status, 0);
        printf("status %d\n", status);
    }
    close(at);
    return mount(NULL, "proc", NULL, MS_REMOUNT | MS_BIND, NULL);
}

/* Opens that may make the file or not, by a path with a slash at its end or
   without, itself, in a link or in a chain of them, to a file, a directory or
   nothing, there or past a link of /proc, as root and as a user. */
static int slashes(const char *top) {
    static const char *const after[] = {"", "/", "//"};
    static const char *const names[] = {NULL, "t/link", "t/chain", "t/link/", "t/chain//"};
    static const int opens[] = {O_RDONLY, O_CREAT, O_CREAT | O_EXCL, O_CREAT | O_NOFOLLOW};
    if (mkdir("t", 0777) || mkdir("t/dir", 0755) || mkdir("t/closed", 0755)) return 1;
    close(open("t/file", O_WRONLY | O_CREAT, 0666));
    close(open("t/dir/file", O_WRONLY | O_CREAT, 0666));
    close(open("t/closed/file", O_WRONLY | O_CREAT, 0666));
    int file = open("t/file", O_RDONLY), dir = open("t/dir", O_RDONLY | O_DIRECTORY);
    int closed = open("t/closed", O_RDONLY | O_DIRECTORY);
    chmod("t/closed", 0700);
    const struct {
        const char *name;
        int at;
        const char *rest;
        int made; /* An open that may make it does, without a slash. */
    } ends[] = {
        {"t/file", -1, "", 0},           {"t/dir", -1, "", 0},
        {"t/none", -1, "", 1},           {"t/none/x", -1, "", 0},
        {"t/file/x", -1, "", 0},         {"t/closed/file", -1, "", 0},
        {"t/closed/none", -1, "", 1},    {"/proc/version", -1, "", 0},
        {"/proc/version/x", -1, "", 0},  {"/proc/self/fdinfo", -1, "", 0},
        {"file", file, "", 0},           {"dir", dir, "", 0},
        {"none", 99, "", 0},             {"file", file, "/x", 0},
        {"dir", dir, "/file", 0},        {"dir", dir, "/none", 1},
        {"closed", closed, "/file", 0},  {"closed", closed, "/none", 1},
    };
    fflush(stdout);
    for (int user = 0; user < 2; user++) {
        int status = 1;
        pid_t child = fork();
        if (!child) {
            if (user && (setgid(1000) || setuid(1000) || prctl(PR_SET_DUMPABLE, 1))) _exit(3);
            for (size_t e = 0; e < COUNT(ends); e++)
                for (size_t a = 0; a < COUNT(after); a++) {
                    char to[128];
                    if (ends[e].at >= 0) sprintf(to, "/proc/self/fd/%d%s%s", ends[e].at, ends[e].rest, after[a]);
                    else sprintf(to, "%s%s%s%s", *ends[e].name == '/' ? "" : top, *ends[e].name == '/' ? "" : "/", ends[e].name, after[a]);
                    if (symlink(to, "t/link") || symlink("link", "t/chain")) _exit(4);
                    printf("%s %s%s%s%s:", user ? "user" : "root", ends[e].at >= 0 ? "the descriptor of " : "",
                           ends[e].name, ends[e].rest, after[a]);
                    for (size_t n = 0; n < COUNT(names); n++) {
                        for (size_t i = 0; i < COUNT(opens); i++) {
                            if (i && !*after[a] && ends[e].made) continue;
                            int fd = open(names[n] ? names[n] : to, opens[i], 0644);
                            printf(" %d", error(fd));
                            if (fd >= 0) close(fd);
                        }
                        printf(",");
                    }
                    printf("\n");
                    unlink("t/link");
                    unlink("t/chain");
                }
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, &status, 0);
        printf("status %d\n", status);
        fflush(stdout);
    }
    close(file);
    close(dir);
    close(closed);
    return 0;
}

/* Everything as `user`, whose links root makes first. */
static int as(int user, const char *top, int at) {
    static char paths[COUNT(ways)][COUNT(below) + 1][COUNT(files)][2][96];
    for (size_t way = 0; way < COUNT(ways); way++)
        for (size_t in = 0; in <= COUNT(below); in++)
            for (size_t f = 0; f < COUNT(files); f++) {
                char name[16], (*to)[96] = paths[way][in][f];
                if (in < COUNT(below)) sprintf(name, "%zu/%zu", in, f);
                else sprintf(name, "%zu", in);
                where(to[0], way, top, at, name, open(name, O_PATH));
                sprintf(to[1], "%s/links/%d-%zu-%zu-%zu", top, user, way, in, f);
                if (symlink(to[0], to[1])) return 2;
            }
    if (setgid(user) || setuid(user) || prctl(PR_SET_DUMPABLE, 1)) return 3;
    for (size_t way = 0; way < COUNT(ways); way++)
        for (int link = 0; link < 2; link++) {
            printf("%d by %s%s\n", user, ways[way], link ? ", from a link" : "");
            for (size_t in = 0; in < COUNT(below); in++)
                for (size_t f = 0; f < COUNT(files); f++) {
                    printf("  %o/ %d:%d %04o:", below[in], files[f].user, files[f].group, files[f].mode);
                    row(paths[way][in][f][link]);
                    printf("\n");
                }
            /* A directory that may not be read. */
            printf("  a directory:");
            for (size_t i = 0; i < 4; i++) {
                int fd = open(paths[way][COUNT(below)][0][link], flags[i]);
                printf(" %d", error(fd));
                if (fd >= 0) close(fd);
            }
            printf("\n");
        }
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    /* The dotted ways up, those by a link, and what else is with dots. */
    int up = !strcmp(mode, "by-proc-links-dots"), by = !strcmp(mode, "by-proc-links-dots-by");
    int more = !strcmp(mode, "by-proc-links-dots-more"), shm = !strcmp(mode, "by-proc-links-shm");
    int dots = up || by || more;
    static const int users[] = {0, 1000, 2000};
    char top[] = "/tmp/links-XXXXXX";
    umask(0);
    if (!mkdtemp(top) || chdir(top) || chmod(top, 0755) || mkdir("links", 0755)) return 1;
    for (size_t in = 0; in < COUNT(below); in++) {
        char name[16];
        sprintf(name, "%zu", in);
        mkdir(name, 0755);
        for (size_t f = 0; f < COUNT(files); f++) {
            sprintf(name, "%zu/%zu", in, f);
            close(open(name, O_WRONLY | O_CREAT, 0600));
            if (chown(name, files[f].user, files[f].group) || chmod(name, files[f].mode)) return 1;
        }
        sprintf(name, "%zu", in);
        chmod(name, below[in]);
    }
    mkdir("3", 0711);
    int at = open(".", O_RDONLY | O_DIRECTORY);
    for (size_t i = 0; !dots && !shm && i < COUNT(users); i++) {
        int status = 1;
        pid_t child = fork();
        if (!child) _exit(as(users[i], top, at));
        waitpid(child, &status, 0);
        printf("user %d: %d\n", users[i], status);
        fflush(stdout);
    }
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    if (mkdir("proc", 0755) || mount("/proc", "proc", NULL, MS_BIND, NULL)) return 1;
    at = open(".", O_RDONLY | O_DIRECTORY); /* On this namespace's mount. */
    if (up) {
        others(top, at, dotted, UP, 0);
    } else if (by) {
        others(top, at, dotted + UP, COUNT(dotted) - UP, 0);
    } else if (more) {
        others(top, at, from, COUNT(from), 0);
        beside(top, "");
        beside(top, top);
        if (slashes(top)) return 1;
        if (first_of(top)) return 1;
        named(top);
    } else if (shm) {
        if (mount("shared", "/dev/shm", "tmpfs", 0, "mode=755") || chdir("/dev/shm")) return 1;
        at = open(".", O_RDONLY | O_DIRECTORY);
        others("/dev/shm", at, shared, COUNT(shared), 0);
        printf("closed\n");
        chmod(".", 0700);
        others("/dev/shm", at, shared, COUNT(shared), 0);
    } else {
        others(top, at, plain, COUNT(plain), 1);
    }
    printf("the end\n");
    return 0;
}
