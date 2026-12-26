/* Files and mounts of /proc and /dev by way of symbolic links elsewhere:
   opens with O_CREAT or to write, then remounts, with the mounts its own, and
   what the contexts of /dev say. */
#define _GNU_SOURCE
/* How an open goes, and what it gives. */
#include <fcntl.h>
#include <errno.h>
/* Namespaces and mounts. */
#include <sched.h>
/* mount */
#include <sys/mount.h>
/* Users and processes. */
#include <unistd.h>
/* setrlimit */
#include <sys/resource.h>
/* A child that is a user. */
#include <sys/wait.h>
/* Output and directories. */
#include <stdio.h>
/* mkdir and chmod */
#include <sys/stat.h>
/* statfs */
#include <sys/vfs.h>
/* The file system contexts. */
#include <sys/syscall.h>
/* The names put together. */
#include <string.h>
/* mkdtemp */
#include <stdlib.h>

static const char *const places[][2] = {
    {"/dev/pts", "ptmx"},  {"/dev/pts", "none"},  {"/dev", "null"},       {"/dev", "pts"},
    {"/dev", "fd"},        {"/proc", "uptime"},   {"/proc", "none"},      {"/proc", "self"},
    {"/proc/self", "comm"}, {"/proc/self/cwd", "file"}, {"/proc/sys/kernel", "none"},
    {"/dev", "shm"},
};
#define PLACES (sizeof places / sizeof *places)

static const int hows[] = {
    O_RDONLY | O_CREAT, O_RDWR | O_CREAT, O_RDWR | O_CREAT | O_EXCL,
    O_RDWR | O_CREAT | O_NOFOLLOW, O_RDWR | O_CREAT | O_DIRECTORY,
    O_RDWR, O_RDWR | O_TRUNC,
};

static int error(long r) { return r < 0 ? errno : 0; }

/* Whether the open makes a file in /dev/pts, which is EOPNOTSUPP on master
   after 7.4 and was EACCES: the unit tests have it, and it is left out here. */
static int newer(const char *path, int how) {
    if (!(how & O_CREAT) || how & O_DIRECTORY) return 0;
    if (!strcmp(path, "n1")) return !(how & (O_EXCL | O_NOFOLLOW));
    return !strcmp(path, "/dev/pts/none") || !strcmp(path, "d1/none");
}

static void opens(const char *path) {
    printf("  %s:", path);
    for (size_t i = 0; i < sizeof hows / sizeof *hows; i++) {
        if (newer(path, hows[i])) {
            printf(" -");
            continue;
        }
        int fd = open(path, hows[i] | O_NOCTTY, 0600);
        printf(" %d", error(fd));
        if (fd >= 0) close(fd);
    }
    printf("\n");
}

/* The path itself, by a link to its directory and by one to its name. */
static void each(void (*what)(const char *)) {
    for (size_t i = 0; i < PLACES; i++)
        for (int slash = 0; slash < 2; slash++) {
            const char *end = slash ? "/" : "";
            char path[64];
            sprintf(path, "%s/%s%s", places[i][0], places[i][1], end);
            what(path);
            sprintf(path, "d%zu/%s%s", i, places[i][1], end);
            what(path);
            sprintf(path, "n%zu%s", i, end);
            what(path);
        }
}

static void remounts(const char *path) {
    printf("  %s: %d", path, error(mount(NULL, path, NULL, MS_REMOUNT | MS_BIND, NULL)));
    printf(" %d\n", error(umount2(path, MNT_EXPIRE | MNT_FORCE)));
}

/* Links in a directory for root alone whose ends are wrong: what is told
   first, to root, to a user, and with no descriptor free. */
static const char *const ends[] = {"/proc/self/comm/../x", "/proc/none/../x", "/proc/self/none",
                                   "/proc/uptime"};
static void wrong_ends(const char *who) {
    printf("  %s:", who);
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        char at[16];
        snprintf(at, sizeof at, "closed/%zu", i);
        int fd = open(at, O_RDWR | O_CREAT, 0600);
        printf(" %d", error(fd));
        if (fd >= 0) close(fd);
    }
    printf("\n");
}
static int order(const char *directory) {
    if (chmod(directory, 0755) || mkdir("closed", 0700)) return 6;
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        char at[16];
        snprintf(at, sizeof at, "closed/%zu", i);
        if (symlink(ends[i], at)) return 7;
    }
    wrong_ends("root");
    fflush(stdout);
    int status = 1;
    pid_t child = fork();
    if (child == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(8);
        wrong_ends("user");
        struct rlimit none = {0, 0};
        if (setrlimit(RLIMIT_NOFILE, &none)) _exit(9);
        wrong_ends("user without descriptors");
        fflush(stdout);
        _exit(0);
    }
    if (child < 0 || waitpid(child, &status, 0) != child) return 10;
    return status ? 11 : 0;
}

/* What a context of /dev says of a parameter, its type's name first: one
   that picks the mount, and one of its type. A context that is not to be had
   says nothing. */
enum { SET_FLAG = 0, SET_STRING = 1, CREATE = 6, RECONFIGURE = 7 };
static void context(const char *from, const char *const given[2]) {
    int picks = *from == '/';
    long fd = picks ? syscall(SYS_fspick, AT_FDCWD, from, 0) : syscall(SYS_fsopen, from, 0);
    int got = error(fd);
    int set = error(syscall(SYS_fsconfig, fd, given[1] ? SET_STRING : SET_FLAG, given[0], given[1], 0));
    int done = error(syscall(SYS_fsconfig, fd, picks ? RECONFIGURE : CREATE, NULL, NULL, 0));
    printf("  %s %s: %d %d %d\n", from, given[0], got, set, done);
    char said[256];
    ssize_t length;
    while ((length = read((int)fd, said, sizeof said)) > 0) printf("    %.*s", (int)length, said);
    close((int)fd);
}
static void contexts(void) {
    static const char *const given[][2] = {
        {"bogus", "1"}, {"mode", "9"}, {"uid", "x"}, {"inode64", "1"}, {"noswap", NULL},
    };
    for (size_t at = 0; at < sizeof given / sizeof *given; at++) {
        context("/dev", given[at]);
        context("devtmpfs", given[at]);
    }
}

/* From a descriptor of /dev/shm: a link in a directory of its own there that
   leads up to it. */
static void inside(void) {
    static const char *const ends[] = {"", "/", "/."};
    char own[] = "/dev/shm/links-XXXXXX", path[80];
    int shm = open("/dev/shm", O_RDONLY | O_DIRECTORY);
    if (!mkdtemp(own)) return;
    int inner = open(own, O_RDONLY | O_DIRECTORY);
    printf("  link=%d\n", error(symlinkat("..", inner, "up")));
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        strcat(strcat(strcpy(path, own + 9), "/up"), ends[i]);
        printf("  up%s:", ends[i]);
        for (size_t how = 0; how < sizeof hows / sizeof *hows; how++) {
            int fd = openat(shm, path, hows[how], 0600);
            printf(" %d", error(fd));
            if (fd >= 0) close(fd);
        }
        printf("\n");
    }
    unlinkat(inner, "up", 0);
    rmdir(own);
    close(inner);
    close(shm);
}

/* From a descriptor of a mount's root and of what is in one: `.` and `..`,
   the same after a name that is not there and, in /dev/shm, after a file, then
   links through /proc to the descriptor's `.` and to a new file in /dev/shm. */
static void dots(void) {
    static const char *const from[] = {"/dev/shm", "/dev/pts", "/dev/mqueue", "/dev", "/proc", "/proc/self"};
    static const char *const names[] = {".", "./", "..", "../", "none/.", "none/..", "by-dot", "by-slash"};
    int here = open(".", O_RDONLY | O_DIRECTORY);
    for (size_t at = 0; at < sizeof from / sizeof *from; at++) {
        char to[64];
        int root = open(from[at], O_RDONLY | O_DIRECTORY);
        sprintf(to, "/proc/self/fd/%d/.", root);
        symlink(to, "by-dot");
        symlink(strcat(to, "/"), "by-slash");
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            printf("  %s from %s:", names[i], from[at]);
            for (size_t how = 0; how < sizeof hows / sizeof *hows; how++) {
                int fd = openat(strncmp(names[i], "by-", 3) ? root : here, names[i], hows[how], 0600);
                printf(" %d", error(fd));
                if (fd >= 0) close(fd);
            }
            printf("\n");
        }
        unlink("by-dot");
        unlink("by-slash");
        close(root);
    }
    char file[] = "/dev/shm/file-XXXXXX", path[64];
    int fd = mkstemp(file);
    for (int up = 0; up < 2; up++) {
        sprintf(path, "%s/%s", file, up ? ".." : ".");
        printf("  a file's %s:", up ? ".." : ".");
        for (size_t how = 0; how < sizeof hows / sizeof *hows; how++) {
            int got = open(path, hows[how], 0600);
            printf(" %d", error(got));
            if (got >= 0) close(got);
        }
        printf("\n");
    }
    close(fd);
    unlink(file);
    int shm = open("/dev/shm", O_RDONLY | O_DIRECTORY);
    sprintf(path, "/proc/self/fd/%d%s", shm, file + 8);
    printf("  by-new:");
    printf(" %d", error(symlink(path, "by-new")));
    fd = open("by-new", O_RDWR | O_CREAT | O_EXCL, 0600);
    printf(" %d", error(fd));
    if (fd >= 0) close(fd);
    fd = openat(here, "by-new", O_RDWR | O_CREAT, 0600);
    printf(" %d", error(fd));
    printf(" %d\n", error(unlink(file)));
    close(fd);
    unlink("by-new");
    close(shm);
    int root = open("/", O_RDONLY | O_DIRECTORY);
    static const char *const to[] = {"/dev/pts", "/tmp", "/tmp/none"};
    for (size_t i = 0; i < 2 * (sizeof to / sizeof *to); i++) {
        const char *end = i % 2 ? "./" : ".";
        sprintf(path, "/proc/self/fd/%d%s/%s", root, to[i / 2], end);
        symlink(path, "to-dot");
        printf("  %s/%s by the root:", to[i / 2], end);
        for (size_t how = 0; how <= sizeof hows / sizeof *hows; how++) {
            int got = open("to-dot", how < sizeof hows / sizeof *hows ? hows[how] : O_RDONLY, 0600);
            printf(" %d", error(got));
            if (got >= 0) close(got);
        }
        printf("\n");
        unlink("to-dot");
    }
    close(root);
    close(here);
}

/* Links whose names before a `.` or `..` are there, are not there, or are no
   directory, with links of /proc after them. N is a descriptor of the working
   directory. A + is a file that was made. */
static void behind(void) {
    static const char *const ways[][2] = {
        {"/proc/none/../self/fd/", "/."},    {"/proc/none/../self/fd//", "/."},
        {"/proc/none/../self/fd/", "//."},   {"/proc/none/../self/fd/", "/new"},
        {"/proc/none/./self/fd/", "/."},     {"/proc/self/none/../fd/", "/."},
        {"/proc/self/none/../fd/", "/new"},  {"/proc/self/comm/../fd/", "/."},
        {"/proc/self/comm/../fd/", "/new"},  {"/proc/self/comm/./../fd/", "/new"},
        {"/proc/self/fd/999/../", "/."},     {"/proc/self/fd/", "/none/../."},
        {"/proc/self/fd/", "/none/../new"},  {"/proc/self/fd/", "/."},
        {"/proc/self/fd/", "//."},           {"/proc/self/fd//", "/."},
        {"/proc/self/fd/", "/.."},           {"/proc/self/fd/", "/closed/../."},
        {"/proc/self/../self/fd/", "/."},    {"/proc/self/fd/../fd/", "/."},
        {"/proc/self/./fd/", "/./."},        {"/proc/self/../self/fd/", "/new"},
        {"/proc/self/fd/../fd/", "/new"},    {"/proc/self/fd/", "/closed/../new"},
        {"/proc/self/fd/", "/./new"},        {"/proc/self/./fd/", "/."},
        {"/proc/thread-self/./fd/", "/closed/."}, {"/proc/self/fd/", "/./"},
        {"/proc/self/fd/", "/closed/../"},   {"/proc/self/fd/", "/closed/.//"},
        {"/proc/self/fd/", "/none/../"},     {"/proc/self/fd/", "/./new/"},
        {"/proc/self/./fd/", "/../"},        {"/proc/none/../self/fd/", "/./"},
    };
    int here = open(".", O_RDONLY | O_DIRECTORY);
    mkdir("closed", 0700);
    for (size_t i = 0; i < sizeof ways / sizeof *ways; i++) {
        char path[64];
        sprintf(path, "%s%d%s", ways[i][0], here, ways[i][1]);
        symlink(path, "to");
        printf("  %sN%s:", ways[i][0], ways[i][1]);
        for (size_t how = 0; how < sizeof hows / sizeof *hows; how++) {
            int fd = open("to", hows[how], 0600);
            printf(" %d", error(fd));
            if (fd >= 0) close(fd);
            printf("%s", unlink("new") ? "" : "+");
        }
        printf("\n");
        unlink("to");
    }
    rmdir("closed");
    close(here);
}

/* By the link of a descriptor of a directory, a file and none that is open, in
   a directory that is closed to the user, and what is after the link: the walk
   goes on from there, and asks no search of what is above. */
static int past_descriptors(const char *who) {
    static const char *const after[] = {"", "/.", "/./", "/.//", "//", "/", "/..", "/../"};
    static const char *const names[] = {"direct", "to", "chain"};
    static const int flags[] = {O_RDONLY, O_CREAT, O_CREAT | O_EXCL, O_CREAT | O_NOFOLLOW, O_CREAT | O_WRONLY, O_PATH};
    int fds[] = {open("shut/dir", O_RDONLY | O_DIRECTORY), open("shut/file", O_RDONLY), 99};
    if (fds[0] < 0 || fds[1] < 0) return 12;
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (strcmp(who, "root") && (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))) _exit(13);
        for (int d = 0; d < 3; d++) {
            for (size_t a = 0; a < sizeof after / sizeof *after; a++) {
                char to[64];
                sprintf(to, "/proc/self/fd/%d%s", fds[d], after[a]);
                if (symlink(to, "open/to") || symlink("to", "open/chain")) _exit(14);
                for (int n = 0; n < 3; n++) {
                    char at[16];
                    sprintf(at, "open/%s", names[n]);
                    printf("  %s %s by the descriptor of %s%s:", who, names[n], d ? d > 1 ? "none" : "a file" : "a directory", after[a]);
                    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
                        /* Left out, as limitations.md says: by a link, the
                           closed directory above opens to the user. */
                        if (!i && !d && n && !strncmp(after[a], "/..", 3)) {
                            printf(" -");
                            continue;
                        }
                        int fd = open(n ? at : to, flags[i], 0600);
                        printf(" %d", error(fd));
                        if (fd >= 0) close(fd);
                    }
                    printf("\n");
                }
                unlink("open/to");
                unlink("open/chain");
            }
        }
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    if (child < 0 || waitpid(child, &status, 0) != child) return 15;
    close(fds[0]);
    close(fds[1]);
    return status ? 16 : 0;
}

/* What is after a file, by a link's text or after the link, past a descriptor
   of the file's directory: each call, by the text itself, a link to it, that
   with a slash or a dot after it, and a link to the link with a slash. */
static int after_files(void) {
    static const char *const after[] = {"", "/f", "/f/", "/f/.", "/f/./", "/to-f", "/to-f/", "/to-f/."};
    static const char *const names[] = {"", "to", "to/", "to/.", "chain"};
    static const int flags[] = {O_RDONLY, O_PATH, O_DIRECTORY, O_CREAT | O_NOFOLLOW};
    int dir = open("shut/dir", O_RDONLY | O_DIRECTORY), here = open(".", O_RDONLY | O_DIRECTORY);
    int file = openat(dir, "f", O_RDWR | O_CREAT, 0600);
    if (dir < 0 || here < 0 || file < 0 || symlinkat("f/", dir, "to-f")) return 18;
    for (size_t a = 0; a < sizeof after / sizeof *after; a++) {
        char to[64];
        sprintf(to, "/proc/self/fd/%d%s", dir, after[a]);
        if (symlink(to, "to") || symlink("to/", "chain")) return 19;
        for (size_t n = 0; n < sizeof names / sizeof *names; n++) {
            const char *at = n ? names[n] : to;
            struct stat stat_now;
            struct statfs system;
            printf("  %s by %s:", after[a], n ? at : "the text");
            printf(" %d", error(stat(at, &stat_now)));
            /* Left out, as limitations.md says: a dot after a link. */
            if (!strcmp(at, "to/.")) printf(" -");
            else printf(" %d", error(lstat(at, &stat_now)));
            printf(" %d", error(access(at, F_OK)));
            printf(" %d", error(truncate(at, 0)));
            printf(" %d", error(chmod(at, 0755)));
            printf(" %d", error(statfs(at, &system)));
            printf(" %d", error(chdir(at)));
            if (fchdir(here)) return 20;
            for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
                if (flags[i] & O_NOFOLLOW && !strcmp(at, "to/.")) {
                    printf(" -");
                    continue;
                }
                int fd = open(at, flags[i], 0600);
                printf(" %d", error(fd));
                if (fd >= 0) close(fd);
            }
            printf("\n");
        }
        unlink("to");
        unlink("chain");
    }
    close(file);
    close(here);
    close(dir);
    return 0;
}

int main(void) {
    static const char *const mounts[] = {"/dev/pts", "/dev", "/proc"};
    char directory[] = "/tmp/links-XXXXXX";
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    if (!mkdtemp(directory) || chdir(directory)) return 2;
    int file = open("file", O_RDWR | O_CREAT, 0600);
    for (size_t i = 0; i < PLACES; i++) {
        char at[16], to[64];
        snprintf(at, sizeof at, "d%zu", i);
        if (symlink(places[i][0], at)) return 3;
        snprintf(at, sizeof at, "n%zu", i);
        snprintf(to, sizeof to, "%s/%s", places[i][0], places[i][1]);
        if (symlink(to, at)) return 3;
    }
    printf("opens\n");
    each(opens);
    printf("remounts\n");
    each(remounts);
    printf("contexts\n");
    contexts();
    printf("in /dev/shm\n");
    inside();
    printf("dots\n");
    dots();
    printf("behind dots\n");
    behind();
    printf("past descriptors\n");
    if (chmod(directory, 0755) || mkdir("open", 0700) || chmod("open", 0777) || mkdir("shut", 0755) ||
        mkdir("shut/dir", 0755) || close(open("shut/file", O_CREAT | O_WRONLY, 0600)) || chmod("shut/file", 0666) ||
        chmod("shut", 0700))
        return 17;
    int unread = past_descriptors("root");
    if (!unread) unread = past_descriptors("user");
    if (unread) return unread;
    printf("after files\n");
    unread = after_files();
    if (unread) return unread;
    printf("read-only\n");
    symlink("/dev/pts", "link");
    printf("  link: %d\n", error(mount(NULL, "link", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    for (int i = 1; i < 3; i++)
        printf("  %s: %d\n", mounts[i], error(mount(NULL, mounts[i], NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    each(opens);
    printf("a link to a read-only mount\n");
    mkdir("fixed", 0755);
    printf("  mount=%d\n", error(mount("tmpfs", "fixed", "tmpfs", MS_RDONLY, NULL)));
    symlink("fixed/new", "new");
    opens("new");
    opens("fixed/new");
    umount("fixed");
    close(file);
    printf("wrong ends\n");
    int failed = order(directory);
    printf("the end\n");
    return failed;
}
