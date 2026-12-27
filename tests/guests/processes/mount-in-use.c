/* What keeps a mount in use: umount2 of it is EBUSY while a file on it is open,
 * however it was opened, or a program from it runs, and 0 once that is over. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* From <linux/openat2.h>, which musl has not. */
struct open_how {
    unsigned long long flags, mode, resolve;
};
#define RESOLVE_NO_XDEV 0x01
#define RESOLVE_NO_MAGICLINKS 0x02
#define RESOLVE_BENEATH 0x08
#define RESOLVE_IN_ROOT 0x10

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
/* A child, which ends in time however it waits. Without one nothing after it
 * could be told, and a pid of -1 is every process to kill(). */
static pid_t forked(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("no child: %d\n", errno);
        exit(1);
    }
    if (pid == 0) alarm(60);
    return pid;
}
struct way {
    const char *name, *path;
    int flags;
    char then;
};
/* then: 'l' opens the file again by its descriptor's link and closes the
 * first, 'n' does without waiting, 'r' removes it. */
static const struct way ways[] = {
    {"a file", "m/f", O_RDONLY, 0},
    {"a file to write", "m/f", O_RDWR, 0},
    {"a file, neither read nor written", "m/f", 3, 0},
    {"a file made", "m/new", O_RDWR | O_CREAT, 0},
    {"a file made alone", "m/new", O_RDWR | O_CREAT | O_EXCL, 0},
    {"a file as a path", "m/f", O_PATH, 0},
    {"a file by a descriptor's link", "m/f", O_RDONLY, 'l'},
    {"a file by a path's link", "m/f", O_PATH, 'l'},
    {"a removed file", "m/f", O_RDONLY, 'r'},
    {"an unnamed file", "m", O_RDWR | O_TMPFILE, 0},
    {"a folder", "m", O_RDONLY | O_DIRECTORY, 0},
    {"a folder as a path", "m", O_PATH, 0},
    {"a fifo as a path", "m/fifo", O_PATH, 0},
    {"a fifo to read", "m/fifo", O_RDONLY | O_NONBLOCK, 0},
    {"a fifo for both", "m/fifo", O_RDWR | O_NONBLOCK, 0},
    {"a fifo by a path's link", "m/fifo", O_PATH, 'n'},
    {"a removed fifo", "m/fifo", O_RDONLY | O_NONBLOCK, 'r'},
    {"a socket as a path", "m/socket", O_PATH, 0},
    {"a symbolic link", "m/link", O_PATH | O_NOFOLLOW, 0},
    {"a symbolic link to nothing", "m/nothing", O_PATH | O_NOFOLLOW, 0},
    {"by a symbolic link", "m/link", O_RDONLY, 0},
    {"by a symbolic link elsewhere", "to-f", O_RDONLY, 0},
    {"made by a symbolic link elsewhere", "to-new", O_RDWR | O_CREAT, 0},
};
static void in_use(const struct way *way) {
    check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
    check("files", mknod("m/f", S_IFREG | 0644, 0) || mkfifo("m/fifo", 0644) || mknod("m/socket", S_IFSOCK | 0644, 0) ||
                       symlink("f", "m/link") || symlink("/none", "m/nothing"));
    int fd = open(way->path, way->flags, 0600);
    check("open", fd < 0);
    if (way->then == 'l' || way->then == 'n') {
        char link[40];
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        int again = open(link, way->then == 'n' ? O_RDONLY | O_NONBLOCK : way->flags & O_PATH ? O_RDONLY : O_PATH);
        check("open again", again < 0 || close(fd));
        fd = again;
    }
    if (way->then == 'r') check("remove", unlink(way->path));
    int open_ = umount2("m", 0) ? errno : 0;
    check("close", close(fd));
    int closed = open_ && umount2("m", 0) ? errno : 0;
    printf("%s: %d, closed %d\n", way->name, open_, closed);
}
/* Takes every mount under /old off, the last one first. */
static void strip(void) {
    static char lines[1 << 16], at[256][256];
    int left = 0;
    for (int round = 0; round < 8; round++) {
        int info = open("/proc/self/mountinfo", O_RDONLY), n = 0;
        size_t got = 0;
        for (ssize_t r; (r = read(info, lines + got, sizeof lines - 1 - got)) > 0;) got += (size_t)r;
        lines[got] = 0;
        close(info);
        for (char *line = strtok(lines, "\n"); line && n < 256; line = strtok(NULL, "\n"))
            if (sscanf(line, "%*d %*d %*s %*s %255s", at[n]) == 1 && !strncmp(at[n], "/old/", 5)) n++;
        left = n;
        if (!n) break;
        while (n-- > 0) umount2(at[n], MNT_DETACH);
    }
    if (left) printf("mounts left under the old root: %d\n", left);
}
/* The mount namespace's old root after pivot_root, with a file opened before
 * the new one was mounted, before it became the root, or since. */
static void old_root(const char *name, const char *path, int flags, int when) {
    pid_t pid = forked();
    if (pid == 0) {
        int fd = -1;
        check("unshare", unshare(CLONE_NEWNS));
        if (path && when == 0) fd = open(path, flags);
        check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
        if (path && when == 1) fd = open(path, flags);
        check("folders", mkdir("m/old", 0755) || mkdir("m/proc", 0755));
        check("proc", mount("/proc", "m/proc", NULL, MS_BIND | MS_REC, NULL));
        check("pivot_root", (int)syscall(SYS_pivot_root, "m", "m/old") || chdir("/"));
        if (path && when == 2) {
            char late[128];
            snprintf(late, sizeof late, "/old%s", path);
            fd = open(late, flags);
        }
        if (path) check("open", fd < 0);
        strip();
        int open_ = umount2("/old", 0) ? errno : 0;
        if (path) check("close", close(fd));
        int closed = open_ && umount2("/old", 0) ? errno : 0;
        printf("the old root, %s, opened %d: %d, closed %d\n", name, when, open_, closed);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
}
static void old_roots(void) {
    /* On the root itself: /tmp may be a mount of its own. */
    char own[] = "/mount-in-use-XXXXXX", file[64], to[64];
    old_root("nothing", NULL, 0, 0);
    if (!mkdtemp(own)) {
        printf("no folder on the root: %d\n", errno);
        return;
    }
    snprintf(file, sizeof file, "%s/kept", own);
    snprintf(to, sizeof to, "%s/to", own);
    check("file", mknod(file, S_IFREG | 0644, 0) || symlink(file, to));
    for (int when = 0; when < 3; when++) {
        old_root("a file", file, O_RDONLY, when);
        old_root("a file as a path", file, O_PATH, when);
        old_root("a folder", "/", O_RDONLY | O_DIRECTORY, when);
        old_root("a symbolic link", to, O_PATH | O_NOFOLLOW, when);
    }
    check("remove", unlink(file) || unlink(to) || rmdir(own));
}
/* A program from the mount, which runs until it is told to end. */
static void program(void) {
    static char bytes[1 << 16];
    static char *const with[] = {"HELD_PROGRAM=1", NULL};
    int gate[2], ready[2], status = 0;
    char c;
    ssize_t n;
    check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
    int from = open("/proc/self/exe", O_RDONLY), to = open("m/program", O_WRONLY | O_CREAT, 0755);
    while ((n = read(from, bytes, sizeof bytes)) > 0) check("copy", write(to, bytes, (size_t)n) != n);
    check("copied", from < 0 || to < 0 || n < 0 || close(from) || close(to));
    check("pipes", pipe(gate) || pipe(ready));
    pid_t pid = forked();
    if (pid == 0) {
        close(gate[1]);
        if (dup2(gate[0], 0) < 0 || dup2(ready[1], 1) < 0) _exit(4);
        execve("m/program", (char *[]){"program", NULL}, with);
        _exit(5);
    }
    close(gate[0]);
    close(ready[1]);
    check("program", pid < 0 || read(ready[0], &c, 1) != 1);
    int open_ = umount2("m", 0) ? errno : 0;
    close(gate[1]);
    close(ready[0]);
    if (waitpid(pid, &status, 0) != pid || status) printf("the program ended with %#x\n", (unsigned)status);
    int closed = open_ && umount2("m", 0) ? errno : 0;
    printf("a program: %d, closed %d\n", open_, closed);
}
/* From a descriptor of a bind mount of /proc, or of a folder in it. */
static void of_proc(void) {
    static const struct { const char *from, *name; } files[] = {
        {"/proc", "uptime"}, {"/proc", "self/stat"}, {"/proc", "self/../uptime"}, {"/proc", "self"},
        {"/proc/self", "stat"}, {"/proc/self", "fd/../stat"},
    };
    static const struct { const char *name; unsigned long long resolve; } walks[] = {
        {"plain", 0}, {"no xdev", RESOLVE_NO_XDEV}, {"no magic links", RESOLVE_NO_MAGICLINKS},
        {"beneath", RESOLVE_BENEATH}, {"in root", RESOLVE_IN_ROOT},
    };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        printf("%s, %s:", files[i].from, files[i].name);
        for (size_t j = 0; j < sizeof walks / sizeof *walks; j++) {
            struct open_how how = {.flags = O_RDONLY, .resolve = walks[j].resolve};
            check("bind", mount(files[i].from, "m", NULL, MS_BIND, NULL));
            int dir = open("m", O_RDONLY | O_DIRECTORY);
            int fd = (int)syscall(SYS_openat2, dir, files[i].name, &how, sizeof how);
            if (fd < 0) printf(" (%d)", errno);
            check("close", close(dir));
            int open_ = umount2("m", 0) ? errno : 0;
            if (fd >= 0) close(fd);
            int closed = open_ && umount2("m", 0) ? errno : 0;
            printf(" %s %d,%d", walks[j].name, open_, closed);
        }
        puts("");
    }
    /* One open to write keeps the mount from becoming read-only too. */
    static const int modes[] = {O_RDONLY, O_WRONLY, O_RDWR, O_PATH};
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) {
        const unsigned long remount = MS_REMOUNT | MS_BIND | MS_RDONLY;
        check("bind", mount("/proc", "m", NULL, MS_BIND, NULL));
        int fd = open("m/self/comm", modes[i]);
        check("comm", fd < 0);
        int open_ = mount(NULL, "m", NULL, remount, NULL) ? errno : 0;
        check("close", close(fd));
        int closed = mount(NULL, "m", NULL, remount, NULL) ? errno : 0;
        fd = open("m/self/comm", O_WRONLY);
        printf("comm %d made read-only: %d, closed %d, then %d\n", (int)i, open_, closed, fd < 0 ? errno : 0);
        if (fd >= 0) close(fd);
        check("umount", umount2("m", 0));
    }
}
/* A mount alone made read-only, or writable again. */
static int remount(const char *at, unsigned long flags) {
    return mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | flags, NULL) ? errno : 0;
}
/* By a walk from the working directory in a bind mount of /proc. */
static void from_cwd(void) {
    static const struct { const char *in, *name; int flags; } files[] = {
        {"m", "uptime", O_RDONLY}, {"m", "self/stat", O_RDONLY}, {"m", "self/comm", O_WRONLY}, {"m", "self/comm", O_RDWR},
        {"m/self", "comm", O_WRONLY}, {"m/self", "../self/comm", O_WRONLY},
    };
    static const struct { const char *name; unsigned long long resolve; } walks[] = {
        {"plain", 0}, {"no xdev", RESOLVE_NO_XDEV}, {"no magic links", RESOLVE_NO_MAGICLINKS},
        {"beneath", RESOLVE_BENEATH}, {"in root", RESOLVE_IN_ROOT},
    };
    int home = open(".", O_RDONLY | O_DIRECTORY);
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        printf("in %s, %s %d:", files[i].in, files[i].name, files[i].flags);
        for (size_t j = 0; j < sizeof walks / sizeof *walks; j++) {
            struct open_how how = {.flags = (unsigned)files[i].flags, .resolve = walks[j].resolve};
            check("bind", mount("/proc", "m", NULL, MS_BIND, NULL) || chdir(files[i].in));
            int fd = (int)syscall(SYS_openat2, AT_FDCWD, files[i].name, &how, sizeof how);
            if (fd < 0) printf(" (%d)", errno);
            check("home", fchdir(home));
            int only = remount("m", MS_RDONLY), off = umount2("m", 0) ? errno : 0;
            if (fd >= 0) close(fd);
            int closed = off && umount2("m", 0) ? errno : 0;
            printf(" %s %d,%d,%d", walks[j].name, only, off, closed);
        }
        puts("");
    }
    close(home);
}
/* Which mount a file of /proc is on that a process opens for writing by a
 * descriptor from before it had a mount namespace of its own: the one of the
 * old namespace, which its parent is in, or the copy in the new one. */
static void between_namespaces(void) {
    static const struct { const char *name, *first; int flags; char then; } opens[] = {
        {"read, by its link", "self/comm", O_RDONLY, 'l'},
        {"a path, by its link", "self/comm", O_PATH, 'l'},
        {"written, by its link", "self/comm", O_WRONLY, 'l'},
        {"from its folder", ".", O_RDONLY | O_DIRECTORY, 'f'},
        {"from its folder as a path", ".", O_PATH, 'f'},
        {"from its folder, no xdev", ".", O_RDONLY | O_DIRECTORY, 'x'},
        {"by its place", ".", O_PATH, 'p'},
        {"in the working directory", ".", O_PATH, 'c'},
    };
    /* By a path from the root, as a folder from before is in the old namespace. */
    char here[200], bound[210];
    check("here", !getcwd(here, sizeof here));
    snprintf(bound, sizeof bound, "%s/m", here);
    for (size_t i = 0; i < 2 * sizeof opens / sizeof *opens; i++) {
        const char *at = i % 2 ? bound : "/proc";
        size_t k = i / 2;
        int in[2], out[2], got[2] = {-1, -1}, status = 0;
        char c = 0;
        check("bind", mount("/proc", "m", NULL, MS_BIND, NULL) || pipe(in) || pipe(out));
        pid_t pid = forked();
        if (pid == 0) {
            char path[240];
            snprintf(path, sizeof path, "%s/%s", at, opens[k].first);
            int first = open(path, opens[k].flags), fd = -1;
            close(in[1]);
            if (opens[k].then == 'c') check("chdir", chdir(at));
            check("unshare", first < 0 || unshare(CLONE_NEWNS));
            if (opens[k].then == 'l') {
                snprintf(path, sizeof path, "/proc/self/fd/%d", first);
                fd = open(path, O_WRONLY);
            } else if (opens[k].then == 'f') {
                fd = openat(first, "self/comm", O_WRONLY);
            } else if (opens[k].then == 'x') {
                struct open_how how = {.flags = O_WRONLY, .resolve = RESOLVE_NO_XDEV};
                fd = (int)syscall(SYS_openat2, first, "self/comm", &how, sizeof how);
            } else if (opens[k].then == 'p') {
                snprintf(path, sizeof path, "%s/self/comm", at);
                fd = open(path, O_WRONLY);
            } else {
                fd = open("self/comm", O_WRONLY);
            }
            check("open", fd < 0 || close(first) || chdir("/"));
            fflush(stdout);
            got[0] = remount(at, MS_RDONLY);
            if (write(out[1], got, sizeof *got) < 0 || read(in[0], &c, 1) != 1) _exit(1);
            close(fd);
            got[0] = remount(at, MS_RDONLY);
            if (write(out[1], got, sizeof *got) < 0 || read(in[0], &c, 1) != 1) _exit(1);
            _exit(0);
        }
        close(in[0]);
        close(out[1]);
        printf("%s, %s:", i % 2 ? "m" : at, opens[k].name);
        for (int round = 0; round < 2; round++) {
            if (read(out[0], got, sizeof *got) != sizeof *got) printf(" (gone)");
            got[1] = remount(at, MS_RDONLY);
            printf(" %s own %d, old %d", round ? "closed" : "open", got[0], got[1]);
            if (remount(at, 0)) printf(" (%d)", errno);
            if (write(in[1], &c, 1) != 1) printf(" (left)");
        }
        puts("");
        if (waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
        close(in[1]);
        close(out[0]);
        check("umount", umount2("m", 0));
    }
}
/* The one mount that a walk ends on tells whether an open may write, and
 * counts it: the old namespace's for a walk from a folder of that, the new
 * one's for a path, whichever of the two is read-only. */
static void one_mount(void) {
    static const struct { const char *folder, *name; unsigned long long resolve; } ways[] = {
        {".", "self/comm", 0}, {".", "self/../self/comm", 0}, {".", "self/comm", RESOLVE_NO_MAGICLINKS},
        {".", "self/comm", RESOLVE_BENEATH}, {".", "self/comm", RESOLVE_IN_ROOT}, {".", "/self/comm", RESOLVE_IN_ROOT},
        {".", "../self/comm", RESOLVE_IN_ROOT}, {"self", "../self/comm", 0}, {"self", "/comm", RESOLVE_IN_ROOT},
        {".", "self/root/proc/self/comm", 0}, {".", "/proc/self/comm", 0}, {"self/comm", NULL, 0},
    };
    static const char *const only[] = {"none", "old", "own"};
    char here[200], bound[210];
    check("here", !getcwd(here, sizeof here));
    snprintf(bound, sizeof bound, "%s/m", here);
    for (size_t i = 0; i < 6 * sizeof ways / sizeof *ways; i++) {
        const char *at = i % 2 ? bound : "/proc";
        size_t shut = i / 2 % 3, k = i / 6;
        /* Not through a link out of a bind mount (limitations.md). */
        if (i % 2 && ways[k].name && strstr(ways[k].name, "root/")) continue;
        int in[2], out[2], got[2] = {-1, -1}, status = 0;
        char c = 0;
        check("bind", mount("/proc", "m", NULL, MS_BIND, NULL) || pipe(in) || pipe(out));
        check("old", remount(at, shut == 1 ? MS_RDONLY : 0));
        pid_t pid = forked();
        if (pid == 0) {
            char path[240];
            snprintf(path, sizeof path, "%s/%s", at, ways[k].folder);
            int first = open(path, O_RDONLY);
            close(in[1]);
            check("unshare", first < 0 || unshare(CLONE_NEWNS) || remount(at, shut == 2 ? MS_RDONLY : 0));
            struct open_how how = {.flags = O_WRONLY, .resolve = ways[k].resolve};
            snprintf(path, sizeof path, "/proc/self/fd/%d", first);
            int fd = (int)syscall(SYS_openat2, first, ways[k].name ? ways[k].name : path, &how, sizeof how);
            got[0] = fd < 0 ? errno : 0;
            got[1] = remount(at, MS_RDONLY);
            fflush(stdout);
            if (write(out[1], got, sizeof got) < 0 || read(in[0], &c, 1) != 1) _exit(1);
            _exit(0);
        }
        close(in[0]);
        close(out[1]);
        if (read(out[0], got, sizeof got) != sizeof got) printf("(gone) ");
        printf("%s from %s, %s %#llx, read-only %s: open %d", i % 2 ? "m" : at, ways[k].folder,
               ways[k].name ? ways[k].name : "its link", ways[k].resolve, only[shut], got[0]);
        printf(", own %d, old %d\n", got[1], remount(at, MS_RDONLY));
        if (write(in[1], &c, 1) != 1) printf("(left)\n");
        if (waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
        close(in[1]);
        close(out[0]);
        check("again", remount(at, 0) || umount2("m", 0));
    }
}
/* On a read-only mount: names as long as may be and longer, and as many links
 * as are followed and more, to a file to make, to a folder it is in, and to
 * another link past that. */
static void long_walks(void) {
    static const char *const ways[] = {"n39", "n40", "n40/", "d39/new", "d40/new", "d40/new/", "d38/leaf", "d39/leaf"};
    char name[300];
    printf("long names:");
    for (int length = 255; length < 257; length++) {
        for (int slash = 0; slash < 2; slash++) {
            memset(name, 'l', (size_t)length);
            strcpy(name + length, slash ? "/" : "");
            int fd = open(name, O_WRONLY | O_CREAT, 0600);
            printf(" %d%s %d", length, slash ? "/" : "", fd < 0 ? errno : 0);
        }
    }
    printf("\nmany links:");
    for (size_t k = 0; k < sizeof ways / sizeof *ways; k++) {
        int fd = open(ways[k], O_WRONLY | O_CREAT, 0600);
        printf(" %s %d", ways[k], fd < 0 ? errno : 0);
    }
    printf("\n");
}
/* Makes the links of `long_walks`, or removes them. */
static int many_links(int make) {
    char name[8], text[8];
    int bad = make && (mkdir("d", 0700) || symlink("new", "d/leaf"));
    for (int i = 0; i < 41; i++) {
        for (const char *kind = "nd"; *kind; kind++) {
            snprintf(name, sizeof name, "%c%d", *kind, i);
            snprintf(text, sizeof text, "%c%d", *kind, i - 1);
            bad |= make ? symlink(i ? text : *kind == 'n' ? "new" : "d", name) : unlink(name);
        }
    }
    return bad || (!make && (unlink("d/leaf") || rmdir("d")));
}
/* What a walk fails with before the last name of a file to make comes before
 * the read-only mount. */
static void walks_that_fail(void) {
    static const char *const names[] = {"new", "absent/child", "absent/a/b", "file/child", "loop", "to-new", "to-absent",
                                        "loop/", "new/", "file/", "absent/new/", "to-slash", "."};
    char own[] = "/mount-in-use-XXXXXX";
    int made = mkdtemp(own) != NULL, status = 0;
    if (!made) printf("no folder on the root: %d\n", errno);
    for (int i = 0; i < 2; i++) {
        const char *at = i ? own : "m";
        if (i ? !made : mount("t", "m", "tmpfs", 0, NULL)) continue;
        pid_t pid = forked();
        if (pid == 0) {
            check("names", unshare(CLONE_NEWNS) || chdir(at) || mknod("file", S_IFREG | 0644, 0));
            check("links", symlink("loop", "loop") || symlink("new", "to-new") || symlink("absent/child", "to-absent") ||
                           symlink("file/", "to-slash") || many_links(1));
            /* Of the root itself, by the path that leads to its mount. */
            check("read-only", remount(i ? "/" : "../m", MS_RDONLY));
            printf("made on %s:", i ? "the root" : "m");
            for (size_t k = 0; k < sizeof names / sizeof *names; k++) {
                int fd = open(names[k], O_WRONLY | O_CREAT, 0600);
                printf(" %s %d", names[k], fd < 0 ? errno : 0);
            }
            int fd = open("/mount-in-use-absent/child", O_WRONLY | O_CREAT, 0600);
            printf(", by a path %d\n", fd < 0 ? errno : 0);
            long_walks();
            fflush(stdout);
            check("writable", remount(i ? "/" : "../m", 0));
            check("clear", unlink("file") || unlink("loop") || unlink("to-new") || unlink("to-absent") || unlink("to-slash") ||
                           many_links(0));
            fflush(stdout);
            _exit(0);
        }
        if (waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
        if (!i) check("umount", umount2("m", 0));
    }
    if (made) check("remove", rmdir(own));
}
/* An open of a message queue by its path, on a bind mount of /dev/mqueue that is
 * read-only (/dev/mqueue itself is not remounted here yet, limitations.md):
 * which of them are refused, and that those neither make nor empty a queue. */
static void queues(void) {
    static const struct { const char *what; int there, flags; } asked[] = {
        {"new, to read", 0, O_RDONLY | O_CREAT},      {"new, to write", 0, O_WRONLY | O_CREAT},
        {"new, alone", 0, O_RDONLY | O_CREAT | O_EXCL}, {"absent", 0, O_WRONLY},
        {"there, to read", 1, O_RDONLY},              {"there, or made", 1, O_RDONLY | O_CREAT},
        {"there, alone", 1, O_RDONLY | O_CREAT | O_EXCL}, {"there, to write", 1, O_WRONLY},
        {"there, to do both", 1, O_RDWR},             {"there, for neither", 1, 3},
        {"there, emptied", 1, O_RDONLY | O_TRUNC},    {"there, written and emptied", 1, O_WRONLY | O_TRUNC},
        {"there, a folder", 1, O_WRONLY | O_DIRECTORY},
    };
    char here[200], bound[210];
    check("here", !getcwd(here, sizeof here));
    snprintf(bound, sizeof bound, "%s/m", here);
    for (int i = 0; i < 2; i++) {
        const char *at = bound, *user = i ? "a user" : "root";
        char there[240], new[240];
        struct stat status;
        check("bind", mount("/dev/mqueue", "m", NULL, MS_BIND, NULL));
        /* A queue outlives its process: names of this run's own, and none that
         * a run that was cut off left. */
        snprintf(there, sizeof there, "%s/mount-in-use-there-%d", at, (int)getpid());
        snprintf(new, sizeof new, "%s/mount-in-use-new-%d", at, (int)getpid());
        unlink(there);
        unlink(new);
        int held = open(there, O_RDONLY | O_CREAT | O_EXCL, 0600);
        check("a queue", held < 0);
        printf("queues for %s, read-only: %d\n", user, remount(at, MS_RDONLY));
        pid_t pid = forked();
        if (pid == 0) {
            if (i) check("a user", setgid(65534) || setuid(65534));
            for (size_t k = 0; k < sizeof asked / sizeof *asked; k++) {
                int fd = open(asked[k].there ? there : new, asked[k].flags, 0600);
                printf("%s, %s: %d", user, asked[k].what, fd < 0 ? errno : 0);
                check(", held", fstat(held, &status));
                printf(", its size %d\n", (int)status.st_size);
                if (fd >= 0) close(fd);
            }
            fflush(stdout);
            _exit(0);
        }
        int ended = 0;
        if (waitpid(pid, &ended, 0) != pid || ended) printf("a child ended with %#x\n", (unsigned)ended);
        for (int k = 0; k < 3; k++) {
            static const int flags[] = {O_RDONLY, O_WRONLY, O_RDONLY | O_TRUNC};
            char link[40];
            snprintf(link, sizeof link, "/proc/self/fd/%d", held);
            int fd = open(link, flags[k]);
            printf("by its link, %#o: %d", (unsigned)flags[k], fd < 0 ? errno : 0);
            check(", held", fstat(held, &status));
            printf(", its size %d\n", (int)status.st_size);
            if (fd >= 0) close(fd);
        }
        check("close", close(held));
        printf("writable again: %d", remount(at, 0));
        printf(", the new one %d", stat(new, &status) ? errno : 0);
        unlink(new);
        printf(", removed %d\n", unlink(there) ? errno : 0);
        check("umount", umount2("m", 0));
    }
}
/* Opens of files that are there on a read-only mount, by a name, a symbolic
 * link and a descriptor's: which are refused, and that those change nothing. */
static void refused_opens(void) {
    static const struct { const char *at, *source, *name; } files[] = {
        {"m", NULL, "file"}, {"m", "/proc", "sys/kernel/hostname"}, {"m", NULL, "fifo"},
    };
    static const int more[] = {0, O_CREAT, O_TRUNC, O_CREAT | O_TRUNC, O_CREAT | O_EXCL, O_CREAT | O_EXCL | O_TRUNC};
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        char path[80], link[40];
        const char *source = files[i].source;
        check("a mount", source ? mount(source, "m", NULL, MS_BIND, NULL) : mount("t", "m", "tmpfs", 0, NULL));
        snprintf(path, sizeof path, "m/%s", files[i].name);
        if (!strcmp(files[i].name, "fifo")) check("fifo", mkfifo(path, 0600));
        if (!strcmp(files[i].name, "file")) {
            int fd = open(path, O_WRONLY | O_CREAT, 0600);
            check("bytes", write(fd, "bytes", 5) != 5 || close(fd));
        }
        int held = open(path, i == 2 ? O_RDWR : O_RDONLY);
        snprintf(link, sizeof link, "/proc/self/fd/%d", held);
        check("a link", symlink(path, "to-it") || remount("m", MS_RDONLY));
        const char *ways[] = {path, "to-it", link}, *const names[] = {"its name", "a symbolic link", "its descriptor"};
        for (size_t way = 0; way < 3; way++) {
            printf("%s by %s:", files[i].name, names[way]);
            for (size_t k = 0; k < sizeof more / sizeof *more; k++) {
                for (int access = 0; access < 3; access++) {
                    int fd = open(ways[way], more[k] | access | O_NONBLOCK, 0600);
                    printf("%s%d", access ? "/" : " ", fd < 0 ? errno : 0);
                    if (fd >= 0) close(fd);
                }
            }
            struct stat status = {0};
            check("held", fstat(held, &status));
            printf(", size %d\n", (int)status.st_size);
        }
        check("done", close(held) || unlink("to-it") || umount2("m", 0));
    }
}
/* Makes the mount `at` read-only, or writable, by its own flags. */
static int flagged(const char *at, unsigned long flags) {
    return mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | flags, NULL) ? errno : 0;
}
/* A mount that is read-only already, with a writer from when it became so with
 * its file system still writable, asked again; and what a queue's name with a
 * slash after it gives. */
static void asked_again(void) {
    /* struct mount_attr of mount_setattr(2), 442: MOUNT_ATTR_RDONLY to set. */
    unsigned long long attr[4] = {1};
    check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
    int fd = open("m/f", O_WRONLY | O_CREAT, 0600);
    printf("read-only with a writer: %d", remount("m", MS_RDONLY));
    printf(", its flag alone %d", mount(NULL, "m", NULL, MS_REMOUNT | MS_RDONLY, "rw") ? errno : 0);
    printf(", again %d", remount("m", MS_RDONLY));
    printf(", by its attributes %d\n", syscall(442, AT_FDCWD, "m", 0, attr, sizeof attr) ? errno : 0);
    check("umount", close(fd) || umount2("m", 0));
    char path[80];
    check("bind", mount("/dev/mqueue", "m", NULL, MS_BIND, NULL));
    snprintf(path, sizeof path, "m/mount-in-use-slash-%d", (int)getpid());
    unlink(path);
    int queue = open(path, O_RDONLY | O_CREAT | O_EXCL, 0600);
    check("queue", queue < 0 || close(queue) || remount("m", MS_RDONLY));
    size_t end = strlen(path);
    printf("a queue's name:");
    for (int i = 0; i < 3; i++) {
        strcpy(path + end, i == 2 ? "/." : i ? "/" : "");
        int to_write = open(path, O_WRONLY), wrote = to_write < 0 ? errno : 0;
        int to_empty = open(path, O_RDONLY | O_TRUNC), emptied = to_empty < 0 ? errno : 0;
        printf(" %d/%d", wrote, emptied);
        close(to_write);
        close(to_empty);
    }
    printf("\n");
    path[end] = 0;
    check("removed", remount("m", 0) || unlink(path) || umount2("m", 0));
    /* Through /dev/fd, which leads there. */
    check("proc", mount("proc", "/proc", "proc", 0, NULL));
    static const char *const folders[] = {"/proc/self/fd", "/dev/fd", "/dev/fd/", "/dev/fd/.", "/dev/fd/..", "/proc/.."};
    for (int i = 0; i < 6; i++) {
        int folder = open(folders[i], O_RDONLY | O_DIRECTORY);
        int busy = umount2("/proc", 0) ? errno : 0;
        printf("%s: opened %d, unmounted %d\n", folders[i], folder < 0 ? errno : 0, busy);
        close(folder);
        if (!busy) check("proc", mount("proc", "/proc", "proc", 0, NULL));
    }
    static const char *const links[] = {"/proc/self/fd/0", "/dev/fd/0", "/dev/fd/./0"};
    for (int i = 0; i < 3; i++) {
        int link = open(links[i], O_PATH | O_NOFOLLOW), busy = umount2("/proc", 0) ? errno : 0;
        printf("%s as a link: opened %d, unmounted %d\n", links[i], link < 0 ? errno : 0, busy);
        close(link);
        if (!busy) check("proc", mount("proc", "/proc", "proc", 0, NULL));
    }
    char shared[80];
    snprintf(shared, sizeof shared, "/proc/../dev/shm/mount-in-use-%d", (int)getpid());
    const char *const files[] = {"/dev/fd/../comm", shared};
    for (int i = 0; i < 2; i++) {
        int file = open(files[i], O_WRONLY | O_CREAT, 0600), failed = file < 0 ? errno : 0;
        int with = flagged("/proc", MS_RDONLY);
        close(file);
        int without = flagged("/proc", MS_RDONLY), again = open(files[i], O_WRONLY);
        printf("%s: opened %d, /proc read-only %d, closed %d", i ? "/proc/../dev/shm" : files[i], failed, with, without);
        printf(", opened again %d\n", again < 0 ? errno : 0);
        close(again);
        check("writable", flagged("/proc", 0));
    }
    check("remove", unlink(shared));
    /* Below a new root it is the /proc there that the link leads to. */
    check("root", mount("t", "m", "tmpfs", 0, NULL) || mkdir("m/dev", 0755) || mkdir("m/proc", 0755) ||
                      mount("/dev", "m/dev", NULL, MS_BIND, NULL) || mount("proc", "m/proc", "proc", 0, NULL));
    int ready[2], gate[2], status = 0;
    char c = 0;
    check("pipes", pipe(ready) || pipe(gate));
    pid_t pid = forked();
    if (pid == 0) {
        close(gate[1]);
        if (chroot("m") || chdir("/")) _exit(1);
        int folder = open("/dev/fd", O_RDONLY | O_DIRECTORY);
        if (write(ready[1], &c, 1) != 1 || folder < 0 || read(gate[0], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    close(ready[1]);
    close(gate[0]);
    check("ready", read(ready[0], &c, 1) != 1);
    int outside = umount2("/proc", 0) ? errno : 0, inside = umount2("m/proc", 0) ? errno : 0;
    printf("/dev/fd below a new root: /proc unmounted %d, the one there %d\n", outside, inside);
    check("let go", write(gate[1], &c, 1) != 1);
    check("child", waitpid(pid, &status, 0) != pid || status);
    close(ready[0]);
    close(gate[1]);
    check("umount", (outside && umount2("/proc", 0)) || (inside && umount2("m/proc", 0)) || umount2("m/dev", 0) ||
                        umount2("m", 0));
}
/* A terminal keeps the mount in use that its master was opened on, opened by
 * its name or by the master. */
static void terminals(void) {
    for (int by_name = 0; by_name < 2; by_name++) {
        check("bind", mount("/dev/pts", "m", NULL, MS_BIND, NULL));
        int master = open("m/ptmx", O_RDWR | O_NOCTTY), zero = 0, number = -1;
        /* TIOCSPTLCK, TIOCGPTN and TIOCGPTPEER. */
        check("master", master < 0 || ioctl(master, 0x40045431, &zero) || ioctl(master, 0x80045430, &number));
        char name[32];
        snprintf(name, sizeof name, "m/%d", number);
        int terminal = by_name ? open(name, O_RDWR | O_NOCTTY) : ioctl(master, 0x5441, O_RDWR | O_NOCTTY);
        int failed = terminal < 0 ? errno : 0;
        close(master);
        int with = umount2("m", 0) ? errno : 0;
        close(terminal);
        int without = with && umount2("m", 0) ? errno : 0;
        printf("a terminal by its %s: opened %d, unmounted %d, closed %d\n", by_name ? "name" : "master", failed, with,
               without);
    }
}
/* Such a terminal of a master is on its master's mount, not on what is at the
 * place of that by then: a second mount there, one on the terminal's own name,
 * or the copy of another namespace. */
static void terminals_since(void) {
    static const char *const since[] = {"a mount above", "a mount on its name", "a new namespace"};
    int over = open("over", O_WRONLY | O_CREAT, 0600);
    check("a file", over < 0 || close(over));
    for (int i = 0; i < 3; i++) {
        check("bind", mount("/dev/pts", "m", NULL, MS_BIND, NULL));
        int master = open("m/ptmx", O_RDWR | O_NOCTTY), zero = 0, number = -1;
        check("master", master < 0 || ioctl(master, 0x40045431, &zero) || ioctl(master, 0x80045430, &number));
        char other[32] = "m";
        if (i == 1) snprintf(other, sizeof other, "m/%d", number);
        int ready[2], gate[2], status = 0;
        char c = 0;
        check("pipes", pipe(ready) || pipe(gate));
        pid_t child = i == 2 ? forked() : 0;
        if (child == 0) {
            if (i == 2) check("namespace", unshare(CLONE_NEWNS));
            else check("bind", mount(i ? "over" : "/dev/pts", other, NULL, MS_BIND, NULL));
            int terminal = ioctl(master, 0x5441, O_RDWR | O_NOCTTY), failed = terminal < 0 ? errno : 0;
            struct statfs on = {0};
            int told = fstatfs(terminal, &on) ? errno : 0;
            int gone = umount2(other, 0) ? errno : 0;
            printf("a terminal by its master after %s: opened %d, statfs %d %#lx, that unmounted %d\n", since[i], failed,
                   told, (unsigned long)on.f_type, gone);
            if (gone) check("detach", umount2(other, MNT_DETACH));
            fflush(stdout);
            close(master);
            if (i == 2) {
                /* Its terminal alone is on the first namespace's mount. */
                close(gate[1]);
                _exit(write(ready[1], &c, 1) != 1 || read(gate[0], &c, 1) != 1);
            }
            for (int end = 0; end < 2; end++) {
                close(ready[end]);
                close(gate[end]);
            }
            int with = umount2("m", 0) ? errno : 0;
            close(terminal);
            printf("the master's own unmounted %d, closed %d\n", with, with && umount2("m", 0) ? errno : 0);
            continue;
        }
        close(ready[1]);
        close(gate[0]);
        check("its terminal", read(ready[0], &c, 1) != 1);
        close(master);
        int with = umount2("m", 0) ? errno : 0;
        check("let go", write(gate[1], &c, 1) != 1);
        check("wait", waitpid(child, &status, 0) != child || status);
        printf("the master's own unmounted %d, closed %d\n", with, with && umount2("m", 0) ? errno : 0);
        close(ready[0]);
        close(gate[1]);
    }
    check("remove", unlink("over"));
}
/* Whether the process comes to sleep, as in an open that waits. */
static int comes_to_wait(pid_t pid) {
    char path[40], line[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    int asleep = 0;
    for (int i = 0; i < 2000 && asleep < 20; i++) {
        int fd = open(path, O_RDONLY);
        ssize_t n = read(fd, line, sizeof line - 1);
        close(fd);
        line[n > 0 ? n : 0] = 0;
        char *end = strrchr(line, ')');
        asleep = end && end[1] && end[2] == 'S' ? asleep + 1 : 0;
        usleep(1000);
    }
    return asleep == 20;
}
/* An open of a FIFO that waits for the other end holds the FIFO the name led
 * to, whatever becomes of the name. */
static void waiting_fifos(void) {
    static const struct { const char *name; int removed, replaced, opened; } waits[] = {
        {"waits", 0, 0, 0},           {"waits, removed", 1, 0, 0},       {"waits, replaced", 1, 1, 0},
        {"open", 0, 0, 1},            {"open, removed as it waited", 1, 0, 1}, {"open, replaced as it waited", 1, 1, 1},
    };
    for (size_t i = 0; i < 2 * sizeof waits / sizeof *waits; i++) {
        int flags = i % 2 ? O_WRONLY : O_RDONLY, ready[2], gate[2], other = -1, status = 0;
        size_t k = i / 2;
        char c = 0;
        check("tmpfs", mount("t", "m", "tmpfs", 0, NULL) || mkfifo("m/fifo", 0644) || link("m/fifo", "m/other"));
        check("pipes", pipe(ready) || pipe(gate));
        pid_t pid = forked();
        if (pid == 0) {
            close(gate[1]);
            int fd = open("m/fifo", flags);
            if (write(ready[1], &c, 1) != 1 || fd < 0 || read(gate[0], &c, 1) != 1) _exit(1);
            close(fd);
            if (write(ready[1], &c, 1) != 1 || read(gate[0], &c, 1) != 1) _exit(1);
            _exit(0);
        }
        close(ready[1]);
        close(gate[0]);
        if (!comes_to_wait(pid)) {
            /* The name would change before the open, and both ends wait. */
            printf("a fifo %d %s: no open that waits\n", flags, waits[k].name);
            kill(pid, SIGKILL);
            exit(1);
        }
        if (waits[k].removed) check("remove", unlink("m/fifo"));
        if (waits[k].replaced) check("replace", mkfifo("m/fifo", 0600));
        if (waits[k].opened) {
            other = open("m/other", flags == O_RDONLY ? O_WRONLY : O_RDONLY);
            check("the other end", other < 0 || read(ready[0], &c, 1) != 1 || close(other));
        }
        /* The removed one has no name left then. */
        check("other name", unlink("m/other"));
        int whole = mount(NULL, "m", NULL, MS_REMOUNT | MS_RDONLY, NULL) ? errno : 0;
        int off = umount2("m", 0) ? errno : 0;
        if (waits[k].opened) {
            check("let go", write(gate[1], &c, 1) != 1 || read(ready[0], &c, 1) != 1);
            int then = mount(NULL, "m", NULL, MS_REMOUNT | MS_RDONLY, NULL) ? errno : 0;
            printf("a fifo %d %s: read-only %d, umount %d, closed %d", flags, waits[k].name, whole, off, then);
            check("end", write(gate[1], &c, 1) != 1);
        } else {
            printf("a fifo %d %s: read-only %d, umount %d", flags, waits[k].name, whole, off);
            check("kill", kill(pid, SIGKILL));
        }
        if (waitpid(pid, &status, 0) != pid || (waits[k].opened && status)) printf(" (%#x)", (unsigned)status);
        printf(", over %d\n", off && umount2("m", 0) ? errno : 0);
        close(ready[0]);
        close(gate[1]);
    }
}

int main(void) {
    char c, dir[] = "/tmp/mount-in-use-XXXXXX";
    alarm(60);
    if (getenv("HELD_PROGRAM")) return write(1, "x", 1) != 1 || read(0, &c, 1) != 0;
    /* A child that is gone fails its check, and no signal ends this one. */
    signal(SIGPIPE, SIG_IGN);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    /* Open to all, as a user comes to a queue through it. */
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir)) return 1;
    check("folder", mkdir("m", 0755) || symlink("m/f", "to-f") || symlink("m/new", "to-new"));
    for (size_t i = 0; i < sizeof ways / sizeof *ways; i++) in_use(&ways[i]);
    program();
    of_proc();
    from_cwd();
    between_namespaces();
    one_mount();
    walks_that_fail();
    queues();
    refused_opens();
    asked_again();
    terminals();
    terminals_since();
    waiting_fifos();
    old_roots();
    if (unlink("to-f") || unlink("to-new") || rmdir("m") || chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    puts("done");
    return 0;
}
