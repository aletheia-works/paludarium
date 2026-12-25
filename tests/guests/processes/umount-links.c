/* umount2 of a mount named by a link in /proc: a working directory's, a
   root's and a descriptor's. All of it is in a mount namespace of its own, so
   it needs CAP_SYS_ADMIN. Each result is 0 or the errno, then whether the
   mount is still there. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char base[] = "/tmp/umount-links-XXXXXX";
static char point[64], file[64], link_[64];
static int failed(long r) { return r < 0 ? errno : 0; }
static void need(long r, const char *what) {
    if (r < 0) {
        printf("%s: %s\n", what, strerror(errno));
        exit(1);
    }
}
/* How many mounts there are on `place`. */
static int mounts(const char *place) {
    char line[1024], at[256];
    int n = 0;
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %*s %255s", at) == 1) n += !strcmp(at, place);
    if (f) fclose(f);
    return n;
}
static const struct {
    const char *name;
    int flags;
} ways[] = {{"plain", 0},
            {"nofollow", UMOUNT_NOFOLLOW},
            {"expire", MNT_EXPIRE},
            {"nofollow detach", UMOUNT_NOFOLLOW | MNT_DETACH},
            {"detach", MNT_DETACH}};
/* Unmounts by `path` each way, `place` being where the mount is. */
static void by(const char *label, const char *path, const char *place) {
    printf("%s:", label);
    for (int i = 0; i < 5; i++) {
        int result = failed(umount2(path, ways[i].flags));
        printf(" %s=%d", ways[i].name, result);
        printf(" %d", mounts(place));
    }
    printf("\n");
}
static void mounted(void) {
    need(mount("none", point, "tmpfs", 0, NULL), "tmpfs");
    char below[80];
    snprintf(below, sizeof below, "%s/below", point);
    need(mkdir(below, 0755), "below");
}
static void away(const char *place) {
    while (mounts(place)) need(umount2(place, MNT_DETACH), "away");
}
static void descriptor(const char *label, const char *path, int flags, const char *place) {
    char name[64];
    int fd = open(path, flags);
    need(fd, path);
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    by(label, name, place);
    printf("  once more=%d\n", failed(umount2(name, MNT_DETACH)));
    close(fd);
    away(place);
}

/* Keeps CAP_SYS_ADMIN and those in `more` only, as user `user`. */
static void lower(int user, unsigned more) {
    struct {
        unsigned version;
        int pid;
    } head = {0x20080522, 0};
    struct {
        unsigned effective, permitted, inheritable;
    } sets[2] = {{1u << 21 | more, 1u << 21 | more, 0}, {0, 0, 0}};
    need(prctl(PR_SET_KEEPCAPS, 1), "keep");
    if (user) need(syscall(SYS_setresuid, user, user, user), "setresuid");
    need(syscall(SYS_capset, &head, sets), "capset");
}
/* Which of the test's files `path` is, by what it holds. */
static void holds(const char *path) {
    char text[16] = "";
    int fd = open(path, O_RDONLY);
    ssize_t n = fd < 0 ? -1 : read(fd, text, 15);
    printf(" %s", n < 0 ? strerror(errno) : !strncmp(text, "\177ELF", 4) ? "program" : text);
    if (fd >= 0) close(fd);
}
static void write_file(const char *path, const char *text) {
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    need(fd, path);
    need(write(fd, text, strlen(text)), path);
    close(fd);
}
static int bound(const char *from, const char *to) { return failed(mount(from, to, NULL, MS_BIND, NULL)); }
/* Copies of the mount this program is on, its name removed: what each is, and
   whether it can be attached to `target`. */
static void copies(const char *target) {
    char pid[64], link_to[64], name[256], magic[4] = "";
    snprintf(pid, sizeof pid, "/proc/%d/exe", getpid());
    const char *of[] = {"/proc/self/exe", pid, "/proc/self/exe/", "/proc/self/exe/x"};
    for (int which = 0; which < 4; which++) {
        int tree = syscall(428, AT_FDCWD, of[which], 1);
        printf(" copy=%d", failed(tree));
        if (tree < 0) continue;
        snprintf(link_to, sizeof link_to, "/proc/self/fd/%d", tree);
        ssize_t n = readlink(link_to, name, sizeof name - 1);
        name[n < 0 ? 0 : n] = 0;
        int file = open(link_to, O_RDONLY);
        int got = failed(read(file, magic, 4));
        printf(" [%s] open=%d", name, failed(file));
        printf(" read=%d %d", got, !memcmp(magic, "\177ELF", 4));
        struct stat was, is;
        need(stat("/proc/self/exe", &was), "exe");
        need(fstat(tree, &is), "copy");
        printf(" same=%d links=%d", was.st_ino == is.st_ino, (int)is.st_nlink);
        int again = syscall(428, tree, "", AT_EMPTY_PATH | 1);
        printf(" again=%d", failed(again));
        if (again >= 0) close(again);
        printf(" attach=%d", failed(syscall(429, tree, "", AT_FDCWD, target, 4)));
        close(file);
        close(tree);
    }
    printf(" recursive=%d", failed(syscall(428, AT_FDCWD, of[0], 0x8000 | 1)));
    printf(" namespace=%d", failed(syscall(428, AT_FDCWD, of[0], 2)));
}
/* What this program is after it ran from `path`: its `exe` link as the source
   of a bind, with its name there, gone, and taken by another file. */
/* What the link to the program and its first mapping read, without `path`,
   the directory all is in. */
static void named(const char *when, const char *path) {
    char line[512], name[256] = "";
    ssize_t n = readlink("/proc/self/exe", name, sizeof name - 1);
    name[n < 0 ? 0 : n] = 0;
    size_t skip = strlen(path);
    printf(" %s [%s]", when, !strncmp(name, path, skip) ? name + skip : "elsewhere");
    FILE *maps = fopen("/proc/self/maps", "r");
    while (maps && fgets(line, sizeof line, maps))
        if (strchr(line, '/')) {
            line[strcspn(line, "\n")] = 0;
            char *at = strchr(line, '/');
            printf(" [%s]", !strncmp(at, path, skip) ? at + skip : "elsewhere");
            break;
        }
    if (maps) fclose(maps);
}
/* As the program at `path`/d/prog: covers it, runs itself by a link, and tells
   its name as the name changes in the way `change` once nothing covers it. */
static int as_covered(int argc, char **argv) {
    const char *path = argv[2], *how = argv[3], *change = argv[4];
    char program[128], other[128], moved[128], directory[128], left[128];
    snprintf(program, sizeof program, "%s/d/prog", path);
    snprintf(other, sizeof other, "%s/other", path);
    snprintf(moved, sizeof moved, "%s/new", path);
    snprintf(directory, sizeof directory, "%s/d", path);
    snprintf(left, sizeof left, "%s/e", path);
    if (argc == 5) {
        char *const next[] = {argv[0], argv[1], argv[2], argv[3], argv[4], "run", NULL}, *const none[] = {NULL};
        int fd = open("/proc/self/exe", O_RDONLY);
        need(fd, "exe");
        need(mount(other, program, NULL, MS_BIND, NULL), "cover");
        if (!strcmp(how, "link")) execve("/proc/self/exe", next, none);
        else syscall(322, fd, "", next, none, AT_EMPTY_PATH);
        need(-1, "exec");
    }
    printf("covered, run by %s, %s", how, change);
    named("first", path);
    printf(" umount=%d", failed(umount2(program, MNT_DETACH)));
    named("uncovered", path);
    if (!strcmp(change, "remove")) printf(" %d", failed(unlink(program)));
    if (!strcmp(change, "replace")) printf(" %d", failed(rename(other, program)));
    if (!strcmp(change, "directory")) printf(" %d", failed(rename(directory, left)));
    if (!strcmp(change, "rename")) {
        printf(" %d", failed(rename(program, moved)));
        named("moved", path);
        printf(" %d", failed(unlink(moved)));
    }
    named("then", path);
    printf("\n");
    fflush(stdout);
    return 0;
}
/* Copies of a removed program's mount by its links in another proc file
   system, mounted at `at`. */
static void through_another(const char *at) {
    char names[2][128];
    snprintf(names[0], sizeof names[0], "%s/self/exe", at);
    snprintf(names[1], sizeof names[1], "%s/%d/exe", at, getpid());
    for (int i = 0; i < 2; i++) {
        struct stat was = {0}, is = {0};
        int tree = syscall(428, AT_FDCWD, names[i], 1);
        printf(" another proc tree=%d", failed(tree));
        printf(",%d", stat("/proc/self/exe", &was) == 0 && fstat(tree, &is) == 0 && is.st_ino == was.st_ino);
        printf(" namespace=%d", failed(syscall(428, AT_FDCWD, names[i], 2)));
        if (tree >= 0) close(tree);
    }
}
/* As the program in a tree no path leads to, open as `tree`: copies and binds
   of it by its link. */
static int as_in_tree(const char *path, const char *how, const char *change, int tree) {
    char other_proc[128], onto[128];
    snprintf(other_proc, sizeof other_proc, "%s/p", path);
    snprintf(onto, sizeof onto, "%s/other", path);
    printf("in a tree, run by %s, %s", how, change);
    named("first", "");
    if (!strcmp(change, "rename")) printf(" %d", failed(renameat(tree, "d/prog", tree, "new")));
    if (!strcmp(change, "remove")) printf(" %d", failed(unlinkat(tree, "d/prog", 0)));
    if (!strcmp(change, "close")) printf(" %d", failed(close(tree)));
    /* Another link of the file takes the name it lost. */
    if (!strcmp(change, "anew")) {
        printf(" %d", failed(linkat(tree, "d/prog", tree, "keep", 0)));
        printf(" %d", failed(unlinkat(tree, "d/prog", 0)));
        printf(" %d", failed(linkat(tree, "keep", tree, "d/prog", 0)));
    }
    named("then", "");
    through_another("/proc");
    through_another(other_proc);
    printf(" bind=%d", bound("/proc/self/exe", onto));
    umount2(onto, MNT_DETACH);
    /* In another namespace than the tree was made in, or the files opened. */
    int held[2] = {open("/", O_PATH), open("/proc/self/exe", O_PATH)};
    printf(" unshare=%d", failed(unshare(CLONE_NEWNS)));
    through_another("/proc");
    printf(" bind=%d", bound("/proc/self/exe", onto));
    for (int i = 0; i < 2; i++) {
        char link[64];
        snprintf(link, sizeof link, "/proc/self/fd/%d", held[i]);
        printf(" %s tree=%d", i ? "file" : "directory", failed(syscall(428, AT_FDCWD, link, 1)));
        printf(" namespace=%d", failed(syscall(428, AT_FDCWD, link, 2)));
    }
    printf("\n");
    fflush(stdout);
    return 0;
}
static int as_program(const char *path) {
    char gone[128], target[128];
    snprintf(gone, sizeof gone, "%s (deleted)", path);
    snprintf(target, sizeof target, "%s-target", path);
    write_file(target, "target");
    printf("exe bind=%d", bound("/proc/self/exe", target));
    holds(target);
    umount2(target, MNT_DETACH);
    printf(" umount=%d", failed(umount2("/proc/self/exe", MNT_DETACH)));
    printf(" on it=%d", bound(target, "/proc/self/exe"));
    holds(path);
    printf(" umount=%d", failed(umount2("/proc/self/exe", MNT_DETACH)));
    need(unlink(path), "unlink");
    /* It is a file still, which is no mount's root and takes no mount. */
    unsigned long long attributes[4] = {1, 0, 0, 0};
    const char *exe = "/proc/self/exe";
    printf(" removed umount=%d", failed(umount2(exe, MNT_DETACH)));
    printf(" remount=%d", failed(mount(NULL, exe, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    printf(" private=%d", failed(mount(NULL, exe, NULL, MS_PRIVATE, NULL)));
    printf(" move=%d", failed(mount(exe, target, NULL, MS_MOVE, NULL)));
    printf(" move_mount=%d", failed(syscall(429, AT_FDCWD, exe, AT_FDCWD, target, 1)));
    printf(" mount_setattr=%d", failed(syscall(442, AT_FDCWD, exe, 0, attributes, 32)));
    printf(" fspick=%d", failed(syscall(433, AT_FDCWD, exe, 0)));
    printf(" pivot_root=%d", failed(syscall(SYS_pivot_root, exe, exe)));
    printf(" a name in it=%d", failed(umount2("/proc/self/exe/x", MNT_DETACH)));
    copies(target);
    /* By a symbolic link that leads to that link. */
    struct stat was = {0}, is = {0};
    need(symlink(exe, gone), "symlink");
    int tree = syscall(428, AT_FDCWD, gone, 1);
    printf(" by a link tree=%d", failed(tree));
    printf(",%d", stat(exe, &was) == 0 && fstat(tree, &is) == 0 && is.st_ino == was.st_ino);
    if (tree >= 0) close(tree);
    unlink(gone);
    need(mkdir(gone, 0755), "proc");
    need(mount("proc", gone, "proc", 0, NULL), "mount proc");
    through_another(gone);
    need(umount2(gone, MNT_DETACH), "proc");
    need(rmdir(gone), "proc");
    printf(" on it=%d", bound(target, exe));
    printf(" bind=%d", bound("/proc/self/exe", target));
    holds(target);
    umount2(target, MNT_DETACH);
    write_file(gone, "other");
    printf(" named so bind=%d", bound("/proc/self/exe", target));
    holds(target);
    umount2(target, MNT_DETACH);
    write_file(path, "new");
    printf(" replaced bind=%d", bound("/proc/self/exe", target));
    holds(target);
    umount2(target, MNT_DETACH);
    printf(" on it=%d", bound(target, "/proc/self/exe"));
    holds(path);
    umount2(path, MNT_DETACH);
    need(unshare(CLONE_NEWNS), "unshare");
    printf(" elsewhere bind=%d", bound("/proc/self/exe", target));
    printf(" umount=%d", failed(umount2("/proc/self/exe", MNT_DETACH)));
    printf(" pivot_root=%d", failed(syscall(SYS_pivot_root, exe, exe)));
    printf(" tree=%d", failed(syscall(428, AT_FDCWD, exe, 1)));
    printf(" a name in it=%d\n", failed(umount2("/proc/self/exe/x", MNT_DETACH)));
    unlink(gone);
    unlink(path);
    unlink(target);
    return 0;
}
static int go[2], done[2];
/* A child with a mount and a directory on it in its own mount namespace,
   whose working directory is the mount. */
static pid_t holder(int own, int user) {
    char c;
    need(pipe(go), "pipe");
    need(pipe(done), "pipe");
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (child == 0) {
        if (own) need(unshare(CLONE_NEWNS), "unshare");
        mounted();
        char path[80];
        snprintf(path, sizeof path, "%s/shut", point);
        need(mkdir(path, 0700), "shut");
        need(chown(path, 1234, 1234), "chown");
        snprintf(path, sizeof path, "%s/shut/in", point);
        need(mkdir(path, 0755), "in");
        need(chdir(point), "chdir");
        if (user) lower(user, 0);
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    if (read(done[0], &c, 1) != 1) exit(1);
    return child;
}
static void let_go(pid_t child) {
    if (write(go[1], "x", 1) != 1) exit(1);
    waitpid(child, NULL, 0);
    for (int i = 0; i < 2; i++) {
        close(go[i]);
        close(done[i]);
    }
}
/* Links on the way of a path, and what a walk past them gives. */
static void on_the_way(void) {
    char name[128], to[80], proc[64];
    snprintf(to, sizeof to, "%s/onto", base);
    snprintf(proc, sizeof proc, "%s/proc", base);
    need(mkdir(to, 0755), "onto");
    need(mkdir(proc, 0755), "proc");
    need(mount("proc", proc, "proc", 0, NULL), "mount proc");
    static const char *rest[] = {"cwd/.", "cwd/below", "cwd/below/..", "cwd/none", "cwd/below/none/..", "root/tmp"};
    for (int i = 0; i < 6; i++) {
        mounted();
        need(chdir(point), "chdir");
        snprintf(name, sizeof name, "%s/self/%s", proc, rest[i]);
        printf("another proc's %s", rest[i]);
        printf(" bind=%d", bound(name, to));
        printf(" %d", mounts(to));
        umount2(to, MNT_DETACH);
        printf(" umount=%d", failed(umount2(name, MNT_DETACH)));
        printf(" %d\n", mounts(point));
        need(chdir("/"), "chdir");
        away(point);
    }
    mounted();
    int fd = open(point, O_PATH);
    need(fd, "open");
    snprintf(name, sizeof name, "%s/self/fd/%d/below", proc, fd);
    printf("another proc's descriptor's below bind=%d", bound(name, to));
    umount2(to, MNT_DETACH);
    snprintf(name, sizeof name, "%s/self/fd/%d/.", proc, fd);
    printf(" umount=%d", failed(umount2(name, MNT_DETACH)));
    printf(" %d\n", mounts(point));
    close(fd);
    away(point);
    need(umount2(proc, MNT_DETACH), "proc");
    need(rmdir(proc), "proc");

    /* Into another mount namespace. */
    pid_t child = holder(1, 0);
    static const char *there[] = {"cwd/none", "cwd/below", "cwd/below/none/x", "cwd/shut/in", "cwd/shut", "cwd/../m", "root/none"};
    for (int as = 0; as < 2; as++) {
        fflush(stdout);
        pid_t asking = fork();
        need(asking, "fork");
        if (asking == 0) {
            if (as) lower(0, 1u << 19); /* CAP_SYS_PTRACE */
            for (int i = 0; i < 7; i++) {
                snprintf(name, sizeof name, "/proc/%d/%s", child, there[i]);
                printf("%s's %s umount=%d", as ? "refused" : "another", there[i], failed(umount2(name, MNT_DETACH)));
                printf(" bind=%d", bound(name, to));
                printf(" on=%d\n", bound(to, name));
            }
            fflush(stdout);
            _exit(0);
        }
        waitpid(asking, NULL, 0);
    }
    let_go(child);

    /* Past the link of a process the caller may not look at. */
    child = holder(0, 0);
    fflush(stdout);
    pid_t asking = fork();
    need(asking, "fork");
    if (asking == 0) {
        lower(65534, 0);
        static const char *of[] = {"cwd", "cwd/below", "cwd/.", "root/tmp", "exe"};
        for (int i = 0; i < 5; i++) {
            snprintf(name, sizeof name, "/proc/%d/%s", child, of[i]);
            printf("may not look %s bind=%d", of[i], bound(name, to));
            printf(" umount=%d", failed(umount2(name, 0)));
            printf(" tree=%d\n", failed(syscall(428, AT_FDCWD, name, 1)));
            /* What an open tells first: that a link is there, or the caller. */
            static const char *opens[] = {"open", "path", "nofollow", "itself"};
            static const int as[] = {0, O_PATH, O_NOFOLLOW, O_PATH | O_NOFOLLOW};
            static const int walks[] = {0, 1, 2, 4, 8, 16, 6};
            for (int f = 0; f < 4; f++) {
                int got = open(name, as[f]);
                printf("  %s %s=%d", of[i], opens[f], failed(got));
                if (got >= 0) close(got);
                for (int r = 0; r < 7; r++) {
                    unsigned long how[3] = {as[f], 0, walks[r]};
                    got = syscall(437, AT_FDCWD, name, how, sizeof how);
                    printf(" %d", failed(got));
                    if (got >= 0) close(got);
                }
                printf("\n");
            }
        }
        fflush(stdout);
        _exit(0);
    }
    waitpid(asking, NULL, 0);
    let_go(child);
    away(point);

    /* A descriptor from before the process had a namespace of its own, whose
       place another mount has taken there. */
    mounted();
    fd = open(point, O_PATH);
    need(fd, "open");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        away(point);
        mounted();
        snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
        printf("replaced elsewhere umount=%d", failed(umount2(name, MNT_DETACH)));
        printf(" %d", mounts(point));
        printf(" bind=%d", bound(name, to));
        printf(" on=%d", bound(to, name));
        printf(" %d\n", mounts(point));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    close(fd);
    away(point);
    away(to);
    need(rmdir(to), "onto");

    /* The program's own file. */
    char program[80];
    snprintf(program, sizeof program, "%s/program", base);
    int from = open("/proc/self/exe", O_RDONLY), copy = open(program, O_CREAT | O_WRONLY, 0755);
    need(from, "exe");
    need(copy, "program");
    char part[4096];
    for (ssize_t n; (n = read(from, part, sizeof part)) > 0;) need(write(copy, part, n), "copy");
    close(from);
    close(copy);
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        execl(program, "program", "as-program", program, NULL);
        exit(1);
    }
    waitpid(child, NULL, 0);

    /* The name of one that runs while a mount covers it. */
    static const char *hows[] = {"link", "descriptor"}, *changes[] = {"remove", "rename", "directory", "replace"};
    char at[80], part_of[3][96];
    snprintf(at, sizeof at, "%s/covered", base);
    need(mkdir(at, 0755), "covered");
    snprintf(part_of[0], sizeof part_of[0], "%s/d", at);
    snprintf(part_of[1], sizeof part_of[1], "%s/d/prog", at);
    snprintf(part_of[2], sizeof part_of[2], "%s/other", at);
    for (int i = 0; i < 8; i++) {
        need(mount("none", at, "tmpfs", 0, NULL), "covered");
        need(mkdir(part_of[0], 0755), "d");
        for (int which = 1; which < 3; which++) {
            from = open("/proc/self/exe", O_RDONLY), copy = open(part_of[which], O_CREAT | O_WRONLY, 0755);
            need(from, "exe");
            need(copy, "copy");
            for (ssize_t n; (n = read(from, part, sizeof part)) > 0;) need(write(copy, part, n), "copy");
            close(from);
            close(copy);
        }
        fflush(stdout);
        child = fork();
        need(child, "fork");
        if (child == 0) {
            execl(part_of[1], "program", "as-covered", at, hows[i / 4], changes[i % 4], NULL);
            exit(1);
        }
        int status = 0;
        waitpid(child, &status, 0);
        printf("status=%d\n", status);
        away(at);
    }
    /* The copies of one that runs from a tree of `open_tree`. */
    static const char *tree_hows[] = {"path", "link", "descriptor"}, *in_tree[] = {"kept", "rename", "remove", "close", "anew"};
    char other_proc[96];
    snprintf(other_proc, sizeof other_proc, "%s/p", at);
    for (int i = 0; i < 15; i++) {
        need(mount("none", at, "tmpfs", 0, NULL), "tree");
        need(mkdir(part_of[0], 0755), "d");
        need(mkdir(other_proc, 0755), "p");
        for (int which = 1; which < 3; which++) {
            from = open("/proc/self/exe", O_RDONLY), copy = open(part_of[which], O_CREAT | O_WRONLY, 0755);
            need(from, "exe");
            need(copy, "copy");
            for (ssize_t n; (n = read(from, part, sizeof part)) > 0;) need(write(copy, part, n), "copy");
            close(from);
            close(copy);
        }
        int tree = syscall(428, AT_FDCWD, at, 1);
        need(tree, "open_tree");
        need(mount("proc", other_proc, "proc", 0, NULL), "proc");
        fflush(stdout);
        child = fork();
        need(child, "fork");
        if (child == 0) {
            const char *how = tree_hows[i / 5];
            char number[16], by[64];
            snprintf(number, sizeof number, "%d", tree);
            char *const next[] = {"program", "in-tree", at, (char *)how, (char *)in_tree[i % 5], number, NULL}, *const none[] = {NULL};
            int fd = openat(tree, "d/prog", O_RDONLY | O_CLOEXEC);
            need(fd, "program");
            snprintf(by, sizeof by, "/proc/self/fd/%d", fd);
            if (!strcmp(how, "path")) syscall(322, tree, "d/prog", next, none, 0);
            else if (!strcmp(how, "link")) execve(by, next, none);
            else syscall(322, fd, "", next, none, AT_EMPTY_PATH);
            need(-1, "exec");
        }
        int status = 0;
        waitpid(child, &status, 0);
        printf("status=%d\n", status);
        close(tree);
        away(other_proc);
        away(at);
    }
    need(rmdir(at), "covered");
    unlink(program);
}

/* What the calls that change mounts give for `path`: as the source of a bind
   on `to`, as the place of one, as the tree to copy and to unmount. */
static void changes(const char *label, const char *path, const char *to) {
    printf("%s bind=%d", label, bound(path, to));
    printf(" %d", mounts(to));
    umount2(to, MNT_DETACH);
    int before = mounts(point), on = failed(mount("none", path, "tmpfs", 0, NULL));
    printf(" on=%d %+d", on, mounts(point) - before);
    if (mounts(point) > before) umount2(point, MNT_DETACH);
    int tree = syscall(428, AT_FDCWD, path, 1);
    printf(" tree=%d", failed(tree));
    if (tree >= 0) close(tree);
    printf(" umount=%d", failed(umount2(path, MNT_DETACH)));
    printf(" %+d\n", mounts(point) - before);
}
/* Links that lead to a link of /proc, what is past one, and one in a
   directory the caller may not search. */
static void past_the_links(void) {
    char to[80], shut[80], proc[96], name[160], target[96];
    static const char *in_proc[] = {"cwd", "cwd/below", "cwd/."};
    snprintf(to, sizeof to, "%s/onto", base);
    snprintf(shut, sizeof shut, "%s/shut", base);
    snprintf(proc, sizeof proc, "%s/proc", shut);
    need(mkdir(to, 0755), "onto");
    need(mkdir(shut, 0755), "shut");
    need(mkdir(proc, 0755), "proc");
    need(chmod(base, 0755), "chmod");
    need(mount("proc", proc, "proc", 0, NULL), "mount proc");
    need(chmod(shut, 0700), "chmod");
    mounted();
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (child == 0) {
        need(chdir(point), "chdir");
        lower(1234, 0);
        for (int i = 0; i < 3; i++) {
            snprintf(name, sizeof name, "%s/self/%s", proc, in_proc[i]);
            printf("shut %s", in_proc[i]);
            changes("", name, to);
        }
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    away(point);
    need(umount2(proc, MNT_DETACH), "proc");
    need(rmdir(proc), "proc");
    need(rmdir(shut), "shut");

    static const char *ends[] = {"pid/cwd", "pid/cwd/below", "pid/cwd/.", "cwd", "cwd/", "cwd/below", "cwd/none",
                                 "below", "below/..", "root", "root/below"};
    static const char *roots[] = {"/proc", "/proc/self", "/proc/self/none", "/proc/version", "/proc/none", "/dev/null",
                                  "/dev/none", "/tmp"};
    static const char *links[] = {"pid", "cwd", "below", "root"};
    for (int own = 0; own < 2; own++) {
        const char *where = own ? "elsewhere" : "detached";
        mounted();
        child = holder(own, 0);
        /* Without a namespace of its own, the holder's mount is on the
           first; once it is detached, only the holder keeps it. */
        if (!own) need(umount2(point, MNT_DETACH), "detach");
        for (int i = 0; i < 4; i++) {
            static const char *rest[] = {"", "/cwd", "/cwd/below", "/root"};
            snprintf(target, sizeof target, "/proc/%d%s%s", child, rest[i], i == 3 ? point : "");
            snprintf(name, sizeof name, "%s/%s", base, links[i]);
            need(symlink(target, name), "symlink");
        }
        for (int i = 0; i < 11; i++) {
            if (!own && i > 8) continue;
            snprintf(name, sizeof name, "%s/%s", base, ends[i]);
            snprintf(target, sizeof target, "%s, to %s", where, ends[i]);
            changes(target, name, to);
        }
        for (int i = 0; own && i < 8; i++) {
            snprintf(name, sizeof name, "/proc/%d/root%s", child, roots[i]);
            snprintf(target, sizeof target, "%s root%s", where, roots[i]);
            changes(target, name, to);
        }
        /* From the directory of the process, by a relative path. */
        snprintf(name, sizeof name, "/proc/%d", child);
        need(chdir(name), "chdir");
        snprintf(target, sizeof target, "%s, relative", where);
        changes(target, "cwd/..", to);
        need(chdir("/"), "chdir");
        for (int i = 0; i < 4; i++) {
            snprintf(name, sizeof name, "%s/%s", base, links[i]);
            unlink(name);
        }
        let_go(child);
        away(point);
    }
    need(rmdir(to), "onto");
}

/* Starts what follows in a child of its own. */
static pid_t started(void) {
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    return child;
}
static void ended(void) {
    fflush(stdout);
    _exit(0);
}
/* By a proc file system in the root of a process with its own, and by a
   relative path from outside of that root. */
static void under_a_root(void) {
    char root[80], path[96];
    static const char *links[] = {"/proc/self/cwd", "/proc/self/cwd/.", "/proc/thread-self/cwd", "/link",
                                  "/proc/self/cwd/below"};
    snprintf(root, sizeof root, "%s/root", base);
    need(mkdir(root, 0755), "root");
    snprintf(path, sizeof path, "%s/proc", root);
    need(mkdir(path, 0755), "proc");
    need(mount("proc", path, "proc", 0, NULL), "mount proc");
    snprintf(path, sizeof path, "%s/link", root);
    need(symlink("/proc/self/cwd", path), "link");
    snprintf(path, sizeof path, "%s/to", root);
    need(mkdir(path, 0755), "to");
    snprintf(path, sizeof path, "%s/m", root);
    need(mkdir(path, 0755), "m");
    for (int i = 0; i < 5; i++) {
        need(mount("none", path, "tmpfs", 0, NULL), "tmpfs");
        if (started() == 0) {
            need(chroot(root), "chroot");
            need(chdir("/m"), "chdir");
            need(mkdir("below", 0755), "below");
            printf("under a root %s: bind=%d", links[i], bound(links[i], "/to"));
            printf(" umount=%d", failed(umount2(links[i], MNT_DETACH)));
            printf(" again=%d\n", failed(umount2(links[i], MNT_DETACH)));
            ended();
        }
        wait(NULL);
        away(path);
        snprintf(path, sizeof path, "%s/to", root);
        away(path);
        snprintf(path, sizeof path, "%s/m", root);
    }
    mounted();
    if (started() == 0) {
        int fd = open(point, O_RDONLY);
        need(fd, "open");
        need(chdir("/proc/self"), "chdir");
        need(chroot(root), "chroot");
        snprintf(path, sizeof path, "fd/%d", fd);
        printf("outside the root: bind=%d", bound(path, "/to"));
        printf(" bound=%d", failed(umount2("/to", MNT_DETACH)));
        printf(" nofollow=%d", failed(umount2(path, UMOUNT_NOFOLLOW)));
        printf(" umount=%d", failed(umount2(path, MNT_DETACH)));
        printf(" again=%d\n", failed(umount2(path, MNT_DETACH)));
        ended();
    }
    wait(NULL);
    printf("  left=%d\n", mounts(point));
    away(point);
    snprintf(path, sizeof path, "%s/link", root);
    unlink(path);
    snprintf(path, sizeof path, "%s/proc", root);
    away(path);
    rmdir(path);
    snprintf(path, sizeof path, "%s/to", root);
    rmdir(path);
    snprintf(path, sizeof path, "%s/m", root);
    rmdir(path);
    need(rmdir(root), "root");
}
/* Names past a link: symbolic links with a slash at their ends, the directory
   of descriptors, files where a directory is asked for, and a proc file
   system of another PID namespace. */
static void names_past_a_link(void) {
    char to[80], second[80], path[96], c;
    snprintf(to, sizeof to, "%s/onto", base);
    need(mkdir(to, 0755), "onto");
    snprintf(second, sizeof second, "%s/second", base);
    need(mkdir(second, 0755), "second");
    mounted();
    need(chdir(point), "chdir");
    write_file("f", "text");
    need(symlink("f/", "l"), "l");
    need(symlink("below/", "d"), "d");
    need(symlink("l", "ll"), "ll");
    printf("slash: file=%d", bound("/proc/self/cwd/l", file));
    printf(" through=%d", bound("/proc/self/cwd/ll", file));
    printf(" directory=%d", bound("/proc/self/cwd/d", to));
    printf(" umount=%d\n", failed(umount2("/proc/self/cwd/l", MNT_DETACH)));
    away(file);
    away(to);

    need(chdir("/"), "chdir");
    away(to);
    away(point);

    pid_t child = holder(0, 0);
    if (started() == 0) {
        static const char *in[] = {"fd/.", "fd/..", "fd/../cwd", "fdinfo/.", "ns/.", "cwd"};
        snprintf(path, sizeof path, "/proc/%d", child);
        need(chdir(path), "chdir");
        lower(1234, 0);
        for (int i = 0; i < 6; i++) {
            snprintf(path, sizeof path, "/proc/self/cwd/%s", in[i]);
            printf("another's %s: umount=%d", in[i], failed(umount2(path, UMOUNT_NOFOLLOW)));
            printf(" bind=%d\n", bound(path, to));
            umount2(to, MNT_DETACH);
        }
        ended();
    }
    wait(NULL);
    let_go(child);
    away(to);
    away(point);

    if (started() == 0) {
        int f = open(file, O_RDONLY), d = open(base, O_RDONLY);
        need(unshare(CLONE_NEWNS), "unshare");
        for (int i = 0; i < 2; i++) {
            snprintf(path, sizeof path, "/proc/self/fd/%d", i ? d : f);
            printf("pivot_root to %s elsewhere=%d", i ? "a directory" : "a file",
                   failed(syscall(SYS_pivot_root, path, path)));
            printf(" as put_old=%d\n", failed(syscall(SYS_pivot_root, "/", path)));
        }
        ended();
    }
    wait(NULL);
    /* What it asks for before it looks at whose mounts they are. */
    mounted();
    need(mount(NULL, point, NULL, MS_SHARED, NULL), "shared");
    for (int i = 0; i < 3; i++) {
        if (started() == 0) {
            static const char *as[] = {"freely", "without the right", "in a Landlock domain"};
            char shared[96];
            unsigned long long handled = 1;
            snprintf(path, sizeof path, "/proc/self/fd/%d", open(base, O_RDONLY));
            snprintf(shared, sizeof shared, "/proc/self/fd/%d", open(point, O_RDONLY));
            need(unshare(CLONE_NEWNS), "unshare");
            if (i == 1) need(setuid(1234), "setuid");
            if (i == 2) {
                int rules = syscall(444, &handled, sizeof handled, 0);
                need(rules, "ruleset");
                need(syscall(446, rules, 0), "restrict");
            }
            printf("pivot_root elsewhere %s: private=%d", as[i], failed(syscall(SYS_pivot_root, "/", path)));
            printf(" shared=%d", failed(syscall(SYS_pivot_root, "/", shared)));
            printf(" both=%d", failed(syscall(SYS_pivot_root, path, path)));
            printf(" put_old gone=%d", failed(syscall(SYS_pivot_root, path, "/none")));
            printf(" new gone=%d\n", failed(syscall(SYS_pivot_root, "/none", path)));
            ended();
        }
        wait(NULL);
    }
    away(point);

    mounted();
    need(pipe(go), "pipe");
    need(pipe(done), "pipe");
    pid_t first = started();
    if (first == 0) {
        need(unshare(CLONE_NEWPID), "unshare");
        child = started();
        if (child == 0) {
            need(mount("proc", to, "proc", 0, NULL), "mount proc");
            need(chdir(point), "chdir");
            if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
            _exit(0);
        }
        waitpid(child, NULL, 0);
        _exit(0);
    }
    if (read(done[0], &c, 1) != 1) exit(1);
    snprintf(path, sizeof path, "%s/1", to);
    need(chdir(path), "chdir");
    printf("its own numbers: nofollow=%d", failed(umount2("cwd", UMOUNT_NOFOLLOW)));
    printf(" below=%d", bound("cwd/below", second));
    printf(" plain=%d", failed(umount2("cwd", 0)));
    printf(" detach=%d", failed(umount2("cwd", MNT_DETACH)));
    printf(" left=%d\n", mounts(point));
    need(chdir("/"), "chdir");
    let_go(first);
    away(second);
    away(to);
    away(point);
    need(rmdir(second), "second");
    need(rmdir(to), "onto");
}
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "as-program")) return as_program(argv[2]);
    if (argc >= 5 && !strcmp(argv[1], "as-covered")) return as_covered(argc, argv);
    if (argc == 6 && !strcmp(argv[1], "in-tree")) return as_in_tree(argv[2], argv[3], argv[4], atoi(argv[5]));
    char below[80], name[64];
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    if (!mkdtemp(base)) return 1;
    snprintf(point, sizeof point, "%s/m", base);
    snprintf(file, sizeof file, "%s/file", base);
    snprintf(link_, sizeof link_, "%s/link", base);
    snprintf(below, sizeof below, "%s/below", point);
    need(mkdir(point, 0755), "point");
    close(open(file, O_CREAT | O_WRONLY, 0644));

    /* The working directory: the mount's root, in each spelling, then a
       directory below it. */
    const char *cwd[] = {"/proc/self/cwd",  "/proc/thread-self/cwd", "/proc/self/cwd/",
                         "/proc/self/cwd/.", "/proc/self/cwd/below/..", "."};
    for (int i = 0; i < 6; i++) {
        mounted();
        need(chdir(point), "chdir");
        by(cwd[i], cwd[i], point);
        need(chdir("/"), "chdir");
        away(point);
    }
    need(symlink("/proc/self/cwd", link_), "symlink");
    mounted();
    need(chdir(point), "chdir");
    by("a link to the link", link_, point);
    need(chdir("/"), "chdir");
    away(point);
    mounted();
    need(chdir(below), "chdir");
    by("below the root", "/proc/self/cwd", point);
    by("up from below", "/proc/self/cwd/..", point);
    need(chdir("/"), "chdir");
    away(point);

    /* Mounted on after it was entered, so that nothing uses the mount. */
    need(chdir(point), "chdir");
    mounted();
    by("entered before", "/proc/self/cwd", point);
    away(point);
    mounted();
    by("entered before, a slash", "/proc/self/cwd/", point);
    away(point);
    mounted();
    by("entered before, a dot", ".", point);
    away(point);
    /* The mount is a name in the working directory. */
    need(chdir(base), "chdir");
    mounted();
    by("a name in it", "/proc/self/cwd/m", point);
    away(point);
    need(chdir("/"), "chdir");

    /* Descriptors. */
    mounted();
    descriptor("directory", point, O_RDONLY | O_DIRECTORY, point);
    mounted();
    descriptor("O_PATH", point, O_PATH, point);
    mounted();
    descriptor("directory below", below, O_PATH, point);
    need(mount(file, file, NULL, MS_BIND, NULL), "bind");
    descriptor("file", file, O_RDONLY, file);
    need(mount(file, file, NULL, MS_BIND, NULL), "bind");
    descriptor("O_PATH of a file", file, O_PATH, file);
    int fd = open(point, O_PATH);
    need(fd, "before");
    mounted();
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    by("descriptor from before", name, point);
    away(point);
    close(fd);

    /* Another process's root and working directory, and its own root, by a
       relative path from a directory in /proc outside of it. The root is a
       tmpfs's, as a plain umount2 of it makes the file system read-only. */
    mounted();
    need(pipe(go), "pipe");
    need(pipe(done), "pipe");
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (child == 0) {
        char c = 0;
        need(chdir(point), "chdir");
        need(chroot("."), "chroot");
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    char c;
    if (read(done[0], &c, 1) != 1) return 1;
    snprintf(name, sizeof name, "/proc/%d/cwd", child);
    printf("another's cwd plain=%d", failed(umount2(name, 0)));
    snprintf(name, sizeof name, "/proc/%d/root", child);
    printf(" root plain=%d", failed(umount2(name, 0)));
    printf(" nofollow=%d", failed(umount2(name, UMOUNT_NOFOLLOW)));
    printf(" detach=%d", failed(umount2(name, MNT_DETACH)));
    printf(" %d\n", mounts(point));
    if (write(go[1], "x", 1) != 1) return 1;
    waitpid(child, NULL, 0);
    away(point);
    mounted();
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(chdir("/proc/self"), "chdir");
        need(chroot(point), "chroot");
        printf("own root nofollow=%d", failed(umount2("root", UMOUNT_NOFOLLOW)));
        printf(" expire=%d", failed(umount2("root", MNT_EXPIRE)));
        printf(" plain=%d", failed(umount2("root", 0)));
        printf(" then mkdir=%d", failed(mkdir("/new", 0755)));
        printf(" detach=%d", failed(umount2("root", MNT_DETACH)));
        printf(" again=%d\n", failed(umount2("root", MNT_DETACH)));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    printf("left=%d\n", mounts(point));
    away(point);

    /* The same place in another mount namespace, which has a mount of its
       own there: neither goes. */
    mounted();
    need(pipe(go), "pipe");
    need(pipe(done), "pipe");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        mounted();
        need(chdir(point), "chdir");
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        printf("in it: %d mounts\n", mounts(point));
        fflush(stdout);
        _exit(0);
    }
    if (read(done[0], &c, 1) != 1) return 1;
    snprintf(name, sizeof name, "/proc/%d/cwd", child);
    by("in another namespace", name, point);
    snprintf(name, sizeof name, "/proc/%d/cwd/.", child);
    by("in another namespace, a dot", name, point);
    fflush(stdout);
    if (write(go[1], "x", 1) != 1) return 1;
    waitpid(child, NULL, 0);
    away(point);

    /* A descriptor from before the process had a namespace of its own. */
    mounted();
    fd = open(point, O_PATH);
    need(fd, "open");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
        by("descriptor from another namespace", name, point);
        printf("  bind of it=%d", failed(mount(name, base, NULL, MS_BIND, NULL)));
        snprintf(name, sizeof name, "/proc/self/fd/%d/.", fd);
        printf(" with a dot=%d\n", failed(umount2(name, MNT_DETACH)));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    close(fd);
    away(point);

    /* By the links of a proc file system mounted elsewhere. */
    char proc[64];
    snprintf(proc, sizeof proc, "%s/proc", base);
    need(mkdir(proc, 0755), "proc");
    need(mount("proc", proc, "proc", 0, NULL), "mount proc");
    mounted();
    need(chdir(point), "chdir");
    snprintf(name, sizeof name, "%s/self/cwd", proc);
    by("another proc's cwd", name, point);
    need(chdir("/"), "chdir");
    away(point);
    mounted();
    fd = open(point, O_PATH);
    need(fd, "open");
    snprintf(name, sizeof name, "%s/self/fd/%d", proc, fd);
    by("another proc's descriptor", name, point);
    close(fd);
    away(point);
    need(umount2(proc, MNT_DETACH), "proc");
    need(rmdir(proc), "proc");

    /* mount by the links: on the directory one leads to, and from it. */
    need(chdir(point), "chdir");
    printf("mount on cwd=%d", failed(mount("none", "/proc/self/cwd", "tmpfs", 0, NULL)));
    printf(" %d", mounts(point));
    printf(" bind of cwd=%d", failed(mount("/proc/self/cwd", file, NULL, MS_BIND, NULL)));
    away(point);
    snprintf(name, sizeof name, "%s/to", base);
    need(mkdir(name, 0755), "to");
    printf(" %d", failed(mount("/proc/self/cwd", name, NULL, MS_BIND, NULL)));
    printf(" %d", mounts(name));
    away(name);
    printf(" bind on a link=%d", failed(mount(name, link_, NULL, MS_BIND, NULL)));
    printf(" %d\n", mounts(point));
    away(point);
    /* A link on the way of the source. */
    need(chdir(base), "chdir");
    printf("bind from below cwd=%d", failed(mount("/proc/self/cwd/m", name, NULL, MS_BIND, NULL)));
    printf(" %d", mounts(name));
    away(name);
    mounted();
    printf(" move=%d", failed(mount("/proc/self/cwd/m", name, NULL, MS_MOVE, NULL)));
    printf(" %d", mounts(point));
    printf(" %d\n", mounts(name));
    away(name);
    away(point);
    need(chdir("/"), "chdir");
    need(rmdir(name), "to");

    /* What else takes a mount by such a link into another namespace. */
    mounted();
    need(pipe(go), "pipe");
    need(pipe(done), "pipe");
    fflush(stdout);
    child = fork();
    need(child, "fork");
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        need(chdir(point), "chdir");
        if (write(done[1], "x", 1) != 1 || read(go[0], &c, 1) != 1) _exit(1);
        _exit(0);
    }
    if (read(done[0], &c, 1) != 1) return 1;
    snprintf(name, sizeof name, "/proc/%d/cwd", child);
    unsigned long long attributes[4] = {1, 0, 0, 0};
    printf("open_tree clone=%d", failed(syscall(428, AT_FDCWD, name, 1)));
    printf(" mount_setattr=%d", failed(syscall(442, AT_FDCWD, name, 0, attributes, 32)));
    printf(" open_tree=%d\n", failed(syscall(428, AT_FDCWD, name, 0)));
    if (write(go[1], "x", 1) != 1) return 1;
    waitpid(child, NULL, 0);
    away(point);

    on_the_way();
    past_the_links();
    under_a_root();
    names_past_a_link();

    unlink(link_);
    unlink(file);
    printf("rmdir=%d", failed(rmdir(point)));
    printf(" %d\n", failed(rmdir(base)));
    return 0;
}
