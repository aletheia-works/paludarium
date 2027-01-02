/* New devpts file systems: each mount is an instance with terminals and
   numbers of its own. What a mount of one shows (its options, its directory,
   its ptmx), the numbers its terminals take, what a second instance and the
   machine's own see of them, its options, a mount that is in use, copies of
   the mounts, and a ptmx device beside one. All of it is in a mount namespace
   of its own, on directories of this program's, so it needs CAP_SYS_ADMIN and
   leaves the machine's /dev as it is. Each result is 0 or the errno. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int failed(long r) { return r < 0 ? errno : 0; }
static char base[] = "/tmp/devpts-instances-XXXXXX";
static const char *at(const char *name) {
    static char buf[8][256];
    static int n;
    char *b = buf[n++ % 8];
    snprintf(b, 256, "%s/%s", base, name);
    return b;
}
/* The names in a directory, in order, or its errno. */
static void names(const char *label, const char *path) {
    char found[32][32];
    int n = 0;
    DIR *d = opendir(path);
    printf("%s names:", label);
    if (!d) {
        printf(" errno=%d\n", errno);
        return;
    }
    for (struct dirent *e; n < 32 && (e = readdir(d));) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        int to = n++;
        for (; to > 0 && strcmp(found[to - 1], e->d_name) > 0; to--) strcpy(found[to], found[to - 1]);
        snprintf(found[to], sizeof found[to], "%s", e->d_name);
    }
    closedir(d);
    for (int i = 0; i < n; i++) printf(" %s", found[i]);
    printf("%s\n", n ? "" : " none");
}
/* Whether an open file is on the file system of the instance at a place. */
static int on(int fd, const char *place) {
    struct stat file, there;
    if (fstat(fd, &file) || stat(place, &there)) return -errno;
    return file.st_dev == there.st_dev;
}
/* The name of an open file, less this program's directory. */
static const char *named(int fd) {
    static char name[256];
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t len = readlink(link, name, sizeof name - 1);
    name[len < 0 ? 0 : len] = 0;
    return !strncmp(name, base, strlen(base)) ? name + strlen(base) : name;
}
static void node(const char *label, const char *path) {
    struct stat st;
    int s = failed(stat(path, &st));
    printf("%s stat=%d", label, s);
    if (!s)
        printf(" mode=%o uid=%d gid=%d ino=%ld nlink=%d rdev=%d:%d", st.st_mode, (int)st.st_uid, (int)st.st_gid,
               (long)st.st_ino, (int)st.st_nlink, (int)major(st.st_rdev), (int)minor(st.st_rdev));
    printf("\n");
}
/* The mount at a place of this program's: its root, flags, type, source and
   the file system's options. */
static void shown(const char *name) {
    char line[1024], found[1024] = "";
    const char *place = at(name);
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f && fgets(line, sizeof line, f)) {
        char root[256], where[256], flags[128];
        char *kind = strstr(line, " - ");
        if (sscanf(line, "%*d %*d %*s %255s %255s %127s", root, where, flags) != 3 || !kind) continue;
        if (strcmp(where, place)) continue;
        kind[strcspn(kind, "\n")] = 0;
        snprintf(found, sizeof found, "root=%s flags=%s%s", root, flags, kind);
    }
    if (f) fclose(f);
    printf("%s mountinfo: %s\n", name, *found ? found : "none");
}
/* Opens a ptmx and unlocks its terminal: the descriptor, and the number told. */
static int master(const char *label, const char *path) {
    int fd = open(path, O_RDWR | O_NOCTTY), zero = 0, n = -1;
    printf("%s open=%d", label, failed(fd));
    if (fd >= 0) {
        ioctl(fd, TIOCSPTLCK, &zero);
        printf(" number=%d", ioctl(fd, TIOCGPTN, &n) ? -errno : n);
    }
    printf("\n");
    return fd;
}
/* Where TIOCGPTPEER opens a master's terminal, by the name of the descriptor. */
static void peer(const char *label, int fd) {
    int slave = ioctl(fd, 0x5441, O_RDWR | O_NOCTTY);
    printf("%s peer=%d", label, failed(slave));
    if (slave >= 0) {
        char link[64], name[256];
        snprintf(link, sizeof link, "/proc/self/fd/%d", slave);
        ssize_t len = readlink(link, name, sizeof name - 1);
        name[len < 0 ? 0 : len] = 0;
        printf(" name=%s", !strncmp(name, base, strlen(base)) ? name + strlen(base) : name);
        close(slave);
    }
    printf("\n");
}
static int devpts(const char *name, unsigned long flags, const char *options) {
    int r = failed(mount("devpts", at(name), "devpts", flags, options));
    printf("mount %s flags=%lx options=%s: %d\n", name, flags, options ? options : "none", r);
    return r;
}
static void unmount(const char *name, int flags) {
    printf("umount %s flags=%d: %d\n", name, flags, failed(umount2(at(name), flags)));
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(base)) return 2;
    const char *directories[] = {"a", "b", "c", "o", "n", "n/pts", "t", "f", "u", "l"};
    for (int i = 0; i < 10; i++)
        if (mkdir(at(directories[i]), 0755)) return 2;
    close(open(at("file"), O_WRONLY | O_CREAT, 0600));

    /* A new instance: what it shows before it has a terminal. */
    devpts("a", 0, NULL);
    shown("a");
    node("a", at("a"));
    node("a/ptmx", at("a/ptmx"));
    names("a", at("a"));
    struct statfs fs;
    int s = failed(statfs(at("a"), &fs));
    printf("a statfs=%d type=%lx bsize=%ld namelen=%ld\n", s, s ? 0L : (long)fs.f_type, s ? 0L : (long)fs.f_bsize,
           s ? 0L : (long)fs.f_namelen);
    struct stat mine, machine;
    if (!stat(at("a"), &mine) && !stat("/dev/pts", &machine))
        printf("a is the machine's: %d\n", mine.st_dev == machine.st_dev);

    /* Its terminals take its own numbers, and the machine's sees none of them. */
    int a0 = master("a first", at("a/ptmx"));
    int a1 = master("a second", at("a/ptmx"));
    names("a", at("a"));
    node("a/0", at("a/0"));
    peer("a first", a0);
    /* What is open in it is on its file system, and named where it is. */
    int slave = open(at("a/1"), O_RDWR | O_NOCTTY), folder = open(at("a"), O_RDONLY | O_DIRECTORY);
    int by_master = ioctl(a1, 0x5441, O_RDWR | O_NOCTTY), path = open(at("a/1"), O_PATH);
    printf("on a's file system: master=%d", on(a1, at("a")));
    printf(" slave=%d", on(slave, at("a")));
    printf(" peer=%d", on(by_master, at("a")));
    printf(" directory=%d", on(folder, at("a")));
    printf(" path=%d\n", on(path, at("a")));
    printf("named: master=%s", named(a1));
    printf(" directory=%s\n", named(folder));
    char cwd[256] = "";
    struct stat up, above;
    printf("fchdir=%d", failed(fchdir(folder)));
    printf(" getcwd=%s", getcwd(cwd, sizeof cwd) ? cwd + strlen(base) : "none");
    printf(" .. is the directory above=%d\n", !stat("..", &up) && !stat(base, &above) && up.st_ino == above.st_ino && up.st_dev == above.st_dev);
    if (chdir("/")) return 2;
    /* What the link of the directory's descriptor leads to
       (/proc/self/fd/N/name) is in a as well, and named there. */
    {
        char link[64];
        snprintf(link, sizeof link, "/proc/self/fd/%d/ptmx", folder);
        int linked = master("a by its directory's link", link);
        peer("a by its directory's link", linked);
        const char *inside[] = {"ptmx", "1", ".", "ptmx", "1"};
        const int flags[] = {O_RDWR | O_NOCTTY, O_RDWR | O_NOCTTY, O_RDONLY | O_DIRECTORY, O_PATH, O_PATH};
        for (int i = 0; i < 5; i++) {
            snprintf(link, sizeof link, "/proc/self/fd/%d/%s", folder, inside[i]);
            int fd = open(link, flags[i]);
            printf("by the link %s flags=%o: open=%d", inside[i], flags[i], failed(fd));
            printf(" on a's file system=%d", on(fd, at("a")));
            printf(" named=%s\n", named(fd));
            close(fd);
        }
        close(linked);
    }
    close(folder);
    close(by_master);
    close(path);
    printf("a/1 open=%d", failed(slave));
    printf(" written=%d", failed(write(slave, "x", 1)));
    char byte = 0;
    int got = failed(read(a1, &byte, 1));
    printf(" read by its master=%d %c\n", got, byte ? byte : '-');
    close(slave);

    /* A second instance starts at 0 again, with another terminal. */
    devpts("b", 0, NULL);
    names("b", at("b"));
    int b0 = master("b first", at("b/ptmx"));
    names("b", at("b"));
    struct stat first, second;
    if (!stat(at("a/0"), &first) && !stat(at("b/0"), &second))
        printf("a/0 and b/0: one device=%d one file system=%d one inode=%d\n", first.st_rdev == second.st_rdev,
               first.st_dev == second.st_dev, first.st_ino == second.st_ino);
    peer("b first", b0);
    /* The number freed is the next one given. */
    close(a0);
    names("a after a close", at("a"));
    a0 = master("a again", at("a/ptmx"));

    /* A bind of an instance is that instance. */
    printf("bind a on c=%d\n", failed(mount(at("a"), at("c"), NULL, MS_BIND, NULL)));
    names("c", at("c"));
    shown("c");
    int c2 = master("c", at("c/ptmx"));
    peer("c", c2);
    names("a", at("a"));
    close(c2);
    unmount("c", 0);

    /* In use while a terminal of it is open; detached, the master goes on. */
    unmount("b", 0);
    unmount("b", MNT_DETACH);
    names("b", at("b"));
    int n = -1;
    printf("b detached number=%d", ioctl(b0, TIOCGPTN, &n) ? -errno : n);
    printf(" written=%d\n", failed(write(b0, "x", 1)));
    /* Not its TIOCGPTPEER: Linux opens the slave, named /0, and the emulator
       has no name for it (ENOENT, a documented limitation). */
    close(b0);
    /* One with a directory of it open is in use too; detached, the directory
       still shows it. */
    devpts("b", 0, NULL);
    struct stat attached;
    if (stat(at("b"), &attached)) return 2;
    folder = open(at("b"), O_RDONLY | O_DIRECTORY);
    unmount("b", 0);
    unmount("b", MNT_DETACH);
    /* Not a walk from it: Linux opens its ptmx by the directory, and the
       emulator finds no name from a directory no path leads to (ENOENT, a
       documented limitation). */
    int listed = 0;
    DIR *still = fdopendir(dup(folder));
    while (still && readdir(still)) listed++;
    if (still) closedir(still);
    struct stat detached;
    printf("b detached, by its directory: names=%d on its file system=%d\n", listed,
           !fstat(folder, &detached) && detached.st_dev == attached.st_dev);
    close(folder);

    /* The options. */
    devpts("o", 0, "newinstance,mode=600,ptmxmode=666,gid=5,max=2");
    shown("o");
    node("o/ptmx", at("o/ptmx"));
    int o0 = master("o first", at("o/ptmx"));
    int o1 = master("o second", at("o/ptmx"));
    int o2 = master("o third", at("o/ptmx"));
    node("o/0", at("o/0"));
    close(o2);
    printf("remount o=%d\n", failed(mount("devpts", at("o"), "devpts", MS_REMOUNT, "mode=620,max=3")));
    shown("o");
    node("o/ptmx", at("o/ptmx"));
    node("o/0", at("o/0"));
    o2 = master("o third", at("o/ptmx"));
    node("o/2", at("o/2"));
    close(o0);
    close(o1);
    close(o2);
    unmount("o", 0);
    /* Not max=0: Linux 7.4 refuses it (EINVAL) and the 7.0 of CI's runners
       takes it; a unit test has 7.4's answer. */
    const char *options[] = {"uid=7,gid=8", "mode=1777", "ptmxmode=7777", "max=-1", "bogus", "mode=9", "gid=x", "newinstance=1", "", "source=x"};
    for (int i = 0; i < 10; i++) {
        if (devpts("o", 0, options[i])) continue;
        shown("o");
        int fd = master("o", at("o/ptmx"));
        if (fd >= 0) node("o/0", at("o/0"));
        close(fd);
        unmount("o", 0);
    }
    const unsigned long flags[] = {MS_RDONLY, MS_NOSUID | MS_NOEXEC | MS_NODEV, MS_NOATIME};
    for (int i = 0; i < 3; i++) {
        if (devpts("o", flags[i], NULL)) continue;
        shown("o");
        int fd = master("o", at("o/ptmx"));
        close(fd);
        unmount("o", 0);
    }
    /* Its ptmx is the mounter's: of its filesystem group. */
    printf("setfsgid=%d\n", (int)syscall(SYS_setfsgid, 7));
    if (!devpts("o", 0, "ptmxmode=666")) {
        node("o/ptmx", at("o/ptmx"));
        node("o", at("o"));
        syscall(SYS_setfsgid, 0);
        /* A walk from a directory of it asks to search its root. */
        int root = open(at("o"), O_PATH), held = master("o", at("o/ptmx"));
        for (int mode = 0700; mode <= 0755; mode += 055) {
            printf("chmod o %o=%d\n", mode, failed(chmod(at("o"), mode)));
            fflush(stdout);
            pid_t other = fork();
            if (other == 0) {
                struct stat st;
                if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(1);
                printf("another user from o: ptmx=%d", failed(openat(root, "ptmx", O_RDWR | O_NOCTTY)));
                printf(" 0=%d", failed(fstatat(root, "0", &st, 0)));
                printf(" .=%d\n", failed(fstatat(root, ".", &st, 0)));
                _exit(0);
            }
            int waited;
            waitpid(other, &waited, 0);
            printf("another user status=%x\n", waited);
        }
        close(held);
        close(root);
        unmount("o", 0);
    }
    syscall(SYS_setfsgid, 0);
    /* Where it cannot be mounted, and what cannot be made in it. */
    printf("mount on a file=%d\n", failed(mount("devpts", at("file"), "devpts", 0, NULL)));
    printf("mount on nothing=%d\n", failed(mount("devpts", at("none"), "devpts", 0, NULL)));
    /* Not mkdir and a new regular file: Linux master answers them otherwise
       than 7.4 (48bcdb86d9ff), and unit tests have master's answers. */
    printf("in a: mknod=%d", failed(mknod(at("a/node"), S_IFCHR | 0600, makedev(1, 3))));
    printf(" unlink ptmx=%d", failed(unlink(at("a/ptmx"))));
    printf(" unlink 0=%d", failed(unlink(at("a/0"))));
    printf(" rename=%d", failed(rename(at("a/0"), at("a/9"))));
    printf(" chmod ptmx=%d", failed(chmod(at("a/ptmx"), 0666)));
    printf(" chown 0=%d\n", failed(chown(at("a/0"), 1, 1)));
    node("a/ptmx", at("a/ptmx"));
    node("a/0", at("a/0"));

    /* The ptmx of a devtmpfs looks for the devpts on pts beside it. */
    printf("devtmpfs on n=%d\n", failed(mount("none", at("n"), "devtmpfs", 0, NULL)));
    int lone = master("n/ptmx without pts", at("n/ptmx"));
    close(lone);
    printf("bind a on n/pts=%d\n", failed(mount(at("a"), at("n/pts"), NULL, MS_BIND, NULL)));
    int beside = master("n/ptmx beside a", at("n/ptmx"));
    peer("n/ptmx beside a", beside);
    names("a", at("a"));
    /* With another devpts on pts by now, the master does not find its own. */
    devpts("n/pts", 0, NULL);
    peer("n/ptmx with another on pts", beside);
    unmount("n/pts", 0);
    peer("n/ptmx beside a again", beside);
    close(beside);
    unmount("n/pts", 0);

    /* Copies of the mounts have the same instance: open_tree's, and a new
       mount namespace's. */
    printf("tmpfs on t=%d", failed(mount("none", at("t"), "tmpfs", 0, NULL)));
    printf(" mkdir=%d", failed(mkdir(at("t/pts"), 0755)));
    printf(" bind a=%d\n", failed(mount(at("a"), at("t/pts"), NULL, MS_BIND, NULL)));
    for (int recursive = 0; recursive < 2; recursive++) {
        int tree = (int)syscall(SYS_open_tree, AT_FDCWD, at("t"), 1 | (recursive ? 0x8000 : 0));
        printf("open_tree recursive=%d errno=%d", recursive, failed(tree));
        int fd = openat(tree, "pts/ptmx", O_RDWR | O_NOCTTY);
        printf(" pts/ptmx=%d", failed(fd));
        int zero = 0;
        n = -1;
        ioctl(fd, TIOCSPTLCK, &zero);
        if (fd >= 0) printf(" number=%d", ioctl(fd, TIOCGPTN, &n) ? -errno : n);
        printf("\n");
        names("a with the copy's terminal", at("a"));
        close(fd);
        close(tree);
    }
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        printf("child unshare=%d\n", failed(unshare(CLONE_NEWNS)));
        int fd = master("child a", at("a/ptmx"));
        names("child a", at("a"));
        unmount("t/pts", 0);
        printf("child umount a with its terminal open=%d\n", failed(umount2(at("a"), 0)));
        close(fd);
        printf("child umount a=%d\n", failed(umount2(at("a"), 0)));
        names("child a", at("a"));
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child status=%x\n", status);
    names("a after the child", at("a"));

    /* What a Landlock domain says of a terminal of the instance, opened by
       its name and by its master, with its rule on each of these places. */
    const char *ruled[] = {NULL, at("a"), base, "/dev/pts", "/dev"};
    const char *called[] = {"nothing", "the instance", "the directory above it", "/dev/pts", "/dev"};
    for (int i = 0; i < 5; i++) {
        fflush(stdout);
        child = fork();
        if (child == 0) {
            unsigned long long handled = 1ull << 1 | 1ull << 2 | 1ull << 15;
            struct __attribute__((packed)) {
                unsigned long long access;
                int fd;
            } rule = {handled, ruled[i] ? open(ruled[i], O_PATH | O_CLOEXEC) : -1};
            int n = -1, rules = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
            char name[300];
            ioctl(a1, TIOCGPTN, &n);
            snprintf(name, sizeof name, "%s/%d", at("a"), n);
            printf("landlock rule on %s: ruleset=%d", called[i], failed(rules));
            if (ruled[i]) printf(" rule=%d", failed(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0)));
            printf(" no_new_privs=%d", failed(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)));
            printf(" restrict=%d", failed(syscall(SYS_landlock_restrict_self, rules, 0)));
            printf(" by its name=%d", failed(open(name, O_RDWR | O_NOCTTY)));
            printf(" by its master=%d\n", failed(ioctl(a1, 0x5441, O_RDWR | O_NOCTTY)));
            _exit(0);
        }
        waitpid(child, &status, 0);
        printf("landlock status=%x\n", status);
    }

    /* A file opened through the link of a directory's descriptor keeps its
       devpts in use by itself. */
    {
        devpts("l", 0, NULL);
        char link[64];
        int above = open(at("l"), O_RDONLY | O_DIRECTORY);
        snprintf(link, sizeof link, "/proc/self/fd/%d/ptmx", above);
        int held = open(link, O_PATH);
        close(above);
        printf("l held by the link of its directory=%d\n", failed(held));
        unmount("l", 0);
        close(held);
        unmount("l", 0);
        /* Not here: statmount by that descriptor (STATMOUNT_BY_FD), which
           no row of any guest compares yet. Linux 7.4 describes the mount,
           detached too; unit tests have what the emulator answers, and
           limitations.md the difference. */
    }

    /* fsopen makes one too, with the options of a mount as its parameters. */
    {
        int context = (int)syscall(SYS_fsopen, "devpts", 0);
        printf("fsopen=%d", failed(context));
        printf(" mode=%d", failed(syscall(SYS_fsconfig, context, 1, "mode", "640", 0)));
        printf(" mode again=%d", failed(syscall(SYS_fsconfig, context, 1, "mode", "600", 0)));
        printf(" bogus=%d", failed(syscall(SYS_fsconfig, context, 1, "bogus", "1", 0)));
        printf(" max=%d", failed(syscall(SYS_fsconfig, context, 1, "max", "x", 0)));
        printf(" source=%d", failed(syscall(SYS_fsconfig, context, 1, "source", "named", 0)));
        printf(" source again=%d", failed(syscall(SYS_fsconfig, context, 1, "source", "again", 0)));
        printf(" fsmount too early=%d", failed(syscall(SYS_fsmount, context, 0, 0)));
        printf(" create=%d", failed(syscall(SYS_fsconfig, context, 6, NULL, NULL, 0)));
        printf(" mode after=%d", failed(syscall(SYS_fsconfig, context, 1, "mode", "640", 0)));
        int made = (int)syscall(SYS_fsmount, context, 0, 0);
        printf(" fsmount=%d", failed(made));
        printf(" fsmount again=%d\n", failed(syscall(SYS_fsmount, context, 0, 0)));
        int inside = openat(made, "ptmx", O_RDWR | O_NOCTTY), zero = 0, number = -1;
        printf("fsmount's ptmx before it is placed=%d", failed(inside));
        ioctl(inside, TIOCSPTLCK, &zero);
        printf(" number=%d", ioctl(inside, TIOCGPTN, &number) ? -errno : number);
        printf(" move=%d\n", failed(syscall(SYS_move_mount, made, "", AT_FDCWD, at("f"), 4)));
        /* Its terminal opens where the mount is by now. */
        peer("fsmount's ptmx once it is placed", inside);
        shown("f");
        node("f/ptmx", at("f/ptmx"));
        node("f/0", at("f/0"));
        names("f", at("f"));
        names("a beside f", at("a"));
        close(inside);
        close(made);
        close(context);
        unmount("f", 0);
    }

    /* A user namespace with no mount namespace of its own mounts none. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        int r = failed(unshare(CLONE_NEWUSER));
        if (r) {
            dprintf(2, "cut short: no user namespace here: %d\n", r);
            _exit(0);
        }
        devpts("u", 0, NULL);
        printf("fsopen without a mount namespace=%d\n", failed(syscall(SYS_fsopen, "devpts", 0)));
        _exit(0);
    }
    waitpid(child, &status, 0);
    printf("user namespace alone status=%x\n", status);

    /* In a user namespace and a mount namespace of its own, its root mounts
       one and changes it; one its parent mounted it may open, not change. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        int before = (int)syscall(SYS_fsopen, "devpts", 0);
        int r = failed(unshare(CLONE_NEWUSER | CLONE_NEWNS));
        if (r) {
            dprintf(2, "cut short: no user namespace here: %d\n", r);
            _exit(0);
        }
        const char *files[] = {"/proc/self/setgroups", "/proc/self/uid_map", "/proc/self/gid_map"};
        const char *texts[] = {"deny", "0 0 1", "0 0 1"};
        printf("maps:");
        for (int i = 0; i < 3; i++) {
            int fd = open(files[i], O_WRONLY);
            printf(" %d", failed(write(fd, texts[i], strlen(texts[i]))));
            close(fd);
        }
        printf("\n");
        devpts("u", 0, "gid=5");
        devpts("u", 0, "uid=5");
        devpts("u", 0, "uid=0,gid=0,mode=620");
        shown("u");
        node("u", at("u"));
        node("u/ptmx", at("u/ptmx"));
        int fd = master("user namespace u", at("u/ptmx"));
        node("u/0", at("u/0"));
        printf("remount u=%d", failed(mount(NULL, at("u"), NULL, MS_REMOUNT, "mode=600")));
        printf(" remount a=%d", failed(mount(NULL, at("a"), NULL, MS_REMOUNT, "mode=600")));
        printf(" umount a=%d", failed(umount2(at("a"), 0)));
        printf(" detach a=%d\n", failed(umount2(at("a"), MNT_DETACH)));
        shown("u");
        int old = master("user namespace a", at("a/ptmx"));
        close(old);
        printf("a context opened before the user namespace: create=%d\n",
               failed(syscall(SYS_fsconfig, before, 6, NULL, NULL, 0)));
        close(before);
        int context = (int)syscall(SYS_fsopen, "devpts", 0);
        printf("user namespace fsopen=%d", failed(context));
        printf(" create=%d", failed(syscall(SYS_fsconfig, context, 6, NULL, NULL, 0)));
        int made = (int)syscall(SYS_fsmount, context, 0, 0);
        printf(" fsmount=%d\n", failed(made));
        close(made);
        close(context);
        close(fd);
        unmount("u", 0);
        _exit(0);
    }
    waitpid(child, &status, 0);
    printf("user namespace status=%x\n", status);

    close(a0);
    close(a1);
    names("a", at("a"));
    unmount("t/pts", 0);
    unmount("t", 0);
    unmount("a", 0);
    unmount("n", 0);
    printf("unlink file=%d\n", failed(unlink(at("file"))));
    const char *last[] = {"n/pts", "n", "t", "o", "c", "b", "a", "f", "u", ""};
    for (int i = 0; i < 10; i++) printf("rmdir %s=%d\n", last[i], failed(rmdir(at(last[i]))));
    return 0;
}
