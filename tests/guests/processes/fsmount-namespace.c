/* fsmount with FSMOUNT_NAMESPACE, new in Linux master: instead of a detached
   mount it gives a descriptor of a new mount namespace whose root is the new
   mount. Each namespace is entered by a child, which has no /proc there: it
   reads its mounts through a descriptor of /proc opened before. All of it is
   in a mount namespace of its own, so it needs CAP_SYS_ADMIN. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { FSOPEN = 430, FSCONFIG, FSMOUNT };
enum { SET_FLAG = 0, SET_STRING = 1, CREATE = 6, RECONFIGURE = 7 };
enum { NAMESPACE = 2, CLOEXEC = 1 };
enum { RDONLY = 1, NOSUID = 2, NODEV = 4, NOEXEC = 8, NOATIME = 0x10, STRICTATIME = 0x20, NODIRATIME = 0x80 };
enum { NOSYMFOLLOW = 0x200000 };

static int proc = -1;

/* 0, or the error of the call that gave `result`. */
static int failed(long result) { return result < 0 ? errno : 0; }

static int configure(int context, unsigned command, const char *key, const char *value) {
    return failed(syscall(FSCONFIG, context, command, key, value, 0));
}

/* A context whose tmpfs of `size` is made and not mounted yet. */
static int made(const char *size) {
    int context = (int)syscall(FSOPEN, "tmpfs", 1);
    if (context < 0 || configure(context, SET_STRING, "source", "made") || configure(context, SET_STRING, "size", size) ||
        configure(context, CREATE, NULL, NULL)) {
        printf("context: %d\n", errno);
        exit(1);
    }
    return context;
}

static int mounted(int context, unsigned flags, unsigned attributes) {
    return (int)syscall(FSMOUNT, context, flags, attributes);
}

/* The caller's mounts: each one's root, place, options, type, source and
   superblock options, and whether the list has its parent. */
static void mounts(const char *label) {
    static char text[65536];
    int fd = openat(proc, "self/mountinfo", O_RDONLY);
    size_t had = 0;
    for (ssize_t n; fd >= 0 && (n = read(fd, text + had, sizeof text - 1 - had)) > 0;) had += n;
    text[had] = 0;
    close(fd);
    int count = 0, ids[64], parents[64];
    for (char *at = text, *end; count < 64 && (end = strchr(at, '\n')); at = end + 1) {
        *end = 0;
        char root[64], point[64], options[128], rest[256], *dash = strstr(at, " - ");
        if (!dash || sscanf(at, "%d %d %*s %63s %63s %127s", &ids[count], &parents[count], root, point, options) != 5) continue;
        snprintf(rest, sizeof rest, "%s", dash + 3);
        int listed = 0;
        for (int i = 0; i < count; i++) listed |= ids[i] == parents[count];
        printf("%s %s %s %s - %s parent=%d\n", label, root, point, options, rest, listed);
        count++;
    }
    printf("%s mounts=%d\n", label, count);
}

/* Runs `work` in a child that has entered `fd`'s namespace. */
static void entered(const char *label, int fd, void (*work)(const char *)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int error = failed(setns(fd, CLONE_NEWNS));
        printf("%s setns=%d\n", label, error);
        if (!error) work(label);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("%s status=%d\n", label, status);
}

static int written(const char *path) {
    int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    int error = failed(fd);
    if (fd >= 0 && write(fd, "x", 1) != 1) error = errno;
    if (fd >= 0) close(fd);
    return error;
}

static void checks(void) {
    int context = (int)syscall(FSOPEN, "tmpfs", 1);
    int file = open("/proc/self/status", O_RDONLY);
    int unknown = failed(mounted(context, NAMESPACE | 4, 0));
    int attribute = failed(mounted(-1, NAMESPACE, 0x100));
    int times = failed(mounted(-1, NAMESPACE, NOATIME | STRICTATIME));
    int none = failed(mounted(-1, NAMESPACE, 0));
    int other = failed(mounted(file, NAMESPACE, 0));
    int early = failed(mounted(context, NAMESPACE, 0));
    printf("unknown flag=%d attribute=%d times=%d none=%d other=%d early=%d\n", unknown, attribute, times, none, other,
           early);
    int create = configure(context, CREATE, NULL, NULL);
    int first = mounted(context, NAMESPACE, 0);
    int error = failed(first);
    int second = failed(mounted(context, NAMESPACE, 0));
    int plain = failed(mounted(context, 0, 0));
    printf("create=%d first=%d second=%d plain=%d\n", create, error, second, plain);
    close(first);
    close(context);

    /* A descriptor it cannot have: the context is spent all the same. */
    context = made("64k");
    struct rlimit was, few = {3, 3};
    getrlimit(RLIMIT_NOFILE, &was);
    few.rlim_max = was.rlim_max;
    setrlimit(RLIMIT_NOFILE, &few);
    int full = failed(mounted(context, NAMESPACE, 0));
    setrlimit(RLIMIT_NOFILE, &was);
    int after = failed(mounted(context, NAMESPACE, 0));
    printf("no descriptor=%d then=%d\n", full, after);
    close(context);
    close(file);
}

static void descriptor(void) {
    char own[64] = "", link[64] = "", path[64];
    int context = made("64k"), fd = mounted(context, NAMESPACE, 0), error = failed(fd);
    int closes = fcntl(fd, F_GETFD), status = fcntl(fd, F_GETFL);
    int apart = made("64k"), second = mounted(apart, NAMESPACE | CLOEXEC, 0), again = failed(second);
    int closed = fcntl(second, F_GETFD);
    printf("namespace=%d cloexec=%d flags=%#x with cloexec=%d cloexec=%d\n", error, closes, status, again, closed);
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    if (readlink(path, link, sizeof link - 1) < 0) link[0] = 0;
    if (readlink("/proc/self/ns/mnt", own, sizeof own - 1) < 0) own[0] = 0;
    int kind = ioctl(fd, 0xb703 /* NS_GET_NSTYPE */), named = strncmp(link, "mnt:[", 5) == 0, same = strcmp(link, own) == 0;
    printf("link=%d own=%d kind=%#x\n", named, same, kind);
    struct stat a = {0}, b = {0};
    int first = fstat(fd, &a), other = fstat(second, &b);
    printf("stat=%d %d same=%d\n", first, other, a.st_ino == b.st_ino);
    int moved = failed(syscall(429 /* move_mount */, fd, "", AT_FDCWD, "/tmp", 4));
    printf("move_mount=%d\n", moved);
    close(fd);
    close(second);
    close(context);
    close(apart);
}

/* Its root, and that it is a namespace like any other. */
static void inside(const char *label) {
    char cwd[64];
    struct stat dot, root;
    printf("%s cwd=%s", label, getcwd(cwd, sizeof cwd) ? cwd : "-");
    int same = stat(".", &dot) == 0 && stat("/", &root) == 0 && dot.st_dev == root.st_dev && dot.st_ino == root.st_ino;
    int up = stat("/..", &dot) == 0 && dot.st_dev == root.st_dev && dot.st_ino == root.st_ino;
    printf(" dot=%d up=%d mode=%o\n", same, up, root.st_mode);
    mounts(label);
    int wrote = written("/file"), directory = failed(mkdir("/below", 0755));
    int mount_error = failed(mount("below", "/below", "tmpfs", 0, NULL));
    int shared = failed(mount(NULL, "/", NULL, MS_SHARED, NULL));
    printf("%s write=%d mkdir=%d mount=%d shared=%d\n", label, wrote, directory, mount_error, shared);
    mounts(label);
    /* An umount of the root makes its file system read-only. */
    int below = failed(umount("/below")), root_error = failed(umount("/"));
    printf("%s umount=%d root=%d\n", label, below, root_error);
    mounts(label);
}

static void again(const char *label) {
    printf("%s file=%d\n", label, access("/file", F_OK) ? errno : 0);
    mounts(label);
}

static void attributes(const char *label) {
    int wrote = written("/file");
    printf("%s write=%d\n", label, wrote);
    mounts(label);
}

static void attribute_rows(void) {
    static const struct {
        const char *name;
        unsigned value;
    } each[] = {
        {"none", 0},
        {"ro", RDONLY},
        {"nosuid,nodev,noexec", NOSUID | NODEV | NOEXEC},
        {"noatime", NOATIME},
        {"strictatime,nodiratime", STRICTATIME | NODIRATIME},
        {"nosymfollow", NOSYMFOLLOW},
    };
    for (size_t i = 0; i < sizeof each / sizeof *each; i++) {
        int context = made("64k"), fd = mounted(context, NAMESPACE, each[i].value);
        printf("%s fsmount=%d\n", each[i].name, failed(fd));
        entered(each[i].name, fd, attributes);
        close(fd);
        close(context);
    }
}

/* The context goes on with the superblock of the mount at the root. */
static void reconfigured(void) {
    int context = made("64k"), fd = mounted(context, NAMESPACE, 0);
    printf("context fsmount=%d\n", failed(fd));
    int flag = configure(context, SET_FLAG, "ro", NULL), size = configure(context, SET_STRING, "size", "128k");
    int applied = configure(context, RECONFIGURE, NULL, NULL);
    printf("context ro=%d size=%d reconfigure=%d\n", flag, size, applied);
    entered("context", fd, attributes);
    close(fd);
    close(context);
    /* The context reconfigures the superblock once the namespace is gone. */
    context = made("64k");
    close(mounted(context, NAMESPACE, 0));
    flag = configure(context, SET_FLAG, "ro", NULL);
    applied = configure(context, RECONFIGURE, NULL, NULL);
    printf("closed ro=%d reconfigure=%d\n", flag, applied);
    close(context);
}

static void kept(const char *label) {
    int remount = failed(mount(NULL, "/", NULL, MS_REMOUNT | MS_BIND, NULL));
    int detached = failed(umount2("/", MNT_DETACH));
    int wrote = written("/file");
    printf("%s rw=%d umount=%d write=%d\n", label, remount, detached, wrote);
    mounts(label);
}

/* What a process that enters the namespace finds once its root is
   detached: the nullfs below. */
static void emptied(const char *label) {
    char cwd[64];
    struct stat root = {0};
    int error = failed(stat("/", &root));
    printf("%s cwd=%s stat=%d mode=%o\n", label, getcwd(cwd, sizeof cwd) ? cwd : "-", error, root.st_mode);
    mounts(label);
}

/* MNT_DETACH takes each mount off the one it was on: the working directory
   stays on the mount on /below, which the root no longer leads to. */
static void apart(const char *label) {
    int directory = failed(mkdir("/below", 0755)), mount_error = failed(mount("below", "/below", "tmpfs", 0, NULL));
    int file = written("/below/x"), into = failed(chdir("/below"));
    int detached = failed(umount2("/", MNT_DETACH));
    int here = failed(access("x", F_OK)), there = failed(access("/below/x", F_OK)), root = written("/file");
    printf("%s mkdir=%d mount=%d file=%d chdir=%d umount=%d here=%d there=%d write=%d\n", label, directory,
           mount_error, file, into, detached, here, there, root);
    mounts(label);
}

/* With the power over the namespace, MNT_DETACH takes its root off the
   nullfs below, and the caller stays on it. */
static void detach_root(void) {
    int context = made("64k"), fd = mounted(context, NAMESPACE, 0);
    printf("detach fsmount=%d\n", failed(fd));
    entered("detach", fd, kept);
    entered("detached", fd, emptied);
    close(fd);
    close(context);
    context = made("64k");
    fd = mounted(context, NAMESPACE, 0);
    printf("apart fsmount=%d\n", failed(fd));
    entered("apart", fd, apart);
    entered("apart after", fd, emptied);
    close(fd);
    close(context);
}

static int set(const char *name, const char *value) {
    int fd = openat(proc, name, O_WRONLY);
    int error = failed(fd);
    if (fd >= 0 && write(fd, value, strlen(value)) < 0) error = errno;
    if (fd >= 0) close(fd);
    return error;
}

/* In a user namespace below: the caller has no power over the mount namespace
   it is in, so the mount in the new one is locked. */
static void below(void) {
    int writable = made("64k"), only = made("64k"), plain = made("64k"), limited = made("64k"), dropped = made("64k");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int user = failed(unshare(CLONE_NEWUSER));
        int groups = set("self/setgroups", "deny"), uids = set("self/uid_map", "0 0 1"), gids = set("self/gid_map", "0 0 1");
        printf("below unshare=%d maps=%d %d %d\n", user, groups, uids, gids);
        int detached = failed(mounted(plain, 0, 0)), fd = mounted(writable, NAMESPACE, 0), error = failed(fd);
        int second = mounted(only, NAMESPACE, RDONLY | NODEV), other = failed(second);
        printf("below plain=%d namespace=%d read-only=%d\n", detached, error, other);
        entered("below", fd, kept);
        entered("below read-only", second, kept);
        /* Each counts for its maker. */
        int limit = set("sys/user/max_mnt_namespaces", "2"), third = failed(mounted(limited, NAMESPACE, 0));
        close(fd);
        int spent = failed(mounted(limited, NAMESPACE, 0)), room = mounted(plain, NAMESPACE, 0), fits = failed(room);
        printf("below limit=%d third=%d spent=%d room=%d\n", limit, third, spent, fits);
        prctl(PR_SET_KEEPCAPS, 0);
        int lost = failed(setresuid(0, 0, 0)), drop = 0;
        unsigned header[2] = {0x20080522, 0}, data[6] = {0};
        drop = failed(syscall(SYS_capset, header, data));
        int powerless = failed(mounted(dropped, NAMESPACE, 0));
        printf("below setresuid=%d capset=%d then=%d\n", lost, drop, powerless);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("below status=%d\n", status);
    close(writable);
    close(only);
    close(plain);
    close(limited);
    close(dropped);
}

/* devtmpfs: the one superblock /dev has. Its superblock options are the
   machine's (an initramfs may have set limits), so its mounts are not
   listed: statfs gives its type and the mount's flags, stat its device and a
   node of /dev. */
static dev_t dev_device;

static int dev_made(void) {
    int context = (int)syscall(FSOPEN, "devtmpfs", 1);
    if (context < 0 || configure(context, SET_STRING, "source", "udev") || configure(context, CREATE, NULL, NULL)) {
        printf("devtmpfs context: %d\n", errno);
        exit(1);
    }
    return context;
}

static void dev_inside(const char *label) {
    struct statfs fs = {0};
    struct stat root = {0}, null = {0};
    int statted = failed(statfs("/", &fs));
    int same = stat("/", &root) == 0 && root.st_dev == dev_device;
    int node = stat("/null", &null) == 0 && S_ISCHR(null.st_mode);
    printf("%s statfs=%d type=%#lx flags=%#lx same device=%d null=%d\n", label, statted, (unsigned long)fs.f_type,
           (unsigned long)(fs.f_flags & (ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC | ST_RELATIME)), same, node);
    /* Root's names there are /dev's, the same superblock. */
    int wrote = written("/fsmount-namespace-file");
    int directory = failed(mkdir("/fsmount-namespace-dir", 0755));
    int removed = wrote ? -1 : failed(unlink("/fsmount-namespace-file"));
    int rmdir_error = directory ? -1 : failed(rmdir("/fsmount-namespace-dir"));
    printf("%s write=%d mkdir=%d unlink=%d rmdir=%d\n", label, wrote, directory, removed, rmdir_error);
}

static void dev_rows(void) {
    struct stat dev;
    if (stat("/dev", &dev)) {
        printf("dev: %d\n", errno);
        exit(1);
    }
    dev_device = dev.st_dev;
    int context = dev_made(), fd = mounted(context, NAMESPACE, 0), error = failed(fd);
    int second = failed(mounted(context, NAMESPACE, 0));
    printf("devtmpfs fsmount=%d second=%d\n", error, second);
    entered("devtmpfs", fd, dev_inside);
    close(fd);
    close(context);
    context = dev_made();
    fd = mounted(context, NAMESPACE, RDONLY | NOSUID);
    printf("devtmpfs ro fsmount=%d\n", failed(fd));
    entered("devtmpfs ro", fd, dev_inside);
    close(fd);
    close(context);
    /* Made by root of the first user namespace, mounted from one below. */
    context = dev_made();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int user = failed(unshare(CLONE_NEWUSER));
        int groups = set("self/setgroups", "deny"), uids = set("self/uid_map", "0 0 1"), gids = set("self/gid_map", "0 0 1");
        fd = mounted(context, NAMESPACE, 0);
        printf("devtmpfs below unshare=%d maps=%d %d %d fsmount=%d\n", user, groups, uids, gids, failed(fd));
        entered("devtmpfs below", fd, dev_inside);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("devtmpfs user namespace status=%d\n", status);
    close(context);
}

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 65536);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("namespace: %d\n", errno);
        return 1;
    }
    proc = open("/proc", O_RDONLY | O_DIRECTORY);
    checks();
    descriptor();
    int context = made("64k"), fd = mounted(context, NAMESPACE, 0);
    printf("inside fsmount=%d\n", failed(fd));
    entered("inside", fd, inside);
    entered("again", fd, again);
    close(fd);
    close(context);
    attribute_rows();
    reconfigured();
    detach_root();
    below();
    dev_rows();
    return 0;
}
