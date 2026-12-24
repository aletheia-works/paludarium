/* The mount an open file goes by is the one it was opened on, wherever that is
 * by now: for a change of its mode, owner and times by its descriptor and by
 * the link in /proc/self/fd, for a mapping that may run, and for running it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
/* The bind mount at at, or one made there of from, with flags. */
static void bind_with(const char *from, const char *at, unsigned long flags) {
    if (from) check("bind", mount(from, at, NULL, MS_BIND, NULL));
    check("remount", mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | flags, NULL));
}

/* Where the mount a file was opened on is, and which mounts have the flag. */
enum way { THERE, SINCE, DETACHED, COVERED, UNCOVERED, COPIED, COPY_ONLY, MOVED, PIVOTED, WAYS };
static const char *const ways[WAYS] = {
    [THERE] = "set",
    [SINCE] = "set since",
    [DETACHED] = "set, detached",
    [COVERED] = "covered by one set",
    [UNCOVERED] = "set, covered by one not set",
    [COPIED] = "set, in a new namespace not set",
    [COPY_ONLY] = "in a new namespace set",
    [MOVED] = "set, moved",
    [PIVOTED] = "the old root, set, detached",
};
/* The mount the file is opened on, which "a" is another of. */
static const char *at_first(enum way way) { return way == PIVOTED ? "/" : "b"; }
static int set_at_first(enum way way) {
    return way != SINCE && way != COVERED && way != COPY_ONLY && way != PIVOTED;
}
static void before(enum way way, unsigned long flag) {
    if (way != PIVOTED) bind_with("a", "b", set_at_first(way) ? flag : 0);
}
static void after(enum way way, unsigned long flag) {
    switch (way) {
    case SINCE: bind_with(NULL, "b", flag); break;
    case DETACHED: check("detach", umount2("b", MNT_DETACH)); break;
    case COVERED: bind_with("a", "b", flag); break;
    case UNCOVERED: bind_with("a", "b", 0); break;
    case COPIED:
        check("unshare", unshare(CLONE_NEWNS));
        bind_with(NULL, "b", 0);
        break;
    case COPY_ONLY:
        check("unshare", unshare(CLONE_NEWNS));
        bind_with(NULL, "b", flag);
        break;
    case MOVED: check("move", mount("b", "c", NULL, MS_MOVE, NULL)); break;
    case PIVOTED:
        check("tmpfs", mount("t", "c", "tmpfs", 0, NULL));
        check("mkdir", mkdir("c/old", 0755) || mkdir("c/proc", 0755));
        check("proc", mount("/proc", "c/proc", NULL, MS_BIND | MS_REC, NULL));
        check("pivot_root", (int)syscall(SYS_pivot_root, "c", "c/old") || chdir("/"));
        bind_with(NULL, "/old", flag);
        check("detach", umount2("/old", MNT_DETACH));
        break;
    default: break;
    }
}

enum kind { FILE_, FOLDER, FIFO, REMOVED, UNNAMED, KINDS };
static const char *const kinds[KINDS] = {
    [FILE_] = "a file",
    [FOLDER] = "a folder",
    [FIFO] = "a fifo",
    [REMOVED] = "a removed file",
    [UNNAMED] = "an unnamed file",
};
static void changed(enum way way, enum kind kind) {
    char name[80] = "a/f", path[100];
    /* The old root has a file of its own there, which goes with the end. */
    if (way == PIVOTED) snprintf(name, sizeof name, "/own-mount-%d", (int)getpid());
    if (kind == FOLDER) {
        check("mkdir", mkdir(name, 0755));
    } else if (kind == FIFO) {
        check("mkfifo", mkfifo(name, 0644));
    } else if (kind != UNNAMED) {
        check("make", close(open(name, O_RDWR | O_CREAT | O_EXCL, 0644)));
    }
    before(way, kind == UNNAMED ? 0 : MS_RDONLY);
    snprintf(path, sizeof path, "%s/%s", at_first(way), way == PIVOTED ? name + 1 : "f");
    int fd, only;
    if (kind == UNNAMED) {
        /* Without a writer, for which the mount could not be read-only. */
        char link[40];
        int writer = open(at_first(way), O_TMPFILE | O_WRONLY, 0644);
        check("unnamed", writer < 0);
        snprintf(link, sizeof link, "/proc/self/fd/%d", writer);
        fd = open(link, O_RDONLY);
        only = open(link, O_PATH);
        close(writer);
        if (set_at_first(way)) bind_with(NULL, "b", MS_RDONLY);
    } else {
        fd = open(path, O_RDONLY | O_NONBLOCK);
        only = open(path, O_PATH);
    }
    check("open", fd < 0 || only < 0);
    if (kind == REMOVED || (way == PIVOTED && kind != UNNAMED)) {
        check("remove", kind == FOLDER ? rmdir(name) : unlink(name));
    }
    after(way, MS_RDONLY);
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    int mode = fchmod(fd, 0640) ? errno : 0;
    int owner = fchown(fd, 3, 4) ? errno : 0;
    int time = futimens(fd, times) ? errno : 0;
    printf("read-only, %s, %s: %d %d %d", ways[way], kinds[kind], mode, owner, time);
    mode = syscall(452, only, "", 0600, AT_EMPTY_PATH) ? errno : 0;
    owner = fchownat(only, "", 1, 2, AT_EMPTY_PATH) ? errno : 0;
    time = (int)syscall(SYS_utimensat, only, "", times, AT_EMPTY_PATH) ? errno : 0;
    printf(", as a path %d %d %d", mode, owner, time);
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", only);
    mode = chmod(link, 0604) ? errno : 0;
    owner = chown(link, 5, 6) ? errno : 0;
    time = utimensat(AT_FDCWD, link, times, 0) ? errno : 0;
    printf(", by the link %d %d %d", mode, owner, time);
    /* A FIFO's open end misses a change by a path's descriptor (limitations.md). */
    struct stat s = {0};
    fstat(kind == FIFO ? only : fd, &s);
    printf(", now %o %d %d %d\n", s.st_mode & 07777, (int)s.st_uid, (int)s.st_gid, s.st_mtime == 8);
}
static void run(enum way way, enum kind kind) {
    char name[80] = "a/f", path[100];
    if (way == PIVOTED) snprintf(name, sizeof name, "/own-mount-%d", (int)getpid());
    int made = open(name, O_RDWR | O_CREAT | O_EXCL, 0755);
    /* A file of no kind that runs: ENOEXEC once it may. */
    check("make", made < 0 || write(made, "none", 4) != 4 || fchmod(made, 0755) || close(made));
    before(way, MS_NOEXEC);
    snprintf(path, sizeof path, "%s/%s", at_first(way), way == PIVOTED ? name + 1 : "f");
    int fd = open(path, O_RDONLY);
    check("open", fd < 0);
    if (kind == REMOVED || way == PIVOTED) check("remove", unlink(name));
    after(way, MS_NOEXEC);
    void *at = mmap(NULL, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    int mapped = at == MAP_FAILED ? errno : 0;
    at = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    int later = at == MAP_FAILED || mprotect(at, 4096, PROT_READ | PROT_EXEC) ? errno : 0;
    printf("noexec, %s, %s: mapped %d, protected %d", ways[way], kinds[kind], mapped, later);
    if (kind == REMOVED) {
        char *none[] = {NULL};
        syscall(SYS_execveat, fd, "", none, none, AT_EMPTY_PATH);
        printf(", run %d", errno);
    }
    printf("\n");
}
/* Makes the folder this is in the root, a mount with /proc on it, and then
 * new, a new tmpfs that shows it at "w", which leaves it on no mount. */
static void leave_root(void) {
    check("proc", mkdir("proc", 0755) || mount("/proc", "proc", NULL, MS_BIND | MS_REC, NULL));
    check("first root", (int)syscall(SYS_pivot_root, ".", "b") || chdir("/") || umount2("/b", MNT_DETACH));
}
static void next_root(void) {
    check("tmpfs", mount("t", "c", "tmpfs", 0, NULL));
    check("folders", mkdir("c/old", 0755) || mkdir("c/w", 0755) || mkdir("c/proc", 0755));
    check("bind", mount("/", "c/w", NULL, MS_BIND, NULL) || mount("/proc", "c/proc", NULL, MS_BIND | MS_REC, NULL));
    check("next root", (int)syscall(SYS_pivot_root, "c", "c/old") || chdir("/") || umount2("/old", MNT_DETACH));
}
/* A file opened for writing by the link of a descriptor, whose name is not
 * where it was, keeps its superblock from becoming read-only (EBUSY). */
static void written(enum way way, enum kind kind) {
    check("make", close(open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644)));
    if (way == PIVOTED) leave_root();
    else before(way, 0);
    int fd = open(way == PIVOTED ? "a/f" : "b/f", O_RDONLY);
    check("open", fd < 0);
    if (kind == REMOVED) check("remove", unlink("a/f"));
    if (way == PIVOTED) next_root();
    else after(way, 0);
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int writer = open(link, O_RDWR), opened = writer < 0 ? errno : 0;
    const char *at = way == PIVOTED ? "w" : ".";
    int held = mount(NULL, at, NULL, MS_REMOUNT | MS_RDONLY, NULL) ? errno : 0;
    close(writer);
    printf("written, %s, %s: opened %d, read-only %d", ways[way], kinds[kind], opened, held);
    if (kind == REMOVED) {
        /* The file itself, removed and still open, refuses it too. */
        printf("\n");
        return;
    }
    int later = mount(NULL, at, NULL, MS_REMOUNT | MS_RDONLY, NULL) ? errno : 0;
    int again = open(link, O_RDWR) < 0 ? errno : 0;
    printf(", once closed %d, opened %d\n", later, again);
}
static void show(const char *path) {
    struct stat s = {0};
    if (lstat(path, &s)) printf(", none %d", errno);
    else printf(", now %o %d %d %d %d", s.st_mode & 07777, (int)s.st_uid, (int)s.st_gid, (int)s.st_size, s.st_mtime == 8);
}
/* The descriptor of a symbolic link itself goes by the link's mount. */
static void linked(enum way way, enum kind kind) {
    (void)kind;
    check("make", close(open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644)) || symlink("../b/f", "a/l"));
    bind_with("a", "b", way == THERE ? MS_RDONLY : 0);
    int fd = open(way == THERE ? "a/l" : "b/l", O_PATH | O_NOFOLLOW);
    check("open", fd < 0);
    if (way != THERE) bind_with("a", "b", MS_RDONLY);
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int mode = syscall(452, fd, "", 0600, AT_EMPTY_PATH) ? errno : 0;
    int owner = fchownat(fd, "", 1, 2, AT_EMPTY_PATH) ? errno : 0;
    int time = (int)syscall(SYS_utimensat, fd, "", times, AT_EMPTY_PATH) ? errno : 0;
    printf("a link, %s: %d %d %d", way == THERE ? "to a read-only mount" : "covered by a read-only mount", mode, owner, time);
    show("a/l");
    mode = chmod(link, 0600) ? errno : 0;
    owner = chown(link, 5, 6) ? errno : 0;
    time = utimensat(AT_FDCWD, link, times, 0) ? errno : 0;
    printf(", by the link %d %d %d", mode, owner, time);
    show("a/l");
    show("a/f");
    printf("\n");
}
/* The descriptor of a symbolic link itself changes it by its link too once it
 * has no name, or another, whatever has its old one. */
static void unlinked(enum way way, enum kind kind) {
    check("make", symlink("f", "a/l"));
    int fd = open("a/l", O_PATH | O_NOFOLLOW);
    check("open", fd < 0);
    check("take", kind == REMOVED ? unlink("a/l") : rename("a/l", "a/m"));
    if (way == COVERED) check("make another", symlink("f", "a/l"));
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int mode = chmod(link, 0600) ? errno : 0;
    int owner = chown(link, 5, 6) ? errno : 0;
    int time = utimensat(AT_FDCWD, link, times, 0) ? errno : 0;
    struct stat s = {0};
    fstat(fd, &s);
    printf("a link, %s%s: %d %d %d, now %d %d %d", kind == REMOVED ? "removed" : "renamed",
           way == COVERED ? ", its name taken" : "", mode, owner, time, (int)s.st_uid, (int)s.st_gid, s.st_mtime == 8);
    if (way == COVERED) printf(", the other %d", lstat("a/l", &s) ? -errno : (int)s.st_uid);
    printf("\n");
}
/* An open by a link of a file that another file system's covers, with its path
 * and, here, its inode number, is of the first. */
static void replaced(enum way way, enum kind kind) {
    (void)way, (void)kind;
    int fd = -1;
    for (int i = 0; i < 2; i++) {
        check("tmpfs", mount("t", "b", "tmpfs", 0, NULL));
        int made = open("b/f", O_RDWR | O_CREAT | O_EXCL, 0644);
        check("make", made < 0 || write(made, i ? "later" : "it", i ? 5 : 2) < 0 || close(made));
        if (i == 0) fd = open("b/f", O_RDONLY);
    }
    check("open", fd < 0);
    char link[40], text[8] = "";
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int again = open(link, O_RDWR);
    check("open again", again < 0 || read(again, text, sizeof text - 1) < 0);
    int mode = chmod(link, 0600) ? errno : 0, owner = chown(link, 5, 6) ? errno : 0;
    int emptied = open(link, O_WRONLY | O_TRUNC) < 0 ? errno : 0;
    printf("a file another covers: %s, %d %d %d", text, mode, owner, emptied);
    struct stat s = {0};
    fstat(fd, &s);
    printf(", now %o %d %d %d, the other", s.st_mode & 07777, (int)s.st_uid, (int)s.st_gid, (int)s.st_size);
    show("b/f");
    printf("\n");
}
/* An open that the mount refuses does not empty the file. */
static void emptied(enum way way, enum kind kind) {
    int made = open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644);
    check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made));
    before(way, MS_RDONLY);
    int fd = open("b/f", O_RDONLY);
    check("open", fd < 0);
    if (kind == REMOVED) check("remove", unlink("a/f"));
    after(way, MS_RDONLY);
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    static const int flags[] = {O_RDWR | O_TRUNC, O_RDONLY | O_TRUNC};
    printf("emptied, %s, %s:", ways[way], kinds[kind]);
    for (int i = 0; i < 2; i++) {
        struct stat s = {0};
        int refused = open(link, flags[i]) < 0 ? errno : 0;
        fstat(fd, &s);
        printf(" %d, %d bytes", refused, (int)s.st_size);
    }
    printf("\n");
}
/* A FIFO's change stays off another file system's file on its path. */
static void covering(enum way way, enum kind kind) {
    (void)way, (void)kind;
    int fd = -1;
    for (int i = 0; i < 2; i++) {
        check("tmpfs", mount("t", "b", "tmpfs", 0, NULL) || mkfifo("b/f", 0644));
        if (i == 0) fd = open("b/f", O_RDONLY | O_NONBLOCK);
    }
    check("open", fd < 0);
    bind_with(NULL, "b", MS_RDONLY);
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    int mode = fchmod(fd, 0600) ? errno : 0;
    int owner = fchown(fd, 1, 2) ? errno : 0;
    int time = futimens(fd, times) ? errno : 0;
    printf("a fifo another covers: %d %d %d", mode, owner, time);
    show("b/f");
    printf("\n");
}
/* The copy of a removed file's mount has flags of its own. */
static void copied(enum way way, enum kind kind) {
    (void)kind;
    unsigned long first = way == SINCE ? 0 : MS_RDONLY;
    check("make", close(open("a/f", O_RDWR | O_CREAT | O_EXCL, 0644)));
    bind_with("a", "b", first);
    int fd = open("b/f", O_RDONLY);
    check("open", fd < 0 || unlink("a/f"));
    int copy = (int)syscall(428, fd, "", 1 | AT_EMPTY_PATH);
    check("copy", copy < 0);
    bind_with(NULL, "b", first ? 0 : MS_RDONLY);
    printf("a copy, %s:", first ? "set, the other not since" : "not set, the other since");
    const int both[] = {copy, fd};
    for (int i = 0; i < 2; i++) {
        char link[40];
        snprintf(link, sizeof link, "/proc/self/fd/%d", both[i]);
        int mode = syscall(452, both[i], "", 0600, AT_EMPTY_PATH) ? errno : 0;
        int opened = open(link, O_RDWR) < 0 ? errno : 0;
        printf("%s %d, opened %d", i ? ", the file" : "", mode, opened);
    }
    printf("\n");
}
/* The name a removed file has once its mount is detached, or once a rename
 * took its folder out of the root of its mount: the same while it is open on a
 * copy of that mount too. Each is tried 20 times, all to give one name. */
static void named(enum way way, enum kind kind) {
    char first[200] = "";
    int others = 0;
    for (int i = 0; i < 20; i++) {
        char root[20], folder[30], out[20], link[40], name[200] = "";
        snprintf(root, sizeof root, "a/r%d", i);
        snprintf(folder, sizeof folder, "%s/d", root);
        snprintf(out, sizeof out, "a/d%d", i);
        check("folders", mkdir(root, 0755) || mkdir(folder, 0755));
        bind_with(root, "b", 0);
        check("make", close(open("b/d/f", O_RDWR | O_CREAT | O_EXCL, 0644)));
        int fd = open("b/d/f", O_RDONLY), copy = -1, again = -1;
        check("open", fd < 0 || unlink("b/d/f"));
        if (kind == REMOVED) {
            copy = (int)syscall(428, fd, "", 1 | AT_EMPTY_PATH);
            snprintf(link, sizeof link, "/proc/self/fd/%d", copy);
            again = open(link, O_RDONLY);
            check("copy", copy < 0 || again < 0);
        }
        if (way == DETACHED) check("detach", umount2("b", MNT_DETACH));
        else check("rename", rename(folder, out));
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        check("name", readlink(link, name, sizeof name - 1) < 0);
        if (i == 0) memcpy(first, name, sizeof first);
        others += strcmp(first, name) != 0;
        close(fd), close(copy), close(again);
        if (way != DETACHED) check("unmount", umount2("b", MNT_DETACH));
    }
    printf("a removed file, %s, %s: %s, others %d\n", way == DETACHED ? "its mount detached" : "its folder moved out",
           kind == REMOVED ? "with a copy" : "alone", first, others);
}
/* Runs f(way, kind) in a mount namespace and a tmpfs of its own. */
/* What an open does with the file it finds, by its path and by the link of a
 * descriptor of it, whichever file the path shows by then: a line for each
 * kind and way, with the result of each set of flags, and for a file that is
 * emptied its size, mode, file capability and event, but for the set-ID one
 * the event, whose mask on Linux names the change of the mode too. */
static const char *const sorts[] = {"a file", "a folder", "a fifo", "a socket", "a link", "a set-ID file"};
static const char *const roads[] = {"by path", "there", "covered", "hidden", "detached", "removed"};
static void opened_one(int sort, int road, int flags) {
    static const unsigned caps[5] = {0x02000000, 1};
    const int regular = sort == 0 || sort == 5;
    check("folder", mkdir("a/d", 0777));
    switch (sort) {
    case 0:
    case 5: {
        int made = open("a/d/f", O_WRONLY | O_CREAT | O_EXCL, 0755);
        check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made));
        break;
    }
    case 1: check("mkdir", mkdir("a/d/f", 0755)); break;
    case 2: check("mkfifo", mkfifo("a/d/f", 0644)); break;
    case 3: check("mknod", mknod("a/d/f", S_IFSOCK | 0644, 0)); break;
    default: check("symlink", symlink("none", "a/d/f"));
    }
    check("chown", lchown("a/d/f", 1000, 1000));
    if (regular) {
        check("chmod", chmod("a/d/f", sort == 5 ? 06755 : 0755));
        check("setxattr", setxattr("a/d/f", "security.capability", caps, sizeof caps, 0));
    }
    bind_with("a", "b", 0);
    int fd = open("b/d/f", O_PATH | O_NOFOLLOW), heard = inotify_init1(IN_NONBLOCK);
    int reader = regular ? open("b/d/f", O_RDONLY) : -1;
    check("open", fd < 0 || heard < 0);
    check("watch", inotify_add_watch(heard, "b/d/f", IN_MODIFY | IN_DONT_FOLLOW) < 0);
    switch (road) {
    case 2: bind_with("a", "b", 0); break;
    case 3: check("tmpfs", mount("t", "b", "tmpfs", 0, NULL)); break;
    case 4: check("detach", umount2("b", MNT_DETACH)); break;
    case 5: check("remove", sort == 1 ? rmdir("a/d/f") : unlink("a/d/f")); break;
    default: break;
    }
    /* Without CAP_FSETID, which would keep the set-ID bits. The link's folder
     * is root's once a program is no longer dumpable, so it is made so again. */
    check("setresuid", setresuid(1000, 1000, 1000) || prctl(PR_SET_DUMPABLE, 1));
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int got = open(road ? link : "b/d/f", flags | O_NONBLOCK, 0644);
    printf(" %d", got < 0 ? errno : 0);
    if (regular && flags & O_TRUNC) {
        struct stat s = {0};
        char event[200] __attribute__((aligned(8)));
        fstat(reader, &s);
        int capability = fgetxattr(reader, "security.capability", event, 20) < 0 ? errno : 0;
        ssize_t events = read(heard, event, sizeof event);
        printf(" (%d %o %d", (int)s.st_size, s.st_mode & 07777, capability);
        if (sort == 5) printf(" %s)", events > 0 ? "heard" : "none");
        else printf(" %#x)", events > 0 ? ((struct inotify_event *)event)->mask : 0);
    }
}
static int sort, road, asked;
static void opened_so(enum way way, enum kind kind) {
    (void)way, (void)kind;
    opened_one(sort, road, asked);
}
static void apart(void (*f)(enum way, enum kind), enum way way, enum kind kind) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        alarm(20);
        check("unshare", unshare(CLONE_NEWNS));
        check("tmpfs", mount("t", ".", "tmpfs", 0, NULL));
        /* The tmpfs is over the folder this is in. */
        char here[80];
        check("folder", !getcwd(here, sizeof here) || chdir(here));
        check("folders", mkdir("a", 0755) || mkdir("b", 0755) || mkdir("c", 0755));
        f(way, kind);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) printf("a child ended with %#x\n", (unsigned)status);
}

int main(void) {
    char dir[] = "/tmp/own-mount-XXXXXX";
    alarm(100);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    for (int way = 0; way < WAYS; way++) {
        for (int kind = 0; kind < KINDS; kind++) apart(changed, way, kind);
        apart(run, way, FILE_);
        apart(run, way, REMOVED);
    }
    static const enum way places[] = {THERE, DETACHED, COVERED, MOVED, PIVOTED};
    for (size_t i = 0; i < sizeof places / sizeof *places; i++) {
        apart(written, places[i], FILE_);
        apart(written, places[i], REMOVED);
    }
    apart(linked, THERE, FILE_);
    apart(linked, COVERED, FILE_);
    for (size_t i = 0; i < sizeof places / sizeof *places - 1; i++) {
        apart(emptied, places[i], FILE_);
        apart(emptied, places[i], REMOVED);
    }
    apart(unlinked, THERE, REMOVED);
    apart(unlinked, COVERED, REMOVED);
    apart(unlinked, THERE, FILE_);
    apart(unlinked, COVERED, FILE_);
    apart(replaced, THERE, FILE_);
    apart(covering, THERE, FIFO);
    apart(copied, SINCE, REMOVED);
    apart(copied, THERE, REMOVED);
    apart(named, DETACHED, FILE_);
    apart(named, DETACHED, REMOVED);
    apart(named, MOVED, FILE_);
    apart(named, MOVED, REMOVED);
    static const int flags[] = {O_RDONLY,           O_WRONLY,          O_RDWR,
                                O_CREAT,            O_TRUNC,           O_WRONLY | O_TRUNC,
                                O_RDWR | O_CREAT | O_TRUNC, O_DIRECTORY, O_PATH};
    for (sort = 0; sort < 6; sort++) {
        for (road = 0; road < 6; road++) {
            /* The emulator does not open the pipe of a FIFO that only a
             * descriptor reaches (limitations.md). */
            if (sort == 2 && road >= 3) continue;
            printf("open %s, %s:", sorts[sort], roads[road]);
            for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
                asked = flags[i];
                apart(opened_so, THERE, FILE_);
            }
            printf("\n");
        }
    }
    if (chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    return 0;
}
