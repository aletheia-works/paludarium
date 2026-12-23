/* open_by_handle_at where names mislead: a mount over the anchor or over the
 * file's old name, a hidden hard link, an open that is refused, a FIFO, a
 * lowered fs.nr_open, a thread group whose leader is gone and Landlock. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

struct handle {
    unsigned bytes;
    int type;
    unsigned char id[128];
};
static struct handle handle_of(int at, const char *path) {
    struct handle h = {.bytes = 128};
    int mount;
    if (syscall(SYS_name_to_handle_at, at, path, &h, &mount, *path ? 0 : AT_EMPTY_PATH)) {
        printf("no handle of %s: %d\n", path, errno);
    }
    return h;
}
static int by(int mount, struct handle *h, int flags) {
    long fd = syscall(SYS_open_by_handle_at, mount, h, flags);
    return fd < 0 ? -errno : (int)fd;
}
static int through(int fd, int flags) {
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int opened = open(link, flags);
    return opened < 0 ? -errno : opened;
}
static int make(const char *name, const char *text) {
    int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) printf("cannot make %s: %d\n", name, errno);
    return fd;
}
static void tmpfs(const char *at) {
    if (mount("t", at, "tmpfs", 0, NULL)) printf("cannot mount %s: %d\n", at, errno);
}
/* What was opened, which is closed. */
static void tell(const char *what, int fd) {
    if (fd < 0) {
        printf("%s: error %d\n", what, -fd);
    } else {
        struct stat s;
        fstat(fd, &s);
        char text[32] = "";
        ssize_t n = pread(fd, text, sizeof text - 1, 0);
        text[n < 0 ? 0 : n] = 0;
        int flags = fcntl(fd, F_GETFL);
        printf("%s: \"%s\" links %d flags %o\n", what, text, (int)s.st_nlink, flags);
        close(fd);
    }
    fflush(stdout);
}

static void covered(void) {
    mkdir("m", 0755);
    tmpfs("m");
    int kept = make("m/a", "lower"), below = open("m", O_RDONLY | O_DIRECTORY);
    struct handle a = handle_of(below, "a"), itself = handle_of(below, "");
    tmpfs("m");
    int over = make("m/a", "upper");
    struct stat one, other;
    fstat(kept, &one);
    fstat(over, &other);
    printf("the same number twice: %d\n", one.st_ino == other.st_ino);
    tell("on a covered mount", by(below, &a, O_RDONLY));
    int root = by(below, &itself, O_RDONLY | O_DIRECTORY);
    printf("a covered root: %d\n", root < 0 ? root : 0);
    close(root);
    close(over);
    umount("m");
    unlink("m/a");
    tell("uncovered and removed", by(below, &a, O_RDONLY));
    umount2("m", MNT_DETACH);
    close(make("m/a", "under"));
    tell("on a detached mount", by(below, &a, O_RDONLY));
    close(kept);
    tell("held by nothing", by(below, &a, O_RDONLY));
    unlink("m/a");
}
static void replaced(void) {
    mkdir("n", 0755);
    tmpfs("n");
    int kept = make("n/x", "kept"), root = open("n", O_RDONLY | O_DIRECTORY);
    struct handle x = handle_of(root, "x");
    unlink("n/x");
    tmpfs("n");
    int over = make("n/x", "replacement");
    tell("another mount's file at its name", by(root, &x, O_RDONLY));
    tell("by its link", through(kept, O_RDONLY));
    close(over);
    umount("n");
    close(kept);
    umount2("n", MNT_DETACH);
}
static void hidden_link(int root) {
    mkdir("a", 0755);
    mkdir("b", 0755);
    close(make("a/h", "linked"));
    if (link("a/h", "b/h")) printf("cannot link: %d\n", errno);
    struct handle h = handle_of(root, "b/h");
    tmpfs("a");
    tell("a hard link hidden", by(root, &h, O_RDONLY));
    tmpfs("b");
    umount("b");
    umount("a");
}
static void refused(int root) {
    close(make("f", "content"));
    int kept = open("f", O_RDONLY);
    struct handle h = handle_of(root, "f");
    unlink("f");
    static const struct {
        const char *name;
        int flags;
    } opens[] = {
        {"read, truncate", O_RDONLY | O_TRUNC},
        {"write", O_WRONLY},
        {"write, truncate", O_WRONLY | O_TRUNC},
        {"path, truncate", O_PATH | O_TRUNC},
    };
    for (int writable = 0; writable < 2; writable++) {
        int done = mount(NULL, ".", NULL, MS_REMOUNT | MS_BIND | (writable ? 0 : MS_RDONLY), NULL);
        printf("%s: %d\n", writable ? "writable" : "read-only", done ? errno : 0);
        for (size_t i = 0; i < sizeof opens / sizeof *opens; i++) {
            struct stat s;
            int fd = by(root, &h, opens[i].flags);
            fstat(kept, &s);
            printf("%s by handle %d, %d bytes left", opens[i].name, fd < 0 ? fd : 0, (int)s.st_size);
            if (fd >= 0) close(fd);
            fd = through(kept, opens[i].flags);
            fstat(kept, &s);
            printf("; by link %d, %d\n", fd < 0 ? fd : 0, (int)s.st_size);
            if (fd >= 0) close(fd);
        }
    }
    close(kept);
}
static void mapped(int root) {
    int fd = make("map", "mapped");
    struct handle h = handle_of(root, "map");
    unlink("map");
    void *at = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    tell("mapped after its removal", by(root, &h, O_RDONLY));
    munmap(at, 4096);
    tell("then unmapped", by(root, &h, O_RDONLY));
}
static void fifo(int root) {
    signal(SIGPIPE, SIG_IGN);
    mkfifo("fifo", 0600);
    int path = open("fifo", O_PATH);
    struct handle h = handle_of(root, "fifo");
    unlink("fifo");
    int alone = by(root, &h, O_WRONLY | O_NONBLOCK), reader = by(root, &h, O_RDONLY | O_NONBLOCK);
    int again = by(root, &h, O_PATH), writer = by(root, &h, O_WRONLY | O_NONBLOCK);
    char text[4] = "";
    int wrote = (int)write(writer, "ab", 2), got = (int)read(reader, text, 3);
    printf("a FIFO its path holds: writer %d, then wrote %d got %d\n", alone, wrote, got);
    int reads = fcntl(reader, F_GETFL), names = fcntl(again, F_GETFL);
    printf("flags %o and %o\n", reads, names);
    close(reader);
    int broken = write(writer, "a", 1) < 0 ? errno : 0;
    close(writer);
    close(again);
    close(path);
    printf("without a reader %d, closed %d\n", broken, by(root, &h, O_PATH));
    mkfifo("fifo", 0600);
    int both = open("fifo", O_RDWR);
    h = handle_of(root, "fifo");
    unlink("fifo");
    again = by(root, &h, O_PATH);
    close(both);
    reader = by(root, &h, O_RDONLY | O_NONBLOCK);
    printf("held by a handle's path: %d", reader < 0 ? reader : 0);
    close(reader);
    close(again);
    printf(", closed %d\n", by(root, &h, O_PATH));
}
static void slots(int root) {
    int fd = make("slots", "slots");
    struct handle h = handle_of(root, "slots");
    unlink("slots");
    struct rlimit files = {70000, 70000};
    setrlimit(RLIMIT_NOFILE, &files);
    dup2(fd, 5000);
    int limit = open("/proc/sys/fs/nr_open", O_RDWR);
    char was[32] = "";
    ssize_t n = read(limit, was, sizeof was - 1);
    if (n < 0 || pwrite(limit, "1024", 4, 0) < 0) printf("cannot lower nr_open: %d\n", errno);
    tell("fs.nr_open lowered", by(root, &h, O_RDONLY));
    if (n > 0 && pwrite(limit, was, (size_t)n, 0) < 0) printf("cannot restore nr_open: %d\n", errno);
}

static int leaderless_root;
static struct handle leaderless_handle;
static void *without_leader(void *unused) {
    (void)unused;
    /* Until the leader is a zombie, as its stat file tells. */
    for (int i = 0; i < 500; i++) {
        char text[256] = "";
        int fd = open("/proc/self/stat", O_RDONLY);
        ssize_t n = read(fd, text, sizeof text - 1);
        close(fd);
        char *state = n > 0 ? strrchr(text, ')') : NULL;
        if (state && state[2] == 'Z') break;
        usleep(10000);
    }
    tell("the leader gone", by(leaderless_root, &leaderless_handle, O_RDONLY));
    exit(0);
}
static void leader(int root) {
    if (make("lead", "leader") < 0) return;
    leaderless_root = root;
    leaderless_handle = handle_of(root, "lead");
    unlink("lead");
    pthread_t thread;
    pthread_create(&thread, NULL, without_leader, NULL);
    pthread_exit(NULL);
}
enum { LL_WRITE = 1 << 1, LL_READ = 1 << 2, LL_LIST = 1 << 3, LL_TRUNCATE = 1 << 14 };
/* Ends in a domain that lets the rights `granted` of `handled` be used only
 * below `ruled`. */
static void only_rights(const char *ruled, unsigned long long handled, unsigned long long granted) {
    int rules = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    struct __attribute__((packed)) {
        unsigned long long access;
        int parent;
    } rule = {granted, open(ruled, O_PATH)};
    if (syscall(SYS_landlock_add_rule, rules, 1, &rule, 0)) printf("no rule: %d\n", errno);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (syscall(SYS_landlock_restrict_self, rules, 0)) printf("not restricted: %d\n", errno);
}
/* Lets files and directories be read only below `ruled`. */
static void only_below(const char *ruled) { only_rights(ruled, LL_READ | LL_LIST, LL_READ | LL_LIST); }
static void landlock(int root) {
    int below = make("ruled/file", "ruled"), beside = make("beside", "beside");
    struct handle a = handle_of(root, "ruled/file"), b = handle_of(root, "beside");
    unlink("ruled/file");
    unlink("beside");
    int memory = memfd_create("memory", 0);
    if (write(memory, "memory", 6) != 6) printf("no memfd: %d\n", errno);
    struct handle m = handle_of(memory, "");
    only_below("ruled");
    tell("a memfd, under no rule", by(memory, &m, O_RDONLY));
    tell("removed below a rule", by(root, &a, O_RDONLY));
    tell("removed beside it", by(root, &b, O_RDONLY));
    close(below);
    close(beside);
}
/* Which folders of a removed file a rule may be on: those it was in, not
 * what their paths lead to since. */
static void parents(int root) {
    static const char *const ways[] = {"its own folder, covered", "the folder bound over it", "the folder above both",
        "a new folder at its place", "its own folder, renamed", "the folder it moved into", "the folder it moved out of",
        "a detached mount", "above a detached mount", "a temporary file's folder", "a new folder at a temporary file's"};
    for (int way = 0; way < 11; way++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid) {
            waitpid(pid, NULL, 0);
            continue;
        }
        if (unshare(CLONE_NEWNS)) printf("no namespace: %d\n", errno);
        char top[16];
        snprintf(top, sizeof top, "p%d", way);
        mkdir(top, 0755);
        if (chdir(top)) printf("no %s: %d\n", top, errno);
        mkdir("in", 0755);
        mkdir("in/d", 0755);
        mkdir("other", 0755);
        if (way == 7 || way == 8) tmpfs("in/d");
        int at = way == 7 || way == 8 ? open("in/d", O_RDONLY | O_DIRECTORY) : root;
        int temporary = way >= 9;
        int fd = temporary ? open("in/d", O_TMPFILE | O_RDWR, 0644) : make("in/d/f", "secret");
        if (temporary && write(fd, "secret", 6) != 6) printf("not written: %d\n", errno);
        struct handle h = temporary ? handle_of(fd, "") : handle_of(AT_FDCWD, "in/d/f");
        if (!temporary) unlink("in/d/f");
        const char *rule = "in/d";
        int before = -1;
        if (way == 0) {
            before = open("in/d", O_PATH);
            if (mount("other", "in/d", NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
        } else if (way == 1) {
            if (mount("other", "in/d", NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
        } else if (way == 2) {
            if (mount("other", "in/d", NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
            rule = "in";
        } else if (way == 3 || way == 10) {
            rmdir("in/d");
            mkdir("in/d", 0755);
        } else if (way == 4) {
            rename("in/d", "in/e");
            rule = "in/e";
        } else if (way == 5 || way == 6) {
            rename("in/d", "other/d");
            rule = way == 5 ? "other" : "in";
        } else if (way == 7) {
            before = dup(at);
            umount2("in/d", MNT_DETACH);
        } else if (way == 8) {
            umount2("in/d", MNT_DETACH);
            rule = "in";
        }
        char link[32];
        if (before >= 0) {
            snprintf(link, sizeof link, "/proc/self/fd/%d", before);
            rule = link;
        }
        only_below(rule);
        tell(ways[way], by(at, &h, O_RDONLY));
        exit(0);
    }
}
/* The folders a rule may be on are those above the file up to the root of the
 * mount the handle is opened on, and then those that mount is in now. For a
 * file outside a bind mount they are all those above it, and the mount's. */
static const struct {
    const char *what;
    char kind;       /* 'f' a file, 'p' a FIFO that is open */
    char linked;     /* it keeps its name */
    char at;         /* the anchor: 'r' the root, 'b' the bind mount, 'm' the mount itself */
    const char *source, *point; /* a bind mount made of one on the other */
    const char *cover;          /* a folder that is covered */
    const char *moved;          /* where the file system on in/d is moved */
    const char *rule;
} above[] = {
    {"an open fifo, its folder", 'p', 0, 'r', NULL, NULL, NULL, NULL, "in"},
    {"an open fifo, another folder", 'p', 0, 'r', NULL, NULL, NULL, NULL, "other"},
    {"a covered name, the folder above", 'f', 1, 'r', NULL, NULL, "in/d", NULL, "in"},
    {"a covered name, the covered folder", 'f', 1, 'r', NULL, NULL, "in/d", NULL, "before"},
    {"a covered name, the folder over it", 'f', 1, 'r', NULL, NULL, "in/d", NULL, "in/d"},
    {"a covered name, the folder over that above", 'f', 1, 'r', NULL, NULL, "in", NULL, "in"},
    {"bound, removed, the bind's folder", 'f', 0, 'b', "in/d", "other/b", NULL, NULL, "other"},
    {"bound, removed, its own folder", 'f', 0, 'b', "in/d", "other/b", NULL, NULL, "in/d"},
    {"bound, removed, above its own folder", 'f', 0, 'b', "in/d", "other/b", NULL, NULL, "in"},
    {"bound elsewhere, removed, the bind's folder", 'f', 0, 'r', "in/d", "other/b", NULL, NULL, "other"},
    {"bound elsewhere, removed, above its folder", 'f', 0, 'r', "in/d", "other/b", NULL, NULL, "in"},
    {"bound, linked, the bind's folder", 'f', 1, 'b', "in/d", "other/b", NULL, NULL, "other"},
    {"bound, linked, above its own folder", 'f', 1, 'b', "in/d", "other/b", NULL, NULL, "in"},
    {"bound elsewhere, linked, the bind's folder", 'f', 1, 'r', "in/d", "other/b", NULL, NULL, "other"},
    {"bound elsewhere, linked, above its folder", 'f', 1, 'r', "in/d", "other/b", NULL, NULL, "in"},
    {"bound above, removed, the bind's folder", 'f', 0, 'b', "in", "other/b", NULL, NULL, "other"},
    {"bound above, removed, a folder between", 'f', 0, 'b', "in", "other/b", NULL, NULL, "in"},
    {"outside the bind, removed, the bind's folder", 'f', 0, 'b', "beside", "other/b", NULL, NULL, "other"},
    {"outside the bind, removed, the bound folder", 'f', 0, 'b', "beside", "other/b", NULL, NULL, "beside"},
    {"outside the bind, removed, its own folder", 'f', 0, 'b', "beside", "other/b", NULL, NULL, "in"},
    {"outside the bind, linked, the bind's folder", 'f', 1, 'b', "beside", "other/b", NULL, NULL, "other"},
    {"outside the bind, linked, its own folder", 'f', 1, 'b', "beside", "other/b", NULL, NULL, "in"},
    {"outside the bind, removed, another folder", 'f', 0, 'b', "beside", "other/b", NULL, NULL, "cover"},
    {"outside the bind, linked, another folder", 'f', 1, 'b', "beside", "other/b", NULL, NULL, "cover"},
    {"moved, removed, the new folder", 'f', 0, 'm', NULL, NULL, NULL, "other/b", "other"},
    {"moved, removed, the old folder", 'f', 0, 'm', NULL, NULL, NULL, "other/b", "in"},
    {"moved, removed, the mount's root", 'f', 0, 'm', NULL, NULL, NULL, "other/b", "other/b"},
    {"moved, linked, the new folder", 'f', 1, 'm', NULL, NULL, NULL, "other/b", "other"},
    {"moved, linked, the old folder", 'f', 1, 'm', NULL, NULL, NULL, "other/b", "in"},
};
static void mounted(int root) {
    for (size_t i = 0; i < sizeof above / sizeof *above; i++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid) {
            waitpid(pid, NULL, 0);
            continue;
        }
        if (unshare(CLONE_NEWNS)) printf("no namespace: %d\n", errno);
        char top[16];
        snprintf(top, sizeof top, "q%d", (int)i);
        mkdir(top, 0755);
        if (chdir(top)) printf("no %s: %d\n", top, errno);
        mkdir("in", 0755);
        mkdir("in/d", 0755);
        mkdir("beside", 0755);
        mkdir("other", 0755);
        mkdir("other/b", 0755);
        mkdir("cover", 0755);
        if (above[i].moved) tmpfs("in/d");
        if (above[i].kind == 'p') {
            mkfifo("in/d/f", 0644);
            open("in/d/f", O_RDWR);
        } else {
            make("in/d/f", "secret");
        }
        struct handle h = handle_of(AT_FDCWD, "in/d/f");
        if (above[i].source && mount(above[i].source, above[i].point, NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
        int at = above[i].at == 'b' ? open(above[i].point, O_RDONLY | O_DIRECTORY)
            : above[i].at == 'm'    ? open("in/d", O_RDONLY | O_DIRECTORY)
                                    : root;
        int before = open("in/d", O_PATH);
        if (!above[i].linked) unlink("in/d/f");
        if (above[i].cover && mount("cover", above[i].cover, NULL, MS_BIND, NULL)) printf("not covered: %d\n", errno);
        if (above[i].moved && mount("in/d", above[i].moved, NULL, MS_MOVE, NULL)) printf("not moved: %d\n", errno);
        char link[32];
        snprintf(link, sizeof link, "/proc/self/fd/%d", before);
        only_below(strcmp(above[i].rule, "before") ? above[i].rule : link);
        int fd = by(at, &h, O_RDONLY | O_NONBLOCK);
        printf("%s: %d\n", above[i].what, fd < 0 ? fd : 0);
        exit(0);
    }
}
/* Each kind of file but a device node, which not every caller may make, by each way to it, under a rule on the folder it was in,
 * the one above that, the one its mount is in and another: the error of its
 * open by handle, or 0. */
static const char *const kinds[] = {"file", "open fifo", "fifo", "socket", "folder", "link", "temporary"};
static const char *const ways_to[] = {"linked", "removed", "folder removed", "folder replaced", "covered", "covered, removed",
    "bound", "bound, removed", "moved", "moved, removed", "detached", "detached, removed", "detached bind",
    "detached bind, removed", "renamed folder, removed"};
static int put_kind(size_t kind, const char *path) {
    int fd = -1;
    switch (kind) {
    case 0: return make(path, "secret");
    case 1: mkfifo(path, 0644); return open(path, O_RDWR);
    case 2: mkfifo(path, 0644); break;
    case 3: {
        struct sockaddr_un at = {.sun_family = AF_UNIX};
        snprintf(at.sun_path, sizeof at.sun_path, "%s", path);
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (bind(fd, (struct sockaddr *)&at, sizeof at)) printf("not bound: %d\n", errno);
        break;
    }
    case 4: mkdir(path, 0755); break;
    case 5:
        if (symlink("nowhere", path)) printf("no link: %d\n", errno);
        break;
    default: return open("in/d", O_TMPFILE | O_RDWR, 0644);
    }
    return open(path, O_PATH | O_NOFOLLOW);
}
static void one_way(int root, size_t kind, size_t way, int rule) {
    if (unshare(CLONE_NEWNS)) printf("no namespace: %d\n", errno);
    char top[24];
    snprintf(top, sizeof top, "r%d-%d-%d", (int)kind, (int)way, rule);
    mkdir(top, 0755);
    if (chdir(top)) printf("no %s: %d\n", top, errno);
    static const char *const folders[] = {"in", "in/d", "other", "other/b", "cover"};
    for (size_t i = 0; i < 5; i++) mkdir(folders[i], 0755);
    int bound = way == 6 || way == 7 || way == 12 || way == 13, own = way >= 8 && way <= 11;
    if (own) tmpfs("in/d");
    int held = put_kind(kind, "in/d/f");
    struct handle h = handle_of(held, "");
    if (bound && mount("in/d", "other/b", NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
    int at = bound ? open("other/b", O_RDONLY | O_DIRECTORY) : own ? open("in/d", O_RDONLY | O_DIRECTORY) : root;
    static const char *const ruled[] = {"in/d", "in", "other", "cover"};
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", open(ruled[rule], O_PATH));
    if (kind < 6 && (way == 1 || way == 2 || way == 3 || way == 5 || way == 14 || (way > 6 && way % 2))) {
        if (remove("in/d/f")) printf("not removed: %d\n", errno);
    }
    if (way == 2 || way == 3) rmdir("in/d");
    if (way == 3) mkdir("in/d", 0755);
    if ((way == 4 || way == 5) && mount("cover", "in/d", NULL, MS_BIND, NULL)) printf("not covered: %d\n", errno);
    if ((way == 8 || way == 9) && mount("in/d", "other/b", NULL, MS_MOVE, NULL)) printf("not moved: %d\n", errno);
    if (way == 10 || way == 11) umount2("in/d", MNT_DETACH);
    if (way == 12 || way == 13) umount2("other/b", MNT_DETACH);
    if (way == 14) rename("in/d", "other/d");
    only_below(link);
    int fd = by(at, &h, O_RDONLY | O_NONBLOCK);
    printf(" %d", fd < 0 ? -fd : 0);
}
static void every_way(int root) {
    for (size_t kind = 0; kind < sizeof kinds / sizeof *kinds; kind++) {
        for (size_t way = 0; way < sizeof ways_to / sizeof *ways_to; way++) {
            printf("%s, %s:", kinds[kind], ways_to[way]);
            for (int rule = 0; rule < 4; rule++) {
                fflush(stdout);
                pid_t pid = fork();
                if (!pid) {
                    one_way(root, kind, way, rule);
                    exit(0);
                }
                waitpid(pid, NULL, 0);
            }
            printf("\n");
        }
    }
}
/* Files that a mount's root, the kind of anchor, a copied namespace, a hard
 * link or O_TMPFILE makes special, under the rules of one_way. */
enum special {
    BIND_ROOT, DETACHED_BIND_ROOT, MOUNT_ROOT, DETACHED_MOUNT_ROOT,
    BY_FILE, BY_FIFO, BY_CWD, DETACHED_BY_FILE, DETACHED_BY_FIFO, DETACHED_BY_CWD,
    FIFO_ANCHOR, REMOVED_FIFO_ANCHOR, COPIED, COPIED_DETACHED, BIND_OF_BIND,
    IN_THEN_OTHER, OTHER_THEN_IN, IN_AGAIN, BIND_OF_FIRST, BIND_OF_LAST, RENAMED, LAST_COVERED,
    LAST_REMOVED, FIRST_REMOVED, MOVED_IN,
    TEMPORARY, BOUND_TEMPORARY, DETACHED_TEMPORARY, SPECIALS,
};
static const char *const specials[SPECIALS] = {
    [BIND_ROOT] = "root of a bind", [DETACHED_BIND_ROOT] = "root of a detached bind",
    [MOUNT_ROOT] = "root of a mount", [DETACHED_MOUNT_ROOT] = "root of a detached mount",
    [BY_FILE] = "by a file of a bind", [BY_FIFO] = "by a fifo of a bind",
    [BY_CWD] = "by the working folder on a bind", [DETACHED_BY_FILE] = "by a file of a detached bind",
    [DETACHED_BY_FIFO] = "by a fifo of a detached bind",
    [DETACHED_BY_CWD] = "by the working folder on a detached bind",
    [FIFO_ANCHOR] = "by a fifo", [REMOVED_FIFO_ANCHOR] = "by a removed fifo", [COPIED] = "copied bind",
    [COPIED_DETACHED] = "copied bind, detached", [BIND_OF_BIND] = "bind of a bind, detached",
    [IN_THEN_OTHER] = "linked in, then other", [OTHER_THEN_IN] = "linked other, then in",
    [IN_AGAIN] = "linked in, other, in again", [BIND_OF_FIRST] = "bind of the first link",
    [BIND_OF_LAST] = "bind of the last link", [RENAMED] = "linked in, then other, in renamed",
    [LAST_COVERED] = "linked in, then covered other", [LAST_REMOVED] = "first link, other removed",
    [FIRST_REMOVED] = "last link, in removed", [MOVED_IN] = "renamed over to in",
    [TEMPORARY] = "temporary in a folder", [BOUND_TEMPORARY] = "temporary in a bind",
    [DETACHED_TEMPORARY] = "temporary in a detached bind",
};
static void bind_to(const char *from, const char *to) {
    if (mount(from, to, NULL, MS_BIND, NULL)) printf("not bound: %d\n", errno);
}
/* The names of the file: in/d/f, other/b/f or both, in the order of `way`. */
static void link_names(enum special way) {
    int other_first = way == OTHER_THEN_IN || way == MOVED_IN;
    const char *made = other_first ? "other/b/f" : "in/d/f", *to = other_first ? "in/d/f" : "other/b/f";
    close(make(made, "secret"));
    if (way < IN_THEN_OTHER || way > MOVED_IN) return;
    if (way == MOVED_IN ? rename(made, to) : link(made, to)) printf("not linked: %d\n", errno);
    if (way == IN_AGAIN && (unlink("in/d/f") || link("other/b/f", "in/d/f"))) printf("not again: %d\n", errno);
    if (way == RENAMED && rename("in/d/f", "in/d/k")) printf("not renamed: %d\n", errno);
    if (way == LAST_REMOVED) unlink("other/b/f");
    if (way == FIRST_REMOVED) unlink("in/d/f");
}
/* The descriptor the handle is decoded on, once the mounts are made. */
static int anchor(int root, enum special way) {
    switch (way) {
    case MOUNT_ROOT:
    case DETACHED_MOUNT_ROOT: return open("in/d", O_RDONLY | O_DIRECTORY);
    case BY_FILE:
    case DETACHED_BY_FILE: return open("other/b/h", O_RDONLY);
    case BY_FIFO:
    case DETACHED_BY_FIFO: return open("other/b/g", O_RDWR);
    case BIND_ROOT:
    case DETACHED_BIND_ROOT:
    case COPIED:
    case COPIED_DETACHED:
    case BOUND_TEMPORARY:
    case DETACHED_TEMPORARY: return open("other/b", O_RDONLY | O_DIRECTORY);
    case BIND_OF_BIND:
        bind_to("other/b", "third");
        break;
    case BIND_OF_FIRST:
        bind_to("in/d", "third");
        break;
    case BIND_OF_LAST:
        bind_to("other/b", "third");
        break;
    case FIFO_ANCHOR:
    case REMOVED_FIFO_ANCHOR: {
        int fifo = open("in/d/g", O_RDWR);
        if (way == REMOVED_FIFO_ANCHOR) unlink("in/d/g");
        return fifo;
    }
    default: return root;
    }
    return open("third", O_RDONLY | O_DIRECTORY);
}
static void special_way(int root, enum special way, int rule) {
    if (unshare(CLONE_NEWNS)) printf("no namespace: %d\n", errno);
    char top[24];
    snprintf(top, sizeof top, "s%d-%d", (int)way, rule);
    mkdir(top, 0755);
    if (chdir(top)) printf("no %s: %d\n", top, errno);
    static const char *const folders[] = {"in", "in/d", "other", "other/b", "cover", "third"};
    for (size_t i = 0; i < 6; i++) mkdir(folders[i], 0755);
    int own = way == MOUNT_ROOT || way == DETACHED_MOUNT_ROOT, temporary = way >= TEMPORARY;
    int by_cwd = way == BY_CWD || way == DETACHED_BY_CWD;
    if (own) tmpfs("in/d");
    link_names(way);
    close(make("in/d/h", "anchor"));
    mkfifo("in/d/g", 0644);
    struct handle h = handle_of(AT_FDCWD, own || temporary || way <= DETACHED_BIND_ROOT ? "in/d"
        : way == RENAMED ? "in/d/k" : way == FIRST_REMOVED ? "other/b/f" : "in/d/f");
    if (way == LAST_COVERED) bind_to("cover", "other/b");
    if (!own && (way < FIFO_ANCHOR || (way >= COPIED && way <= BIND_OF_BIND) || way > TEMPORARY)) {
        bind_to("in/d", "other/b");
    }
    if ((way == COPIED || way == COPIED_DETACHED) && unshare(CLONE_NEWNS)) printf("no copy: %d\n", errno);
    int at = by_cwd ? AT_FDCWD : anchor(root, way);
    static const char *const ruled[] = {"in/d", "in", "other", "cover"};
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", open(ruled[rule], O_PATH));
    if (by_cwd && chdir("other/b")) printf("not there: %d\n", errno);
    const char *gone = NULL;
    if (way == DETACHED_MOUNT_ROOT) gone = "in/d";
    if (way == DETACHED_BIND_ROOT || way == DETACHED_BY_FILE || way == DETACHED_BY_FIFO) gone = "other/b";
    if (way == COPIED_DETACHED || way == DETACHED_TEMPORARY) gone = "other/b";
    if (way == DETACHED_BY_CWD) gone = "../../other/b";
    if (way == BIND_OF_BIND) gone = "third";
    if (gone && umount2(gone, MNT_DETACH)) printf("not detached: %d\n", errno);
    only_below(link);
    int fd = by(at, &h, temporary ? O_TMPFILE | O_RDWR : O_RDONLY);
    printf(" %d", fd < 0 ? -fd : 0);
}
static void special_ways(int root) {
    for (int way = 0; way < SPECIALS; way++) {
        printf("%s:", specials[way]);
        for (int rule = 0; rule < 4; rule++) {
            fflush(stdout);
            pid_t pid = fork();
            if (!pid) {
                special_way(root, way, rule);
                exit(0);
            }
            waitpid(pid, NULL, 0);
        }
        printf("\n");
    }
}
/* What keeps a mount in use: an open FIFO on it, by each kind of open, until
 * its close. */
static int unmount(int flags) { return umount2("busy", flags) ? errno : 0; }
static int open_fifo(int way) {
    int fd = -1, other;
    switch (way) {
    case 0: return open("busy/f", O_RDONLY | O_NONBLOCK);
    case 1:
        other = open("busy/f", O_RDONLY | O_NONBLOCK);
        fd = open("busy/f", O_WRONLY);
        break;
    case 2: return open("busy/f", O_RDWR);
    case 3: return open("busy/f", O_PATH);
    case 4:
        other = open("busy/f", O_RDWR);
        fd = through(other, O_RDWR);
        break;
    default:
        fd = open("busy/f", O_RDWR);
        unlink("busy/f");
        return fd;
    }
    close(other);
    return fd;
}
static void busy(void) {
    static const char *const opens[] = {"read end", "write end", "both ends", "path only", "by its link", "removed"};
    mkdir("busy", 0755);
    for (int way = 0; way < 6; way++) {
        tmpfs("busy");
        mkfifo("busy/f", 0644);
        int fd = open_fifo(way), held = unmount(0), forced = unmount(MNT_FORCE);
        close(fd);
        int closed = unmount(0);
        tmpfs("busy");
        mkfifo("busy/f", 0644);
        fd = open_fifo(way);
        int detached = unmount(MNT_DETACH), again = unmount(0);
        struct stat still;
        int there = fstat(fd, &still) ? errno : 0;
        close(fd);
        printf("fifo, %s: umount %d, forced %d, closed %d, detached %d, again %d, still there %d\n", opens[way], held,
            forced, closed, detached, again, there);
    }
}
/* Runs run(root, a, b) in a mount namespace and a folder of its own. */
static void apart(void (*run)(int, int, int), int root, int a, int b) {
    static int count;
    char top[16];
    snprintf(top, sizeof top, "t%d", count++);
    fflush(stdout);
    pid_t pid = fork();
    if (pid) {
        waitpid(pid, NULL, 0);
        return;
    }
    if (unshare(CLONE_NEWNS)) printf("no namespace: %d\n", errno);
    mkdir(top, 0755);
    if (chdir(top)) printf("no %s: %d\n", top, errno);
    static const char *const folders[] = {"in", "in/d", "other", "other/b", "cover"};
    for (size_t i = 0; i < 5; i++) mkdir(folders[i], 0755);
    run(root, a, b);
    fflush(stdout);
    _exit(0);
}
/* A file removed through another mount than the one its handle is decoded
 * on: the mount that what the handle opens keeps, and leads a rule along. */
static const char *const opened_as[] = {"file", "open fifo", "held fifo"};
static void on_its_mount(int root, int what, int rule) {
    (void)root;
    int kind = what % 3, by_path = what >= 3;
    if (kind) mkfifo("in/d/g", 0644);
    else close(make("in/d/g", "opened"));
    int held = open("in/d/g", kind == 2 ? O_PATH : O_RDWR);
    close(make("in/d/f", "secret"));
    struct handle g = handle_of(AT_FDCWD, "in/d/g"), f = handle_of(AT_FDCWD, "in/d/f");
    bind_to("in/d", "other/b");
    int at = open("other/b", O_RDONLY | O_DIRECTORY);
    unlink("in/d/g");
    int fd = by(at, &g, by_path ? O_PATH : O_RDWR | O_NONBLOCK);
    close(at);
    if (rule == 4) {
        int in_use = umount2("other/b", 0) ? errno : 0;
        close(fd);
        printf(" umount %d, closed %d", in_use, umount2("other/b", 0) ? errno : 0);
        return;
    }
    if (by_path) fd = through(fd, O_RDWR | O_NONBLOCK);
    static const char *const ruled[] = {"in/d", "in", "other", "cover"};
    char link[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", open(ruled[rule], O_PATH));
    only_below(link);
    int found = by(fd, &f, O_RDONLY);
    printf(" %d", found < 0 ? -found : 0);
    close(held);
}
static int remount_read_only(const char *at) {
    return mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) ? errno : 0;
}
/* Which mount's MS_RDONLY an open for writing by handle asks. */
static void read_only_mount(int root, int way, int unused) {
    (void)unused;
    static const char *const what[] = {"removed, held on a read-only bind", "removed, decoded on a read-only bind",
        "temporary on a read-only bind", "temporary on a read-only bind, under no rule"};
    close(make("in/d/f", "secret"));
    struct handle h = handle_of(AT_FDCWD, way < 2 ? "in/d/f" : "in/d");
    bind_to("in/d", "other/b");
    if (remount_read_only("other/b")) printf("not read-only: %d\n", errno);
    int held = open(way == 0 ? "other/b/f" : "in/d/f", O_RDONLY);
    int at = way == 0 ? root : open("other/b", O_RDONLY | O_DIRECTORY);
    unlink("in/d/f");
    if (way >= 2) only_below(way == 2 ? "." : "cover");
    int flags = way < 2 ? O_RDWR : O_TMPFILE | O_RDWR;
    int written = by(at, &h, flags), cut = by(at, &h, way < 2 ? O_RDONLY | O_TRUNC : flags | O_TRUNC);
    printf("%s: %d, truncated %d\n", what[way], written < 0 ? written : 0, cut < 0 ? cut : 0);
    close(held);
}
/* The rights O_TMPFILE asks of a rule, and those its file keeps, by handle
 * and by path. */
static const struct {
    const char *what;
    unsigned long long handled, granted;
    int flags;
} temporaries[] = {
    {"no truncating", LL_READ | LL_WRITE | LL_TRUNCATE, LL_READ | LL_WRITE, O_RDWR},
    {"no truncating, O_TRUNC", LL_READ | LL_WRITE | LL_TRUNCATE, LL_READ | LL_WRITE, O_RDWR | O_TRUNC},
    {"all, O_TRUNC", LL_READ | LL_WRITE | LL_TRUNCATE, LL_READ | LL_WRITE | LL_TRUNCATE, O_RDWR | O_TRUNC},
    {"no listing", LL_READ | LL_LIST, LL_READ, O_RDWR},
    {"no reading", LL_READ | LL_LIST, LL_LIST, O_RDWR},
    {"no reading, for writing", LL_READ | LL_LIST, LL_LIST, O_WRONLY},
    {"no writing", LL_READ | LL_WRITE, LL_READ, O_RDWR},
};
static void temporary_rights(int root, int way, int by_path) {
    struct handle h = handle_of(AT_FDCWD, "in/d");
    only_rights("in", temporaries[way].handled, temporaries[way].granted);
    int flags = O_TMPFILE | temporaries[way].flags;
    int fd = by_path ? open("in/d", flags, 0644) : by(root, &h, flags);
    if (by_path && fd < 0) fd = -errno;
    printf("temporary by %s, %s: %d", by_path ? "path" : "handle", temporaries[way].what, fd < 0 ? fd : 0);
    if (fd >= 0) printf(", cut %d", ftruncate(fd, 1) ? errno : 0);
    printf("\n");
}
/* An open of a FIFO that waits for its other end keeps the mount it began
 * on, which moves and is covered meanwhile. */
static char state_of(pid_t pid) {
    char name[32], line[256] = "";
    snprintf(name, sizeof name, "/proc/%d/stat", (int)pid);
    int fd = open(name, O_RDONLY);
    if (read(fd, line, sizeof line - 1) < 0) printf("no state: %d\n", errno);
    close(fd);
    char *end = strrchr(line, ')');
    return end ? end[2] : '?';
}
static void waiting(int root, int a, int b) {
    (void)root, (void)a, (void)b;
    int ready[2], done[2];
    if (pipe(ready) || pipe(done)) printf("no pipe: %d\n", errno);
    tmpfs("in/d");
    mkfifo("in/d/p", 0644);
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        close(done[1]);
        char byte = 0;
        if (write(ready[1], &byte, 1) != 1) _exit(1);
        if (open("in/d/p", O_RDONLY) < 0) _exit(2);
        if (write(ready[1], &byte, 1) != 1 || read(done[0], &byte, 1)) _exit(3);
        _exit(0);
    }
    close(done[0]);
    char byte;
    if (read(ready[0], &byte, 1) != 1) printf("no child\n");
    for (int i = 0; i < 200 && state_of(pid) != 'S'; i++) usleep(10000);
    int waits = umount2("in/d", 0) ? errno : 0;
    int moved = mount("in/d", "other/b", NULL, MS_MOVE, NULL) ? errno : 0;
    tmpfs("in/d");
    int writer = open("other/b/p", O_WRONLY | O_NONBLOCK);
    if (read(ready[0], &byte, 1) != 1) printf("not opened\n");
    close(writer);
    int over = umount2("in/d", 0) ? errno : 0, began = umount2("other/b", 0) ? errno : 0;
    close(done[1]);
    int status = 0;
    waitpid(pid, &status, 0);
    printf("fifo, waiting: umount %d, moved %d, the new mount %d, its own %d, closed %d, status %x\n", waits, moved, over,
        began, umount2("other/b", 0) ? errno : 0, status);
}
/* A file on a mount that pivot_root moved, by a descriptor from before. */
static void pivoted(int root, int rule, int unused) {
    (void)root, (void)unused;
    static const char *const ruled[] = {"/", "/old", "/side"};
    close(make("in/d/f", "secret"));
    struct handle h = handle_of(AT_FDCWD, "in/d/f");
    int at = open("in", O_RDONLY | O_DIRECTORY);
    tmpfs("cover");
    mkdir("cover/old", 0755);
    mkdir("cover/side", 0755);
    if (syscall(SYS_pivot_root, "cover", "cover/old") || chdir("/")) printf("not pivoted: %d\n", errno);
    only_below(ruled[rule]);
    int fd = by(at, &h, O_RDONLY);
    printf("pivoted, rule on %s: %d\n", ruled[rule], fd < 0 ? fd : 0);
}
/* The mount a handle is decoded on, once its descriptor's path no longer
 * leads to it: what an open for writing asks, and what it keeps in use. */
static void left_behind(int root, int way, int kind) {
    (void)root;
    static const char *const ways[] = {"detached, read-only", "moved, read-only", "detached", "moved"};
    static const char *const files[] = {"linked", "removed", "temporary"};
    close(make("in/d/f", "secret"));
    struct handle h = handle_of(AT_FDCWD, kind == 2 ? "in/d" : "in/d/f");
    bind_to("in/d", "other/b");
    if (way < 2 && remount_read_only("other/b")) printf("not read-only: %d\n", errno);
    int at = open("other/b", O_RDONLY | O_DIRECTORY);
    int gone = way % 2 ? mount("other/b", "cover", NULL, MS_MOVE, NULL) : umount2("other/b", MNT_DETACH);
    if (gone) printf("not gone: %d\n", errno);
    int held = open("in/d/f", O_RDONLY);
    if (kind == 1) unlink("in/d/f");
    else close(held);
    int flags = kind == 2 ? O_TMPFILE | O_RDWR : O_RDWR;
    int written = by(at, &h, flags), cut = by(at, &h, kind == 2 ? flags | O_TRUNC : O_RDONLY | O_TRUNC);
    printf("%s bind, %s: %d, truncated %d", ways[way], files[kind], written < 0 ? written : 0, cut < 0 ? cut : 0);
    if (way == 3) {
        close(at);
        close(cut);
        int in_use = umount2("cover", 0) ? errno : 0;
        close(written);
        printf(", umount %d, closed %d", in_use, umount2("cover", 0) ? errno : 0);
    }
    printf("\n");
}
/* An open of a FIFO that a signal ends keeps nothing, though the FIFO lost
 * its name while the open waited. */
static void ended(int signal) { (void)signal; }
static void interrupted(int root, int a, int b) {
    (void)root, (void)a, (void)b;
    int ready[2], done[2];
    if (pipe(ready) || pipe(done)) printf("no pipe: %d\n", errno);
    tmpfs("in/d");
    mkfifo("in/d/p", 0644);
    struct handle h = handle_of(AT_FDCWD, "in/d/p");
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        struct sigaction act = {.sa_handler = ended};
        sigaction(SIGUSR1, &act, NULL);
        close(done[1]);
        char byte = 0;
        if (write(ready[1], &byte, 1) != 1) _exit(1);
        byte = open("in/d/p", O_RDONLY) < 0 ? (char)errno : 0;
        if (write(ready[1], &byte, 1) != 1 || read(done[0], &byte, 1)) _exit(3);
        _exit(0);
    }
    close(done[0]);
    char byte = 0;
    if (read(ready[0], &byte, 1) != 1) printf("no child\n");
    for (int i = 0; i < 200 && state_of(pid) != 'S'; i++) usleep(10000);
    unlink("in/d/p");
    kill(pid, SIGUSR1);
    if (read(ready[0], &byte, 1) != 1) printf("not ended\n");
    int at = open("in/d", O_RDONLY | O_DIRECTORY), found = by(at, &h, O_RDWR | O_NONBLOCK);
    close(at);
    printf("fifo, interrupted: %d, by handle %d, umount %d\n", byte, found < 0 ? found : 0, umount2("in/d", 0) ? errno : 0);
    close(done[1]);
    waitpid(pid, NULL, 0);
}
/* What a handle opens, and keeps in use, where its descriptor's mount and the
 * names disagree. */
static int bad(int fd) { return fd < 0 ? fd : 0; }
static int in_use(const char *at) { return umount2(at, 0) ? errno : 0; }
static void from_no_tmpfs(int root, int way, int removed) {
    (void)root;
    static const char *const on[] = {"/sys/kernel", "/dev/shm", "in/d"};
    tmpfs(on[way]);
    int at = open(on[way], O_RDONLY | O_DIRECTORY);
    int fd = openat(at, "f", O_RDWR | O_CREAT | O_EXCL, 0644);
    struct handle h = handle_of(at, "f");
    if (removed) unlinkat(at, "f", 0);
    int before = by(at, &h, O_RDONLY);
    close(before);
    if (umount2(on[way], MNT_DETACH)) printf("no detach: %d\n", errno);
    int after = bad(by(at, &h, O_RDONLY));
    printf("a tmpfs detached from %s, removed %d: before %d, after %d\n", on[way], removed, bad(before), after);
    close(fd);
}
static void covered_end(int root, int way, int again) {
    (void)root;
    static const char *const ways[] = {"in sight", "covered", "removed"};
    mkfifo("in/d/p", 0644);
    struct handle h = handle_of(AT_FDCWD, "in/d/p");
    int at = open("in/d", O_RDONLY | O_DIRECTORY), end = open("in/d/p", O_RDONLY | O_NONBLOCK);
    if (way == 1) tmpfs("in/d");
    if (way == 2) unlink("in/d/p");
    int path = by(at, &h, O_PATH);
    if (again) path = through(path, O_PATH);
    struct stat s = {0}, t = {0};
    fstat(end, &s);
    int why = fstat(path, &t) ? errno : 0;
    close(end);
    int same = s.st_ino == t.st_ino && s.st_dev == t.st_dev && s.st_mode == t.st_mode;
    int opened = bad(path), writer = bad(by(at, &h, O_WRONLY | O_NONBLOCK));
    printf("a fifo %s, again %d: path %d %d same %d, a writer finds a reader: %d\n", ways[way], again, opened, why, same,
        writer);
}
static void unopened_fifo(int root, int by_path, int detached) {
    (void)root;
    mkfifo("in/d/p", 0644);
    struct handle h = handle_of(AT_FDCWD, "in/d/p");
    bind_to("in/d", "other/b");
    int at = open("other/b", O_RDONLY | O_DIRECTORY);
    if (detached && umount2("other/b", MNT_DETACH)) printf("no detach: %d\n", errno);
    int fd = by(at, &h, by_path ? O_PATH : O_RDWR | O_NONBLOCK);
    close(at);
    int busy = detached ? 0 : in_use("other/b");
    struct stat s = {0}, t = {0};
    fstat(fd, &s);
    stat("in/d/p", &t);
    int as = by(fd, &h, O_RDWR | O_NONBLOCK), opened = bad(fd), anchor = bad(as);
    int same = s.st_dev == t.st_dev && s.st_ino == t.st_ino;
    close(as);
    close(fd);
    printf("an unopened fifo, path only %d, detached %d: %d, umount %d, same %d, an anchor %d", by_path, detached, opened,
        busy, same, anchor);
    int closed = detached ? 0 : in_use("other/b"), other = by_path ? 0 : in_use("in/d");
    printf(", closed %d, the other mount %d\n", closed, other);
}
static void first_mount(int root, int kind, int by_path) {
    (void)root;
    if (kind) mkfifo("in/d/f", 0644);
    else close(make("in/d/f", "secret"));
    struct handle h = handle_of(AT_FDCWD, "in/d/f");
    bind_to("in/d", "other/b");
    bind_to("in/d", "cover");
    int first = open("cover/f", O_RDWR), at = open("other/b", O_RDONLY | O_DIRECTORY);
    unlink("in/d/f");
    int fd = by(at, &h, by_path ? O_PATH : O_RDWR | O_NONBLOCK);
    close(at);
    int before = in_use("cover");
    close(first);
    int after = in_use("cover"), its = in_use("other/b"), opened = bad(fd);
    close(fd);
    int closed = in_use("other/b");
    printf("the first mount of a %s, path only %d: %d, umount %d, then %d, the handle's %d, then %d\n",
        kind ? "fifo" : "file", by_path, opened, before, after, its, closed);
}
/* From a chroot, with another file where its root's path leads in it. */
static void in_chroot(int root, int way, int held) {
    (void)root;
    static const char *const ways[] = {"in place", "moved", "outside"};
    mkdir("in/m", 0755);
    mkdir("in/to", 0755);
    const char *from = way == 2 ? "other/b" : "in/m";
    bind_to("in/d", from);
    close(make("in/d/f", "secret"));
    struct handle h = handle_of(AT_FDCWD, "in/d/f"), d = handle_of(AT_FDCWD, "in/d");
    int at = open(from, O_RDONLY | O_DIRECTORY), kept = held ? open("in/d/f", O_RDONLY) : -1;
    if (way == 1 && mount("in/m", "in/to", NULL, MS_MOVE, NULL)) printf("not moved: %d\n", errno);
    char here[300] = "", wrong[700];
    if (!getcwd(here, sizeof here)) printf("no cwd: %d\n", errno);
    snprintf(wrong, sizeof wrong, "in%s/%s", here, way == 1 ? "in/to" : from);
    for (char *p = wrong + 3; (p = strchr(p, '/')); p++) {
        *p = 0;
        mkdir(wrong, 0755);
        *p = '/';
    }
    mkdir(wrong, 0755);
    snprintf(wrong + strlen(wrong), 8, "/f");
    close(make(wrong, "wrong"));
    if (chroot("in") || chdir("/")) printf("no chroot: %d\n", errno);
    int temporary = bad(by(at, &d, O_TMPFILE | O_RDWR)), folder = bad(by(at, &d, O_RDONLY | O_DIRECTORY));
    int path = bad(by(at, &h, O_PATH));
    printf("in a chroot, %s, held %d: temporary %d, folder %d, path %d, ", ways[way], held, temporary, folder, path);
    tell("file", by(at, &h, O_RDONLY));
    close(kept);
}
static void old_root(int root, int removed, int way) {
    (void)root;
    static const char *const ways[] = {"from before", "from after", "from before, detached"};
    char f[] = "/handle-mounts-XXXXXX", bound[64], after[64];
    int made = mkstemp(f);
    if (made < 0 || write(made, "secret", 6) != 6 || fchmod(made, 0644) || close(made)) printf("not made: %d\n", errno);
    snprintf(bound, sizeof bound, "cover/w%s", f);
    snprintf(after, sizeof after, "/w%s", f);
    struct handle h = handle_of(AT_FDCWD, f);
    int at = open("/", O_RDONLY | O_DIRECTORY);
    tmpfs("cover");
    mkdir("cover/old", 0755);
    mkdir("cover/w", 0755);
    bind_to("/", "cover/w");
    int held = open(bound, O_RDONLY);
    if (removed) unlink(f);
    if (syscall(SYS_pivot_root, "cover", "cover/old") || chdir("/")) printf("not pivoted: %d\n", errno);
    if (remount_read_only("/old")) printf("not read-only: %d\n", errno);
    if (way == 1) at = open("/old", O_RDONLY | O_DIRECTORY);
    if (way == 2 && umount2("/old", MNT_DETACH)) printf("no detach: %d\n", errno);
    int written = bad(by(at, &h, O_RDWR)), cut = bad(by(at, &h, O_RDONLY | O_TRUNC));
    struct stat s = {0};
    fstat(held, &s);
    printf("the old root, read-only, %s, removed %d: %d, truncated %d, %d bytes left\n", ways[way], removed, written, cut,
        (int)s.st_size);
    unlink(after);
}
/* The mode, owner, group and time of modification a descriptor shows. */
static void show(const char *what, int fd) {
    struct stat s = {0};
    int why = fstat(fd, &s) ? errno : 0;
    printf(" %s %d %o %d %d %d", what, why, s.st_mode & 07777, (int)s.st_uid, (int)s.st_gid, s.st_mtime == 8);
}
/* What changes a FIFO shows to all that hold it, with an open end or not. */
static void changed_fifo(int root, int way, int with_end) {
    (void)root;
    static const char *const ways[] = {"in sight", "covered", "removed"};
    mkfifo("in/d/p", 0644);
    struct handle h = handle_of(AT_FDCWD, "in/d/p");
    int at = open("in/d", O_RDONLY | O_DIRECTORY), end = open("in/d/p", O_RDWR);
    if (way == 1) tmpfs("in/d");
    if (way == 2) unlink("in/d/p");
    int path = by(at, &h, O_PATH), other = by(at, &h, O_PATH);
    printf("a fifo %s, an end %d:", ways[way], with_end);
    if (with_end) {
        int why = fchmod(end, 0640) || fchown(end, 5, 6) ? errno : 0;
        printf(" by its end %d,", why);
        show("path", path);
    } else {
        close(end);
    }
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    int mode = syscall(452, path, "", 0600, AT_EMPTY_PATH) ? errno : 0;
    int owner = fchownat(path, "", 1, 2, AT_EMPTY_PATH) ? errno : 0;
    int time = syscall(SYS_utimensat, path, "", times, AT_EMPTY_PATH) ? errno : 0;
    printf(", by its path %d %d %d,", mode, owner, time);
    show("path", path);
    show(", other", other);
    if (with_end) {
        show(", end", end);
        close(end);
        show(", closed", other);
    }
    if (setgroups(0, NULL) || setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) printf(" no user: %d", errno);
    printf(", a user's open %d\n", bad(through(other, O_RDONLY | O_NONBLOCK)));
}
/* A file another owns, on a read-only mount or superblock, opened without
 * CAP_DAC_OVERRIDE. */
static void read_only_first(int root, int superblock, int chrooted) {
    (void)root;
    tmpfs("in/d");
    int fd = make("in/d/f", "secret");
    if (fchown(fd, 5, 5)) printf("no owner: %d\n", errno);
    close(fd);
    struct handle h = handle_of(AT_FDCWD, "in/d/f");
    bind_to("in/d", "other/b");
    int how = MS_REMOUNT | MS_RDONLY | (superblock ? 0 : MS_BIND);
    if (mount(NULL, "other/b", NULL, how, NULL)) printf("not read-only: %d\n", errno);
    int at = open("other/b", O_RDONLY | O_DIRECTORY);
    if (chrooted && chroot("in/d")) printf("no chroot: %d\n", errno);
    struct { unsigned version; int pid; } header = {0x20080522, 0};
    unsigned caps[6];
    if (syscall(SYS_capget, &header, caps)) printf("no capabilities: %d\n", errno);
    caps[0] &= ~2u;
    if (syscall(SYS_capset, &header, caps)) printf("capabilities kept: %d\n", errno);
    static const int flags[] = {O_RDONLY | O_TRUNC, O_RDWR | O_TRUNC, O_RDWR, O_RDONLY};
    printf("read-only, superblock %d, chroot %d:", superblock, chrooted);
    for (int i = 0; i < 4; i++) printf(" %d", bad(by(at, &h, flags[i])));
    printf("\n");
}
/* The status of a file or a FIFO that a handle opened, on a read-only bind
 * mount, there or detached since, or on a writable one that a read-only one
 * covers since. */
static void changed_on_its_mount(int root, int way, int fifo) {
    (void)root;
    static const char *const ways[] = {"on a read-only bind", "on a detached read-only bind", "below a read-only bind"};
    if (fifo) {
        if (mkfifo("in/d/f", 0644)) printf("no fifo: %d\n", errno);
    } else {
        close(make("in/d/f", "secret"));
    }
    struct handle h = handle_of(AT_FDCWD, "in/d/f");
    const char *over = way == 2 ? "in/d" : "other/b";
    int at = way == 2 ? open("in/d", O_RDONLY | O_DIRECTORY) : -1;
    bind_to("in/d", over);
    int why = remount_read_only(over);
    if (why) printf("not read-only: %d\n", why);
    if (way != 2) at = open(over, O_RDONLY | O_DIRECTORY);
    if (way == 1 && umount2(over, MNT_DETACH)) printf("no detach: %d\n", errno);
    int path = by(at, &h, O_PATH), fd = by(at, &h, O_RDONLY | O_NONBLOCK);
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", path);
    const struct timespec times[2] = {{7, 0}, {8, 0}};
    int mode = syscall(452, path, "", 0600, AT_EMPTY_PATH) ? errno : 0;
    int owner = fchownat(path, "", 1, 2, AT_EMPTY_PATH) ? errno : 0;
    int time = syscall(SYS_utimensat, path, "", times, AT_EMPTY_PATH) ? errno : 0;
    printf("%s %s: by its path %d %d %d", fifo ? "a fifo" : "a file", ways[way], mode, owner, time);
    mode = fchmod(fd, 0640) ? errno : 0;
    owner = fchown(fd, 3, 4) ? errno : 0;
    time = futimens(fd, times) ? errno : 0;
    printf(", open %d %d %d", mode, owner, time);
    mode = chmod(link, 0604) ? errno : 0;
    owner = chown(link, 5, 6) ? errno : 0;
    time = utimensat(AT_FDCWD, link, times, 0) ? errno : 0;
    printf(", by its link %d %d %d\n", mode, owner, time);
}
static int closing;
static pthread_barrier_t both;
static void *closes(void *unused) {
    pthread_barrier_wait(&both);
    close(closing);
    return unused;
}
/* The last end of a FIFO closes while its name goes. */
static void closed_meanwhile(int root, int renamed, int unused) {
    (void)root, (void)unused;
    int stuck = 0, found = 0;
    for (int i = 0; i < 200; i++) {
        tmpfs("in/d");
        mkfifo("in/d/p", 0644);
        struct handle h = handle_of(AT_FDCWD, "in/d/p");
        int at = open("in/d", O_RDONLY | O_DIRECTORY);
        closing = open("in/d/p", O_RDWR);
        if (renamed) mkfifo("in/d/q", 0600);
        pthread_t thread;
        pthread_barrier_init(&both, NULL, 2);
        pthread_create(&thread, NULL, closes, NULL);
        pthread_barrier_wait(&both);
        if (renamed) rename("in/d/q", "in/d/p");
        else unlink("in/d/p");
        pthread_join(thread, NULL);
        int fd = by(at, &h, O_RDONLY | O_NONBLOCK);
        if (fd >= 0) found++, close(fd);
        close(at);
        if (umount2("in/d", 0)) {
            stuck++;
            umount2("in/d", MNT_DETACH);
        }
    }
    printf("a fifo closed while its name goes, renamed %d: %d busy, %d found\n", renamed, stuck, found);
}
static void on_mounts(int root) {
    for (int way = 0; way < 3; way++) {
        for (int b = 0; b < 2; b++) {
            apart(from_no_tmpfs, root, way, b);
            apart(covered_end, root, way, b);
            apart(in_chroot, root, way, b);
            apart(old_root, root, b, way);
        }
    }
    for (int way = 0; way < 3; way++) {
        for (int end = 0; end < 2; end++) apart(changed_fifo, root, way, end);
    }
    for (int a = 0; a < 2; a++) {
        for (int b = 0; b < 2; b++) {
            apart(unopened_fifo, root, a, b);
            apart(read_only_first, root, a, b);
            apart(first_mount, root, a, b);
        }
        apart(closed_meanwhile, root, a, 0);
    }
    for (int what = 0; what < 6; what++) {
        printf("on the handle's mount, %s%s:", opened_as[what % 3], what < 3 ? "" : ", path only");
        for (int rule = 0; rule < 5; rule++) apart(on_its_mount, root, what, rule);
        printf("\n");
    }
    for (int way = 0; way < 4; way++) apart(read_only_mount, root, way, 0);
    for (int way = 0; way < 7; way++) {
        for (int by_path = 0; by_path < 2; by_path++) apart(temporary_rights, root, way, by_path);
    }
    for (int way = 0; way < 4; way++) {
        for (int kind = 0; kind < 3; kind++) apart(left_behind, root, way, kind);
    }
    for (int way = 0; way < 3; way++) {
        for (int fifo = 0; fifo < 2; fifo++) apart(changed_on_its_mount, root, way, fifo);
    }
    apart(waiting, root, 0, 0);
    apart(interrupted, root, 0, 0);
    for (int rule = 0; rule < 3; rule++) apart(pivoted, root, rule, 0);
}
static void child(void (*run)(int), int root) {
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        run(root);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (status) printf("a child's status: %x\n", status);
}

int main(void) {
    char dir[] = "/tmp/handle-mounts-XXXXXX";
    alarm(100);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir)) return 1;
    tmpfs(dir);
    if (chdir(dir)) return 1;
    int root = open(".", O_RDONLY | O_DIRECTORY);
    mkdir("ruled", 0755);
    covered();
    replaced();
    hidden_link(root);
    refused(root);
    mapped(root);
    fifo(root);
    busy();
    child(slots, root);
    child(leader, root);
    child(landlock, root);
    child(parents, root);
    child(mounted, root);
    child(every_way, root);
    child(special_ways, root);
    child(on_mounts, root);
    close(root);
    if (chdir("/") || umount2(dir, MNT_DETACH) || rmdir(dir)) printf("left something: %d\n", errno);
    return 0;
}
