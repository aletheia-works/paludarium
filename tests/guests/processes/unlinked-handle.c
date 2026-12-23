/* open_by_handle_at of files whose last name is gone, by what still holds
 * them, and by who may open them, on a tmpfs of the test's own. What is not
 * asked, as it is not done yet, is in docs/guide/limitations.md. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* musl has no linux/capability.h. */
#define CAP_DAC_OVERRIDE 1
#define CAP_DAC_READ_SEARCH 2
#define CAP_SYS_ADMIN 21
#define IS_CONNECTABLE 0x10000
#define IS_DIR 0x20000

static char dir[] = "/tmp/unlinked-handle-XXXXXX";
struct handle {
    unsigned bytes;
    int type;
    unsigned char id[128];
};

static struct handle handle_of(int at, const char *path) {
    struct handle h = {.bytes = 128};
    int mount;
    if (syscall(SYS_name_to_handle_at, at, path, &h, &mount, *path ? 0 : AT_EMPTY_PATH))
        printf("no handle of %s: %d\n", *path ? path : "a descriptor", errno);
    return h;
}
static int by_handle(int mount, struct handle *h, int flags) {
    long fd = syscall(SYS_open_by_handle_at, mount, h, flags);
    return fd < 0 ? -errno : (int)fd;
}
static int make(const char *name, const char *text) {
    int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text)) printf("cannot make %s: %d\n", name, errno);
    return fd;
}
/* What the descriptor is: its link without the folder, size, links, flags. */
static void tell(int fd) {
    if (fd < 0) {
        printf(" error %d\n", -fd);
        return;
    }
    char link[64], name[PATH_MAX], text[32];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t len = readlink(link, name, sizeof name - 1);
    name[len < 0 ? 0 : len] = 0;
    struct stat s;
    fstat(fd, &s);
    long got = pread(fd, text, sizeof text - 1, 0);
    int why = got < 0 ? errno : 0;
    text[got < 0 ? 0 : got] = 0;
    size_t base = strncmp(name, dir, sizeof dir - 1) ? 0 : sizeof dir - 1;
    printf(" \"%s\" type %o links %d flags %o read \"%s\" %d\n", name + base, s.st_mode >> 12,
           (int)s.st_nlink, fcntl(fd, F_GETFL), text, why);
    close(fd);
}
static void row(const char *what, int mount, struct handle *h, int flags) {
    printf("%s:", what);
    tell(by_handle(mount, h, flags));
}

static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0 || write(fd, text, strlen(text)) < 0) printf("%s: %d\n", path, errno);
    close(fd);
}
static void capabilities(unsigned drop) {
    struct { unsigned version; int pid; } head = {0x20080522, 0};
    struct { unsigned effective, permitted, inheritable; } data[2];
    syscall(SYS_capget, &head, data);
    data[drop / 32].effective &= ~(1u << drop % 32);
    if (syscall(SYS_capset, &head, data)) printf("capset: %d\n", errno);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "wait")) {
        char byte = 'r';
        return write(1, &byte, 1) != 1 || read(0, &byte, 1) != 1;
    }
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!mkdtemp(dir) || unshare(CLONE_NEWNS) || mount("", "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        mount("t", dir, "tmpfs", 0, NULL) || chdir(dir)) {
        printf("cannot mount: %d\n", errno);
        return 1;
    }
    int root = open(".", O_RDONLY | O_DIRECTORY);

    /* What holds the file once its name is gone. */
    int fd = make("open", "opened");
    struct handle h = handle_of(root, "open");
    row("linked", root, &h, O_RDONLY);
    unlink("open");
    row("open", root, &h, O_RDONLY);
    struct handle again = handle_of(fd, "");
    printf("the same handle: %d\n", again.bytes == h.bytes && !memcmp(again.id, h.id, h.bytes));
    const struct { const char *name; int flags; } ways[] = {
        {"write only", O_WRONLY}, {"both", O_RDWR}, {"append", O_RDWR | O_APPEND},
        {"path", O_PATH}, {"directory", O_DIRECTORY}, {"no follow", O_NOFOLLOW},
        {"create", O_CREAT | O_RDWR}, {"exclusive", O_CREAT | O_EXCL | O_RDWR},
        {"temporary", O_TMPFILE | O_RDWR}, {"close on exec", O_CLOEXEC},
        {"non-blocking", O_NONBLOCK}, {"no time", O_NOATIME}, {"direct", O_DIRECT},
        {"truncate", O_RDWR | O_TRUNC},
    };
    for (size_t i = 0; i < sizeof ways / sizeof *ways; i++) row(ways[i].name, root, &h, ways[i].flags);
    if (pwrite(fd, "later", 5, 0) != 5) printf("write: %d\n", errno);
    int second = by_handle(root, &h, O_RDWR);
    printf("written through the first:");
    tell(second);
    second = by_handle(root, &h, O_RDWR);
    if (second >= 0) {
        close(fd);
        row("held by the one opened by its handle", root, &h, O_RDONLY);
        fd = second;
    }
    struct handle other = h;
    other.type |= IS_DIR;
    row("as a directory's", root, &other, O_RDONLY);
    other.type = h.type | IS_CONNECTABLE;
    row("as a connectable", root, &other, O_RDONLY);
    row("mounted by itself", fd, &h, O_RDONLY);
    other = h;
    other.id[0] ^= 1;
    row("another generation", root, &other, O_RDONLY);
    int linked = linkat(fd, "", AT_FDCWD, "back", AT_EMPTY_PATH) ? errno : 0;
    printf("linked back: %d\n", linked);
    close(fd);
    row("closed", root, &h, O_RDONLY);

    fd = make("path", "by path");
    h = handle_of(root, "path");
    close(fd);
    fd = open("path", O_PATH);
    unlink("path");
    row("held by O_PATH", root, &h, O_RDONLY);
    close(fd);
    row("O_PATH closed", root, &h, O_RDONLY);

    fd = make("mapped", "mapped file");
    h = handle_of(root, "mapped");
    void *map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    unlink("mapped");
    row("held by a mapping", root, &h, O_RDONLY);
    munmap(map, 4096);
    row("unmapped", root, &h, O_RDONLY);

    fd = make("watched", "watched file");
    h = handle_of(root, "watched");
    int watch = inotify_init1(0);
    inotify_add_watch(watch, "watched", IN_DELETE_SELF);
    close(fd);
    unlink("watched");
    row("held by a watch", root, &h, O_RDONLY);
    close(watch);

    fd = make("old", "replaced");
    h = handle_of(root, "old");
    close(make("new", "the new one"));
    rename("new", "old");
    row("replaced by a rename", root, &h, O_RDONLY);
    close(fd);

    fd = make("first", "two names");
    h = handle_of(root, "first");
    link("first", "second");
    unlink("first");
    row("another name left", root, &h, O_RDONLY);
    close(fd);
    row("another name left, closed", root, &h, O_RDONLY);
    unlink("second");
    row("no name left", root, &h, O_RDONLY);

    fd = open(".", O_TMPFILE | O_RDWR, 0644);
    if (write(fd, "never named", 11) != 11) printf("write: %d\n", errno);
    h = handle_of(fd, "");
    int never = by_handle(root, &h, O_RDONLY);
    printf("never named: %s\n", never >= 0 ? "opened" : "refused");
    if (never < 0) printf("never named: error %d\n", -never);
    else close(never);
    close(fd);
    row("never named, closed", root, &h, O_RDONLY);

    mkdir("folder", 0755);
    h = handle_of(root, "folder");
    fd = open("folder", O_RDONLY | O_DIRECTORY);
    rmdir("folder");
    row("a removed folder", root, &h, O_RDONLY);
    row("a removed folder as a directory", root, &h, O_RDONLY | O_DIRECTORY);
    row("a removed folder to write", root, &h, O_RDWR);
    close(fd);
    row("a removed folder closed", root, &h, O_RDONLY);
    mkdir("here", 0755);
    h = handle_of(root, "here");
    if (chdir("here")) printf("chdir: %d\n", errno);
    fd = make("inside", "inside it");
    struct handle inside = handle_of(AT_FDCWD, "inside");
    unlink("inside");
    rmdir("../here");
    row("a removed working folder", root, &h, O_RDONLY);
    row("a file of it", root, &inside, O_RDONLY);
    row("a file of it, mounted by the folder", AT_FDCWD, &inside, O_RDONLY);
    if (fchdir(root)) printf("fchdir: %d\n", errno);
    row("a file of the folder left", root, &inside, O_RDONLY);
    close(fd);

    symlink("nowhere", "link");
    h = handle_of(root, "link");
    fd = open("link", O_PATH | O_NOFOLLOW);
    row("a link", root, &h, O_RDONLY);
    unlink("link");
    row("a removed link", root, &h, O_RDONLY);
    row("a removed link by O_PATH", root, &h, O_PATH);
    close(fd);
    mkfifo("fifo", 0644);
    h = handle_of(root, "fifo");
    fd = open("fifo", O_RDWR);
    unlink("fifo");
    int end = by_handle(root, &h, O_RDONLY | O_NONBLOCK);
    char byte = 0;
    if (write(fd, "f", 1) != 1) printf("write: %d\n", errno);
    printf("a removed fifo: %d\n", end < 0 ? end : read(end, &byte, 1) == 1 && byte == 'f');
    if (end >= 0) close(end);
    close(fd);

    int memory = memfd_create("memory", 0);
    if (write(memory, "of a memfd", 10) != 10) printf("write: %d\n", errno);
    h = handle_of(memory, "");
    row("a memfd by itself", memory, &h, O_RDONLY);
    row("a memfd by itself to write", memory, &h, O_RDWR);
    row("a memfd on the tmpfs", root, &h, O_RDONLY);
    int second_memory = memfd_create("another", 0);
    row("a memfd by another", second_memory, &h, O_RDONLY);
    close(memory);
    row("a memfd closed", second_memory, &h, O_RDONLY);
    close(second_memory);

    /* What the handle is decoded on. */
    close(make("linked", "still linked"));
    struct handle linked_one = handle_of(root, "linked");
    mkdir("sub", 0755);
    mkdir("beside", 0755);
    fd = make("sub/below", "below it");
    struct handle below = handle_of(root, "sub/below"), folder_one = handle_of(root, "sub");
    int sub = open("sub", O_RDONLY | O_DIRECTORY), beside = open("beside", O_RDONLY | O_DIRECTORY);
    int by_path = open("linked", O_PATH);
    row("by an O_PATH descriptor", by_path, &linked_one, O_RDONLY);
    close(by_path);
    row("a linked folder, temporary", root, &folder_one, O_TMPFILE | O_RDWR);
    row("a linked file, temporary", root, &linked_one, O_TMPFILE | O_RDWR);
    row("a linked file, no follow", root, &linked_one, O_NOFOLLOW);
    mkdir("bound", 0755);
    if (mount("sub", "bound", NULL, MS_BIND, NULL)) printf("bind: %d\n", errno);
    int bound = open("bound", O_RDONLY | O_DIRECTORY);
    row("linked, by a bind mount", bound, &below, O_RDONLY);
    struct handle joined = below;
    joined.type |= IS_CONNECTABLE;
    unlink("sub/below");
    row("removed, connectable below its folder", sub, &joined, O_RDONLY);
    row("removed, connectable beside it", beside, &joined, O_RDONLY);
    close(bound);
    if (umount("bound")) printf("umount: %d\n", errno);
    rename("sub", "moved");
    row("removed, its folder renamed", root, &below, O_RDONLY);
    close(fd);
    rmdir("moved");
    row("linked, by a removed folder", sub, &linked_one, O_RDONLY);
    close(sub);
    close(beside);

    /* A program that runs, whose file is gone. */
    int self = open("/proc/self/exe", O_RDONLY), copy = open("program", O_WRONLY | O_CREAT, 0755);
    char block[4096];
    for (ssize_t got; (got = read(self, block, sizeof block)) > 0;)
        if (write(copy, block, (size_t)got) != got) printf("copy: %d\n", errno);
    close(self);
    close(copy);
    h = handle_of(root, "program");
    int ready[2], leave[2];
    if (pipe(ready) || pipe(leave)) return 1;
    pid_t running = fork();
    if (running == 0) {
        dup2(leave[0], 0);
        dup2(ready[1], 1);
        execl("program", "program", "wait", NULL);
        _exit(1);
    }
    if (read(ready[0], block, 1) != 1) printf("not running\n");
    unlink("program");
    int program = by_handle(root, &h, O_RDONLY);
    printf("a running program: %d\n", program < 0 ? program : 0);
    if (program >= 0) close(program);
    program = by_handle(root, &h, O_RDWR);
    printf("a running program to write: %d\n", program < 0 ? program : 0);
    if (program >= 0) close(program);
    if (write(leave[1], "x", 1) != 1) printf("leave: %d\n", errno);
    waitpid(running, NULL, 0);
    row("a program that ended", root, &h, O_RDONLY);

    fd = make("private", "no mode");
    h = handle_of(root, "private");
    fchmod(fd, 0);
    unlink("private");
    mkdir("kept", 0755);
    struct handle folder = handle_of(root, "kept");
    mkdir("kept/one", 0755);
    mkdir("kept/one/deep", 0755);
    mkdir("kept/two", 0755);
    struct handle one_of = handle_of(root, "kept/one"), deep = handle_of(root, "kept/one/deep"),
                  two = handle_of(root, "kept/two");
    mkdir("foreign", 0700);
    if (chown("foreign", 1000, 1000)) printf("chown: %d\n", errno);
    struct handle foreign = handle_of(root, "foreign");
    pid_t child = fork();
    if (child == 0) {
        capabilities(CAP_DAC_OVERRIDE);
        row("no mode, able to read", root, &h, O_RDONLY);
        row("no mode, able to read, to write", root, &h, O_RDWR);
        capabilities(CAP_DAC_READ_SEARCH);
        row("neither", root, &h, O_RDONLY);
        row("neither, a folder", root, &folder, O_RDONLY);
        row("neither, a folder as one", root, &folder, O_RDONLY | O_DIRECTORY);
        row("neither, a file as a folder", root, &h, O_RDONLY | O_DIRECTORY);
        int kept = open("kept", O_RDONLY | O_DIRECTORY);
        row("neither, a folder by itself", kept, &folder, O_RDONLY | O_DIRECTORY);
        capabilities(CAP_SYS_ADMIN);
        row("no mount rights, a folder as one", root, &folder, O_RDONLY | O_DIRECTORY);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    child = fork();
    if (child == 0) {
        capabilities(CAP_DAC_READ_SEARCH);
        row("without it", root, &h, O_RDONLY);
        row("without it, a folder", root, &folder, O_RDONLY);
        row("without it, a folder as one", root, &folder, O_RDONLY | O_DIRECTORY);
        row("without it, a folder as one by the working folder", AT_FDCWD, &folder, O_RDONLY | O_DIRECTORY);
        row("without it, a file as a folder", root, &h, O_RDONLY | O_DIRECTORY);
        row("without it, a folder's path", root, &folder, O_PATH | O_DIRECTORY);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) printf("unshare: %d\n", errno);
        put("/proc/self/setgroups", "deny");
        put("/proc/self/uid_map", "0 0 1");
        put("/proc/self/gid_map", "0 0 1");
        int here = open(".", O_RDONLY | O_DIRECTORY);
        row("user namespace, the old mount", root, &folder, O_RDONLY | O_DIRECTORY);
        row("user namespace, the mount copied", here, &folder, O_RDONLY | O_DIRECTORY);
        row("user namespace, another user's folder", here, &foreign, O_RDONLY | O_DIRECTORY);
        int at = open("kept/one", O_RDONLY | O_DIRECTORY);
        row("the mount copied, itself", at, &one_of, O_RDONLY | O_DIRECTORY);
        row("the mount copied, below", at, &deep, O_RDONLY | O_DIRECTORY);
        row("the mount copied, beside", at, &two, O_RDONLY | O_DIRECTORY);
        row("the mount copied, above", at, &folder, O_RDONLY | O_DIRECTORY);
        close(at);
        if (mount("kept/one", "kept/two", NULL, MS_BIND, NULL)) printf("bind: %d\n", errno);
        at = open("kept/two", O_RDONLY | O_DIRECTORY);
        row("part of the mount copied, its root", at, &one_of, O_RDONLY | O_DIRECTORY);
        row("part of the mount copied, below", at, &deep, O_RDONLY | O_DIRECTORY);
        row("part of the mount copied, outside", at, &folder, O_RDONLY | O_DIRECTORY);
        close(at);
        at = open("kept/two/deep", O_RDONLY | O_DIRECTORY);
        row("part of the mount copied, above", at, &one_of, O_RDONLY | O_DIRECTORY);
        close(at);
        if (umount("kept/two")) printf("umount: %d\n", errno);
        if (mount("u", "kept", "tmpfs", 0, NULL)) printf("mount: %d\n", errno);
        int own = open("kept", O_RDONLY | O_DIRECTORY);
        mkdir("kept/own", 0755);
        mkdir("kept/shut", 0);
        close(make("kept/file", "a file"));
        struct handle inner = handle_of(own, "own"), shut = handle_of(own, "shut"), file = handle_of(own, "file");
        const struct { const char *what; int drop, other; } less[] = {
            {"all", -1, -1}, {"no read search", CAP_DAC_READ_SEARCH, -1}, {"no override", CAP_DAC_OVERRIDE, -1},
            {"neither", CAP_DAC_READ_SEARCH, CAP_DAC_OVERRIDE}, {"no mount rights", CAP_SYS_ADMIN, -1},
        };
        for (size_t i = 0; i < sizeof less / sizeof *less; i++) {
            pid_t one = fork();
            if (one == 0) {
                if (less[i].drop >= 0) capabilities((unsigned)less[i].drop);
                if (less[i].other >= 0) capabilities((unsigned)less[i].other);
                printf("- %s\n", less[i].what);
                row("a folder as one", own, &inner, O_RDONLY | O_DIRECTORY);
                row("a folder's path", own, &inner, O_PATH | O_DIRECTORY);
                row("a folder", own, &inner, O_RDONLY);
                row("a shut folder", own, &shut, O_RDONLY | O_DIRECTORY);
                row("a shut folder's path", own, &shut, O_PATH | O_DIRECTORY);
                row("a file", own, &file, O_RDONLY);
                row("a file as a folder", own, &file, O_RDONLY | O_DIRECTORY);
                row("temporary", own, &inner, O_TMPFILE | O_RDWR);
                _exit(0);
            }
            waitpid(one, NULL, 0);
        }
        int gone = open("kept/own", O_RDONLY | O_DIRECTORY);
        rmdir("kept/own");
        row("a removed folder as one", own, &inner, O_RDONLY | O_DIRECTORY);
        close(gone);
        struct handle top = handle_of(own, "");
        row("the mount's root", own, &top, O_RDONLY | O_DIRECTORY);
        mkdir("kept/under", 0755);
        inner = handle_of(own, "under");
        int under = open("kept/under", O_RDONLY | O_DIRECTORY);
        row("a folder below its own", under, &inner, O_RDONLY | O_DIRECTORY);
        row("a folder beside its own", under, &shut, O_RDONLY | O_DIRECTORY);
        row("a folder above its own", under, &top, O_RDONLY | O_DIRECTORY);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    /* A copied mount that has another on it, which the copy cannot lift. */
    mkdir("covered", 0755);
    if (mount("c", "covered", "tmpfs", 0, NULL)) printf("mount: %d\n", errno);
    child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWNS)) printf("unshare: %d\n", errno);
        put("/proc/self/setgroups", "deny");
        put("/proc/self/uid_map", "0 0 1");
        put("/proc/self/gid_map", "0 0 1");
        int here = open(".", O_RDONLY | O_DIRECTORY), at = open("kept", O_RDONLY | O_DIRECTORY);
        row("a mount below it", here, &folder, O_RDONLY | O_DIRECTORY);
        row("a mount elsewhere on it", at, &one_of, O_RDONLY | O_DIRECTORY);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    umount("covered");
    close(fd);
    close(root);
    if (chdir("/") || umount(dir) || rmdir(dir)) printf("left something behind: %d\n", errno);
    return 0;
}
