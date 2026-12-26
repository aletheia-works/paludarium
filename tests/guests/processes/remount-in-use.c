/* What keeps a file system from being made read-only: each way to hold a file
 * against each way to ask. A row gives the remount's error, that of an open
 * that then makes a file (EROFS where the remount took), and the remount's
 * once nothing holds the file any more. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MOUNT_SETATTR = 442, RECURSIVE = 0x8000 };
struct attributes {
    unsigned long long set, clear, propagation, userns;
};
static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
/* 'b' the mount alone, 'w' the whole file system, 'a' and 'r' mount_setattr of
 * the mount, or of all below it too. */
static int read_only(const char *at, char how) {
    struct attributes only = {.set = 1};
    long r;
    if (how == 'b') r = mount(NULL, at, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
    else if (how == 'w') r = mount(NULL, at, NULL, MS_REMOUNT | MS_RDONLY, NULL);
    else r = syscall(MOUNT_SETATTR, AT_FDCWD, at, how == 'r' ? RECURSIVE : 0, &only, sizeof only);
    return r ? errno : 0;
}
static int writes(const char *at) {
    char path[64];
    snprintf(path, sizeof path, "%s/made", at);
    int fd = open(path, O_WRONLY | O_CREAT, 0600);
    if (fd < 0) return errno;
    return close(fd) || unlink(path) ? -1 : 0;
}

/* What is held, by hold(), until let_go(). */
static int fds[2];
static void *map;
static pid_t child;
static int gate[2];

/* A child that lives until let_go(): in the folder there, or running program. */
static void a_child(const char *there, const char *program) {
    int ready[2];
    char c;
    check("pipes", pipe(ready) || pipe(gate));
    fflush(stdout);
    child = fork();
    check("fork", child < 0);
    if (child == 0) {
        close(gate[1]);
        if (there && chdir(there)) _exit(2);
        if (program) {
            static char *const with[] = {"HELD_PROGRAM=1", NULL};
            if (dup2(gate[0], 0) < 0 || dup2(ready[1], 1) < 0) _exit(4);
            execve(program, (char *[]){"program", NULL}, with);
            _exit(5);
        }
        if (write(ready[1], "x", 1) != 1) _exit(3);
        _exit(read(gate[0], &c, 1) != 0);
    }
    close(gate[0]);
    close(ready[1]);
    if (child > 0) check("child", read(ready[0], &c, 1) != 1);
    close(ready[0]);
}
static void close_first(void) {
    check("close", close(fds[0]));
    fds[0] = -1;
}
static void mapped(int flags, int protection, int kind) {
    fds[0] = open("m/f", flags);
    map = mmap(NULL, 4096, protection, kind, fds[0], 0);
    check("mmap", map == MAP_FAILED);
    close_first();
}
static void copy_self(const char *to) {
    static char bytes[1 << 16];
    int from = open("/proc/self/exe", O_RDONLY), fd = open(to, O_WRONLY | O_CREAT, 0755);
    ssize_t n;
    while ((n = read(from, bytes, sizeof bytes)) > 0) check("copy", write(fd, bytes, (size_t)n) != n);
    check("copied", from < 0 || fd < 0 || n < 0 || close(from) || close(fd));
}
enum {
    NOTHING, READ, WRITE, BOTH, NEITHER, EMPTIED, PATH, APPEND, SECOND, REOPENED, READ_AGAIN, IN_CHILD,
    SHARED, SHARED_READ, SHARED_READ_ONLY, PRIVATE, PRIVATE_WRITE, UNMAPPED,
    FOLDER, FOLDER_PATH, CWD, PROGRAM, FIFO, FIFO_BOTH, SOCKET, WATCHED,
    GONE_READ, GONE_WRITE, GONE_PATH, GONE_MAPPED, GONE_ONE_NAME, GONE_RENAMED, GONE_FOLDER, GONE_CWD,
    GONE_FIFO, GONE_LINK, GONE_PROGRAM, UNNAMED, UNNAMED_READ, UNNAMED_NAMED, OTHER_MOUNT, OTHER_MOUNT_GONE, OTHER_DETACHED,
    ON_TOP, WAYS
};
static const char *const names[WAYS] = {
    "nothing", "to read", "to write", "for both", "for neither", "emptied, to read", "as a path", "to append",
    "a second descriptor", "opened again to write", "opened again to read", "in a child",
    "mapped shared", "mapped shared, to read", "mapped shared of one to read", "mapped private",
    "mapped private of one to write", "mapped no more", "a folder", "a folder as a path", "a working folder",
    "a program", "a fifo to read", "a fifo for both", "a bound socket", "a watched file",
    "removed, to read", "removed, to write", "removed, as a path", "removed, mapped private",
    "one name of two removed", "renamed over", "a removed folder", "a removed working folder", "a removed fifo",
    "a removed link", "a removed program", "no name", "no name, opened again to read", "no name, then one", "by another mount",
    "removed by another mount", "by another mount, detached", "on a mount on top",
};
static void hold(int way) {
    char again[40];
    fds[0] = fds[1] = -1;
    map = NULL;
    child = 0;
    switch (way) {
    case READ: fds[0] = open("m/f", O_RDONLY); break;
    case WRITE: fds[0] = open("m/f", O_WRONLY); break;
    case BOTH: fds[0] = open("m/f", O_RDWR); break;
    case NEITHER: fds[0] = open("m/f", 3); break;
    case EMPTIED: fds[0] = open("m/f", O_RDONLY | O_TRUNC); break;
    case PATH: fds[0] = open("m/f", O_PATH); break;
    case APPEND: fds[0] = open("m/f", O_WRONLY | O_APPEND); break;
    case SECOND:
        fds[0] = open("m/f", O_WRONLY);
        fds[1] = dup(fds[0]);
        close_first();
        break;
    case REOPENED:
    case READ_AGAIN:
        fds[0] = open("m/f", way == REOPENED ? O_RDONLY : O_WRONLY);
        snprintf(again, sizeof again, "/proc/self/fd/%d", fds[0]);
        fds[1] = open(again, way == REOPENED ? O_WRONLY : O_RDONLY);
        check("open again", fds[1] < 0);
        close_first();
        break;
    case IN_CHILD:
        fds[0] = open("m/f", O_WRONLY);
        a_child(NULL, NULL);
        close_first();
        break;
    case SHARED: mapped(O_RDWR, PROT_READ | PROT_WRITE, MAP_SHARED); break;
    case SHARED_READ: mapped(O_RDWR, PROT_READ, MAP_SHARED); break;
    case SHARED_READ_ONLY: mapped(O_RDONLY, PROT_READ, MAP_SHARED); break;
    case PRIVATE: mapped(O_RDONLY, PROT_READ | PROT_WRITE, MAP_PRIVATE); break;
    case PRIVATE_WRITE: mapped(O_RDWR, PROT_READ | PROT_WRITE, MAP_PRIVATE); break;
    case UNMAPPED:
        mapped(O_RDWR, PROT_READ | PROT_WRITE, MAP_SHARED);
        check("munmap", munmap(map, 4096));
        map = NULL;
        break;
    case FOLDER: fds[0] = open("m/d", O_RDONLY | O_DIRECTORY); break;
    case FOLDER_PATH: fds[0] = open("m/d", O_PATH); break;
    case CWD: a_child("m/d", NULL); break;
    case PROGRAM:
    case GONE_PROGRAM:
        copy_self("m/program");
        a_child(NULL, "m/program");
        if (way == GONE_PROGRAM) check("remove", unlink("m/program"));
        break;
    case FIFO: fds[0] = open("m/fifo", O_RDONLY | O_NONBLOCK); break;
    case FIFO_BOTH: fds[0] = open("m/fifo", O_RDWR); break;
    case SOCKET: {
        struct sockaddr_un name = {.sun_family = AF_UNIX, .sun_path = "m/socket"};
        fds[0] = socket(AF_UNIX, SOCK_STREAM, 0);
        check("bind", bind(fds[0], (struct sockaddr *)&name, sizeof name) || listen(fds[0], 1));
        break;
    }
    case WATCHED:
        fds[0] = inotify_init1(0);
        check("watch", inotify_add_watch(fds[0], "m/f", IN_ALL_EVENTS) < 0);
        break;
    case GONE_READ: fds[0] = open("m/f", O_RDONLY); break;
    case GONE_WRITE: fds[0] = open("m/f", O_WRONLY); break;
    case GONE_PATH: fds[0] = open("m/f", O_PATH); break;
    case GONE_MAPPED: mapped(O_RDONLY, PROT_READ, MAP_PRIVATE); break;
    case GONE_ONE_NAME:
        check("link", link("m/f", "m/g"));
        fds[0] = open("m/f", O_RDONLY);
        break;
    case GONE_RENAMED:
        fds[0] = open("m/f", O_RDONLY);
        check("rename", mknod("m/g", S_IFREG | 0644, 0) || rename("m/g", "m/f"));
        break;
    case GONE_FOLDER:
        fds[0] = open("m/d", O_RDONLY | O_DIRECTORY);
        check("rmdir", rmdir("m/d"));
        break;
    case GONE_CWD:
        a_child("m/d", NULL);
        check("rmdir", rmdir("m/d"));
        break;
    case GONE_FIFO:
        fds[0] = open("m/fifo", O_RDONLY | O_NONBLOCK);
        check("remove", unlink("m/fifo"));
        break;
    case GONE_LINK:
        check("symlink", symlink("f", "m/link"));
        fds[0] = open("m/link", O_PATH | O_NOFOLLOW);
        check("remove", unlink("m/link"));
        break;
    case UNNAMED: fds[0] = open("m", O_RDWR | O_TMPFILE, 0600); break;
    case UNNAMED_READ:
    case UNNAMED_NAMED:
        fds[0] = open("m", O_RDWR | O_TMPFILE, 0600);
        snprintf(again, sizeof again, "/proc/self/fd/%d", fds[0]);
        fds[1] = open(again, O_RDONLY);
        check("open again", fds[1] < 0);
        if (way == UNNAMED_NAMED) check("name", linkat(AT_FDCWD, again, AT_FDCWD, "m/named", AT_SYMLINK_FOLLOW));
        close_first();
        break;
    case OTHER_MOUNT:
    case OTHER_MOUNT_GONE:
    case OTHER_DETACHED:
        check("bind", mount("m", "n", NULL, MS_BIND, NULL));
        fds[0] = open("n/f", way == OTHER_MOUNT_GONE ? O_RDONLY : O_WRONLY);
        if (way == OTHER_DETACHED) check("detach", umount2("n", MNT_DETACH));
        break;
    case ON_TOP:
        check("on top", mount("t", "m/d", "tmpfs", 0, NULL));
        fds[0] = open("m/d/f", O_WRONLY | O_CREAT, 0600);
        break;
    default: break;
    }
    if (way != NOTHING && !map && !child && fds[0] < 0 && fds[1] < 0 && way != UNMAPPED)
        printf("%s: holds nothing: %d\n", names[way], errno);
    if (way >= GONE_READ && way <= GONE_ONE_NAME) check("remove", unlink("m/f"));
    if (way == OTHER_MOUNT_GONE) check("remove", unlink("n/f"));
}
static void let_go(void) {
    for (int i = 0; i < 2; i++)
        if (fds[i] >= 0) check("close", close(fds[i]));
    if (map) check("munmap", munmap(map, 4096));
    if (child > 0) {
        int status = 0;
        close(gate[1]);
        if (waitpid(child, &status, 0) != child || status) printf("the child ended with %#x\n", (unsigned)status);
    }
}
/* A tmpfs of its own, or a mount of a folder of the machine's, which is never
 * remounted whole. */
static void row(int way, int bound, const char *hows) {
    printf("%s%s:", names[way], bound ? ", in a folder" : "");
    for (; *hows; hows++) {
        if (bound) check("bind", mount("src", "m", NULL, MS_BIND, NULL));
        else check("tmpfs", mount("t", "m", "tmpfs", 0, NULL));
        int fd = open("m/f", O_RDWR | O_CREAT, 0644);
        check("files", fd < 0 || write(fd, "bytes", 5) != 5 || close(fd) || mkdir("m/d", 0755) || mkfifo("m/fifo", 0644));
        hold(way);
        int now = read_only("m", *hows), then = writes("m");
        let_go();
        int last = read_only("m", *hows), closed = writes("m");
        printf(" %c %d,%d %d,%d", *hows, now, then, last, closed);
        while (umount2("n", MNT_DETACH) == 0) {}
        while (umount2("m", MNT_DETACH) == 0) {}
        static const char *const made[] = {"f", "g", "fifo", "socket", "link", "named", "program", "made"};
        for (size_t i = 0; bound && i < sizeof made / sizeof *made; i++) {
            char path[32];
            snprintf(path, sizeof path, "src/%s", made[i]);
            unlink(path);
        }
        if (bound) rmdir("src/d");
    }
    puts("");
}

int main(void) {
    char c, dir[] = "/tmp/remount-in-use-XXXXXX";
    alarm(60);
    if (getenv("HELD_PROGRAM")) return write(1, "x", 1) != 1 || read(0, &c, 1) != 0;
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) {
        printf("no mount namespace: %d\n", errno);
        return 1;
    }
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    check("folders", mkdir("m", 0755) || mkdir("n", 0755) || mkdir("src", 0755));
    for (int way = 0; way < WAYS; way++) row(way, 0, "bwar");
    for (int way = 0; way < WAYS; way++) row(way, 1, "bar");
    if (rmdir("m") || rmdir("n") || rmdir("src") || chdir("/") || rmdir(dir)) printf("left something: %d\n", errno);
    puts("done");
    return 0;
}
