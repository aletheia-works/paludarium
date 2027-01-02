/* What a Landlock domain says of an open by a link of a process's directory
   (/proc/self/fd/N, map_files, cwd, root, exe, ns), by a symbolic link to one and
   by /dev/fd/N: it asks for the file the link leads to, and for no right on the
   link, so a file in no hierarchy (a pipe, a memfd, a namespace) opens without a
   rule. A row is a rule on one place and a link. Runs as root, in a mount
   namespace of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { WRITE_FILE = 1 << 1, READ_FILE = 1 << 2, READ_DIR = 1 << 3, MAKE_REG = 1 << 8, TRUNCATE = 1 << 14 };
static const uint64_t all = WRITE_FILE | READ_FILE | READ_DIR | MAKE_REG | TRUNCATE;

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    _exit(1);
}
static void beneath(int rules, const char *path, uint64_t access) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {access, open(path, O_PATH | O_CLOEXEC)};
    struct stat is;
    need(rule.fd, path);
    need(fstat(rule.fd, &is), path);
    if (!S_ISDIR(is.st_mode)) rule.access &= ~(uint64_t)(READ_DIR | MAKE_REG);
    need(syscall(445 /* landlock_add_rule */, rules, 1, &rule, 0), path);
    close(rule.fd);
}
/* The open's error, and with what it gave, whether that may cut the file. */
static void opens(const char *what, const char *path, int flags) {
    int fd = open(path, flags | O_NONBLOCK, 0644);
    printf(" %s %d", what, fd < 0 ? errno : 0);
    if (fd < 0) return;
    if ((flags & O_ACCMODE) != O_RDONLY && !(flags & (O_PATH | O_TRUNC))) printf("/%d", ftruncate(fd, 2) ? errno : 0);
    close(fd);
}
static void make(const char *path) {
    int fd = (int)need(open(path, O_CREAT | O_RDWR, 0644), path);
    need(write(fd, "some", 4), path);
    close(fd);
}
static void hold(int fd, int at) {
    need(fd, "a descriptor");
    need(dup2(fd, at), "dup2");
    if (fd != at) close(fd);
}

/* The descriptors, which the row's process makes in the directory "a". */
enum { FILE_ = 41, DIRECTORY, PIPE, MEMFD, DEVICE, PROC, FIFO, NAMESPACE, UNREAD };
static const struct {
    const char *name, *path;
} links[] = {
    {"a file", "/proc/self/fd/41"},
    {"a directory", "/proc/self/fd/42"},
    {"a pipe", "/proc/self/fd/43"},
    {"a memfd", "/proc/self/fd/44"},
    {"a device", "/proc/self/fd/45"},
    {"a file of proc", "/proc/self/fd/46"},
    {"a fifo", "/proc/self/fd/47"},
    {"a namespace", "/proc/self/fd/48"},
    {"a file as a path", "/proc/self/fd/49"},
    {"thread-self", "/proc/thread-self/fd/41"},
    {"/dev/fd", "/dev/fd/41"},
    {"/dev/fd of a pipe", "/dev/fd/43"},
    {"/dev/stdin", "/dev/stdin"},
    {"map_files", "/proc/self/map_files/10000000-10001000"},
    {"cwd", "/proc/self/cwd"},
    {"root", "/proc/self/root"},
    {"exe", "/proc/self/exe"},
    {"ns", "/proc/self/ns/uts"},
    {"a symbolic link", "/tmp/lllp/b/file"},
    {"one to cwd", "/tmp/lllp/b/cwd"},
    {"a closed number", "/proc/self/fd/50"},
};
enum { LINKS = sizeof links / sizeof *links };

static void row(const char *place, int cut, const char *path) {
    need(mount("t", "/tmp/lllp", "tmpfs", 0, NULL), "tmpfs");
    need(chdir("/tmp/lllp"), "chdir");
    mkdir("a", 0755), mkdir("b", 0755);
    make("a/f"), make("b/f");
    int ends[2];
    need(pipe(ends), "pipe");
    hold(ends[0], PIPE);
    hold(open("a/f", O_RDWR), FILE_);
    hold(open("a", O_PATH), DIRECTORY);
    hold((int)syscall(319 /* memfd_create */, "m", 0), MEMFD);
    hold(open("/dev/null", O_RDONLY), DEVICE);
    hold(open("/proc/version", O_RDONLY), PROC);
    need(mkfifo("a/p", 0644), "mkfifo");
    hold(open("a/p", O_RDWR), FIFO);
    hold(open("/proc/self/ns/uts", O_RDONLY), NAMESPACE);
    hold(open("a/f", O_PATH), UNREAD);
    hold(open("a/f", O_RDONLY), 0);
    void *at = mmap((void *)0x10000000, 4096, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, FILE_, 0);
    need(at == MAP_FAILED ? -1 : 0, "mmap");
    need(symlink("/proc/self/fd/41", "b/file"), "symlink");
    need(symlink("/proc/self/cwd", "b/cwd"), "symlink");
    int rules = (int)need(syscall(444 /* landlock_create_ruleset */, &all, sizeof all, 0), "ruleset");
    if (place) beneath(rules, place, cut ? all : all & ~(uint64_t)TRUNCATE);
    if (!cut) beneath(rules, "/proc", all);
    need(chdir("a"), "a");
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(446 /* landlock_restrict_self */, rules, 0), "restrict");
    opens("reads", path, O_RDONLY);
    opens("writes", path, O_WRONLY);
    opens("both", path, O_RDWR);
    opens("empties", path, O_WRONLY | O_TRUNC);
    opens("makes", path, O_RDWR | O_CREAT);
    opens("new", path, O_RDWR | O_CREAT | O_EXCL);
    opens("directory", path, O_RDONLY | O_DIRECTORY);
    opens("itself", path, O_RDONLY | O_NOFOLLOW);
    opens("path", path, O_PATH);
    putchar('\n');
}

int main(void) {
    static const char *const places[] = {NULL, "/", "a", "a/f", "b", "/dev", "/proc"};
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    mkdir("/tmp/lllp", 0755);
    for (int i = 0; i < LINKS; i++) {
        /* The last one: the file's may not be cut, those of /proc may. */
        for (int j = 0; j < 8; j++) {
            const char *place = places[j < 7 ? j : 2];
            printf("%s, a rule on %s%s:", links[i].name, place ? place : "nothing", j < 7 ? "" : " but to cut, and on /proc");
            fflush(stdout);
            pid_t child = fork();
            if (!child) {
                alarm(20);
                need(unshare(CLONE_NEWNS), "unshare");
                row(place, j < 7, links[i].path);
                fflush(stdout);
                _exit(0);
            }
            int status;
            need(waitpid(child, &status, 0), "wait");
            if (status) fprintf(stderr, "cut short: a row ended with %x\n", status);
        }
    }
    rmdir("/tmp/lllp");
    puts("the end");
    return 0;
}
