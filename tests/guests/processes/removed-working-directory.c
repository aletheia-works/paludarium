/* A working directory that is removed, by rmdir and by a rename onto it, by
   this process, another and one in a mount namespace of its own: getcwd and
   the link in /proc, which tell it, and names in it, which nothing has and
   nothing makes, whether or not another directory has its path by then; what
   a rename of a directory above it and a fork do; and how it is left. Runs as
   root, to become another user too. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static int gave(long r) { return r < 0 ? errno : 0; }
static void touch(const char *path) { close((int)need(open(path, O_CREAT | O_WRONLY, 0666), path)); }

/* What getcwd and the links of `pid` and of this process read. */
static void named(const char *what, pid_t pid) {
    char cwd[256] = "", link[256] = "", path[64];
    long r = syscall(SYS_getcwd, cwd, sizeof cwd);
    printf("%s: getcwd %s", what, r < 0 ? strerror(errno) : cwd);
    need(readlink("/proc/self/cwd", link, sizeof link - 1), "its link");
    printf(", link %s", link);
    if (pid) {
        memset(link, 0, sizeof link);
        snprintf(path, sizeof path, "/proc/%d/cwd", pid);
        need(readlink(path, link, sizeof link - 1), "a link");
        printf(", of the other %s", link);
    }
    printf("\n");
}
/* Names in it. */
static void names(void) {
    static const char *const each[] = {"f", "./f", "sub", "sub/f", "sub/../f", "f/", "new", "./new"};
    struct stat st;
    char text[16];
    for (unsigned i = 0; i < COUNT(each); i++) {
        const char *n = each[i];
        printf("  %s: stat %d", n, gave(stat(n, &st)));
        printf(" lstat %d", gave(lstat(n, &st)));
        printf(" access %d", gave(access(n, F_OK)));
        int fd = open(n, O_RDONLY);
        printf(" open %d", gave(fd));
        if (fd >= 0) close(fd);
        printf(" readlink %d", gave(readlink(n, text, sizeof text)));
        printf(" truncate %d", gave(truncate(n, 0)));
        printf(" chmod %d", gave(chmod(n, 0600)));
        printf(" unlink %d", gave(unlink(n)));
        printf(" rmdir %d", gave(rmdir(n)));
        printf(" chdir %d", gave(chdir(n)));
        printf(" exec %d\n", gave(execl(n, n, NULL)));
    }
    for (unsigned i = 6; i < COUNT(each); i++) {
        const char *n = each[i];
        int fd = open(n, O_CREAT | O_WRONLY, 0600);
        printf("  %s made: open %d", n, gave(fd));
        if (fd >= 0) close(fd);
        printf(" mkdir %d", gave(mkdir(n, 0700)));
        printf(" symlink %d", gave(symlink("t", n)));
        printf(" mknod %d", gave(mknod(n, S_IFIFO | 0600, 0)));
        printf(" link %d", gave(link("/tmp/removed/f", n)));
        printf(" rename %d", gave(rename("/tmp/removed/f", n)));
        printf(" from it %d\n", gave(rename(n, "/tmp/removed/g")));
    }
}
/* In a child of its own, in a directory of its own. */
static void in_child(const char *what, void (*run)(void)) {
    printf("%s\n", what);
    fflush(stdout);
    pid_t pid = (pid_t)need(fork(), "a child");
    if (!pid) {
        umask(0);
        need(mkdir("/tmp/removed", 0777), "its directory");
        need(chdir("/tmp/removed"), "its directory");
        touch("f");
        need(mkdir("w", 0777), "w");
        need(chdir("w"), "w");
        run();
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(pid, &status, 0), "its end");
    if (status) printf("ended with %x\n", status);
    static const char *const left[] = {"w/f", "w/sub/f", "w/sub", "w/new", "w", "v/w", "v", "u", "f", "g", ""};
    need(chdir("/tmp"), "/tmp");
    for (unsigned i = 0; i < COUNT(left); i++) {
        char path[64];
        snprintf(path, sizeof path, "/tmp/removed/%s", left[i]);
        if (unlink(path) && rmdir(path) && errno != ENOENT && errno != ENOTDIR) printf("left: %s\n", path);
    }
}
/* Another directory at its path, with names in it. */
static void again(void) {
    need(mkdir("/tmp/removed/w", 0777), "w again");
    touch("/tmp/removed/w/f");
    need(mkdir("/tmp/removed/w/sub", 0777), "its directory");
    touch("/tmp/removed/w/sub/f");
}
static void removed(void) {
    named("there", 0);
    need(rmdir("../w"), "rmdir");
    named("removed", 0);
    names();
}
static void replaced(void) {
    need(rmdir("/tmp/removed/w"), "rmdir");
    again();
    named("another there", 0);
    names();
    struct stat st;
    printf("  there: %d", gave(stat("/tmp/removed/w/f", &st)));
    printf(" %d\n", gave(stat("/tmp/removed/w/new", &st)));
    printf("  up: stat %d", gave(stat("../f", &st)));
    printf(" chdir %d\n", gave(chdir("..")));
    named("up", 0);
}
static void as_another(void) {
    need(rmdir("/tmp/removed/w"), "rmdir");
    again();
    need(chmod("/tmp/removed/w", 0700), "chmod");
    need(setgid(1000), "setgid");
    need(setuid(1000), "setuid");
    named("as another user", 0);
    names();
}
static void renamed_onto(void) {
    need(mkdir("/tmp/removed/v", 0777), "v");
    touch("/tmp/removed/v/f");
    need(rename("/tmp/removed/v", "/tmp/removed/w"), "a rename onto it");
    named("renamed onto", 0);
    names();
    need(rename("/tmp/removed/w", "/tmp/removed/u"), "a rename of that");
    named("that one moved", 0);
    need(unlink("/tmp/removed/u/f"), "its file");
    need(rmdir("/tmp/removed/u"), "that one removed");
    named("that one removed", 0);
}
static void onto_itself(void) {
    need(rename("/tmp/removed/w", "/tmp/removed/w"), "a rename onto itself");
    named("onto itself", 0);
}
static void above_moved(void) {
    need(chdir("/tmp/removed"), "up");
    need(mkdir("v", 0777), "v");
    need(rename("w", "v/w"), "w");
    need(chdir("v/w"), "v/w");
    need(rmdir("/tmp/removed/v/w"), "rmdir");
    need(rename("/tmp/removed/v", "/tmp/removed/u"), "what is above");
    named("what is above moved", 0);
    need(rmdir("/tmp/removed/u"), "what is above");
    named("what is above removed", 0);
    printf("  a name: %d\n", gave(open("new", O_CREAT | O_WRONLY, 0600)));
    printf("  away: %d\n", gave(chdir("/tmp/removed")));
    named("away", 0);
    printf("  a name: %d\n", gave(open("f", O_RDONLY)));
}
static void wait_for(int fd) {
    char byte;
    need(read(fd, &byte, 1), "the other");
}
static void tell(int fd) { need(write(fd, "x", 1), "the other"); }
/* A child in it, which `unshared` mounts of its own may have, while this one
   removes it. */
static void of_another(int unshared) {
    int there[2], back[2];
    need(pipe(there), "a pipe");
    need(pipe(back), "a pipe");
    fflush(stdout);
    pid_t pid = (pid_t)need(fork(), "a child");
    if (!pid) {
        if (unshared) {
            need(unshare(CLONE_NEWNS), "mounts of its own");
            need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "them private");
            need(chdir("/tmp/removed/w"), "w");
        }
        tell(back[1]);
        wait_for(there[0]);
        named("the other's", getppid());
        int fd = open("f", O_RDONLY);
        printf("  a name: %d\n", gave(fd));
        fflush(stdout);
        pid_t child = (pid_t)need(fork(), "a child");
        if (!child) {
            named("its child's", 0);
            fflush(stdout);
            _exit(0);
        }
        need(waitpid(child, NULL, 0), "its end");
        tell(back[1]);
        wait_for(there[0]);
        _exit(0);
    }
    wait_for(back[0]);
    need(chdir("/tmp/removed"), "up");
    need(rmdir("w"), "rmdir");
    again();
    tell(there[1]);
    wait_for(back[0]);
    named("this one's", pid);
    fflush(stdout);
    tell(there[1]);
    need(waitpid(pid, NULL, 0), "its end");
}
static void another(void) { of_another(0); }
static void unshared(void) { of_another(1); }

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    in_child("# removed", removed);
    in_child("# removed, and another made", replaced);
    in_child("# the same as another user", as_another);
    in_child("# a rename onto it", renamed_onto);
    in_child("# a rename of it onto itself", onto_itself);
    in_child("# what is above it", above_moved);
    in_child("# of another process", another);
    in_child("# of another mount namespace", unshared);
    puts("end");
    return 0;
}
