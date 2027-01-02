/* A directory renamed by names spelled otherwise, with `.`, `..`, two
   slashes or a link in them: the working directory, its root and descriptors
   at it and below it go where it goes, and are named by its new name as it
   is. Runs as root, for chroot. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
static void link_of(const char *what, const char *path) {
    char text[256] = "";
    need(readlink(path, text, sizeof text - 1), path);
    printf(" %s %s", what, text);
}
/* Where the working directory and the two descriptors are, and whether what is
   in them is found. */
static void at(const char *name, const char *when, int dir, int file) {
    char cwd[256] = "", path[64];
    struct stat st;
    printf("  %s:", when);
    long r = syscall(SYS_getcwd, cwd, sizeof cwd);
    printf(" getcwd %s", r < 0 ? strerror(errno) : cwd);
    snprintf(path, sizeof path, "/proc/self/fd/%d", dir);
    link_of("directory", path);
    snprintf(path, sizeof path, "/proc/self/fd/%d", file);
    link_of("file", path);
    printf(" %s %d", name, gave(stat(name, &st)));
    printf(" up %d", gave(stat("..", &st)));
    printf(" from it %d", gave(fstatat(dir, "in/f", &st, 0)));
    printf(" made %d", gave(mkdir("made", 0700)));
    printf(" %d\n", gave(rmdir("made")));
}

int main(void) {
    static const struct {
        const char *from, *to, *back;
    } each[] = {
        {"d/w", "d/v", "d/w"},        {"d/w", "d/../d/v", "d/w"},
        {"d/w", "d/./v", "d//w"},     {"d/w", "d//v", "d/../d/w"},
        {"d/w", "l/v", "l/w"},        {"l/w", "d/v", "d/w"},
        {"l/../d/w", "l/./v", "l/w"}, {"d/../l/w", "e/v", "e/../d/w"},
        {"d/w/", "l/v/", "d/w"},      {"/tmp/spelled/d/w", "/tmp/../tmp/spelled/l/v", "/tmp/spelled/d/w"},
        {"d/w", "d/w", "d/w"},        {"d/w", "l/w", "d/w"},
    };
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(mkdir("/tmp/spelled", 0755), "a directory");
    need(chdir("/tmp/spelled"), "it");
    int base = (int)need(open(".", O_PATH | O_DIRECTORY | O_CLOEXEC), "it");
    need(mkdir("d", 0755), "d");
    need(mkdir("e", 0755), "e");
    need(mkdir("d/w", 0755), "w");
    need(mkdir("d/w/in", 0755), "in");
    close((int)need(open("d/w/in/f", O_CREAT | O_WRONLY, 0644), "f"));
    need(symlink("d", "l"), "a link");
    int dir = (int)need(open("d/w", O_RDONLY | O_DIRECTORY), "it");
    int file = (int)need(open("d/w/in/f", O_RDONLY), "its file");
    /* At the directory itself, and below it. */
    for (int below = 0; below < 2; below++) {
        const char *name = below ? "f" : "in/f";
        for (unsigned i = 0; i < COUNT(each); i++) {
            need(chdir(below ? "/tmp/spelled/d/w/in" : "/tmp/spelled/d/w"), "it");
            printf("%s to %s, %s\n", each[i].from, each[i].to, each[i].back);
            need(renameat(base, each[i].from, base, each[i].to), "a rename");
            at(name, "there", dir, file);
            need(renameat(base, each[i].to, base, each[i].back), "a rename back");
            at(name, "back", dir, file);
        }
    }
    /* The link it was named by goes. */
    printf("the link removed\n");
    need(renameat(base, "d/w", base, "l/v"), "a rename");
    need(unlinkat(base, "l", 0), "the link removed");
    at("f", "there", dir, file);
    need(renameat(base, "d/v", base, "d/w"), "a rename back");
    at("f", "back", dir, file);
    need(symlinkat("d", base, "l"), "the link again");
    /* Both names of an exchange. */
    need(mkdir("/tmp/spelled/d/x", 0755), "x");
    need(chdir("/tmp/spelled/d/x"), "x");
    need(syscall(SYS_renameat2, base, "l/x", base, "d/../d/w", 2 /* RENAME_EXCHANGE */), "an exchange");
    printf("exchanged\n");
    at(".", "there", dir, file);
    need(syscall(SYS_renameat2, base, "d/w", base, "l/x", 2), "an exchange back");
    at(".", "back", dir, file);
    /* A root in it. */
    printf("a root\n");
    fflush(stdout);
    pid_t pid = (pid_t)need(fork(), "a child");
    if (!pid) {
        struct stat st;
        need(chroot("/tmp/spelled/d/w"), "chroot");
        need(chdir("/in"), "/in");
        need(renameat(base, "l/w", base, "e/../l/v"), "a rename");
        printf("  there: /in/f %d", gave(stat("/in/f", &st)));
        printf(" made %d", gave(mkdir("/made", 0700)));
        printf(" %d", gave(rmdir("/made")));
        char cwd[256] = "";
        need(syscall(SYS_getcwd, cwd, sizeof cwd), "getcwd");
        printf(" getcwd %s\n", cwd);
        need(renameat(base, "d/v", base, "d/w"), "a rename back");
        fflush(stdout);
        _exit(0);
    }
    need(waitpid(pid, NULL, 0), "its end");
    need(chdir("/tmp/spelled"), "up");
    need(unlink("d/w/in/f"), "f");
    need(rmdir("d/w/in"), "in");
    need(rmdir("d/w"), "w");
    need(rmdir("d/x"), "x");
    need(rmdir("d"), "d");
    need(rmdir("e"), "e");
    need(unlink("l"), "l");
    need(rmdir("/tmp/spelled"), "it");
    puts("end");
    return 0;
}
