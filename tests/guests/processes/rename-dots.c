/* renameat2 of paths that end in `.` or `..`, or are a root: every pair of them
   and of names, with each flag, as root and as nobody. */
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

static const char *const paths[] = {
    ".", "..", "/", "//", "d/.", "d/..", "d/../", "d/./", "./.", "file/.", "file/..", "none/.", "none/..", "closed/.",
    "closed/..", "closed/in/..", "link/.", "link/..", "to-none/..", "other/.", "other/..", "other/d/..", "fixed/.",
    "fixed/d/..", "/proc/.", "/proc/..", "/proc/self/.", "/proc/self/..", "/proc/self/cwd/.", "/proc/self/cwd/..",
    "/proc/self/root/.", "/proc/self/fd/.", "/proc/self/comm/..", "/proc/none/..", "/dev/.", "/dev/..", "/dev/null/..",
    "/dev/pts/..", "/dev/shm/.", "/dev/fd/..",
    /* Names, there and not. */
    "d", "file", "name", "none/name", "closed/name", "other/name", "fixed/name", "/proc/version", "/proc/name", "/dev/null",
};
enum { DOTS = 40 };
static const unsigned flags[] = {0, 1, 2};

static int renamed(const char *from, const char *to, unsigned how) {
    return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, how) ? errno : 0;
}
/* A line for each path: what it gives with each other one, for each flag. */
static void table(void) {
    for (unsigned from = 0; from < COUNT(paths); from++)
        for (unsigned f = 0; f < COUNT(flags); f++) {
            printf("%s %u:", paths[from], flags[f]);
            /* Two names are an ordinary rename. */
            for (unsigned to = 0; to < (from < DOTS ? COUNT(paths) : DOTS); to++)
                printf(" %d", renamed(paths[from], paths[to], flags[f]));
            printf("\n");
        }
}
/* By a descriptor, and from a working directory that is gone. */
static void starts(void) {
    int d = open("d", O_RDONLY | O_DIRECTORY), file = open("file", O_RDONLY);
    static const char *const names[] = {".", "..", "in", "../name", "in/.."};
    for (unsigned i = 0; i < COUNT(names); i++) {
        printf("%s:", names[i]);
        const int from[] = {d, file, 99, AT_FDCWD};
        for (unsigned a = 0; a < COUNT(from); a++)
            for (unsigned b = 0; b < COUNT(from); b++)
                printf(" %d", syscall(SYS_renameat, from[a], names[i], from[b], "..") ? errno : 0);
        printf("\n");
    }
    int first = renamed("", "..", 0), second = renamed("..", "", 0);
    printf("empty: %d %d\n", first, second);
    if (mkdir("gone", 0755) || chdir("gone") || rmdir("../gone")) return;
    static const char *const ways[][2] = {{".", ".."}, {"..", "."}, {"..", "../x"}, {"x", "."}};
    printf("gone:");
    for (unsigned i = 0; i < COUNT(ways); i++) printf(" %d", renamed(ways[i][0], ways[i][1], 0));
    printf("\n");
}

int main(void) {
    char base[] = "/tmp/rename-dots-XXXXXX";
    umask(0);
    /* So that the machine sees none of the mounts below. */
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 7;
    if (!mkdtemp(base) || chmod(base, 0777) || chdir(base)) return 1;
    if (mkdir("d", 0755) || mkdir("d/in", 0755) || mkdir("closed", 0700) || mkdir("closed/in", 0755)) return 2;
    if (mkdir("other", 0755) || mkdir("fixed", 0755) || symlink("d", "link") || symlink("none", "to-none")) return 3;
    close(open("file", O_CREAT | O_WRONLY, 0666));
    if (mount("none", "other", "tmpfs", 0, NULL) || mount("none", "fixed", "tmpfs", 0, NULL)) return 4;
    if (mkdir("other/d", 0755) || mkdir("fixed/d", 0755)) return 5;
    if (mount(NULL, "fixed", NULL, MS_REMOUNT | MS_RDONLY, NULL)) return 6;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int missed = 0;
    for (int who = 0; who < 2; who++) {
        printf("== %s\n", who ? "nobody" : "root");
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            if (who && (setgid(65534) || setuid(65534))) _exit(9);
            table();
            starts();
            fflush(stdout);
            _exit(0);
        }
        int status;
        if (waitpid(child, &status, 0) != child) status = -1;
        missed |= status;
        printf("== %d\n", status);
    }
    struct stat st;
    int kept = !stat("d/in", &st) && !stat("file", &st) && !stat("other/d", &st);
    printf("left: %d\n", kept);
    umount("other"), umount("fixed");
    unlink("file"), unlink("link"), unlink("to-none"), rmdir("closed/in"), rmdir("closed"), rmdir("d/in"), rmdir("d");
    rmdir("other"), rmdir("fixed"), chdir("/"), rmdir(base);
    printf("the end\n");
    return missed ? 8 : 0;
}
