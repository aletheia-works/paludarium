/* Changes of the kernel's own files by the link of a descriptor, the caller's
 * or another process's: the mount the file was opened on says whether it may
 * be changed, also once another mount shows its path or none does. Through a
 * mount that is not read-only only files of /proc and of a tmpfs made here
 * are changed: the mode and owner to what they are, the times to now. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static void check(const char *what, int failed) {
    if (failed) printf("%s: %d\n", what, errno);
}
static int error(long answer) { return answer < 0 ? errno : 0; }
static int opened(const char *path, int flags) {
    int fd = open(path, flags | O_NOCTTY), failed = error(fd);
    if (fd >= 0) close(fd);
    return failed;
}
/* Each change of the file at path, whose mode is mode. */
static void changes(const char *how, const char *path, mode_t mode) {
    printf("  %s: mode %d", how, error(chmod(path, mode)));
    printf(", owner %d", error(chown(path, 0, 0)));
    printf(", time %d", error(utimensat(AT_FDCWD, path, NULL, 0)));
    printf(", size %d", error(truncate(path, 0)));
    printf(", attribute %d", error(setxattr(path, "trusted.t", "v", 1, XATTR_REPLACE)));
    printf(" %d", error(removexattr(path, "trusted.t")));
    printf(", to write %d", opened(path, O_WRONLY));
    printf(", emptied %d", opened(path, O_RDONLY | O_TRUNC));
    printf(", may write %d\n", error(access(path, W_OK)));
}
/* Mounts source on "m", over what is there. */
static void mount_it(const char *source, int read_only) {
    if (strcmp(source, "proc") == 0) check("proc", mount("proc", "s", "proc", 0, NULL));
    else if (strcmp(source, "tmpfs") == 0) check("tmpfs", mount("t", "s", "tmpfs", 0, NULL) || close(creat("s/file", 0644)));
    else check("bind", mount(source, "s", NULL, MS_BIND, NULL));
    check("place", mount("s", "m", NULL, MS_BIND, NULL) || umount2("s", MNT_DETACH));
    check("remount", mount(NULL, "m", NULL, MS_REMOUNT | MS_BIND | (read_only ? MS_RDONLY : 0), NULL));
}
enum then { THERE, COVERED, DETACHED, THENS };
static const char *const thens[THENS] = {"there", "covered", "detached"};
static void one(const char *source, const char *file, int read_only, enum then then, int flags) {
    char path[60], link[60];
    snprintf(path, sizeof path, "m/%s", file);
    mount_it(source, read_only);
    printf("%s/%s, %s, %s%s\n", source, file, read_only ? "read-only" : "to write", thens[then], flags & O_PATH ? ", as a path" : "");
    int fd = open(path, flags);
    struct stat s = {0};
    check("open", fd < 0 || fstat(fd, &s));
    if (then == THERE) changes("by path", path, s.st_mode & 07777);
    if (then == COVERED) mount_it(source, !read_only);
    if (then == DETACHED) check("detach", umount2("m", MNT_DETACH));
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    changes("own link", link, s.st_mode & 07777);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        alarm(60);
        for (;;) pause();
    }
    check("fork", child < 0);
    close(fd);
    snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)child, fd);
    changes("another's link", link, s.st_mode & 07777);
    if (child > 0) check("kill", kill(child, SIGKILL) || waitpid(child, NULL, 0) != child);
    while (umount2("m", MNT_DETACH) == 0) continue;
}
int main(void) {
    /* Line by line, as a child stops without a word. */
    setvbuf(stdout, NULL, _IOLBF, 0);
    char folder[] = "/tmp/link-asks-mount-XXXXXX";
    check("folder", !mkdtemp(folder) || chdir(folder) || mkdir("m", 0755) || mkdir("s", 0755));
    check("namespace", unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    static const char *const files[][2] = {
        {"proc", ""},        {"proc", "version"}, {"proc", "sys/kernel/threads-max"}, {"proc", "sys/kernel"},
        {"proc", "self/comm"},  {"proc", "self/fd"},    {"proc", "self/net/dev"},              {"proc", "self/mounts"},
        {"/dev", "null"},    {"/dev", ""},        {"/dev/pts", ""},                   {"/sys", "kernel"},
        {"tmpfs", "file"},   {"tmpfs", ""},
    };
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        const char *source = files[i][0], *file = files[i][1];
        const int proc = strcmp(source, "proc") == 0, tmpfs = strcmp(source, "tmpfs") == 0;
        for (int read_only = 0; read_only < 2; read_only++)
            for (enum then then = THERE; then < THENS; then++)
                for (int flags = O_RDONLY; flags <= O_PATH; flags += O_PATH) {
                    /* The machine's own files, only where nothing may change. */
                    if (!read_only && !proc && !tmpfs) continue;
                    /* Another tmpfs has another file. */
                    if (tmpfs && then == COVERED) continue;
                    /* Not as on Linux yet (docs/guide/limitations.md). */
                    if (strcmp(source, "/sys") == 0 && then != THERE) continue;
                    one(source, file, read_only, then, flags);
                }
    }
    check("clean up", chdir("/") || rmdir(strcat(strcpy((char[60]){0}, folder), "/m")) ||
                          rmdir(strcat(strcpy((char[60]){0}, folder), "/s")) || rmdir(folder));
    printf("the end\n");
    return 0;
}
