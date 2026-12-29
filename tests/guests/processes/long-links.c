/* Symbolic links whose text is long: how long it may be, that a name in it may
   be longer than a file's, and what following or making a file by it gives. On
   a tmpfs, also from another root, and in /dev/shm. Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failed(long result) { return result < 0 ? errno : 0; }

/* `before`, a name of `length` bytes, and `after`. */
static char *text(const char *before, int length, const char *after) {
    static char made[8192];
    int at = (int)strlen(before);
    memcpy(made, before, (size_t)at);
    memset(made + at, 'n', (size_t)length);
    strcpy(made + at + length, after);
    return made;
}

static void in(const char *where) {
    static const struct {
        const char *before;
        int length;
        const char *after;
    } texts[] = {
        {"", 1, ""}, {"", 255, ""}, {"", 256, ""}, {"", 256, "/"}, {"", 4094, ""}, {"", 4095, ""}, {"", 4096, ""},
        {"absent/", 256, ""}, {"", 256, "/child"}, {"./", 256, "/.."}, {"/", 256, ""}, {"file/", 256, ""},
        {"/proc/self/cwd/", 256, ""}, {"/proc/self/cwd/absent/", 256, ""}, {"/proc/self/cwd/file/", 256, ""},
    };
    char folder[64], got[8192];
    struct stat status;
    snprintf(folder, sizeof folder, "%s/long-links-XXXXXX", where);
    if (!mkdtemp(folder) || chdir(folder)) {
        printf("%s: no folder: %d\n", where, errno);
        return;
    }
    close(open("file", O_WRONLY | O_CREAT, 0600));
    for (unsigned i = 0; i < sizeof texts / sizeof *texts; i++) {
        const char *to = text(texts[i].before, texts[i].length, texts[i].after);
        printf("%s, %s%d%s:", where, texts[i].before, texts[i].length, texts[i].after);
        int made = failed(symlink(to, "link"));
        printf(" made %d", made);
        if (made) {
            printf("\n");
            continue;
        }
        long size = readlink("link", got, sizeof got);
        printf(", read %ld %s", size, size == (long)strlen(to) && !memcmp(got, to, (size_t)size) ? "the same" : "another");
        int looked = failed(lstat("link", &status));
        printf(", itself %d of %ld", looked, (long)status.st_size);
        printf(", followed %d", failed(stat("link", &status)));
        int fd = open("link", O_RDONLY);
        printf(", opened %d", failed(fd));
        if (fd >= 0) close(fd);
        fd = open("link", O_WRONLY | O_CREAT, 0600);
        printf(", made by it %d", failed(fd));
        if (fd >= 0) {
            close(fd);
            if (unlink(to)) printf(" (left: %d)", errno);
        }
        fd = open("link/child", O_WRONLY | O_CREAT, 0600);
        printf(", in it %d", failed(fd));
        printf(", a folder by it %d", failed(mkdir("link", 0700)));
        printf(", renamed %d", failed(rename("link", "other")));
        printf(", removed %d\n", failed(unlink("other")));
    }
    if (unlink("file") || chdir(*where == '.' ? ".." : "/") || rmdir(*where == '.' ? strrchr(folder, '/') + 1 : folder)) printf("left something: %d\n", errno);
}

/* What an openat2 that may not go everywhere, and a walk from another root that
   a `..` would leave, give for a link in the current directory. */
static void walks(void) {
    static const struct {
        const char *before;
        int length;
        const char *after;
    } texts[] = {{"", 256, ""}, {"d/", 256, ""}, {"absent/", 256, ""}, {"absent/../", 256, ""}, {"file/", 256, ""},
                 {"file/../", 256, ""}, {"", 256, "/"}, {"absent/", 256, "/"}, {"/proc/self/cwd/", 256, "/"}};
    static const char *const paths[] = {"/link", "/../link", "/d/../../link", "/link/../../d", "/link/../.."};
    struct stat status;
    mkdir("d", 0700);
    close(open("file", O_WRONLY | O_CREAT, 0600));
    for (unsigned i = 0; i < sizeof texts / sizeof *texts; i++) {
        if (symlink(text(texts[i].before, texts[i].length, texts[i].after), "link")) return;
        printf("walks, %s%d%s:", texts[i].before, texts[i].length, texts[i].after);
        printf(" opened %d", failed(open("link", O_RDONLY)));
        printf(", made %d, openat2", failed(open("link", O_WRONLY | O_CREAT, 0600)));
        for (int j = 0; j < 6; j++) {
            /* RESOLVE_NO_XDEV, RESOLVE_BENEATH, RESOLVE_IN_ROOT */
            uint64_t how[3] = {j < 3 ? O_RDONLY : O_WRONLY | O_CREAT, j < 3 ? 0 : 0600, (uint64_t[]){1, 8, 0x10}[j % 3]};
            printf(" %d", failed(syscall(437, AT_FDCWD, "link", how, sizeof how)));
        }
        printf(", another root:");
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            if (chroot(".") || chdir("/")) _exit(1);
            /* Not one through /proc, which this root has not. */
            for (int j = 0; j < 5 && texts[i].before[0] != '/'; j++) printf(" %d", failed(stat(paths[j], &status)));
            fflush(stdout);
            _exit(0);
        }
        int ended = -1;
        waitpid(child, &ended, 0);
        printf(", ended %d\n", ended);
        unlink("link");
    }
    /* Up from the end of a chain of links, one of them perhaps to a long name. */
    for (int i = 0; i < 4; i++) {
        int count = 40 + i % 2;
        char name[16], to[300];
        for (int j = 1; j <= count; j++) {
            snprintf(name, sizeof name, "c%d", j + 1);
            snprintf(to, sizeof to, "%s%s%s", j < count ? name : "d", j == 1 && i > 1 ? "/" : "", j == 1 && i > 1 ? text("", 256, "") : "");
            snprintf(name, sizeof name, "c%d", j);
            if (symlink(to, name)) printf("no link: %d\n", errno);
        }
        printf("%d links%s:", count, i > 1 ? " to a long name" : "");
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            if (chroot(".") || chdir("/")) _exit(1);
            printf(" %d\n", failed(stat("/c1/../..", &status)));
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
        for (int j = 1; j <= count; j++) {
            snprintf(name, sizeof name, "c%d", j);
            unlink(name);
        }
    }
    if (unlink("file") || rmdir("d")) printf("left something: %d\n", errno);
}

int main(void) {
    char point[] = "/tmp/long-links-XXXXXX";
    /* What is mounted here stays out of the host's own namespace. */
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    in("/dev/shm");
    if (!mkdtemp(point) || mount("t", point, "tmpfs", 0, NULL)) printf("no tmpfs: %d\n", errno);
    else {
        if (chdir(point)) printf("no way in: %d\n", errno);
        /* By a name that is the same in each run. */
        in(".");
        walks();
        if (chdir("/") || umount(point)) printf("still there: %d\n", errno);
    }
    if (rmdir(point)) printf("left the folder: %d\n", errno);
    printf("the end\n");
    return 0;
}
