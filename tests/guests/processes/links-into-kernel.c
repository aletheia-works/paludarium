/* Files and mounts of /proc and /dev by way of symbolic links elsewhere:
   opens with O_CREAT or to write, then remounts, with the mounts its own. */
#define _GNU_SOURCE
/* How an open goes, and what it gives. */
#include <fcntl.h>
#include <errno.h>
/* Namespaces and mounts. */
#include <sched.h>
/* mount */
#include <sys/mount.h>
/* Users and processes. */
#include <unistd.h>
/* Output and directories. */
#include <stdio.h>
/* mkdir and chmod */
#include <sys/stat.h>
/* mkdtemp */
#include <stdlib.h>

static const char *const places[][2] = {
    {"/dev/pts", "ptmx"},  {"/dev/pts", "none"},  {"/dev", "null"},       {"/dev", "pts"},
    {"/dev", "fd"},        {"/proc", "uptime"},   {"/proc", "none"},      {"/proc", "self"},
    {"/proc/self", "comm"}, {"/proc/self/cwd", "file"}, {"/proc/sys/kernel", "none"},
};
#define PLACES (sizeof places / sizeof *places)

static const int hows[] = {
    O_RDONLY | O_CREAT, O_RDWR | O_CREAT, O_RDWR | O_CREAT | O_EXCL,
    O_RDWR | O_CREAT | O_NOFOLLOW, O_RDWR | O_CREAT | O_DIRECTORY,
    O_RDWR, O_RDWR | O_TRUNC,
};

static int error(long r) { return r < 0 ? errno : 0; }

static void opens(const char *path) {
    printf("  %s:", path);
    for (size_t i = 0; i < sizeof hows / sizeof *hows; i++) {
        int fd = open(path, hows[i] | O_NOCTTY, 0600);
        printf(" %d", error(fd));
        if (fd >= 0) close(fd);
    }
    printf("\n");
}

/* The path itself, by a link to its directory and by one to its name. */
static void each(void (*what)(const char *)) {
    for (size_t i = 0; i < PLACES; i++)
        for (int slash = 0; slash < 2; slash++) {
            const char *end = slash ? "/" : "";
            char path[64];
            sprintf(path, "%s/%s%s", places[i][0], places[i][1], end);
            what(path);
            sprintf(path, "d%zu/%s%s", i, places[i][1], end);
            what(path);
            sprintf(path, "n%zu%s", i, end);
            what(path);
        }
}

static void remounts(const char *path) {
    printf("  %s: %d", path, error(mount(NULL, path, NULL, MS_REMOUNT | MS_BIND, NULL)));
    printf(" %d\n", error(umount2(path, MNT_EXPIRE | MNT_FORCE)));
}

int main(void) {
    static const char *const mounts[] = {"/dev/pts", "/dev", "/proc"};
    char directory[] = "/tmp/links-XXXXXX";
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    if (!mkdtemp(directory) || chdir(directory)) return 2;
    int file = open("file", O_RDWR | O_CREAT, 0600);
    for (size_t i = 0; i < PLACES; i++) {
        char at[16], to[64];
        snprintf(at, sizeof at, "d%zu", i);
        if (symlink(places[i][0], at)) return 3;
        snprintf(at, sizeof at, "n%zu", i);
        snprintf(to, sizeof to, "%s/%s", places[i][0], places[i][1]);
        if (symlink(to, at)) return 3;
    }
    printf("opens\n");
    each(opens);
    printf("remounts\n");
    each(remounts);
    printf("read-only\n");
    symlink("/dev/pts", "link");
    printf("  link: %d\n", error(mount(NULL, "link", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    for (int i = 1; i < 3; i++)
        printf("  %s: %d\n", mounts[i], error(mount(NULL, mounts[i], NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)));
    each(opens);
    printf("a link to a read-only mount\n");
    mkdir("fixed", 0755);
    printf("  mount=%d\n", error(mount("tmpfs", "fixed", "tmpfs", MS_RDONLY, NULL)));
    symlink("fixed/new", "new");
    opens("new");
    opens("fixed/new");
    umount("fixed");
    close(file);
    return 0;
}
