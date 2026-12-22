/* The size of a tmpfs directory, which counts its names, and where it may be
   sought to; then /dev's, a devtmpfs's. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failed(long result) { return result < 0 ? errno : 0; }
static void sizes(const char *label) {
    struct stat top = {0}, a = {0}, b = {0};
    stat(".", &top);
    stat("a", &a);
    stat("b", &b);
    printf("%s: top=%ld a=%ld b=%ld\n", label, (long)top.st_size, (long)a.st_size, (long)b.st_size);
}
static void made(const char *path) { close(open(path, O_WRONLY | O_CREAT, 0600)); }

/* Whether /dev, open as `dir`, has the size and link count of what it lists:
   looked at until no other program changed it meanwhile. */
static void dev(const char *label, DIR *dir) {
    for (int tries = 0; tries < 200; tries++) {
        struct stat before, after, path;
        long names = 0, directories = 0;
        fstat(dirfd(dir), &before);
        rewinddir(dir);
        for (struct dirent *e; (e = readdir(dir));) {
            names++;
            directories += e->d_type == DT_DIR;
        }
        fstat(dirfd(dir), &after);
        stat("/dev", &path);
        if (before.st_size != after.st_size || before.st_nlink != after.st_nlink || path.st_size != after.st_size)
            continue;
        if (after.st_size != 20 * names || (long)after.st_nlink != directories) continue;
        printf("/dev %s: 20 for each entry, a link for each directory\n", label);
        return;
    }
    printf("/dev %s: another size or link count\n", label);
}

int main(void) {
    char base[] = "/tmp/directory-sizes-XXXXXX";
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || !mkdtemp(base) ||
        mount("none", base, "tmpfs", 0, NULL) || chdir(base)) {
        printf("setup: %d\n", errno);
        return 1;
    }
    sizes("empty");
    mkdir("a", 0755);
    mkdir("b", 0755);
    sizes("two directories");
    made("a/file");
    link("a/file", "a/a-second-and-longer-name");
    symlink("file", "a/link");
    mkfifo("a/fifo", 0600);
    sizes("four names");
    rename("a/link", "a/moved");
    sizes("renamed");
    rename("a/moved", "b/moved");
    sizes("moved");
    made("b/other");
    rename("b/other", "b/moved");
    sizes("replaced");
    syscall(SYS_renameat2, AT_FDCWD, "a/file", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    sizes("exchanged");
    syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    sizes("exchanged with a directory");
    syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    int unnamed = open("b", O_TMPFILE | O_RDWR, 0600);
    sizes("unnamed file");
    close(unnamed);

    int dir = open("b", O_RDONLY | O_DIRECTORY);
    printf("seek set=%ld\n", (long)lseek(dir, 1, SEEK_SET));
    for (int whence = SEEK_END; whence <= SEEK_HOLE + 1; whence++)
        printf("whence %d errno=%d\n", whence, failed(lseek(dir, 0, whence)));
    printf("before the start errno=%d\n", failed(lseek(dir, -2, SEEK_CUR)));
    printf("position=%ld\n", (long)lseek(dir, 0, SEEK_CUR));

    unlink("b/moved");
    sizes("unlinked");
    rmdir("b");
    struct stat gone;
    int result = failed(fstat(dir, &gone));
    printf("removed errno=%d size=%ld nlink=%d\n", result, (long)gone.st_size, (int)gone.st_nlink);
    sizes("removed");
    if (chdir("/")) return 2;
    umount2(base, MNT_DETACH);
    rmdir(base);

    DIR *devices = opendir("/dev");
    if (!devices) return 3;
    dev("at first", devices);
    made("/dev/directory-sizes-file");
    mkdir("/dev/directory-sizes", 0755);
    dev("with two more", devices);
    printf("moved=%d\n", failed(rename("/dev/directory-sizes-file", "/dev/directory-sizes/file")));
    dev("with one more", devices);
    printf("whence end errno=%d\n", failed(lseek(dirfd(devices), 0, SEEK_END)));
    unlink("/dev/directory-sizes/file");
    rmdir("/dev/directory-sizes");
    dev("at last", devices);
    return 0;
}
