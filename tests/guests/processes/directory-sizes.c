/* The size of a tmpfs directory, which counts its names and takes no blocks,
   and where it may be sought to; then /dev's, a devtmpfs's. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
    printf("%s: top=%ld a=%ld b=%ld", label, (long)top.st_size, (long)a.st_size, (long)b.st_size);
    printf(" blocks=%ld %ld %ld\n", (long)top.st_blocks, (long)a.st_blocks, (long)b.st_blocks);
}
/* A symbolic link to `length` letters: past 127, tmpfs takes a page for it. */
static void link_blocks(int length) {
    char target[256];
    struct stat st = {0};
    memset(target, 'x', length);
    target[length] = 0;
    int made_ = failed(symlink(target, "link"));
    int found = failed(lstat("link", &st));
    printf("link of %d errno=%d %d size=%ld blocks=%ld\n", length, made_, found, (long)st.st_size,
           (long)st.st_blocks);
    unlink("link");
}
static void made(const char *path) { close(open(path, O_WRONLY | O_CREAT, 0600)); }

/* Whether /dev, open as `dir`, has the size and link count of what it lists,
   by its path and as the working directory, by an empty path, too: looked at
   until no other program changed it meanwhile. */
static void dev(const char *label, DIR *dir) {
    for (int tries = 0; tries < 200; tries++) {
        struct stat before, after, path, here;
        char extended[256] = {0};
        unsigned links;
        unsigned long long size, blocks;
        long names = 0, directories = 0;
        fstat(dirfd(dir), &before);
        rewinddir(dir);
        for (struct dirent *e; (e = readdir(dir));) {
            names++;
            directories += e->d_type == DT_DIR;
        }
        fstat(dirfd(dir), &after);
        stat("/dev", &path);
        if (fstatat(AT_FDCWD, "", &here, AT_EMPTY_PATH) ||
            syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, extended)) {
            printf("/dev %s: errno=%d\n", label, errno);
            return;
        }
        memcpy(&links, extended + 16, sizeof links); /* stx_nlink */
        memcpy(&size, extended + 40, sizeof size);   /* stx_size */
        memcpy(&blocks, extended + 48, sizeof blocks);
        if (here.st_size != after.st_size || here.st_nlink != after.st_nlink || (long)size != after.st_size ||
            links != after.st_nlink)
            continue;
        if (before.st_size != after.st_size || before.st_nlink != after.st_nlink || path.st_size != after.st_size)
            continue;
        if (after.st_size != 20 * names || (long)after.st_nlink != directories) continue;
        printf("/dev %s: 20 for each entry, a link for each directory, blocks=%ld %ld %ld %llu\n", label,
               (long)after.st_blocks, (long)path.st_blocks, (long)here.st_blocks, blocks);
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

    link_blocks(1);
    link_blocks(127);
    link_blocks(128);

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

    /* The machine's own /dev: only new names, which nothing else has. The two
       differ before the X's too, as a clock that stands still gives both the
       same letters. */
    DIR *devices = opendir("/dev");
    if (!devices || chdir("/dev")) return 3;
    dev("at first", devices);
    struct stat fd_link = {0};
    int fd_found = failed(lstat("/dev/fd", &fd_link));
    printf("/dev/fd errno=%d size=%ld blocks=%ld\n", fd_found, (long)fd_link.st_size, (long)fd_link.st_blocks);
    char file[] = "/dev/directory-sizes-file-XXXXXX", directory[] = "/dev/directory-sizes-in-XXXXXX", inside[64];
    int new = mkstemp(file);
    if (new < 0) {
        printf("file: %d\n", errno);
        return 4;
    }
    close(new);
    if (!mkdtemp(directory)) {
        printf("directory: %d\n", errno);
        unlink(file);
        return 5;
    }
    snprintf(inside, sizeof inside, "%s/file", directory);
    dev("with two more", devices);
    printf("moved=%d\n", failed(rename(file, inside)));
    dev("with one more", devices);
    printf("whence end errno=%d\n", failed(lseek(dirfd(devices), 0, SEEK_END)));

    /* From another mount of it, made while the directory is there. */
    char other[] = "/tmp/directory-sizes-XXXXXX";
    if (mkdtemp(other)) {
        printf("mounted=%d\n", failed(mount("none", other, "devtmpfs", 0, NULL)));
        printf("there=%d\n", failed(chdir(other)));
        dev("from another mount", devices);
    }
    unlink(inside);
    unlink(file);
    rmdir(directory);
    dev("at last", devices);
    if (chdir("/")) return 6;
    umount2(other, MNT_DETACH);
    rmdir(other);
    return 0;
}
