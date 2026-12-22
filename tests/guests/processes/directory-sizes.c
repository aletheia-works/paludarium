/* The size of a tmpfs directory, which counts its names, and where it may be
   sought to. */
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
    return 0;
}
