// What changes a directory's modification time, and a file's: each name made, removed, renamed or linked in the
// directory, as shmem_mknod, shmem_link, shmem_unlink and simple_rename_timestamp do it, and each truncation or
// allocation of the file on a tmpfs (shmem_setattr, shmem_fallocate).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { LONG_AGO = 1000 };

static void calm(const char *name) {
    struct timespec times[2] = {{LONG_AGO, 0}, {LONG_AGO, 0}};
    if (access(name, F_OK) == 0) utimensat(AT_FDCWD, name, times, 0);
}
static const char *changed(const char *name) {
    struct stat s;
    if (stat(name, &s) != 0) return "gone";
    if (s.st_mtim.tv_sec == LONG_AGO) return "as it was";
    long ago = time(NULL) - s.st_mtim.tv_sec;
    return ago >= -1 && ago < 100 ? "now" : "another";
}
static const char *const watched[] = {".", "a", "b", "a/d", "b/d", "f"};
enum { WATCHED = sizeof watched / sizeof *watched };
static void before(void) {
    for (int i = 0; i < WATCHED; i++) calm(watched[i]);
    errno = 0;
}
static void after(const char *what, long result) {
    int error = result < 0 ? errno : 0;
    printf("%s: %s", what, error ? strerror(error) : "done");
    for (int i = 0; i < WATCHED; i++) {
        const char *how = changed(watched[i]);
        if (strcmp(how, "gone") && strcmp(how, "as it was")) printf(", %s %s", watched[i], how);
    }
    printf("\n");
}
#define ROW(call) (before(), after(#call, (long)(call)))

static int made(const char *name, int flags) {
    int fd = open(name, flags, 0644);
    if (fd >= 0) close(fd);
    return fd < 0 ? -1 : 0;
}
static int bound(const char *name) {
    struct sockaddr_un to = {.sun_family = AF_UNIX};
    strcpy(to.sun_path, name);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int result = bind(fd, (struct sockaddr *)&to, sizeof to);
    int error = errno;
    close(fd);
    errno = error;
    return result;
}
static int named(const char *directory, const char *name) {
    char path[64];
    int fd = open(directory, O_TMPFILE | O_RDWR, 0644);
    if (fd < 0) return -1;
    sprintf(path, "/proc/self/fd/%d", fd);
    int result = linkat(AT_FDCWD, path, AT_FDCWD, name, AT_SYMLINK_FOLLOW);
    close(fd);
    return result;
}
static long moved(const char *from, const char *to, unsigned flags) {
    return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, flags);
}

static void directories(void) {
    ROW(mkdir("a", 0755));
    ROW(mkdir("b", 0755));
    ROW(mkdir("a/d", 0755));
    ROW(mkdir("a/d", 0755));
    ROW(mkdir("a/d/e", 0755));
    ROW(rmdir("a/d"));
    ROW(rmdir("a/d/e"));
    ROW(made("a/one", O_CREAT | O_WRONLY));
    ROW(made("a/one", O_CREAT | O_WRONLY));
    ROW(made("a/one", O_TRUNC | O_WRONLY));
    ROW(made("a/one", O_CREAT | O_EXCL | O_WRONLY));
    ROW(made("a/none", O_WRONLY));
    ROW(link("a/one", "b/one"));
    ROW(link("a/one", "b/one"));
    ROW(rename("a/one", "b/one"));
    ROW(symlink("nowhere", "a/link"));
    ROW(mknod("a/fifo", S_IFIFO | 0600, 0));
    ROW(bound("a/socket"));
    ROW(bound("a/socket"));
    ROW(made("a", O_TMPFILE | O_RDWR));
    ROW(named("a", "b/named"));
    ROW(rename("a/one", "a/two"));
    ROW(rename("a/two", "b/two"));
    ROW(rename("b/two", "b/one"));
    ROW(rename("a/two", "b/two"));
    ROW(moved("a/link", "b/named", 1));
    ROW(moved("a/link", "b/none", 2));
    ROW(moved("a/link", "b/named", 2));
    ROW(moved("b/named", "b/one", 2));
    ROW(rename("a/d", "b/d"));
    ROW(mkdir("a/d", 0700));
    ROW(rename("b/d", "a/d"));
    ROW(rename("a/d", "a/d/e"));
    ROW(chmod("a", 0700));
    ROW(unlink("b/none"));
    ROW(unlink("a/fifo"));
    ROW(unlink("a/socket"));
    ROW(unlink("a/link"));
    ROW(unlink("b/one"));
    ROW(unlink("b/named"));
    ROW(unlink("b/two"));
    ROW(rmdir("a/d"));
    ROW(rmdir("a"));
    ROW(rmdir("b"));
}
static void files(void) {
    int f = open("f", O_CREAT | O_RDWR, 0644);
    ROW(ftruncate(f, 0));
    ROW(truncate("f", 0));
    ROW(ftruncate(f, 100));
    ROW(ftruncate(f, 100));
    ROW(truncate("f", 100));
    ROW(truncate("f", 200));
    ROW(pwrite(f, "a", 1, 0));
    ROW(pwrite(f, "a", 0, 0));
    ROW(truncate("f", 200));
    ROW(truncate("f", 100));
    ROW(made("f", O_TRUNC | O_WRONLY));
    ROW(made("f", O_TRUNC | O_WRONLY));
    ROW(fallocate(f, 0, 0, 100));
    ROW(fallocate(f, 0, 0, 100));
    ROW(fallocate(f, FALLOC_FL_KEEP_SIZE, 0, 5000));
    ROW(fallocate(f, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0, 50));
    ROW(fallocate(f, 0, 0, 0));
    ROW(link("f", "g"));
    ROW(rename("f", "h"));
    ROW(rename("h", "f"));
    ROW(unlink("g"));
    close(f);
    ROW(unlink("f"));
}

int main(void) {
    char root[] = "/tmp/modification-times";
    mkdir(root, 0755);
    if (chdir(root) != 0) return 1;
    printf("where it runs\n");
    directories();
    if (unshare(CLONE_NEWNS) != 0 || mount("none", root, "tmpfs", 0, NULL) != 0) {
        printf("no tmpfs: %s\n", strerror(errno));
        return 1;
    }
    if (chdir(root) != 0) return 1;
    printf("a tmpfs\n");
    directories();
    files();
    if (chdir("/") != 0) return 1;
    umount(root);
    rmdir(root);
    return 0;
}
