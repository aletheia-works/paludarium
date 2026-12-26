/* A bind mount whose source is removed: its place is still found, told of by
   `stat` and taken away. Linux keeps the file too, of which only what the
   emulator has as well is asked here (docs/guide/limitations.md). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define T "/tmp/bind-source"

static int e(long r) { return r < 0 ? errno : 0; }
static void need(long r, const char *what) {
    if (r >= 0) return;
    printf("%s: %s\n", what, strerror(errno));
    fflush(stdout);
    _exit(1);
}
static void make(const char *path, int directory) {
    if (directory) {
        need(mkdir(path, 0755), path);
        return;
    }
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, path);
    need(write(fd, "text", 4), path);
    close(fd);
}
/* The root of the mount at `place`, by mountinfo and by `statmount`. */
static void roots(const char *place) {
    static char line[4096], buffer[4096];
    char root[512], at[256];
    unsigned long wide[32] = {0};
    FILE *f = fopen("/proc/self/mountinfo", "r");
    need(f ? 0 : -1, "mountinfo");
    printf(" root");
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %511s %255s", root, at) == 2 && !strcmp(at, place)) printf("[%s]", root);
    fclose(f);
    /* `struct statx` has the unique mount ID (STATX_MNT_ID_UNIQUE) at 144. */
    int r = e(syscall(SYS_statx, AT_FDCWD, place, 0, 0x4000, wide));
    /* struct mnt_id_req, for STATMOUNT_MNT_ROOT; `mnt_root` is at 104 and
       the strings start at 512. */
    unsigned long ask[3] = {24, wide[18], 0x8};
    long got = syscall(457, ask, buffer, sizeof buffer, 0);
    unsigned offset;
    memcpy(&offset, buffer + 104, sizeof offset);
    printf(" statx=%d statmount=%d[%s];", r, e(got), got < 0 ? "" : buffer + 512 + offset);
}
static void look(const char *when, const char *place, ino_t was) {
    struct stat s = {0};
    struct statfs f;
    printf(" %s: stat=%d", when, e(stat(place, &s)));
    printf(" same=%d links=%d mode=%o owner=%d:%d", s.st_ino == was, S_ISDIR(s.st_mode) ? s.st_nlink != 0 : (int)s.st_nlink, s.st_mode, (int)s.st_uid, (int)s.st_gid);
    printf(" size=%d", S_ISDIR(s.st_mode) ? 0 : (int)s.st_size);
    printf(" statfs=%d", e(statfs(place, &f)));
    printf(" access=%d;", e(access(place, R_OK)));
}
/* What a directory that is gone gives for the names in it, or a file. */
static void below(const char *place) {
    char name[128];
    struct stat s;
    snprintf(name, sizeof name, "%s/in", place);
    printf(" below: stat=%d", e(stat(name, &s)));
    printf(" mkdir=%d", e(mkdir(name, 0755)));
    printf(" symlink=%d", e(symlink("x", name)));
    int fd = open(name, O_CREAT | O_WRONLY, 0644);
    printf(" create=%d;", e(fd));
    if (fd >= 0) close(fd);
}
static void one(const char *of, int directory, int parent, int linked) {
    char source[128], other[128], dir[128];
    const char *place = T "/to", *kind = directory ? "directory" : "file";
    struct stat s;
    snprintf(dir, sizeof dir, "%s/dir", of);
    snprintf(source, sizeof source, "%s/src", dir);
    snprintf(other, sizeof other, "%s/other", of);
    make(dir, 1);
    make(source, directory);
    make(place, directory);
    printf("%s, %s%s%s:", strcmp(of, T) ? "root" : "tmpfs", kind, parent ? " and its parent" : "", linked ? ", another link" : "");
    printf(" bind=%d", e(mount(source, place, NULL, MS_BIND, NULL)));
    need(stat(source, &s), "source");
    if (linked) need(link(source, other), "link");
    /* It is told of as it was when it went, not when it was bound. */
    need(chown(source, 1000, 1001), "chown");
    need(chmod(source, 0700), "chmod");
    printf(" remove=%d", e(directory ? rmdir(source) : unlink(source)));
    if (parent) printf(" parent=%d", e(rmdir(dir)));
    look("gone", place, s.st_ino);
    roots(place);
    below(place);
    printf(" rmdir=%d", e(rmdir(place)));
    printf(" unlink=%d", e(unlink(place)));
    printf(" rename=%d", e(rename(place, T "/away")));
    printf(" over=%d", e(mount(directory ? T "/cover" : T "/cover-file", place, NULL, MS_BIND, NULL)));
    printf(" tmpfs=%d", e(mount("none", place, "tmpfs", 0, NULL)));
    printf(" proc=%d", e(mount("none", place, "proc", 0, NULL)));
    printf(" move=%d", e(mount(T "/cover", place, NULL, MS_MOVE, NULL)));
    printf(" move file=%d", e(mount(T "/cover-file", place, NULL, MS_MOVE, NULL)));
    printf(" remount=%d", e(mount(NULL, place, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL)));
    if (directory) {
        printf(" chdir=%d", e(chdir(place)));
        printf(" busy=%d", e(umount2(place, 0)));
        need(chdir("/"), "chdir");
    }
    printf(" umount=%d", e(umount2(place, 0)));
    printf(" again=%d", e(umount2(place, 0)));
    look("after", place, s.st_ino);
    printf("\n");
    need(directory ? rmdir(place) : unlink(place), "place");
    if (linked) need(unlink(other), "other");
    if (!parent) need(rmdir(dir), "dir");
}
/* Another file has the source's name for a while: the mount is of the first. */
static void another(const char *of, int directory, int replaces) {
    char source[128], next[128];
    const char *place = T "/to";
    struct stat s;
    snprintf(source, sizeof source, "%s/src", of);
    snprintf(next, sizeof next, "%s/next", of);
    make(source, directory);
    make(place, directory);
    printf("%s, %s, %s:", strcmp(of, T) ? "root" : "tmpfs", directory ? "directory" : "file", replaces ? "replaced" : "made again");
    printf(" bind=%d", e(mount(source, place, NULL, MS_BIND, NULL)));
    need(stat(source, &s), "source");
    need(chmod(source, 0700), "chmod");
    if (!replaces) printf(" remove=%d", e(directory ? rmdir(source) : unlink(source)));
    make(replaces ? next : source, directory);
    if (replaces) printf(" rename=%d", e(rename(next, source)));
    need(chmod(source, 0711), "chmod");
    printf(" remove=%d", e(directory ? rmdir(source) : unlink(source)));
    look("gone", place, s.st_ino);
    roots(place);
    printf(" umount=%d\n", e(umount2(place, 0)));
    need(directory ? rmdir(place) : unlink(place), "place");
}
/* The source is renamed to itself, or gets its name back from another link:
   the mount is of it all along, with what changes before it is removed. Or the
   other link goes last, and a new file has the name for a while, which may get
   the number of the first one. */
static void itself(const char *of, int linked) {
    char source[128], other[128];
    const char *place = T "/to";
    struct stat s;
    snprintf(source, sizeof source, "%s/src", of);
    snprintf(other, sizeof other, "%s/other", of);
    make(source, 0);
    make(place, 0);
    printf("%s, %s:", strcmp(of, T) ? "root" : "tmpfs", linked == 2 ? "removed by another link" : linked ? "linked again" : "renamed to itself");
    printf(" bind=%d", e(mount(source, place, NULL, MS_BIND, NULL)));
    need(stat(source, &s), "source");
    if (linked) {
        printf(" link=%d", e(link(source, other)));
        printf(" remove=%d", e(unlink(source)));
        if (linked == 1) printf(" link=%d", e(link(other, source)));
    } else {
        printf(" rename=%d", e(rename(source, source)));
    }
    need(chmod(linked == 2 ? other : source, 0711), "chmod");
    printf(" remove=%d", e(unlink(linked == 2 ? other : source)));
    if (linked == 2) {
        make(source, 0);
        need(chmod(source, 0640), "chmod");
        printf(" remove=%d", e(unlink(source)));
    }
    look("gone", place, s.st_ino);
    roots(place);
    printf(" umount=%d\n", e(umount2(place, 0)));
    if (linked == 1) need(unlink(other), "other");
    need(unlink(place), "place");
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(mkdir(T, 0755), T);
    need(mkdir(T "-root", 0755), T "-root");
    pid_t child = fork();
    if (child == 0) {
        need(unshare(CLONE_NEWNS), "unshare");
        need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
        need(mount("none", T, "tmpfs", 0, NULL), "tmpfs");
        make(T "/cover", 1);
        make(T "/cover-file", 0);
        /* Mounts, for a move too. */
        need(mount(T "/cover", T "/cover", NULL, MS_BIND, NULL), "cover");
        need(mount(T "/cover-file", T "/cover-file", NULL, MS_BIND, NULL), "cover-file");
        for (int root = 0; root < 2; root++)
            for (int parent = 0; parent < 2; parent++) {
                const char *of = root ? T "-root" : T;
                one(of, 0, parent, 0);
                one(of, 0, parent, 1);
                one(of, 1, parent, 0);
            }
        for (int row = 0; row < 8; row++) another(row & 4 ? T "-root" : T, row & 1, row & 2);
        for (int row = 0; row < 6; row++) itself(row > 2 ? T "-root" : T, row % 3);
        printf("end\n");
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "wait");
    printf("status=%x rmdir=%d", status, e(rmdir(T)));
    printf(" %d\n", e(rmdir(T "-root")));
    return status != 0;
}
