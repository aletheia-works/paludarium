/* A FIFO's open ends are its node's inode on Linux: fchmod and fchown of
 * an end change the mode and owner a stat of its name shows, and chmod and
 * chown by the name show in every open end. Once the name is gone, the ends
 * keep what they had, and a FIFO made again under the name starts afresh.
 * A pipe's ends, which no name holds, share one mode and owner. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static char path[64];

static void show(const char *what, int a, int b) {
    struct stat n = {0}, x, y;
    int named = stat(path, &n) == 0;
    fstat(a, &x);
    fstat(b, &y);
    unsigned mode = named ? n.st_mode & 07777 : 0;
    printf("%s: name %o %u:%u | end %o %u:%u | other end %o %u:%u\n", what, mode,
           n.st_uid, n.st_gid, x.st_mode & 07777, x.st_uid, x.st_gid, y.st_mode & 07777,
           y.st_uid, y.st_gid);
}

static void call(const char *what, int r) {
    int e = r < 0 ? errno : 0;
    printf("%s: %d errno %d\n", what, r, e);
}

int main(void) {
    char dir[] = "/tmp/fifo-modes-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    snprintf(path, sizeof path, "%s/node", dir);
    umask(0);
    mkfifo(path, 0644);
    int a = open(path, O_RDWR);
    int b = open(path, O_RDWR);
    show("made", a, b);
    call("fchmod 600", fchmod(a, 0600));
    show("after fchmod", a, b);
    call("chmod 640", chmod(path, 0640));
    show("after chmod", a, b);
    call("fchown 1000:1001", fchown(a, 1000, 1001));
    show("after fchown", a, b);
    call("chown 2000:2001", chown(path, 2000, 2001));
    show("after chown", a, b);
    call("fchmod 4755", fchmod(a, 04755));
    show("after setuid", a, b);
    call("fchown -1:3001", fchown(b, -1, 3001));
    show("after fchown group", a, b);
    call("fchmodat 711", fchmodat(AT_FDCWD, path, 0711, 0));
    show("after fchmodat", a, b);
    unlink(path);
    call("fchmod 604 removed", fchmod(a, 0604));
    show("removed", a, b);
    close(a);
    close(b);
    mkfifo(path, 0644);
    int c = open(path, O_RDWR);
    show("made again", c, c);
    close(c);
    unlink(path);
    rmdir(dir);
    int p[2];
    if (pipe(p)) return 1;
    call("pipe fchmod 640", fchmod(p[0], 0640));
    call("pipe fchown 4000:4001", fchown(p[1], 4000, 4001));
    struct stat r, w;
    fstat(p[0], &r);
    fstat(p[1], &w);
    printf("pipe: read %o %u:%u write %o %u:%u\n", r.st_mode & 07777, r.st_uid, r.st_gid,
           w.st_mode & 07777, w.st_uid, w.st_gid);
    return 0;
}
