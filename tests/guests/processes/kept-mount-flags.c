/* A descriptor of a file the kernel makes goes by the flags of the mount it
 * was opened on, wherever that is since: as it is mounted, remounted, moved,
 * covered and detached. Asked by an open of the descriptor's link, fstatfs and
 * the calls that change a file or ask for a write of it. Runs as root, in a
 * mount namespace of its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

static long answer(long r) { return r < 0 ? -(long)errno : r; }
static void done(const char *what, long r) {
    if (r >= 0) return;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static long opens(int fd, int flags) {
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    int opened = open(link, flags | O_NOCTTY | O_NONBLOCK);
    if (opened < 0) return -errno;
    close(opened);
    return 0;
}
/* The flags of statfs(2) that the mount calls here set; what a mount does with
   access times is the machine's. */
#define OWN (ST_RDONLY | ST_NOSUID | 4 /* nodev */ | 8 /* noexec */)

static void look(const char *state, int path, int file) {
    struct statfs fs;
    struct stat now;
    for (int i = 0; i < 2; i++) {
        int fd = i ? file : path;
        if (fd < 0) continue;
        long got = answer(fstatfs(fd, &fs));
        /* The mode stays what it is: the file is the machine's. */
        done("stat", fstat(fd, &now));
        mode_t mode = now.st_mode & 07777;
        long reads = opens(fd, O_RDONLY), writes = opens(fd, O_WRONLY);
        long asked = answer(syscall(439 /* faccessat2 */, fd, "", W_OK, AT_EMPTY_PATH));
        long moded = answer(i ? fchmod(fd, mode) : syscall(452 /* fchmodat2 */, fd, "", mode, AT_EMPTY_PATH));
        long timed = answer(syscall(SYS_utimensat, fd, i ? NULL : "", NULL, i ? 0 : AT_EMPTY_PATH));
        printf("  %s, %s: read %ld, write %ld, flags %ld %#lx, ask to write %ld, chmod %ld, times %ld\n", state,
               i ? "open" : "O_PATH", reads, writes, got, got ? 0 : (long)(fs.f_flags & OWN), asked, moded, timed);
    }
}

static void kind(const char *from, const char *name) {
    static const struct {
        const char *name;
        unsigned long flags;
    } sets[] = {{"nodev", MS_NODEV}, {"noexec and nosuid", MS_NOEXEC | MS_NOSUID}, {"read-only", MS_RDONLY}, {"no flags", 0}};
    for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
        char at[80];
        printf("%s of %s, %s\n", name, from, sets[i].name);
        done("bind", mount(from, "/tmp/kept/a", NULL, MS_BIND, NULL));
        /* The machine's own mount may have some. */
        done("no flags", mount(NULL, "/tmp/kept/a", NULL, MS_REMOUNT | MS_BIND, NULL));
        snprintf(at, sizeof at, "/tmp/kept/a/%s", name);
        int path = open(at, O_PATH), file = open(at, O_RDONLY | O_NOCTTY | O_NONBLOCK);
        done("O_PATH", path);
        look("bound", path, file);
        done("remount", mount(NULL, "/tmp/kept/a", NULL, MS_REMOUNT | MS_BIND | sets[i].flags, NULL));
        look("remounted", path, file);
        done("cover", mount("cover", "/tmp/kept/a", "tmpfs", 0, NULL));
        look("covered", path, file);
        done("uncover", umount2("/tmp/kept/a", 0));
        done("move", mount("/tmp/kept/a", "/tmp/kept/b", NULL, MS_MOVE, NULL));
        look("moved", path, file);
        done("another at its place", mount(from, "/tmp/kept/a", NULL, MS_BIND, NULL));
        look("another at its place", path, file);
        done("umount", umount2("/tmp/kept/a", 0));
        done("detach", umount2("/tmp/kept/b", MNT_DETACH));
        look("detached", path, file);
        done("another once detached", mount(from, "/tmp/kept/b", NULL, MS_BIND, NULL));
        look("detached, another at its place", path, file);
        done("umount", umount2("/tmp/kept/b", 0));
        close(path);
        close(file);
    }
}

int main(void) {
    done("unshare", unshare(CLONE_NEWNS));
    done("private", mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    mkdir("/tmp/kept", 0755);
    done("tmpfs", mount("kept", "/tmp/kept", "tmpfs", 0, NULL));
    mkdir("/tmp/kept/a", 0755);
    mkdir("/tmp/kept/b", 0755);
    kind("/dev/pts", "ptmx");
    kind("/dev", "null");
    kind("/proc", "version");
    kind("/proc/sys/kernel", "hostname");
    done("umount", umount2("/tmp/kept", MNT_DETACH));
    rmdir("/tmp/kept");
    puts("the end");
    return 0;
}
