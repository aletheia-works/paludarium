/* Names with bytes that are not ASCII, a '#' and control characters: the files
   of /proc that show the mounts and a task's name keep every byte but the ones
   each escapes. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define NAME "\xc3\xa9#\xff \\\x01"
#define SOURCE "so#\xc3\xa9\xff \x01"

/* The rest of the first line of `file` that has `from`, from there on, up to
   `to`: each byte that is not printable as its number. */
static void shown(const char *file, const char *from, const char *to) {
    static char text[65536];
    int fd = open(file, O_RDONLY);
    size_t n = 0;
    ssize_t got;
    while (n < sizeof text - 1 && (got = read(fd, text + n, sizeof text - 1 - n)) > 0) n += got;
    close(fd);
    text[n] = 0;
    char *at = strstr(text, from);
    char *end = at ? strstr(at, to) : NULL;
    if (!end) {
        printf("%s: no line\n", file);
        exit(1);
    }
    printf("%s: ", file);
    for (; at < end; at++) printf(*at >= 32 && *at < 127 ? "%c" : "<%02x>", (unsigned char)*at);
    printf("\n");
}
static void need(long r, const char *what) {
    if (r >= 0) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
int main(void) {
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount("none", "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mount("none", "/tmp", "tmpfs", 0, NULL), "tmp");
    need(mkdir("/tmp/names-" NAME, 0755), "mkdir");
    need(mount(SOURCE, "/tmp/names-" NAME, "tmpfs", 0, NULL), "mount");
    shown("/proc/self/mountinfo", "/tmp/names-", " rw");
    shown("/proc/self/mountinfo", "so\\043", " rw");
    shown("/proc/self/mounts", "so\\043", " rw");
    shown("/proc/self/mountstats", "device so\\043", "\n");
    need(prctl(PR_SET_NAME, "c" NAME "\n"), "name");
    shown("/proc/self/status", "Name:", "\nUmask");
    shown("/proc/self/comm", "c", "\n\n");
    shown("/proc/self/stat", "(c", ")");
    shown("/proc/self/sched", "c", " (");
    return 0;
}
