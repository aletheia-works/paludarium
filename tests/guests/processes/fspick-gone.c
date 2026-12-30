/* What a context `fspick` gave does once the mount it was picked at is
   unmounted. Each line picks a tmpfs or a proc file system at one of two
   mounts of it, or at its only mount, unmounts the picked mount, plainly or
   with MNT_DETACH, and then asks the context to make the file system
   read-only, or to change an option of its own, or for a flag no
   reconfiguration takes, twice. It tells what each call gave, and what the
   mount that is left shows: its options and its superblock's in
   /proc/self/mountinfo, and whether a file can be made in it; and where only
   a directory opened on the picked mount is left of it, what `fstatfs` of
   that tells. Two lines at the end tell when a watch of a tmpfs's root hears
   that it is unmounted: at the unmount, or only once a context picked at it
   is closed. The mounts are in a mount namespace of the guest's own, under a tmpfs
   on /tmp. No ID is printed. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))
#define FSCONFIG 431
#define FSPICK 433
/* `FSCONFIG_SET_FLAG`, `FSCONFIG_SET_STRING`, `FSCONFIG_CMD_RECONFIGURE`. */
enum { SET_FLAG = 0, SET_STRING = 1, RECONFIGURE = 7 };

static int e(long got) { return got < 0 ? errno : 0; }

/* The options of the mount at `at` and of its superblock, or that there is
   none. */
static void shown(const char *at) {
    static char line[1024];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    const char *found = "no mount";
    static char said[512];
    while (f && fgets(line, sizeof line, f)) {
        char point[256], options[256], super[256];
        if (sscanf(line, "%*s %*s %*s %*s %255s %255s", point, options) != 2 || strcmp(point, at))
            continue;
        const char *rest = strstr(line, " - ");
        if (!rest || sscanf(rest, " - %*s %*s %255s", super) != 1) continue;
        snprintf(said, sizeof said, "%s / %s", options, super);
        found = said;
    }
    if (f) fclose(f);
    printf(" %s: %s", at + 5, found);
}

/* Whether a file can be made at `at`. */
static void made(const char *at) {
    char name[64];
    snprintf(name, sizeof name, "%s/f", at);
    int fd = open(name, O_CREAT | O_WRONLY, 0600);
    printf(" make=%d", e(fd));
    if (fd >= 0) close(fd);
    unlink(name);
}

static const struct { const char *name, *type, *key, *value; } asks[] = {
    {"tmpfs ro", "tmpfs", "ro", NULL},
    {"tmpfs size", "tmpfs", "size", "64k"},
    {"tmpfs mode", "tmpfs", "mode", "0700"},
    {"tmpfs unknown", "tmpfs", "bogus", "1"},
    {"tmpfs dirsync", "tmpfs", "dirsync", NULL},
    {"proc ro", "proc", "ro", NULL},
    {"proc hidepid", "proc", "hidepid", "2"},
};
/* Where the context is picked, and what else is there: a bind of the first
   mount at b. */
static const struct { const char *name; int bound, at_bind; } places[] = {
    {"only mount", 0, 0},
    {"first of two", 1, 0},
    {"bind of two", 1, 1},
};
static const struct { const char *name; int flags, again, held; } ends[] = {
    {"stays", -1, 0, 0},
    {"umount", 0, 0, 0},
    {"detach", MNT_DETACH, 0, 0},
    /* Another file system of the type is mounted where the first was. */
    {"umount, new there", 0, 1, 0},
    /* A directory opened on the picked mount is all that is left of it. */
    {"detach, held", MNT_DETACH, 0, 1},
};

static void one(int ask, int place, int end) {
    const char *a = "/tmp/a", *b = "/tmp/b";
    const char *picked = places[place].at_bind ? b : a, *left = places[place].at_bind ? a : b;
    printf("%s, %s, %s:", asks[ask].name, places[place].name, ends[end].name);
    int mounted = e(mount("none", a, asks[ask].type, 0, NULL));
    if (mounted) {
        printf(" mount=%d\n", mounted);
        return;
    }
    if (places[place].bound) printf(" bind=%d", e(mount(a, b, NULL, MS_BIND, NULL)));
    int context = syscall(FSPICK, AT_FDCWD, picked, 0);
    printf(" fspick=%d", e(context));
    int held = ends[end].held ? open(picked, O_RDONLY | O_DIRECTORY) : -1;
    if (ends[end].flags >= 0) printf(" umount=%d", e(umount2(picked, ends[end].flags)));
    if (ends[end].again) printf(" mount=%d", e(mount("none", picked, asks[ask].type, 0, NULL)));
    long set = asks[ask].value
        ? syscall(FSCONFIG, context, SET_STRING, asks[ask].key, asks[ask].value, 0)
        : syscall(FSCONFIG, context, SET_FLAG, asks[ask].key, NULL, 0);
    printf(" set=%d", e(set));
    printf(" reconfigure=%d", e(syscall(FSCONFIG, context, RECONFIGURE, NULL, NULL, 0)));
    printf(" again=%d", e(syscall(FSCONFIG, context, RECONFIGURE, NULL, NULL, 0)));
    close(context);
    if (held >= 0) {
        /* A tmpfs's blocks before come of the machine's memory. */
        struct statfs fs;
        if (fstatfs(held, &fs)) printf(" fstatfs=%d", errno);
        else printf(" held: %s%s", fs.f_flags & ST_RDONLY ? "ro" : "rw", fs.f_blocks == 16 ? ", 16 blocks" : "");
        close(held);
    }
    shown(a);
    shown(b);
    if (!strcmp(asks[ask].type, "tmpfs")) {
        struct stat st;
        if (places[place].bound || ends[end].flags < 0) {
            const char *there = ends[end].flags < 0 ? picked : left;
            made(there);
            printf(" mode=%o", stat(there, &st) ? 0 : (unsigned)st.st_mode & 07777);
        }
        if (ends[end].again) made(picked);
    }
    printf("\n");
    while (!umount2(b, MNT_DETACH)) {}
    while (!umount2(a, MNT_DETACH)) {}
}

/* What the watch `fd` has heard: each event's mask, or that there is none. */
static void heard(int fd, const char *when) {
    char events[1024];
    long n = read(fd, events, sizeof events);
    printf(" %s:", when);
    if (n <= 0) printf(" none");
    for (long at = 0; at < n;) {
        struct inotify_event *event = (struct inotify_event *)(events + at);
        printf(" %x", event->mask);
        at += sizeof *event + event->len;
    }
}

/* When a watch of a tmpfs's root hears of the unmount, with a context picked
   at the mount still open or with none. */
static void watched(int picks) {
    const char *a = "/tmp/a";
    printf("watch, %s:", picks ? "context open" : "no context");
    printf(" mount=%d", e(mount("none", a, "tmpfs", 0, NULL)));
    int watch = inotify_init1(IN_NONBLOCK);
    printf(" watch=%d", e(inotify_add_watch(watch, a, IN_CREATE)));
    int context = picks ? syscall(FSPICK, AT_FDCWD, a, 0) : -1;
    if (picks) printf(" fspick=%d", e(context));
    printf(" umount=%d", e(umount(a)));
    heard(watch, "then");
    if (picks) {
        close(context);
        heard(watch, "closed");
    }
    close(watch);
    printf("\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        mount("none", "/tmp", "tmpfs", 0, NULL) || mkdir("/tmp/a", 0755) || mkdir("/tmp/b", 0755)) {
        printf("setup: %d\n", errno);
        return 1;
    }
    for (int ask = 0; ask < COUNT(asks); ask++)
        for (int place = 0; place < COUNT(places); place++)
            for (int end = 0; end < COUNT(ends); end++) one(ask, place, end);
    watched(0);
    watched(1);
    return 0;
}
