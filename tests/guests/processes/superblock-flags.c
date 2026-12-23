/* The flags of a superblock (sync, mand, dirsync, lazytime, ro) as statfs's
   f_flags and mountinfo show them: given to mount, to a remount, to a bind of
   the mount and through fsconfig, for each file system type mount makes a new
   superblock of. The machine's own mounts are never changed. */
#define _GNU_SOURCE
/* Mounts. */
#include <sys/mount.h>
#define BOTH (MS_SYNCHRONOUS | MS_MANDLOCK)
/* The calls that have no function. */
#include <sys/syscall.h>
#define SET_FLAG 0
#define CREATE 6
#define RECONFIGURE 7
/* What a mount shows of itself. */
#include <sys/vfs.h>
/* A child, and the namespaces it is in. */
#include <unistd.h>
#include <sched.h>
/* Its end. */
#include <sys/wait.h>
/* The places. */
#include <errno.h>
#include <fcntl.h>
/* Making them. */
#include <sys/stat.h>
/* The rows. */
#include <string.h>
#include <stdio.h>
/* Their name. */
#include <stdlib.h>

static char base[] = "/tmp/superblock-flags-XXXXXX", one[64], two[64];

static int failed(long r) { return r < 0 ? errno : 0; }
/* What statfs and fstatfs tell of place, and its line in mountinfo: the
   mount's options, then the type and the superblock's. */
static void show(const char *label, const char *place, int result) {
    struct statfs named = {0}, opened = {0};
    int r = failed(statfs(place, &named));
    int fd = open(place, O_RDONLY | O_DIRECTORY);
    int s = failed(fstatfs(fd, &opened));
    if (fd >= 0) close(fd);
    printf("  %s: %d statfs=%d %lx fstatfs=%d %lx", label, result, r, (long)named.f_flags, s, (long)opened.f_flags);
    char line[1024], last[600] = "not there";
    FILE *lines = fopen("/proc/self/mountinfo", "r");
    while (lines && fgets(line, sizeof line, lines)) {
        char at[256], options[128], *kind = strstr(line, " - ");
        if (!kind || sscanf(line, "%*d %*d %*s %*s %255s %127s", at, options) != 2 || strcmp(at, place)) continue;
        kind[strcspn(kind, "\n")] = 0;
        snprintf(last, sizeof last, "%s%.300s", options, kind);
    }
    if (lines) fclose(lines);
    printf(" %s\n", last);
}
static int remounted(const char *place, unsigned long flags) {
    return failed(mount(NULL, place, NULL, MS_REMOUNT | flags, NULL));
}
/* A new mount with flags, and what a remount and a bind of it change. */
static void through_mount(unsigned long flags, const char *type) {
    int r = failed(mount("none", one, type, flags, NULL));
    show("mounted", one, r);
    if (r) return;
    show("bind", two, failed(mount(one, two, NULL, MS_BIND, NULL)));
    show("remount", one, remounted(one, 0));
    show("remount sync, mand", one, remounted(one, BOTH));
    show("the bind", two, 0);
    show("the bind nosuid", two, remounted(two, MS_BIND | MS_NOSUID));
    show("remount lazytime", two, remounted(two, MS_LAZYTIME));
    show("the first", one, 0);
}
/* A new mount whose context was given key. */
static void through_context(const char *type, const char *key) {
    int fs = syscall(SYS_fsopen, type, 0);
    printf("  fsopen=%d", failed(fs));
    printf(" set=%d", failed(syscall(SYS_fsconfig, fs, SET_FLAG, key, NULL, 0)));
    printf(" create=%d", failed(syscall(SYS_fsconfig, fs, CREATE, NULL, NULL, 0)));
    int at = syscall(SYS_fsmount, fs, 0, 0);
    printf(" fsmount=%d", failed(at));
    struct statfs detached = {0};
    int r = failed(fstatfs(at, &detached));
    printf(" fstatfs=%d %lx\n", r, (long)detached.f_flags);
    show("moved", one, failed(syscall(SYS_move_mount, at, "", AT_FDCWD, one, 4)));
    int again = failed(syscall(SYS_fsconfig, fs, SET_FLAG, "mand", NULL, 0));
    printf("  set mand=%d", again);
    printf(" reconfigure=%d\n", failed(syscall(SYS_fsconfig, fs, RECONFIGURE, NULL, NULL, 0)));
    show("then", one, 0);
    /* The flags named before are named still, and no longer set. */
    printf("  reconfigure=%d\n", failed(syscall(SYS_fsconfig, fs, RECONFIGURE, NULL, NULL, 0)));
    show("again", one, 0);
}
/* In mounts of its own, and in a new network namespace, whose sysfs is new. */
static void alone(unsigned long flags, const char *key, const char *type, const char *label) {
    printf("%s, %s\n", type, label);
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (unshare(CLONE_NEWNS | CLONE_NEWNET)) _exit(1);
        if (key) through_context(type, key);
        else through_mount(flags, type);
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    if (status) printf("  ended %x\n", status);
}
int main(void) {
    static const char *const types[] = {"tmpfs", "proc", "sysfs", "bpf"};
    static const struct {
        unsigned long flags;
        const char *label;
    } given[] = {
        {0, "nothing"},
        {MS_SYNCHRONOUS, "sync"},
        {MS_MANDLOCK, "mand"},
        {MS_DIRSYNC, "dirsync"},
        {MS_LAZYTIME, "lazytime"},
        {BOTH | MS_RDONLY, "sync, mand, ro"},
    };
    static const char *const keys[] = {"sync", "dirsync", "nomand", "ro"};
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || !mkdtemp(base)) return 1;
    snprintf(one, sizeof one, "%s/one", base);
    snprintf(two, sizeof two, "%s/two", base);
    if (mount("none", base, "tmpfs", 0, NULL)) return 1;
    mkdir(one, 0755);
    mkdir(two, 0755);
    for (unsigned t = 0; t < sizeof types / sizeof *types; t++) {
        for (unsigned i = 0; i < sizeof given / sizeof *given; i++) alone(given[i].flags, NULL, types[t], given[i].label);
        for (unsigned i = 0; i < sizeof keys / sizeof *keys; i++) alone(0, keys[i], types[t], keys[i]);
    }
    umount2(base, MNT_DETACH);
    rmdir(base);
    return 0;
}
