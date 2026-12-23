/* Mounts of sysfs (mount -t sysfs, fsopen): their options, the places they
   take, the one superblock of each network namespace, what a user namespace
   may mount, and chmod in it. Each result is 0 or the errno. The superblock
   of the machine's own /sys is never changed. */
#define _GNU_SOURCE
/* Mounts. */
#include <sys/mount.h>
#define SAFE (MS_NOSUID | MS_NODEV | MS_NOEXEC)
/* The calls that have no function. */
#include <sys/syscall.h>
#define FSMOUNT_NAMESPACE 2
/* What a mount shows of itself. */
#include <sys/vfs.h>
/* A child, and the namespaces it is in. */
#include <unistd.h>
#include <sched.h>
/* Its end. */
#include <sys/wait.h>
/* The files in a mount, and their modes. */
#include <errno.h>
#include <fcntl.h>
/* What stat tells. */
#include <sys/stat.h>
/* The rows. */
#include <string.h>
#include <stdio.h>
/* The place they are about. */
#include <stdlib.h>

static char base[] = "/tmp/sysfs-mount-XXXXXX", one[64], two[64];

static int failed(long r) { return r < 0 ? errno : 0; }
/* The options, the source and the superblock's options of the last mount on
   place, which mountinfo has for it. */
static void info(const char *place) {
    char line[1024], last[600] = "not there";
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f && fgets(line, sizeof line, f)) {
        char root[128], at[256], options[128], *kind = strstr(line, " - ");
        if (!kind || sscanf(line, "%*d %*d %*s %127s %255s %127s", root, at, options) != 3) continue;
        if (strcmp(at, place)) continue;
        kind[strcspn(kind, "\n")] = 0;
        snprintf(last, sizeof last, "%s %s%.300s", root, options, kind);
    }
    if (f) fclose(f);
    printf("  %s\n", last);
}
static void show(const char *place) {
    struct stat st = {0}, own = {0};
    struct statfs fs = {0};
    int s = failed(stat(place, &st));
    stat("/sys", &own);
    int t = failed(statfs(place, &fs));
    printf("  stat=%d mode=%o ino=%ld uid=%d of-sys=%d statfs=%d type=%lx flags=%lx\n", s, st.st_mode,
           (long)st.st_ino, (int)st.st_uid, st.st_dev == own.st_dev, t, (long)fs.f_type, (long)fs.f_flags);
    info(place);
}
static int mounted(const char *source, const char *place, unsigned long flags, const char *data) {
    return failed(mount(source, place, "sysfs", flags, data));
}
static void once(const char *label, const char *source, unsigned long flags, const char *data) {
    int r = mounted(source, one, flags, data);
    printf("%s: %d\n", label, r);
    if (r) return;
    show(one);
    printf("  umount=%d\n", failed(umount2(one, 0)));
}
static void uses(const char *label, const char *dir) {
    char path[256];
    printf("%s:", label);
    snprintf(path, sizeof path, "%s/new", dir);
    printf(" mkdir=%d", failed(mkdir(path, 0755)));
    printf(" create=%d", failed(open(path, O_CREAT | O_WRONLY, 0644)));
    snprintf(path, sizeof path, "%s/kernel", dir);
    printf(" rmdir=%d", failed(rmdir(path)));
    printf(" chmod=%d", failed(chmod(path, 0755)));
    snprintf(path, sizeof path, "%s/devices/system/cpu/online", dir);
    int fd = open(path, O_RDONLY);
    char c = 0;
    ssize_t n = read(fd, &c, 1);
    printf(" read=%zd digit=%d\n", n, c == '0');
    close(fd);
}
static void messages(int fd) {
    char text[256];
    ssize_t n;
    while ((n = read(fd, text, sizeof text - 1)) > 0) {
        text[n] = 0;
        printf("  log: %s", text);
    }
}
/* A proc file system too says why it may not be mounted. */
static void proc_context(unsigned long attributes) {
    int fs = syscall(SYS_fsopen, "proc", 1);
    printf("proc: fsopen=%d", failed(fs));
    if (fs < 0) {
        printf("\n");
        return;
    }
    printf(" create=%d", failed(syscall(SYS_fsconfig, fs, 6, NULL, NULL, 0)));
    int at = syscall(SYS_fsmount, fs, 1, attributes);
    printf(" fsmount=%d\n", failed(at));
    messages(fs);
    if (at >= 0) close(at);
    close(fs);
}
static void context(const char *label, unsigned command, const char *key, const char *value, unsigned long attributes) {
    int fs = syscall(SYS_fsopen, "sysfs", 1);
    printf("%s: fsopen=%d", label, failed(fs));
    if (fs < 0) {
        printf("\n");
        return;
    }
    if (key) printf(" set=%d", failed(syscall(SYS_fsconfig, fs, command, key, value, 0)));
    printf(" create=%d", failed(syscall(SYS_fsconfig, fs, 6, NULL, NULL, 0)));
    int at = syscall(SYS_fsmount, fs, 1, attributes);
    printf(" fsmount=%d", failed(at));
    int moved = at < 0 ? -1 : failed(syscall(SYS_move_mount, at, "", AT_FDCWD, one, 4));
    printf(" move=%d", moved);
    if (at >= 0) printf(" bogus=%d", failed(syscall(SYS_fsconfig, fs, 0, "bogus", NULL, 0)));
    printf("\n");
    messages(fs);
    if (!moved) {
        show(one);
        umount2(one, MNT_DETACH);
    }
    if (at >= 0) close(at);
    close(fs);
}
static void put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (write(fd, text, strlen(text)) < 0) printf("%s: %d\n", path, errno);
    close(fd);
}
static void remounts(const char *flags, unsigned long superblock) {
    printf("remount %s: %d\n", flags, failed(mount(NULL, one, NULL, MS_REMOUNT | superblock, NULL)));
    show(one);
    show(two);
}
/* The mounts of a network namespace of its own, whose superblock is new. */
static void network(void) {
    printf("first read-only: %d\n", mounted("s", one, MS_RDONLY, NULL));
    printf("then not: %d\n", mounted("s", two, 0, NULL));
    show(one);
    show(two);
    remounts("rw", 0);
    printf("its own: %d\n", mounted("s", two, 0, NULL));
    remounts("ro", MS_RDONLY);
    uses("read-only", two);
    printf("remount bogus: %d\n", failed(mount(NULL, one, NULL, MS_REMOUNT, "bogus")));
    remounts("rw", 0);
    remounts("bind,ro", MS_BIND | MS_RDONLY);
    uses("first", one);
    uses("second", two);
}
static void user(void) {
    once("plain", "s", 0, NULL);
    once("safe", "s", SAFE, NULL);
    once("noatime", "s", SAFE | MS_NOATIME, NULL);
    once("bogus", "s", SAFE, "bogus");
    context("context", 0, NULL, NULL, 0);
    context("context, noatime", 0, NULL, NULL, 0x10);
    proc_context(0x10);
    if (mounted("s", one, SAFE, NULL)) return;
    uses("in it", one);
    printf("remount ro: %d\n", failed(mount(NULL, one, NULL, MS_REMOUNT | SAFE | MS_RDONLY, NULL)));
    printf("remount bind,ro: %d\n", failed(mount(NULL, one, NULL, MS_REMOUNT | MS_BIND | SAFE | MS_RDONLY, NULL)));
    show(one);
}
/* f in a child in new namespaces, with cover hidden by a tmpfs first. */
static void within(const char *label, int namespaces, const char *cover, void (*f)(void)) {
    printf("== %s\n", label);
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (cover) {
            unshare(CLONE_NEWNS);
            printf("cover: %d\n", failed(mount("none", cover, "tmpfs", 0, NULL)));
        }
        printf("unshare: %d\n", failed(unshare(namespaces)));
        if (namespaces & CLONE_NEWUSER) {
            put("/proc/self/setgroups", "deny");
            put("/proc/self/uid_map", "0 0 1");
            put("/proc/self/gid_map", "0 0 1");
        }
        f();
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("ended %x\n", status);
}
static void nobody(void) {
    printf("setresuid: %d\n", failed(setresuid(65534, 65534, 65534)));
    chmod(base, 0755);
    once("nobody", "s", SAFE, NULL);
    printf("chmod: %d\n", failed(chmod("/sys/devices/system", 0700)));
}
/* What chmod, chown and utimensat change of a directory, which another mount
   shows too; it is put back. */
static void attributes(void) {
    char path[256];
    struct stat was, st;
    struct timespec times[2] = {{1000000000, 0}, {1100000000, 0}};
    printf("== attributes\n");
    if (mounted("s", one, 0, NULL)) return;
    snprintf(path, sizeof path, "%s/devices/system", one);
    int fd = open("/sys/devices/system", O_RDONLY | O_DIRECTORY);
    printf("stat: %d %o\n", failed(stat(path, &was)), was.st_mode);
    printf("chmod: %d\n", failed(chmod(path, 0711)));
    printf("chown: %d\n", failed(chown(path, 1, 2)));
    printf("utimensat: %d\n", failed(utimensat(AT_FDCWD, path, times, 0)));
    fstat(fd, &st);
    printf("in /sys: %o %d %d %ld\n", st.st_mode, (int)st.st_uid, (int)st.st_gid, (long)st.st_mtime);
    printf("fchmod: %d\n", failed(fchmod(fd, 0755)));
    printf("fchown: %d\n", failed(fchown(fd, 0, 0)));
    times[0] = was.st_atim;
    times[1] = was.st_mtim;
    printf("futimens: %d\n", failed(futimens(fd, times)));
    stat(path, &st);
    printf("back: %o %d %d %d\n", st.st_mode, (int)st.st_uid, (int)st.st_gid, st.st_mtime == was.st_mtime);
    close(fd);
    umount2(one, MNT_DETACH);
}
static void latest(void) {
    int fs = syscall(SYS_fsopen, "sysfs", 1);
    printf("create=%d", failed(syscall(SYS_fsconfig, fs, 6, NULL, NULL, 0)));
    int ns = syscall(SYS_fsmount, fs, 1 | FSMOUNT_NAMESPACE, 0);
    printf(" fsmount=%d", failed(ns));
    printf(" setns=%d\n", failed(setns(ns, CLONE_NEWNS)));
    struct stat st = {0};
    struct statfs s = {0};
    int found = failed(stat("/", &st));
    printf("root: %d mode=%o ino=%ld", found, st.st_mode, (long)st.st_ino);
    found = failed(statfs("/", &s));
    printf(" statfs=%d type=%lx\n", found, (long)s.f_type);
    printf("cpus: %d\n", failed(access("/devices/system/cpu/online", R_OK)));
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *part = argc > 1 ? argv[1] : "";
    if (!strcmp(part, "sysfs-mount-latest")) {
        within("a mount namespace of sysfs", CLONE_NEWNS, NULL, latest);
        return 0;
    }
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || !mkdtemp(base)) return 1;
    snprintf(one, sizeof one, "%s/one", base);
    snprintf(two, sizeof two, "%s/two", base);
    /* The places are on a tmpfs of its own, whose name no line has. */
    if (mount("none", base, "tmpfs", 0, NULL)) return 1;
    mkdir(one, 0755);
    mkdir(two, 0755);
    char file[64];
    snprintf(file, sizeof file, "%s/file", base);
    close(open(file, O_CREAT | O_WRONLY, 0644));

    printf("== options\n");
    once("plain", "source", 0, NULL);
    once("no source", NULL, 0, NULL);
    once("empty source", "", 0, NULL);
    once("read-only", "s", MS_RDONLY, NULL);
    once("ro", "s", 0, "ro");
    once("rw, read-only", "s", MS_RDONLY, "rw");
    once("commas", "s", 0, ",,");
    once("bogus", "s", 0, "bogus");
    once("a source again", "s", 0, "source=x");
    once("a source alone", NULL, 0, "source=x");
    once("a mode", "s", 0, "mode=755");
    once("strictatime", "s", MS_STRICTATIME, NULL);
    once("safe", "sysfs", SAFE | MS_RELATIME, NULL);

    printf("== places\n");
    printf("missing: %d\n", mounted("s", "/tmp/sysfs-mount-missing", 0, NULL));
    printf("a file: %d\n", mounted("s", file, 0, NULL));
    printf("on /sys: %d\n", mounted("s", "/sys", 0, NULL));
    printf("first: %d\n", mounted("s", one, 0, NULL));
    printf("second: %d\n", mounted("t", two, MS_RDONLY, NULL));
    printf("again: %d\n", mounted("s", two, 0, NULL));
    show(one);
    show(two);
    uses("first", one);
    uses("second", two);
    char held[96];
    snprintf(held, sizeof held, "%s/kernel", one);
    int fd = open(held, O_RDONLY | O_DIRECTORY);
    printf("held: %d\n", failed(umount2(one, 0)));
    close(fd);
    printf("umount: %d", failed(umount2(two, 0)));
    printf(" %d\n", failed(umount2(one, 0)));

    printf("== contexts\n");
    context("plain", 0, NULL, NULL, 0);
    context("ro", 0, "ro", NULL, 0);
    context("bogus", 0, "bogus", NULL, 0);
    context("bogus value", 1, "bogus", "1", 0);
    context("source", 1, "source", "named", 0);
    context("source flag", 0, "source", NULL, 0);
    context("read-only", 0, NULL, NULL, 1);

    attributes();
    within("a network namespace", CLONE_NEWNS | CLONE_NEWNET, NULL, network);
    within("a user namespace", CLONE_NEWNS | CLONE_NEWUSER, NULL, user);
    within("user and network namespaces", CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET, NULL, user);
    within("the same, /sys/kernel covered", CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWNET, "/sys/kernel", user);
    within("nobody", CLONE_NEWNS, NULL, nobody);
    umount2(base, MNT_DETACH);
    rmdir(base);
    return 0;
}
