/* An empty mount namespace, new in Linux master: unshare's
   UNSHARE_EMPTY_MNTNS and clone3's CLONE_EMPTY_MNTNS give a mount namespace
   whose one mount is an empty nullfs that nothing changes, which becomes the
   root and the working directory. MOVE_MOUNT_BENEATH then puts a mount
   beneath a mount on that root, as master allows since ccfac16e0be5. Each
   namespace is made by a child, which has no /proc there: it reads its
   mounts through a descriptor of /proc opened before. It needs
   CAP_SYS_ADMIN. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { EMPTY_UNSHARE = 0x100000 };
#define EMPTY_CLONE (1ULL << 37)
enum { FSOPEN = 430, FSCONFIG, FSMOUNT, CLONE3 = 435, MOVE_MOUNT = 429 };
enum { CREATE = 6, F_EMPTY_PATH = 4, BENEATH = 0x200 };

static int proc = -1;

/* 0, or the error of the call that gave `result`. */
static int failed(long result) { return result < 0 ? errno : 0; }

/* The caller's mounts: each one's root, place, options, type, source and
   superblock options, and whether its parent is itself or one listed. */
static void mounts(const char *label) {
    static char text[65536];
    int fd = openat(proc, "self/mountinfo", O_RDONLY);
    size_t had = 0;
    for (ssize_t n; fd >= 0 && (n = read(fd, text + had, sizeof text - 1 - had)) > 0;) had += n;
    text[had] = 0;
    close(fd);
    int count = 0, ids[64], parents[64];
    for (char *at = text, *end; count < 64 && (end = strchr(at, '\n')); at = end + 1) {
        *end = 0;
        char root[64], point[64], options[128], *dash = strstr(at, " - ");
        if (!dash || sscanf(at, "%d %d %*s %63s %63s %127s", &ids[count], &parents[count], root, point, options) != 5) continue;
        const char *parent = ids[count] == parents[count] ? "self" : "none";
        for (int i = 0; i < count; i++)
            if (ids[i] == parents[count]) parent = "listed";
        printf("%s %s %s %s - %s parent=%s\n", label, root, point, options, dash + 3, parent);
        count++;
    }
    printf("%s mounts=%d\n", label, count);
}

/* What the root of an empty namespace is and refuses. */
static void inside(const char *label) {
    char cwd[64] = "";
    printf("%s cwd=%s\n", label, getcwd(cwd, sizeof cwd) ? cwd : "?");
    int names = 0;
    DIR *dir = opendir("/");
    for (struct dirent *e; dir && (e = readdir(dir));) names++;
    if (dir) closedir(dir);
    printf("%s names=%d\n", label, names);
    struct stat st;
    int error = failed(stat("/", &st));
    printf("%s stat=%d mode=%o uid=%d nlink=%d\n", label, error, (unsigned)st.st_mode, (int)st.st_uid,
           (int)st.st_nlink);
    struct statfs fs;
    error = failed(statfs("/", &fs));
    printf("%s statfs=%d type=%lx\n", label, error, (unsigned long)fs.f_type);
    printf("%s mkdir=%d\n", label, failed(mkdir("/x", 0755)));
    printf("%s chmod=%d\n", label, failed(chmod("/", 0777)));
    mounts(label);
}

/* Runs `work` in a child that has unshared `flags`, and its status. */
static void unshared(const char *label, unsigned long flags, void (*work)(const char *)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int error = failed(unshare(flags));
        printf("%s unshare=%d\n", label, error);
        if (!error && work) work(label);
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("%s status=%d\n", label, status);
}

/* clone3 with `flags`: in the child, `work`; the call's error, or its
   child's status. */
static void cloned(const char *label, uint64_t flags, void (*work)(const char *)) {
    uint64_t args[11] = {flags, 0, 0, 0, SIGCHLD};
    fflush(stdout);
    long pid = syscall(CLONE3, args, sizeof args);
    if (pid == 0) {
        if (work) work(label);
        fflush(stdout);
        _exit(0);
    }
    if (pid < 0) {
        printf("%s clone3=%d\n", label, errno);
        return;
    }
    int status;
    waitpid((pid_t)pid, &status, 0);
    printf("%s status=%d\n", label, status);
}

/* Leaves CAP_SYS_CHROOT out of the effective set. */
static void drop_chroot(const char *label) {
    /* Version 3's header, then effective, permitted and inheritable sets
       of the low and high 32 capabilities; CAP_SYS_CHROOT is 18. */
    uint32_t header[2] = {0x20080522, 0}, sets[6];
    syscall(SYS_capget, header, sets);
    sets[0] &= ~(1u << 18);
    printf("%s capset=%d\n", label, failed(syscall(SYS_capset, header, sets)));
}

/* Beneath the tmpfs on an empty namespace's root, on its nullfs. */
static void beneath(const char *label) {
    int context = (int)syscall(FSOPEN, "tmpfs", 0);
    int made = context < 0 ? errno : failed(syscall(FSCONFIG, context, CREATE, NULL, NULL, 0));
    int below = made ? -1 : (int)syscall(FSMOUNT, context, 0, 0);
    printf("%s below=%d\n", label, below < 0 ? errno : 0);
    printf("%s alone=%d\n", label, failed(syscall(MOVE_MOUNT, below, "", AT_FDCWD, "/", F_EMPTY_PATH | BENEATH)));
    printf("%s mount=%d\n", label, failed(mount("top", "/", "tmpfs", 0, NULL)));
    printf("%s beneath=%d\n", label, failed(syscall(MOVE_MOUNT, below, "", AT_FDCWD, "/", F_EMPTY_PATH | BENEATH)));
    mounts(label);
    /* The root is still the nullfs, which a mount on it does not change. */
    printf("%s mkdir=%d\n", label, failed(mkdir("/x", 0755)));
    printf("%s umount=%d\n", label, failed(umount2("/", MNT_DETACH)));
    mounts(label);
}

int main(void) {
    proc = open("/proc", O_RDONLY | O_DIRECTORY);
    if (proc < 0 || mkdir("/tmp/empty-mntns", 0755) && errno != EEXIST) {
        printf("setup: %d\n", errno);
        return 1;
    }
    unshared("unshare", EMPTY_UNSHARE, inside);
    unshared("with-newns", EMPTY_UNSHARE | CLONE_NEWNS, NULL);
    cloned("clone3", EMPTY_CLONE, inside);
    cloned("clone3-fs", EMPTY_CLONE | CLONE_FS, NULL);
    cloned("clone3-newns", EMPTY_CLONE | CLONE_NEWNS, NULL);

    /* Chrooted: EPERM without CAP_SYS_CHROOT, and out of the chroot with it. */
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        printf("chroot chroot=%d\n", failed(chroot("/tmp/empty-mntns")));
        drop_chroot("chroot");
        printf("chroot dropped=%d\n", failed(unshare(EMPTY_UNSHARE)));
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("chroot status=%d\n", status);
    child = fork();
    if (child == 0) {
        printf("kept chroot=%d\n", failed(chroot("/tmp/empty-mntns")));
        printf("kept unshare=%d\n", failed(unshare(EMPTY_UNSHARE)));
        char cwd[64] = "";
        printf("kept cwd=%s\n", getcwd(cwd, sizeof cwd) ? cwd : "?");
        mounts("kept");
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, &status, 0);
    printf("kept status=%d\n", status);

    unshared("beneath", EMPTY_UNSHARE, beneath);
    rmdir("/tmp/empty-mntns");
    return 0;
}
