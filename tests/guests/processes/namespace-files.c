/* A bind mount of a namespace's file, which keeps the namespace and shows it
   whatever its tasks do, compared with Linux; and two calls after the caller
   has gone to another namespace: shmdt of a segment of the IPC namespace it
   left, and unshare(CLONE_NEWPID) in a PID namespace of a user namespace that
   is not its own. Inode numbers are compared, not shown. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static char dir[] = "/tmp/ns-files-XXXXXX";
static char at[64], other[64];

static int e(long result) {
    return result < 0 ? errno : 0;
}

static unsigned long inode(const char *path) {
    struct stat st;
    return stat(path, &st) ? 0 : st.st_ino;
}

static void touch(const char *path) {
    close(open(path, O_CREAT | O_WRONLY, 0600));
}

/* The fields of the last mount at `point`, its root's number as `N`. */
static void mountinfo(const char *point) {
    char line[512], root[128], where[256], options[128], kind[256], found[1024] = "none";
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%*d %*d %*s %127s %255s %127s - %255[^\n]", root, where, options, kind) != 4) continue;
        if (strcmp(where, point)) continue;
        char *number = strchr(root, '[');
        if (number) strcpy(number, "[N]");
        snprintf(found, sizeof found, "%s %s - %s", root, options, kind);
    }
    fclose(f);
    printf(" %s\n", found);
}

static int opens(const char *path, int flags) {
    int fd = open(path, flags);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

/* Nobody may write or change a namespace's file, root neither. */
static void unchangeable(const char *name, const char *path) {
    printf("%s: to write %d", name, opens(path, O_WRONLY));
    printf(" both %d", opens(path, O_RDWR));
    printf(" create %d", opens(path, O_WRONLY | O_CREAT));
    printf(" truncate %d", opens(path, O_RDONLY | O_TRUNC));
    printf(" path %d", opens(path, O_PATH | O_WRONLY));
    printf(" access %d", e(access(path, W_OK)));
    printf(" %d", e(access(path, R_OK)));
    printf(" truncate %d", e(truncate(path, 0)));
    printf(" chmod %d", e(chmod(path, 0600)));
    printf(" chown %d", e(chown(path, 1, 1)));
    printf(" utimes %d", e(utimensat(AT_FDCWD, path, NULL, 0)));
    int fd = open(path, O_RDONLY);
    char again[64];
    snprintf(again, sizeof again, "/proc/self/fd/%d", fd);
    printf(" by descriptor %d", opens(again, O_WRONLY));
    printf(" fchmod %d", e(fchmod(fd, 0600)));
    printf(" ftruncate %d\n", e(ftruncate(fd, 0)));
    close(fd);
}

static void uts(void) {
    unsigned long first = inode("/proc/self/ns/uts");
    printf("bind %d", e(mount("/proc/self/ns/uts", at, NULL, MS_BIND, NULL)));
    printf(" same %d\n", inode(at) == first);
    mountinfo(at);
    struct stat st = {0}, link = {0};
    struct statfs fs = {0};
    int got = e(stat(at, &st));
    int linked = e(lstat(at, &link));
    int told = e(statfs(at, &fs));
    printf("stat %d %o %u:%u size=%ld links=%ld lstat %d %o statfs %d %lx\n", got, st.st_mode, st.st_uid, st.st_gid,
           (long)st.st_size, (long)st.st_nlink, linked, link.st_mode, told, (unsigned long)fs.f_type);
    printf("sethostname %d\n", e(sethostname("before", 6)));
    printf("unshare %d", e(unshare(CLONE_NEWUTS)));
    printf(" stays %d", inode(at) == first);
    printf(" left %d\n", inode("/proc/self/ns/uts") != first);
    printf("sethostname %d\n", e(sethostname("after", 5)));

    int fd = open(at, O_RDONLY);
    printf("open %d", fd < 0 ? errno : 0);
    char link_path[64], target[256] = "";
    snprintf(link_path, sizeof link_path, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link_path, target, sizeof target - 1);
    target[n > 0 ? n : 0] = 0;
    printf(" reads as its place %d", !strcmp(target, at));
    char byte;
    printf(" read %d", e(read(fd, &byte, 1)));
    printf(" setns %d", e(setns(fd, CLONE_NEWUTS)));
    char name[65] = "";
    gethostname(name, sizeof name);
    printf(" host %s\n", name);
    close(fd);

    int made = open(at, O_RDONLY | O_CREAT | O_EXCL, 0600);
    printf("exclusive %d", made < 0 ? errno : 0);
    int listed = open(at, O_RDONLY | O_DIRECTORY);
    printf(" directory %d", listed < 0 ? errno : 0);
    int plain = open(at, O_RDONLY | O_NOFOLLOW);
    printf(" nofollow %d", plain < 0 ? errno : 0);
    close(plain);
    printf(" mkdir %d", e(mkdir(at, 0700)));
    printf(" symlink %d", e(symlink("x", at)));
    printf(" rename %d", e(rename(at, other)));
    printf(" unlink %d\n", e(unlink(at)));
    unchangeable("mounted", at);
    unchangeable("link", "/proc/self/ns/uts");
    printf("below %d\n", inode("/proc/self/ns/uts/x") ? 0 : errno);

    /* A bind mount of the mount, and one by way of a descriptor. */
    printf("again %d", e(mount(at, other, NULL, MS_BIND, NULL)));
    printf(" same %d", inode(other) == first);
    printf(" umount %d", e(umount2(other, 0)));
    printf(" gone %d\n", inode(other) != first);
    printf("unshare %d", e(unshare(CLONE_NEWUTS)));
    fd = open("/proc/self/ns/uts", O_RDONLY);
    unsigned long second = inode("/proc/self/ns/uts");
    snprintf(link_path, sizeof link_path, "/proc/self/fd/%d", fd);
    printf(" by descriptor %d", e(mount(link_path, other, NULL, MS_BIND, NULL)));
    close(fd);
    printf(" unshare %d", e(unshare(CLONE_NEWUTS)));
    printf(" same %d", inode(other) == second);
    printf(" umount %d", e(umount2(other, 0)));
    printf(" %d\n", e(umount2(at, 0)));
}

/* open_tree's copy, of a path and of a descriptor. */
static void tree(void) {
    unsigned long first = inode("/proc/self/ns/uts");
    int fd = open("/proc/self/ns/uts", O_RDONLY);
    for (int i = 0; i < 2; i++) {
        long copy = i ? syscall(428 /* open_tree */, fd, "", 1 /* OPEN_TREE_CLONE */ | AT_EMPTY_PATH)
                      : syscall(428, AT_FDCWD, "/proc/self/ns/uts", 1);
        printf("tree %d", copy < 0 ? errno : 0);
        printf(" move %d", e(syscall(429 /* move_mount */, copy, "", AT_FDCWD, at, 4 /* F_EMPTY_PATH */)));
        printf(" unshare %d", e(unshare(CLONE_NEWUTS)));
        printf(" same %d", inode(at) == first);
        close(copy);
        printf(" umount %d\n", e(umount2(at, 0)));
        if (setns(fd, CLONE_NEWUTS)) printf("setns %d\n", errno);
    }
    close(fd);
}

/* Not a mount namespace's own file or an older one's, whose mounts would keep
   each other; a newer one's is left out of the copies a new namespace takes. */
static void mounts(void) {
    int older = open("/proc/self/ns/mnt", O_RDONLY);
    printf("own %d", e(mount("/proc/self/ns/mnt", at, NULL, MS_BIND, NULL)));
    long copy = syscall(428, older, "", 1 | AT_EMPTY_PATH);
    printf(" copy %d", copy < 0 ? errno : 0);
    printf(" move %d", e(syscall(429, copy, "", AT_FDCWD, at, 4)));
    close(copy);
    int go[2], ready[2];
    if (pipe(go) || pipe(ready)) return;
    fflush(stdout);
    pid_t pid = fork();
    char byte = 0;
    if (pid == 0) {
        close(go[1]);
        int made = e(unshare(CLONE_NEWNS));
        char link_path[64];
        snprintf(link_path, sizeof link_path, "/proc/self/fd/%d", older);
        printf(" older %d", made ? -made : e(mount(link_path, at, NULL, MS_BIND, NULL)));
        fflush(stdout);
        if (write(ready[1], &byte, 1) != 1 || read(go[0], &byte, 1) < 0) _exit(1);
        _exit(0);
    }
    if (read(ready[0], &byte, 1) != 1) return;
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/ns/mnt", pid);
    unsigned long newer = inode(path);
    printf(" newer %d", e(mount(path, at, NULL, MS_BIND, NULL)));
    printf(" same %d\n", inode(at) == newer);
    mountinfo(at);
    close(go[1]);
    waitpid(pid, NULL, 0);
    printf("kept %d", inode(at) == newer);
    fflush(stdout);
    pid = fork();
    if (pid == 0) {
        printf(" unshare %d", e(unshare(CLONE_NEWNS)));
        printf(" left out %d\n", inode(at) != newer);
        mountinfo(at);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
    printf("umount %d\n", e(umount2(at, 0)));
    close(older);
}

static void segment(void) {
    printf("shm unshare %d", e(unshare(CLONE_NEWIPC)));
    int id = shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0600);
    char *a = shmat(id, NULL, 0);
    char *b = shmat(id, NULL, 0);
    if (a == (void *)-1 || b == (void *)-1) return;
    int old = open("/proc/self/ns/ipc", O_RDONLY);
    printf(" unshare %d", e(unshare(CLONE_NEWIPC)));
    struct shmid_ds ds;
    printf(" stat %d", e(shmctl(id, IPC_STAT, &ds)));
    printf(" inside %d", e(shmdt(a + 4096)));
    printf(" shmdt %d", e(shmdt(a)));
    printf(" again %d", e(shmdt(a)));
    printf(" setns %d", e(setns(old, CLONE_NEWIPC)));
    memset(&ds, 0, sizeof ds);
    printf(" stat %d", e(shmctl(id, IPC_STAT, &ds)));
    printf(" attached %lu", (unsigned long)ds.shm_nattch);
    /* And with no namespace left but for the mapping. */
    close(old);
    printf(" unshare %d", e(unshare(CLONE_NEWIPC)));
    printf(" shmdt %d\n", e(shmdt(b)));
}

static void pid_owner(void) {
    int go[2], ready[2];
    if (pipe(go) || pipe(ready)) return;
    fflush(stdout);
    char byte = 0;
    long pid = syscall(SYS_clone, CLONE_NEWUSER | CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) {
        close(go[1]);
        if (write(ready[1], &byte, 1) != 1 || read(go[0], &byte, 1) < 0) _exit(1);
        _exit(0);
    }
    printf("clone %d", e(pid));
    if (pid < 0 || read(ready[0], &byte, 1) != 1) return;
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/ns/pid", pid);
    int fd = open(path, O_RDONLY);
    printf(" setns %d", e(setns(fd, CLONE_NEWPID)));
    fflush(stdout);
    pid_t in = fork();
    if (in == 0) {
        printf(" unshare %d", e(unshare(CLONE_NEWPID)));
        printf(" with another %d", e(unshare(CLONE_NEWPID | CLONE_NEWUTS)));
        long made = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
        if (made == 0) _exit(0);
        printf(" clone %d", e(made));
        printf(" with a user one %d\n", e(unshare(CLONE_NEWUSER | CLONE_NEWPID)));
        fflush(stdout);
        _exit(0);
    }
    waitpid(in, NULL, 0);
    close(go[1]);
    waitpid(pid, NULL, 0);
}

static void run(void (*part)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int made = e(unshare(CLONE_NEWNS | CLONE_NEWUTS));
        int alone = e(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
        if (made || alone) printf("mount namespace: %d %d\n", made, alone);
        part();
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    if (status) printf("status %x\n", status);
}

int main(void) {
    if (!mkdtemp(dir)) return 1;
    snprintf(at, sizeof at, "%s/at", dir);
    snprintf(other, sizeof other, "%s/other", dir);
    touch(at);
    touch(other);
    run(uts);
    run(tree);
    run(mounts);
    run(segment);
    run(pid_owner);
    unlink(at);
    unlink(other);
    rmdir(dir);
    return 0;
}
