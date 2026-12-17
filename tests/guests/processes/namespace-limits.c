/* /proc/sys/user/max_*_namespaces and what counts towards them, compared with
   Linux. Every part runs in a new user namespace of its own, whose limits it
   writes itself: the first one's start from the machine's memory, so nothing
   here shows them. The case runs as root, so that a system that keeps other
   users' new namespaces without capabilities lets it. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif

static const struct {
    const char *name;
    int flag;
} kinds[] = {
    {"mnt", CLONE_NEWNS},   {"uts", CLONE_NEWUTS}, {"ipc", CLONE_NEWIPC},   {"pid", CLONE_NEWPID},
    {"cgroup", CLONE_NEWCGROUP}, {"net", CLONE_NEWNET}, {"time", CLONE_NEWTIME}, {"user", CLONE_NEWUSER},
};
#define KINDS (sizeof kinds / sizeof *kinds)

static char dir[] = "/tmp/ns-limits-XXXXXX";

static const char *file(const char *kind) {
    static char path[64];
    snprintf(path, sizeof path, "/proc/sys/user/max_%s_namespaces", kind);
    return path;
}

/* 0, or the errno of the open or the write. */
static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return errno;
    int error = write(fd, text, strlen(text)) < 0 ? errno : 0;
    close(fd);
    return error;
}

static int limit(const char *kind, const char *text) {
    return put(file(kind), text);
}

static const char *value(const char *kind) {
    static char text[32];
    int fd = open(file(kind), O_RDONLY);
    if (fd < 0) return "none";
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n > 0 ? n : 0] = 0;
    text[strcspn(text, "\n")] = 0;
    return text;
}

static int separate(int flags) {
    return unshare(flags) ? errno : 0;
}

/* The same until it is not ENOSPC, for up to 10 s: Linux lets go of a network,
   PID or user namespace some time after its last user has gone. */
static int separate_soon(int flags) {
    for (int i = 0; i < 1000; i++) {
        int error = separate(flags);
        if (error != ENOSPC) return error;
        usleep(10000);
    }
    return ENOSPC;
}

/* A child made with `flags` that ends at once: 0 or the errno. */
static int cloned(int flags) {
    long pid = syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) _exit(0);
    if (pid < 0) return errno;
    waitpid(pid, NULL, 0);
    return 0;
}

static int cloned_soon(int flags) {
    for (int i = 0; i < 1000; i++) {
        int error = cloned(flags);
        if (error != ENOSPC) return error;
        usleep(10000);
    }
    return ENOSPC;
}

static void enter_user(void) {
    int made = separate(CLONE_NEWUSER);
    int denied = put("/proc/self/setgroups", "deny");
    int users = put("/proc/self/uid_map", "0 0 1");
    int groups = put("/proc/self/gid_map", "0 0 1");
    if (made || denied || users || groups)
        printf("user namespace: %d %d %d %d\n", made, denied, users, groups);
}

/* Runs `part` in a process and a user namespace of its own. */
static void run(const char *name, void (*part)(void)) {
    printf("%s\n", name);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        enter_user();
        part();
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(pid, &status, 0);
    if (status) printf("status %x\n", status);
}

static int named(const struct dirent *entry) {
    return strstr(entry->d_name, "_namespaces") != NULL;
}

static void files(void) {
    struct dirent **names;
    int n = scandir("/proc/sys/user", &names, named, alphasort);
    for (int i = 0; i < n; i++) printf(" %s", names[i]->d_name);
    printf("\n");
    for (size_t i = 0; i < KINDS; i++) {
        struct stat st = {0};
        int got = stat(file(kinds[i].name), &st);
        printf(" %s %d %o %u:%u size=%ld links=%ld: %s\n", kinds[i].name, got, st.st_mode, st.st_uid,
               st.st_gid, (long)st.st_size, (long)st.st_nlink, value(kinds[i].name));
    }
    static const char *const texts[] = {"12\n", "-1", "2147483647", "2147483648", "x",
                                        "0x10", "7 8", "010",       " 9",         ""};
    for (size_t i = 0; i < sizeof texts / sizeof *texts; i++) {
        int error = limit("uts", texts[i]);
        printf(" write %zu: %d %s\n", i, error, value("uts"));
    }
    /* Another kind's stays as it was. */
    printf(" ipc %s\n", value("ipc"));
    const char *path = file("uts");
    int reads = access(path, R_OK) ? errno : 0;
    int writes = access(path, W_OK) ? errno : 0;
    int runs = access(path, X_OK) ? errno : 0;
    printf(" access %d %d %d\n", reads, writes, runs);
    int held = open(path, O_WRONLY);
    unsigned header[2] = {0x20080522, 0}; /* _LINUX_CAPABILITY_VERSION_3 */
    unsigned data[6];                     /* effective, permitted, inheritable, twice */
    syscall(SYS_capget, header, data);
    data[0] &= ~(1u << 24); /* CAP_SYS_RESOURCE */
    data[1] &= ~(1u << 24);
    syscall(SYS_capset, header, data);
    writes = access(path, W_OK) ? errno : 0;
    int opens = limit("uts", "3");
    int kept = write(held, "4", 1) == 1 ? 0 : errno;
    printf(" without the capability: access %d open %d held %d: %s\n", writes, opens, kept, value("uts"));
}

/* A nested user namespace has its own limits, and its makers' above it count
   its namespaces too. */
static void nested(void) {
    printf(" %d", limit("uts", "1"));
    printf(" %d", limit("ipc", "5"));
    int go[2], done[2];
    if (pipe(go) || pipe(done)) return;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        enter_user();
        printf(" inner %s", value("uts"));
        printf(" set %d", limit("uts", "0"));
        printf(" %d", separate(CLONE_NEWUTS));
        printf(" set %d", limit("uts", "9"));
        printf(" %d", separate(CLONE_NEWUTS));
        printf(" %d\n", separate(CLONE_NEWUTS));
        fflush(stdout);
        char byte = 0;
        if (write(done[1], &byte, 1) != 1 || read(go[0], &byte, 1) != 1) _exit(1);
        _exit(0);
    }
    char byte;
    if (read(done[0], &byte, 1) != 1) return;
    printf(" outer %s", value("uts"));
    printf(" %d", separate(CLONE_NEWUTS));
    if (write(go[1], &byte, 1) != 1) return;
    waitpid(pid, NULL, 0);
    printf(" after %d\n", separate(CLONE_NEWUTS));
}

static void refused(void) {
    int all = 0;
    for (size_t i = 0; i < KINDS; i++) all |= kinds[i].flag;
    for (size_t i = 0; i < KINDS; i++) {
        const char *name = kinds[i].name;
        int flag = kinds[i].flag;
        printf(" %s", name);
        printf(" set %d", limit(name, "0"));
        printf(" unshare %d", separate(flag));
        printf(" %d", separate(all));
        /* clone has no flag for a time namespace. */
        if (flag != CLONE_NEWTIME) {
            printf(" clone %d", cloned(flag));
            printf(" %d", cloned(all & ~CLONE_NEWTIME));
        }
        /* The kinds before this one keep a limit of 1: what the refused calls
           made of them is given back, or the calls at the end could not make
           each. */
        printf(" set %d\n", limit(name, "1"));
    }
    printf(" all %d", cloned_soon(all & ~CLONE_NEWTIME));
    printf(" uts %d", separate(CLONE_NEWUTS));
    printf(" again %d", separate(CLONE_NEWUTS));
    printf(" set %d", limit("uts", "2"));
    printf(" %d", separate(CLONE_NEWUTS));
    printf(" %d\n", separate(CLONE_NEWUTS));
}

/* Which refusal is told of two. */
static void order(void) {
    printf(" pid %d", separate(CLONE_NEWPID));
    printf(" again %d\n", separate(CLONE_NEWPID));
    for (size_t i = 0; i < KINDS; i++) {
        if (kinds[i].flag == CLONE_NEWPID) continue;
        printf(" %s", kinds[i].name);
        printf(" %d", limit(kinds[i].name, "0"));
        printf(" %d", separate(CLONE_NEWPID | kinds[i].flag));
        printf(" %d\n", limit(kinds[i].name, "9"));
    }
    /* A user namespace's limit comes before the chroot's refusal. /proc is
       out of sight after it, but for the file already open. */
    int fd = open(file("user"), O_WRONLY);
    printf(" set %zd", pwrite(fd, "0", 1, 0));
    printf(" chroot %d", chroot(dir) ? errno : 0);
    printf(" %d", separate(CLONE_NEWUSER));
    printf(" set %zd", pwrite(fd, "9", 1, 0));
    printf(" %d\n", separate(CLONE_NEWUSER));
    close(fd);
}

/* A child in a namespace of each kind ends, and one more can be made once it is
   waited for. */
static void ended(void) {
    for (size_t i = 0; i < KINDS; i++) {
        printf(" %s", kinds[i].name);
        printf(" %d", limit(kinds[i].name, "1"));
        for (int round = 0; round < 3; round++) {
            fflush(stdout);
            pid_t pid = fork();
            if (pid == 0) _exit(separate_soon(kinds[i].flag));
            int status = -1;
            waitpid(pid, &status, 0);
            printf(" %d", WEXITSTATUS(status));
        }
        printf("\n");
    }
}

/* What keeps a namespace no task is in. */
static void kept(void) {
    printf(" uts %d", limit("uts", "2"));
    printf(" %d", separate(CLONE_NEWUTS));
    int fd = open("/proc/self/ns/uts", O_RDONLY);
    printf(" %d", separate(CLONE_NEWUTS));
    printf(" held %d", separate(CLONE_NEWUTS));
    close(fd);
    printf(" closed %d\n", separate(CLONE_NEWUTS));

    /* A mount of its file. */
    char path[64];
    snprintf(path, sizeof path, "%s/uts", dir);
    close(open(path, O_CREAT | O_WRONLY, 0600));
    printf(" mount %d", separate(CLONE_NEWNS));
    printf(" %d", mount("/proc/self/ns/uts", path, NULL, MS_BIND, NULL) ? errno : 0);
    printf(" %d", separate(CLONE_NEWUTS));
    printf(" held %d", separate(CLONE_NEWUTS));
    printf(" %d", umount2(path, 0) ? errno : 0);
    printf(" unmounted %d\n", separate_soon(CLONE_NEWUTS));
    unlink(path);

    printf(" net %d", limit("net", "2"));
    printf(" %d", separate(CLONE_NEWNET));
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    printf(" %d", separate(CLONE_NEWNET));
    usleep(200000);
    printf(" held %d", separate(CLONE_NEWNET));
    close(fd);
    printf(" closed %d\n", separate_soon(CLONE_NEWNET));

    printf(" ipc %d", limit("ipc", "2"));
    printf(" %d", separate(CLONE_NEWIPC));
    int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    void *at = shmat(id, NULL, 0);
    printf(" %d", separate(CLONE_NEWIPC));
    printf(" held %d", separate(CLONE_NEWIPC));
    if (at != (void *)-1) munmap(at, 4096);
    printf(" unmapped %d\n", separate_soon(CLONE_NEWIPC));
}

static int tree(const char *how, const char *path) {
    if (!strcmp(how, "fsmount")) {
        int context = syscall(430 /* fsopen */, "tmpfs", 0);
        if (context < 0) return -errno;
        int made = syscall(431 /* fsconfig */, context, 6 /* FSCONFIG_CMD_CREATE */, NULL, NULL, 0);
        int fd = made ? -errno : syscall(432 /* fsmount */, context, 0, 0);
        if (!made && fd < 0) fd = -errno;
        close(context);
        return fd;
    }
    int fd = syscall(428 /* open_tree */, AT_FDCWD, path, 1 /* OPEN_TREE_CLONE */);
    return fd < 0 ? -errno : fd;
}

/* A mount tree no namespace shows counts as a mount namespace. */
static void detached(void) {
    printf(" own %d\n", separate(CLONE_NEWNS));
    static const char *const ways[] = {"fsmount", "open_tree"};
    for (int i = 0; i < 2; i++) {
        printf(" %s %d", ways[i], limit("mnt", "1"));
        int refused = tree(ways[i], dir);
        printf(" %d", refused);
        printf(" %d", limit("mnt", "2"));
        int one = tree(ways[i], dir);
        printf(" %d", one < 0 ? one : 0);
        int two = tree(ways[i], dir);
        printf(" %d", two);
        int twin = dup(one);
        close(one);
        two = tree(ways[i], dir);
        printf(" twin %d", two);
        close(twin);
        one = tree(ways[i], dir);
        printf(" closed %d", one < 0 ? one : 0);
        long moved = syscall(429 /* move_mount */, one, "", AT_FDCWD, dir, 4 /* F_EMPTY_PATH */);
        printf(" moved %ld", moved);
        two = tree(ways[i], dir);
        printf(" %d", two < 0 ? two : 0);
        close(two);
        close(one);
        printf(" none %d\n", tree("open_tree", "/none/such"));
    }
}

int main(void) {
    umask(022);
    if (!mkdtemp(dir)) return 1;
    run("files", files);
    run("nested", nested);
    run("refused", refused);
    run("order", order);
    run("ended", ended);
    run("kept", kept);
    run("detached", detached);
    rmdir(dir);
    return 0;
}
