/* The size of a tmpfs directory, which counts its names and takes no blocks,
   and where it may be sought to; then /dev's, a devtmpfs's. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failed(long result) { return result < 0 ? errno : 0; }
static void sizes(const char *label) {
    struct stat top = {0}, a = {0}, b = {0};
    stat(".", &top);
    stat("a", &a);
    stat("b", &b);
    printf("%s: top=%ld a=%ld b=%ld", label, (long)top.st_size, (long)a.st_size, (long)b.st_size);
    printf(" blocks=%ld %ld %ld\n", (long)top.st_blocks, (long)a.st_blocks, (long)b.st_blocks);
}
/* A symbolic link to `length` letters: past 127, tmpfs takes a page for it. */
static void link_blocks(int length) {
    char target[256];
    struct stat st = {0};
    memset(target, 'x', length);
    target[length] = 0;
    int made_ = failed(symlink(target, "link"));
    int found = failed(lstat("link", &st));
    printf("link of %d errno=%d %d size=%ld blocks=%ld\n", length, made_, found, (long)st.st_size,
           (long)st.st_blocks);
    unlink("link");
}
static void made(const char *path) { close(open(path, O_WRONLY | O_CREAT, 0600)); }

/* Whether /dev, open as `dir`, has the size and link count of what it lists,
   by the path `at` of a mount of it, its last link followed or not, and as the
   working directory, by an empty path, too: looked at until no other program
   changed it meanwhile. */
static void dev(const char *label, DIR *dir, const char *at) {
    for (int tries = 0; tries < 200; tries++) {
        struct stat before, after, path, itself, here;
        char extended[256] = {0}, unfollowed[256] = {0};
        unsigned links;
        unsigned long long size, blocks;
        long names = 0, directories = 0;
        fstat(dirfd(dir), &before);
        rewinddir(dir);
        for (struct dirent *e; (e = readdir(dir));) {
            names++;
            directories += e->d_type == DT_DIR;
        }
        fstat(dirfd(dir), &after);
        stat(at, &path);
        lstat(at, &itself);
        syscall(SYS_statx, AT_FDCWD, at, AT_SYMLINK_NOFOLLOW, 0x7ff, unfollowed);
        if (fstatat(AT_FDCWD, "", &here, AT_EMPTY_PATH) ||
            syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, extended)) {
            printf("/dev %s: errno=%d\n", label, errno);
            return;
        }
        memcpy(&links, extended + 16, sizeof links); /* stx_nlink */
        memcpy(&size, extended + 40, sizeof size);   /* stx_size */
        memcpy(&blocks, extended + 48, sizeof blocks);
        if (here.st_size != after.st_size || here.st_nlink != after.st_nlink || (long)size != after.st_size ||
            links != after.st_nlink)
            continue;
        if (itself.st_size != after.st_size || itself.st_nlink != after.st_nlink ||
            memcmp(unfollowed + 16, extended + 16, 4) || memcmp(unfollowed + 40, extended + 40, 16))
            continue;
        if (before.st_size != after.st_size || before.st_nlink != after.st_nlink || path.st_size != after.st_size)
            continue;
        if (after.st_size != 20 * names || (long)after.st_nlink != directories) continue;
        printf("/dev %s: 20 for each entry, a link for each directory, blocks=%ld %ld %ld %llu\n", label,
               (long)after.st_blocks, (long)path.st_blocks, (long)here.st_blocks, blocks);
        return;
    }
    printf("/dev %s: another size or link count\n", label);
}

/* An ordinary directory "dev" of a tmpfs that `pivot_root` makes the root,
   as the working directory, by an empty path: its own size and link count,
   and the inode it had before. */
static void ordinary_dev(const char *type, const char *in) {
    char root[] = "/tmp/directory-sizes-root-XXXXXX";
    struct stat before, after;
    if (!mkdtemp(root) || mount("none", root, "tmpfs", 0, NULL) || chdir(root)) {
        printf("root: %d\n", errno);
        return;
    }
    mkdir("old", 0755);
    mkdir("dev", 0755);
    mkdir("dev/one", 0755);
    if (type && mount("none", "dev", type, 0, NULL)) {
        printf("%s: %d\n", type, errno);
        return;
    }
    if (stat(in, &before) || syscall(SYS_pivot_root, ".", "old") || chdir(in)) {
        printf("pivot: %d\n", errno);
        return;
    }
    int found = failed(fstatat(AT_FDCWD, "", &after, AT_EMPTY_PATH));
    char extended[256] = {0};
    unsigned links;
    unsigned long long inode, size;
    int extended_found = failed(syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, extended));
    memcpy(&links, extended + 16, sizeof links);
    memcpy(&inode, extended + 32, sizeof inode);
    memcpy(&size, extended + 40, sizeof size);
    char covered[64];
    snprintf(covered, sizeof covered, "/old%s", root);
    printf("its directory removed errno=%d\n", failed(rmdir(covered)));
    if (type) {
        printf("%s on dev, %s errno=%d same=%d, statx errno=%d same=%d\n", type, in, found,
               after.st_ino == before.st_ino && after.st_dev == before.st_dev &&
                   after.st_mode == before.st_mode && after.st_nlink == before.st_nlink,
               extended_found, inode == before.st_ino && links == before.st_nlink);
        return;
    }
    printf("ordinary dev errno=%d size=%ld nlink=%d same=%d\n", found, (long)after.st_size, (int)after.st_nlink,
           after.st_ino == before.st_ino && after.st_dev == before.st_dev);
    printf("ordinary dev statx errno=%d size=%llu nlink=%u same=%d\n", extended_found, size, links,
           inode == before.st_ino);
}

/* Whether a working directory of the kernel's has by an empty path what "."
   gives. */
static void empty_path(const char *label, const char *path) {
    struct stat dot, here = {0};
    char extended[256] = {0};
    unsigned links;
    unsigned long long inode;
    if (chdir(path) || stat(".", &dot)) {
        printf("%s errno=%d\n", label, errno);
        return;
    }
    int found = failed(fstatat(AT_FDCWD, "", &here, AT_EMPTY_PATH));
    int extended_found = failed(syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, extended));
    memcpy(&links, extended + 16, sizeof links);
    memcpy(&inode, extended + 32, sizeof inode);
    int counts = !strcmp(path, "/proc"); /* as in still */
    printf("%s by an empty path errno=%d same=%d, statx errno=%d same=%d\n", label, found,
           here.st_dev == dot.st_dev && here.st_ino == dot.st_ino && here.st_mode == dot.st_mode &&
               (counts || here.st_nlink == dot.st_nlink),
           extended_found, inode == dot.st_ino && (counts || links == dot.st_nlink));
}

/* The links of /proc's root count the processes of the whole machine, which
   start and end meanwhile: 100 children or threads are told from those. Asked
   by each way to name that root: from the directory `at`, by `path`. */
static struct way {
    const char *label;
    int at;
    char path[80];
    long links[2];
} ways[] = {
    {.label = "/proc", .path = "/proc"},
    {.label = "its descriptor", .path = ""},
    {.label = "one of O_PATH", .path = ""},
    {.label = "the descriptor's link"},
    {.label = "the working directory", .at = AT_FDCWD, .path = ""},
    {.label = ".", .at = AT_FDCWD, .path = "."},
    {.label = "cwd", .path = "/proc/self/cwd"},
    {.label = "a thread's cwd", .path = "/proc/thread-self/cwd"},
    {.label = "root"},
    {.label = "another mount"},
    {.label = "a bind mount"},
    {.label = "an unmounted one's descriptor", .path = ""},
};
enum { WAYS = sizeof ways / sizeof *ways };
static void proc_links(const struct way *way, long links[2]) {
    struct stat st = {0};
    char extended[256] = {0};
    unsigned count;
    links[0] = fstatat(way->at, way->path, &st, AT_EMPTY_PATH) ? -errno : (long)st.st_nlink;
    int found = failed(syscall(SYS_statx, way->at, way->path, AT_EMPTY_PATH, 0x7ff, extended));
    memcpy(&count, extended + 16, sizeof count);
    links[1] = found ? -found : (long)count;
}
static void moved(const char *label) {
    printf("%s:\n", label);
    for (int i = 0; i < WAYS; i++) {
        long now[2];
        proc_links(&ways[i], now);
        printf("  %s:", ways[i].label);
        for (int call = 0; call < 2; call++) {
            long by = now[call] - ways[i].links[call];
            if (now[call] < 0) printf(" errno=%ld", -now[call]);
            else printf(" %s", by >= 50 ? "more" : by <= -50 ? "fewer" : "as before");
        }
        printf("\n");
    }
}
static void *waits(void *hold) {
    char c;
    if (read(*(int *)hold, &c, 1)) return hold;
    return NULL;
}
static void proc_root_links(void) {
    char base[] = "/tmp/directory-sizes-proc-XXXXXX", *mounts[3] = {ways[9].path, ways[10].path, NULL}, gone[80];
    pid_t children[100], inside;
    int born = 0;
    pthread_t threads[100];
    int hold[2], ready[2], made = 0;
    char c;
    siginfo_t info;
    if (!mkdtemp(base) || pipe(hold) || pipe(ready)) {
        printf("no pipes: %d\n", errno);
        return;
    }
    for (int i = 0; i < 2; i++) {
        snprintf(mounts[i], sizeof ways[0].path, "%s/%d", base, i);
        mkdir(mounts[i], 0700);
    }
    snprintf(gone, sizeof gone, "%s/gone", base);
    mkdir(gone, 0700);
    int another = failed(mount("proc", mounts[0], "proc", 0, NULL));
    int bound = failed(mount("/proc", mounts[1], NULL, MS_BIND, NULL));
    int third = failed(mount("proc", gone, "proc", 0, NULL));
    ways[1].at = open("/proc", O_RDONLY | O_DIRECTORY);
    ways[2].at = open("/proc", O_PATH);
    ways[11].at = open(gone, O_RDONLY | O_DIRECTORY);
    snprintf(ways[3].path, sizeof ways[3].path, "/proc/self/fd/%d", ways[1].at);
    printf("proc mounts errno=%d %d %d unmounted=%d", another, bound, third, failed(umount2(gone, MNT_DETACH)));
    printf(" there=%d\n", failed(chdir("/proc")));
    /* A process with /proc as its root. */
    inside = fork();
    if (inside == 0) {
        close(hold[1]);
        c = (char)failed(chroot("/proc"));
        if (write(ready[1], &c, 1) != 1) _exit(1);
        _exit(waits(hold) != NULL);
    }
    if (inside < 0) printf("no process in /proc: %d\n", errno);
    /* Ours goes, so that the read ends if the child does. */
    close(ready[1]);
    if (read(ready[0], &c, 1) == 1) printf("chroot errno=%d\n", c);
    close(ready[0]);
    close(hold[0]);
    snprintf(ways[8].path, sizeof ways[8].path, "/proc/%d/root", (int)inside);
    for (int i = 0; i < WAYS; i++) proc_links(&ways[i], ways[i].links);
    moved("/proc's links at first");
    int run[2];
    if (pipe(run)) {
        printf("no pipe for the children: %d\n", errno);
        goto end;
    }
    for (; born < 100; born++) {
        children[born] = fork();
        if (children[born] < 0) break;
        if (children[born] == 0) {
            close(run[1]);
            _exit(waits(run) != NULL);
        }
    }
    printf("%d children, ", born);
    moved("its links");
    close(run[1]);
    for (int i = 0; i < born; i++) waitid(P_PID, children[i], &info, WEXITED | WNOWAIT);
    moved("ended");
    for (int i = 0; i < born; i++) waitpid(children[i], NULL, 0);
    moved("waited for");
    close(run[0]);
    if (pipe(run)) {
        printf("no pipe for the threads: %d\n", errno);
        goto end;
    }
    while (made < 100 && !pthread_create(&threads[made], NULL, waits, run)) made++;
    printf("%d threads, ", made);
    moved("its links");
    close(run[1]);
    for (int i = 0; i < made; i++) pthread_join(threads[i], NULL);
    close(run[0]);
end:
    close(hold[1]);
    if (inside > 0) waitpid(inside, NULL, 0);
    close(ways[1].at);
    close(ways[2].at);
    close(ways[11].at);
    if (chdir("/")) return;
    for (int i = 0; i < 2; i++) umount2(mounts[i], MNT_DETACH), rmdir(mounts[i]);
    rmdir(gone);
    rmdir(base);
}

/* What an empty path gives of the working directory. */
struct status {
    int found, extended_found;
    struct stat stat;
    unsigned links;
    unsigned long long inode, device;
};
static struct status here(void) {
    struct status s;
    char extended[256] = {0};
    memset(&s, 0, sizeof s);
    s.found = failed(fstatat(AT_FDCWD, "", &s.stat, AT_EMPTY_PATH));
    s.extended_found = failed(syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, 0x7ff, extended));
    memcpy(&s.links, extended + 16, sizeof s.links);
    memcpy(&s.inode, extended + 32, sizeof s.inode);
    memcpy(&s.device, extended + 136, sizeof s.device);
    return s;
}
/* All but the links of /proc's root (`counts`), as the machine's processes come
   and go (proc_root_links). */
static void still(const char *label, const struct status *was, int counts) {
    struct status now = here();
    printf("%s errno=%d same=%d, statx errno=%d same=%d\n", label, now.found,
           now.stat.st_dev == was->stat.st_dev && now.stat.st_ino == was->stat.st_ino &&
               now.stat.st_mode == was->stat.st_mode && (counts || now.stat.st_nlink == was->stat.st_nlink),
           now.extended_found,
           (counts || now.links == was->links) && now.inode == was->inode && now.device == was->device);
}
/* A working directory stays on the mount it entered, when another is put on
   top of that one, and on that mount's copy in a new namespace. */
static void covered(const char *own, const char *top, const char *below, const char *type, const char *options) {
    char made_top[] = "/tmp/directory-sizes-top-XXXXXX", directory[80];
    printf("%s in %s", below, own ? own : top);
    if (own) {
        if (!mkdtemp(made_top) || mount("none", made_top, own, 0, NULL)) {
            printf(": %d\n", errno);
            return;
        }
        top = made_top;
    }
    snprintf(directory, sizeof directory, "%s/%s", top, below);
    printf(", then %s on that: there=%d", type, failed(chdir(directory)));
    struct status was = here();
    int counts = !*below && (!own || !strcmp(own, "proc"));
    printf(" errno=%d %d mounted=%d\n", was.found, was.extended_found, failed(mount("none", top, type, 0, options)));
    still("covered", &was, counts);
    printf("a new namespace=%d\n", failed(unshare(CLONE_NEWNS)));
    still("covered there", &was, counts);
    printf("uncovered=%d\n", failed(umount2(top, 0)));
    still("uncovered", &was, counts);
    if (!own || chdir("/")) return;
    umount2(made_top, MNT_DETACH);
    umount2(made_top, MNT_DETACH);
    rmdir(made_top);
}
/* The links of a BPF file system have no size and take no page. */
static void bpf_links(void) {
    char at[] = "/tmp/directory-sizes-bpf-XXXXXX";
    if (!mkdtemp(at) || mount("none", at, "bpf", 0, NULL) || chdir(at)) {
        printf("bpf: %d\n", errno);
        return;
    }
    link_blocks(1);
    link_blocks(128);
    link_blocks(255);
    if (chdir("/")) return;
    umount2(at, MNT_DETACH);
    rmdir(at);
}

int main(void) {
    char base[] = "/tmp/directory-sizes-XXXXXX";
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || !mkdtemp(base) ||
        mount("none", base, "tmpfs", 0, NULL) || chdir(base)) {
        printf("setup: %d\n", errno);
        return 1;
    }
    sizes("empty");
    mkdir("a", 0755);
    mkdir("b", 0755);
    sizes("two directories");
    made("a/file");
    link("a/file", "a/a-second-and-longer-name");
    symlink("file", "a/link");
    mkfifo("a/fifo", 0600);
    sizes("four names");
    rename("a/link", "a/moved");
    sizes("renamed");
    rename("a/moved", "b/moved");
    sizes("moved");
    made("b/other");
    rename("b/other", "b/moved");
    sizes("replaced");
    syscall(SYS_renameat2, AT_FDCWD, "a/file", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    sizes("exchanged");
    syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    sizes("exchanged with a directory");
    syscall(SYS_renameat2, AT_FDCWD, "a", AT_FDCWD, "b/moved", RENAME_EXCHANGE);
    int unnamed = open("b", O_TMPFILE | O_RDWR, 0600);
    sizes("unnamed file");
    close(unnamed);

    link_blocks(1);
    link_blocks(127);
    link_blocks(128);

    int dir = open("b", O_RDONLY | O_DIRECTORY);
    printf("seek set=%ld\n", (long)lseek(dir, 1, SEEK_SET));
    for (int whence = SEEK_END; whence <= SEEK_HOLE + 1; whence++)
        printf("whence %d errno=%d\n", whence, failed(lseek(dir, 0, whence)));
    printf("before the start errno=%d\n", failed(lseek(dir, -2, SEEK_CUR)));
    printf("position=%ld\n", (long)lseek(dir, 0, SEEK_CUR));

    unlink("b/moved");
    sizes("unlinked");
    rmdir("b");
    struct stat gone;
    int result = failed(fstat(dir, &gone));
    printf("removed errno=%d size=%ld nlink=%d\n", result, (long)gone.st_size, (int)gone.st_nlink);
    sizes("removed");
    if (chdir("/")) return 2;
    umount2(base, MNT_DETACH);
    rmdir(base);

    /* The machine's own /dev: only new names, which nothing else has. The two
       differ before the X's too, as a clock that stands still gives both the
       same letters. */
    DIR *devices = opendir("/dev");
    if (!devices || chdir("/dev")) return 3;
    dev("at first", devices, "/dev");
    struct stat fd_link = {0};
    int fd_found = failed(lstat("/dev/fd", &fd_link));
    printf("/dev/fd errno=%d size=%ld blocks=%ld\n", fd_found, (long)fd_link.st_size, (long)fd_link.st_blocks);
    char file[] = "/dev/directory-sizes-file-XXXXXX", directory[] = "/dev/directory-sizes-in-XXXXXX", inside[64];
    int new = mkstemp(file);
    if (new < 0) {
        printf("file: %d\n", errno);
        return 4;
    }
    close(new);
    if (!mkdtemp(directory)) {
        printf("directory: %d\n", errno);
        unlink(file);
        return 5;
    }
    snprintf(inside, sizeof inside, "%s/file", directory);
    dev("with two more", devices, "/dev");
    printf("moved=%d\n", failed(rename(file, inside)));
    dev("with one more", devices, "/dev");
    printf("whence end errno=%d\n", failed(lseek(dirfd(devices), 0, SEEK_END)));

    /* From another mount of it, made while the directory is there. */
    char other[] = "/tmp/directory-sizes-XXXXXX";
    if (mkdtemp(other)) {
        printf("mounted=%d\n", failed(mount("none", other, "devtmpfs", 0, NULL)));
        printf("there=%d\n", failed(chdir(other)));
        dev("from another mount", devices, other);
    }
    unlink(inside);
    unlink(file);
    rmdir(directory);
    dev("at last", devices, other);
    const char *held[] = {"pts", "shm", "mqueue"};
    for (int i = 0; i < 3; i++) {
        char below[80], label[80];
        snprintf(below, sizeof below, "%s/%s", other, held[i]);
        snprintf(label, sizeof label, "%s of another mount", held[i]);
        empty_path(label, below);
    }
    if (chdir("/")) return 6;
    umount2(other, MNT_DETACH);
    rmdir(other);
    const char *kernels[] = {"/proc",         "/proc/sys", "/proc/sys/kernel", "/proc/self",
                             "/proc/self/fd", "/sys",      "/sys/kernel"};
    for (int i = 0; i < 7; i++) empty_path(kernels[i], kernels[i]);
    proc_root_links();
    if (chdir("/")) return 7;
    fflush(stdout);
    const char *mounts[][2] = {{"sysfs", "dev"},        {"devtmpfs", "dev"},       {"devtmpfs", "dev/pts"},
                               {"devtmpfs", "dev/shm"}, {"devtmpfs", "dev/mqueue"}};
    for (int i = 0; i < 5; i++) {
        pid_t child = fork();
        if (child == 0) {
            if (unshare(CLONE_NEWNS)) _exit(1);
            ordinary_dev(mounts[i][0], mounts[i][1]);
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    bpf_links();
    const char *covers[][5] = {{NULL, "/proc", "", "proc", "subset=pid"},
                               {NULL, "/proc", "sys", "proc", "subset=pid"},
                               {NULL, "/proc", "sys/kernel", "proc", "subset=pid"},
                               {"proc", NULL, "", "tmpfs", NULL},
                               {"proc", NULL, "sys", "tmpfs", NULL},
                               {"proc", NULL, "sys", "proc", "subset=pid"},
                               {"devtmpfs", NULL, "", "tmpfs", NULL}};
    for (int i = 0; i < 7; i++) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            if (unshare(CLONE_NEWNS)) _exit(1);
            covered(covers[i][0], covers[i][1], covers[i][2], covers[i][3], covers[i][4]);
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    ordinary_dev(NULL, "dev");
    return 0;
}
