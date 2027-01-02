// The status of files that the kernel makes and keeps on no disk, in procfs, sysfs and a POSIX message queue: they take no
// blocks whatever their size, a directory of /proc/sys has one link, and an unlinked queue none; and a link of
// /proc/self/map_files, whose mode is that of the mapped file's open.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void tell(const char *name, int got, const struct stat *status, int links) {
    if (got != 0) {
        printf("%s: %s\n", name, strerror(errno));
        return;
    }
    printf("%s: mode %o, size %ld, blocks %ld of %ld", name, status->st_mode, (long)status->st_size,
           (long)status->st_blocks, (long)status->st_blksize);
    if (links) printf(", links %ld", (long)status->st_nlink);
    printf("\n");
}
static void path(const char *name, int links) {
    struct stat status;
    tell(name, lstat(name, &status), &status, links);
}
static void mapped(const char *what, int flags, int protection, int map) {
    static const char NAME[] = "made-file-status-file";
    char link[80];
    struct stat status;
    int file = open(NAME, O_RDWR | O_CREAT, 0600);
    if (file < 0 || ftruncate(file, 4096) != 0) return;
    close(file);
    file = open(NAME, flags);
    char *at = mmap(NULL, 4096, protection, map, file, 0);
    close(file);
    unlink(NAME);
    if (at == MAP_FAILED) return;
    snprintf(link, sizeof link, "/proc/self/map_files/%lx-%lx", (unsigned long)at, (unsigned long)at + 4096);
    tell(what, lstat(link, &status), &status, 1);
    // The mapping stays: a later one in its place could find this link's inode still.
}
// The mapping of this program that holds main.
static void program(void) {
    unsigned long from, to, here = (unsigned long)&program;
    char line[256], link[80];
    struct stat status;
    FILE *maps = fopen("/proc/self/maps", "r");
    while (maps && fgets(line, sizeof line, maps)) {
        if (sscanf(line, "%lx-%lx", &from, &to) != 2 || here < from || here >= to) continue;
        snprintf(link, sizeof link, "/proc/self/map_files/%lx-%lx", from, to);
        tell("the program's own mapping", lstat(link, &status), &status, 1);
    }
}
int main(void) {
    path("/proc/mounts", 1);
    path("/proc/self", 1);
    path("/proc/self/exe", 1);
    path("/proc/self/fd/0", 0);
    path("/proc/self/fd", 0);
    path("/proc/stat", 1);
    path("/proc/sys", 1);
    path("/proc/sys/fs", 1);
    path("/proc/sys/kernel", 1);
    path("/proc/sys/kernel/keys", 1);
    path("/proc/sys/kernel/hostname", 1);
    path("/sys/devices/system/cpu/online", 1);
    path("/sys/devices/system/cpu", 0);
    program();
    mapped("a private mapping of a file open to read", O_RDONLY, PROT_READ, MAP_PRIVATE);
    mapped("a private writable mapping of a file open to read", O_RDONLY, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    mapped("a private mapping of a file open for both", O_RDWR, PROT_READ, MAP_PRIVATE);
    mapped("a shared mapping of a file open to read", O_RDONLY, PROT_READ, MAP_SHARED);
    mapped("a shared mapping of a file open for both", O_RDWR, PROT_READ, MAP_SHARED);
    if (unshare(CLONE_NEWIPC) != 0) return 0;
    struct stat status;
    struct mq_attr size = {.mq_maxmsg = 2, .mq_msgsize = 8};
    int queue = (int)syscall(SYS_mq_open, "queue", O_RDWR | O_CREAT, 0600, &size);
    tell("a queue", fstat(queue, &status), &status, 1);
    syscall(SYS_mq_unlink, "queue");
    tell("a queue without its name", fstat(queue, &status), &status, 1);
    return 0;
}
