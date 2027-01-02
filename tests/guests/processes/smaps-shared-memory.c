/* What `smaps` counts of shared memory, page by page: a memfd, a file of
 * /dev/shm, shared memory of no file and System V's. A page that was written,
 * by a store or a `write`, or that `fallocate` allocated stays dirty for good,
 * through every mapping that shows it; one that only a read brought in is
 * clean. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096
#define PAGES 8
static const char *const counts[] = {"Rss", "Pss", "Pss_Dirty", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty", "Referenced", "Anonymous"};
#define COUNTS (sizeof counts / sizeof *counts)

static const char *kind;
/* The counts of the VMAs from `at` on, `pages` long, in KiB. */
static void show(const char *what, const char *at, int pages) {
    FILE *smaps = fopen("/proc/self/smaps", "r");
    char line[512], name[64];
    unsigned long start, end;
    long sum[COUNTS] = {0}, value;
    int inside = 0;
    while (fgets(line, sizeof line, smaps)) {
        if (sscanf(line, "%lx-%lx ", &start, &end) == 2) {
            inside = start >= (unsigned long)at && end <= (unsigned long)at + pages * PAGE;
        } else if (inside && sscanf(line, "%63[^:]: %ld kB", name, &value) == 2) {
            for (unsigned i = 0; i < COUNTS; i++)
                if (!strcmp(name, counts[i])) sum[i] += value;
        }
    }
    fclose(smaps);
    printf("%s, %s:", kind, what);
    for (unsigned i = 0; i < COUNTS; i++)
        if (sum[i]) printf(" %s %ld", counts[i], sum[i]);
    puts("");
}
static void touch(const char *page) { (void)*(volatile const char *)page; }
static void in_a_child(const char *what, char *at, void (*act)(char *)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        act(at);
        show(what, at, PAGES);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}
static void reads_one(char *at) { touch(at + PAGE); }
static void writes_one(char *at) { at[0] = 2; }

/* Room for the pages in one block of 16, which a fault maps together. */
static char *room(void) {
    char *at = mmap(NULL, 32 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return at + (-(unsigned long)at & (16 * PAGE - 1)) + PAGE;
}
static char *map(int fd, int flags) {
    return mmap(room(), PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_FIXED | flags | (fd < 0 ? MAP_ANONYMOUS : 0), fd, 0);
}

/* `fd` is -1 for what has no file to write or map again. */
static void rows(const char *of, char *at, int fd) {
    kind = of;
    if (at == MAP_FAILED) {
        printf("%s: error %d\n", kind, errno);
        return;
    }
    show("untouched", at, PAGES);
    touch(at);
    show("one read", at, PAGES);
    at[PAGE] = 1;
    at[2 * PAGE] = 0;
    show("two written", at, PAGES);
    msync(at, PAGES * PAGE, MS_SYNC);
    show("after msync", at, PAGES);
    if (fd >= 0) {
        if (pwrite(fd, "x", 1, 3 * PAGE) != 1 || fallocate(fd, 0, 4 * PAGE, PAGE)) printf("error %d\n", errno);
        show("one by write, one by fallocate", at, PAGES);
        touch(at + 3 * PAGE);
        touch(at + 4 * PAGE);
        show("those two read", at, PAGES);
        char *own = map(fd, MAP_PRIVATE);
        for (int i = 0; i < 6; i++) touch(own + i * PAGE);
        show("a private mapping, six read", own, PAGES);
        show("the shared one beside it", at, PAGES);
        own[PAGE] = 2;
        own[5 * PAGE] = 2;
        show("a private mapping, two written", own, PAGES);
        show("the shared one beside that", at, PAGES);
        munmap(own, PAGES * PAGE);
        fsync(fd);
        show("after fsync", at, PAGES);
    }
    in_a_child("one read in a child", at, reads_one);
    in_a_child("one written in a child", at, writes_one);
    show("after both", at, PAGES);
    madvise(at, PAGES * PAGE, MADV_DONTNEED);
    show("dropped", at, PAGES);
    touch(at + PAGE);
    touch(at + 2 * PAGE);
    show("two read again", at, PAGES);
}
int main(void) {
    int memory = memfd_create("memory", 0);
    int file = open("/dev/shm/smaps-shared-memory", O_RDWR | O_CREAT | O_EXCL, 0600);
    unlink("/dev/shm/smaps-shared-memory");
    if (ftruncate(memory, PAGES * PAGE) || ftruncate(file, PAGES * PAGE)) return 1;
    rows("a memfd", map(memory, MAP_SHARED), memory);
    rows("a file of /dev/shm", map(file, MAP_SHARED), file);
    rows("no file", map(-1, MAP_SHARED), -1);
    int id = shmget(IPC_PRIVATE, PAGES * PAGE, IPC_CREAT | 0600);
    char *at = shmat(id, room(), SHM_REMAP);
    shmctl(id, IPC_RMID, NULL);
    rows("System V", at, -1);
    return 0;
}
