// Where shared memory of no file ends: a mapping that grows by mremap, or that remap_file_pages moves over, reaches
// past what the memory was made with, which is a bus error there (shmem_fault). Also which pages come in with others:
// those around a read of shared memory (filemap_map_pages), and those of a locked private mapping that becomes
// writable, when the same mprotect then fails too (mprotect_fixup).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PAGE = 4096, POPULATE_READ = 22 };
#define AT(pages) ((char *)0x10000000000 + (pages) * PAGE)

static sigjmp_buf out;
static void caught(int number, siginfo_t *info, void *context) {
    (void)context;
    siglongjmp(out, number * 16 + info->si_code);
}
static const char *error(long result) { return result == -1 ? strerror(errno) : "done"; }

// What each of `pages` pages from `at` reads as.
static void look(const char *what, const char *at, int pages) {
    printf("%s:", what);
    for (int i = 0; i < pages; i++) {
        int got = sigsetjmp(out, 1);
        if (got)
            printf(" %s/%d", got / 16 == SIGBUS ? "bus" : "segv", got % 16);
        else
            printf(" %d", *(volatile const char *)(at + i * PAGE));
    }
    printf("\n");
}
static void put(char *at, int pages) {
    for (int i = 0; i < pages; i++) at[i * PAGE] = (char)(i + 1);
}
// A count of `/proc/self/smaps` for the mapping that starts at `at`, in kB.
static long count(const char *at, const char *name) {
    char line[256];
    unsigned long start = 0;
    long kib = -1;
    FILE *f = fopen("/proc/self/smaps", "r");
    while (fgets(line, sizeof line, f)) {
        if (line[0] < 'A' || line[0] > 'Z')
            start = strtoul(line, NULL, 16);
        else if (start == (unsigned long)at && !strncmp(line, name, strlen(name)))
            kib = strtol(line + strlen(name) + 1, NULL, 10);
    }
    fclose(f);
    return kib;
}

// The kernel's own reads and writes of a page past the end.
static void by_the_kernel(char *at) {
    int both[2];
    if (pipe(both) != 0) return;
    printf("write from it: %s\n", error(write(both[1], at, 1)));
    if (write(both[1], "x", 1) != 1) return;
    printf("read into it: %s\n", error(read(both[0], at, 1)));
    printf("futex: %s\n", error(syscall(SYS_futex, at, 0 /* FUTEX_WAIT */, 1, NULL, NULL, 0)));
    printf("populate: %s\n", error(madvise(at, PAGE, POPULATE_READ)));
    printf("mlock: %s\n", error(mlock(at, PAGE)));
    printf("munlock: %s\n", error(munlock(at, PAGE)));
    close(both[0]);
    close(both[1]);
}

static void grows(const char *kind, char *at) {
    printf("%s\n", kind);
    put(at, 3);
    char *now = mremap(at, 3 * PAGE, 5 * PAGE, 0);
    look(now == at ? "grown in place" : "not grown", at, 5);
    now = mremap(at, 5 * PAGE, 6 * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, AT(32));
    look(now == AT(32) ? "moved and grown" : "not moved", AT(32), 6);
    if (fork() == 0) {
        look("in a child", AT(32), 6);
        _exit(0);
    }
    wait(NULL);
    now = mremap(AT(32), 6 * PAGE, 2 * PAGE, 0);
    look(now == AT(32) ? "shrunk" : "not shrunk", AT(32), 3);
    now = mremap(AT(32), 2 * PAGE, 4 * PAGE, 0);
    look(now == AT(32) ? "grown again" : "not grown again", AT(32), 4);
    now = mremap(AT(33), 0, 4 * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, AT(48));
    look(now == AT(48) ? "once more from its second page" : "no second", AT(48), 4);
    printf("remap_file_pages: %s\n", error(syscall(SYS_remap_file_pages, AT(32), 2 * PAGE, 0, 2, 0)));
    look("from its third page", AT(32), 4);
    by_the_kernel(AT(33));
    munmap(AT(32), 4 * PAGE);
    munmap(AT(48), 4 * PAGE);
}

static void around(void) {
    printf("the pages around a read\n");
    for (int how = 0; how < 4; how++) {
        char *at = mmap(AT(64), 5 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (how == 1) put(at, 5);
        if (how == 2) look("read", at, 3);
        if (how == 3) madvise(at, 5 * PAGE, POPULATE_READ);
        if (fork() == 0) {
            long first = count(at, "Rss");
            look("one", at + PAGE, 1);
            printf("a child that looks at one page: %ld kB, then %ld kB\n", first, count(at, "Rss"));
                    _exit(0);
        }
        wait(NULL);
        munmap(at, 5 * PAGE);
    }
}

static void locked(void) {
    printf("locked memory that becomes writable\n");
    for (int how = 0; how < 4; how++) {
        int f = memfd_create("locked", 0);
        if (ftruncate(f, 4 * PAGE) != 0) return;
        char *at = mmap(AT(64), 2 * PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, f, 0);
        char *next = mmap(AT(66), PAGE, PROT_READ, (how == 2 ? MAP_SHARED : MAP_PRIVATE) | MAP_FIXED, f, 0);
        if (how == 2) {
            int again = open("/proc/self/exe", O_RDONLY);
            mmap(next, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, again, 0);
            close(again);
        }
        mlock2(at, 2 * PAGE, how == 3 ? MLOCK_ONFAULT : 0);
        long first = count(at, "Anonymous");
        // To its end, to a hole, or to a mapping that may not be written.
        int pages = how == 0 ? 2 : how == 2 ? 3 : 8;
        const char *got = error(mprotect(at, pages * PAGE, PROT_READ | PROT_WRITE));
        printf("%d: %s, %ld kB of its own, then %ld kB\n", how, got, first, count(at, "Anonymous"));
        munmap(at, 3 * PAGE);
        close(f);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction act = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO | SA_NODEFER};
    sigaction(SIGBUS, &act, NULL);
    sigaction(SIGSEGV, &act, NULL);
    grows("anonymous", mmap(AT(0), 3 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    int id = shmget(IPC_PRIVATE, 3 * PAGE, 0600);
    grows("a System V segment", shmat(id, AT(0), 0));
    shmctl(id, IPC_RMID, NULL);
    around();
    locked();
    return 0;
}
