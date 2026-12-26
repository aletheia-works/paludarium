/* `maps`, `smaps` and `numa_maps` read in pieces, with something changed
   between two of them: which regions the rest shows as mappings come and go
   around the place the reader has reached, and what a read gives of a process
   that has ended, by how near the end of its text the reader was. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

enum { P = 4096, AREA = 64, TEXT = 1 << 20, RECORDS = 512 };
/* Below the program, so that its regions are the first ones shown. */
#define BASE 0x200000UL
#define TOP 0x7fffffffe000UL
static char text[TEXT], into[TEXT], printed[1 << 16];
static long starts[RECORDS + 1];
static const char *const files[] = {"maps", "smaps", "numa_maps"};

static void fail(const char *what) {
    printf("%s: %s\n", what, strerror(errno));
    exit(1);
}
static void map(unsigned long at, int pages, int prot) {
    void *p = mmap((void *)at, pages * P, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != (void *)at) fail("mmap");
}
static void at(int page, int pages, int prot) { map(BASE + page * P, pages, prot); }
static void clear(void) {
    if (munmap((void *)BASE, AREA * P)) fail("munmap");
}

/* The place of each region's text in `text`, of `length` bytes: a line that
   starts with an address; the end of it all is the last. */
static int records(long length) {
    int count = 0;
    for (char *p = text; p < text + length; p = strchr(p, '\n') + 1) {
        char *end;
        strtoul(p, &end, 16);
        if (end - p >= 6 && (*end == '-' || *end == ' ')) starts[count++] = p - text;
        if (count == RECORDS) exit(1);
    }
    starts[count] = length;
    return count;
}
static int open_of(int pid, const char *file) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/%s", pid, file);
    int fd = open(path, O_RDONLY);
    if (fd < 0) fail(path);
    return fd;
}
static long whole(int fd) {
    long length = 0, n;
    while ((n = read(fd, text + length, TEXT - 1 - length)) > 0) length += n;
    text[length] = 0;
    return n ? -errno : length;
}
/* Reads `count` bytes, which must be there. */
static void take(int fd, long count) {
    while (count) {
        long n = read(fd, into, count);
        if (n <= 0) fail("read");
        count -= n;
    }
}

/* How many regions `fd` shows, whose places are then in `starts`; read again
   until this process has every page that takes, as `numa_maps` counts them. */
static int settled(int fd) {
    int count = 0;
    for (int i = 0; i < 3; i++) {
        memset(into, i, TEXT);
        lseek(fd, 0, SEEK_SET);
        count = records(whole(fd));
    }
    lseek(fd, 0, SEEK_SET);
    return count;
}

/* What becomes of the regions: A is pages 8 to 11, readable, B 16 to 19,
   writable too, and C 32 to 35, readable, with nothing between them. */
static void change(int what) {
    int r = PROT_READ, w = PROT_READ | PROT_WRITE, x = PROT_READ | PROT_EXEC;
    switch (what) {
    case 1: at(13, 1, x); break;
    case 2: at(12, 1, x); break;
    case 3: at(15, 1, x); break;
    case 4: at(12, 4, x); break;
    case 5: at(13, 1, x), at(24, 1, x); break;
    case 6: at(12, 2, r); break;
    case 7: at(14, 2, w); break;
    case 8: munmap((void *)(BASE + 16 * P), 4 * P); break;
    case 9: munmap((void *)(BASE + 16 * P), 2 * P); break;
    case 10: munmap((void *)(BASE + 8 * P), 4 * P); break;
    case 11: munmap((void *)(BASE + 10 * P), 2 * P); break;
    case 12: mprotect((void *)(BASE + 17 * P), P, r); break;
    case 13: mprotect((void *)(BASE + 10 * P), P, w); break;
    case 14: at(4, 1, x); break;
    case 15: munmap((void *)(BASE + 8 * P), 12 * P); break;
    case 16: munmap((void *)(BASE + 16 * P), 4 * P), at(13, 6, x); break;
    case 17: clear(); break;
    }
}
static const char *const changes[] = {
    "nothing", "one in the gap after A", "one right after A", "one right before B",
    "one that fills the gap", "one in each gap", "A longer", "B from lower",
    "no B", "B from higher", "no A", "A shorter", "B in three", "A in three",
    "one before A", "neither A nor B", "another over where B began", "none",
};
/* Where the reader stops: after A's text, in it, or in B's. */
static const char *const stops[] = {"after A", "in A", "in B", "after B"};

static void shown(long from, long length) {
    memmove(text, text + from, length - from + 1);
    int count = records(length - from);
    for (int i = 0; i < count; i++) {
        char *end;
        unsigned long a = strtoul(text + starts[i], &end, 16);
        if (a < BASE || a >= BASE + AREA * P) continue;
        printf(" %lu", (a - BASE) / P);
        if (*end == '-') printf("-%lu", (strtoul(end + 1, 0, 16) - BASE) / P);
    }
}
static void regions(const char *file) {
    for (int stop = 0; stop < 4; stop++)
        for (int what = 0; what < 18; what++) {
            at(8, 4, PROT_READ), at(16, 4, PROT_READ | PROT_WRITE), at(32, 4, PROT_READ);
            int fd = open_of(getpid(), file);
            settled(fd);
            /* A region at a time, so that no more is made than is read. */
            take(fd, stop == 1 ? 5 : starts[1]);
            if (stop >= 2) take(fd, stop == 2 ? 5 : starts[2] - starts[1]);
            change(what);
            long rest = whole(fd);
            printf("%s, %s, %s:", file, stops[stop], changes[what]);
            /* What is left of the text of the one it was in is no address. */
            shown(0, rest);
            printf("\n");
            close(fd);
            clear();
        }
}
/* A region above all the others, once the reader has come `left` regions near
   the end. The place may be the top of the first thread's stack, which this
   process does not use (`above_all`). */
static void above(const char *file) {
    munmap((void *)TOP, P);
    for (int left = 0; left < 4; left++) {
        int fd = open_of(getpid(), file);
        int count = settled(fd);
        for (int i = 0; i < count - left; i++) take(fd, starts[i + 1] - starts[i]);
        map(TOP, 1, PROT_READ);
        long rest = whole(fd);
        int more = records(rest), there = 0;
        for (int i = 0; i < more; i++) there |= strtoul(text + starts[i], 0, 16) == TOP;
        printf("%s, %d left, one above them all: %d more, %s\n", file, left, more, there ? "it too" : "not it");
        munmap((void *)TOP, P);
        close(fd);
    }
}
/* A process that a thread forks has that thread alone, and its stack, so
   nobody there is on the first thread's. */
static void *forks(void *file) {
    int status, pid = fork();
    if (!pid) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        above(file);
        fflush(stdout);
        _exit(0);
    }
    if (waitpid(pid, &status, 0) != pid || status) fail("the process with one above them all");
    return 0;
}
static void above_all(const char *file) {
    pthread_t t;
    fflush(stdout);
    if (pthread_create(&t, 0, forks, (void *)file) || pthread_join(t, 0)) fail("a thread");
}
/* What two reads give once the process has ended, `left` regions before the
   end of its text, or in the last. */
static void ended(const char *file) {
    for (int reaped = 0; reaped < 2; reaped++)
        for (int left = -2; left < 4; left++) {
            int pid = fork();
            if (!pid) {
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                for (;;) pause();
            }
            int fd = open_of(pid, file);
            int count = settled(fd);
            int last = count - (left < 0 ? 0 : left);
            for (int i = 0; i < last; i++)
                take(fd, starts[i + 1] - starts[i] - (left == -1 && i == count - 1));
            /* Told of its end. */
            if (left == -2 && read(fd, into, 1) != 0) fail("the end");
            kill(pid, SIGKILL);
            siginfo_t info;
            if (waitid(P_PID, pid, &info, WEXITED | (reaped ? 0 : WNOWAIT))) fail("waitid");
            printf("%s, %s, ", file, reaped ? "reaped" : "a zombie");
            if (left == -2) printf("read to its end:");
            else if (left == -1) printf("a byte left:");
            else printf("%d regions left:", left);
            for (int i = 0; i < 3; i++) {
                long n = read(fd, into, sizeof into);
                if (n > 1) printf(" some");
                else printf(" %ld", n < 0 ? -(long)errno : n);
            }
            printf("\n");
            close(fd);
            if (!reaped) waitpid(pid, 0, 0);
        }
}

int main(void) {
    setvbuf(stdout, printed, _IOFBF, sizeof printed);
    memset(text, 1, TEXT);
    for (int i = 0; i < 3; i++) {
        regions(files[i]);
        above_all(files[i]);
        ended(files[i]);
        fflush(stdout);
    }
    printf("end\n");
    return 0;
}
