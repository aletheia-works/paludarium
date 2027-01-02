// mremap with MREMAP_FIXED of a range of several mappings, or one that ends in a gap: each moves as far as the others,
// and the gaps stay gaps (remap_move). What refuses it comes once those before it have moved.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { PAGE = 4096, SEAL = 462, AREA = 64, MAYMOVE = 1, FIXED = 2, DONTUNMAP = 4 };
#define AT(pages) ((char *)0x10000000000 + (pages) * PAGE)
#define TO AT(32)

static int file, one;

static void *map(int page, int pages, int prot, int flags, int fd, int offset) {
    return mmap(AT(page), pages * PAGE, prot, flags | MAP_FIXED | (fd < 0 ? MAP_ANONYMOUS : 0), fd, offset * PAGE);
}
static void wipe(void) {
    munmap(AT(0), AREA * PAGE);
    if (one >= 0) shmctl(one, IPC_RMID, NULL);
    one = -1;
}
// Pages 0 to 7: two of private memory, one that may only be read, a gap of one page, two of a file shared, one of it
// private, and one of private memory that is locked.
static void several(void) {
    wipe();
    map(0, 3, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0);
    for (int i = 0; i < 3; i++) *AT(i) = (char)('a' + i);
    mprotect(AT(2), PAGE, PROT_READ);
    map(4, 2, PROT_READ | PROT_WRITE, MAP_SHARED, file, 1);
    map(6, 1, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 3);
    *AT(6) = 'q';
    map(7, 1, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0);
    mlock(AT(7), PAGE);
    *AT(7) = 'z';
}
// The mappings there are between AT(0) and AT(AREA), with the first byte of each page.
static void show(void) {
    char line[256], access[8];
    unsigned long start, end, offset;
    int both[2];
    FILE *f = fopen("/proc/self/maps", "r");
    if (pipe(both) != 0) exit(1);
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%lx-%lx %7s %lx", &start, &end, access, &offset) != 4) continue;
        if (start < (unsigned long)AT(0) || start >= (unsigned long)AT(AREA)) continue;
        unsigned long base = (unsigned long)AT(0), from = (start - base) / PAGE, to = (end - base) / PAGE;
        printf("   %lu-%lu %s", from, to, access);
        if (strchr(line, '/')) printf(" %lu", offset / PAGE);
        printf(" ");
        for (unsigned long at = start; at < end; at += PAGE) {
            char byte = 0;
            if (write(both[1], (void *)at, 1) == 1 && read(both[0], &byte, 1) == 1)
                printf("%c", byte ? byte : '0');
            else
                printf("!");
        }
        printf("\n");
    }
    close(both[0]);
    close(both[1]);
    fclose(f);
}
static void moves(const char *what, int from, int pages, int to, int flags) {
    errno = 0;
    char *got = mremap(AT(from), pages * PAGE, pages * PAGE, flags, AT(to));
    if (got == MAP_FAILED)
        printf("%s: %s\n", what, strerror(errno));
    else
        printf("%s: %ld\n", what, (long)(got - AT(0)) / PAGE);
    show();
}

int main(void) {
    one = -1;
    file = memfd_create("several", 0);
    for (int i = 0; i < 6; i++) {
        char byte = (char)('0' + i);
        if (pwrite(file, &byte, 1, i * PAGE) != 1) return 1;
    }
    if (ftruncate(file, 6 * PAGE) != 0) return 1;
    several();
    moves("all of them", 0, 8, 32, MAYMOVE | FIXED);
    moves("and back", 32, 8, 0, MAYMOVE | FIXED);
    several();
    moves("from within one to within another", 1, 4, 32, MAYMOVE | FIXED);
    several();
    moves("from a gap", 3, 3, 32, MAYMOVE | FIXED);
    several();
    moves("one and a gap", 2, 2, 32, MAYMOVE | FIXED);
    several();
    moves("the last and what is after it", 6, 9, 32, MAYMOVE | FIXED);
    several();
    map(32, 8, PROT_READ | PROT_WRITE, MAP_PRIVATE, -1, 0);
    memset(AT(32), 'x', 8 * PAGE);
    moves("over others, one of which a gap keeps", 0, 8, 32, MAYMOVE | FIXED);
    several();
    moves("a copy that empties them", 0, 8, 32, MAYMOVE | FIXED | DONTUNMAP);
    several();
    moves("without a place", 0, 8, 32, MAYMOVE);
    several();
    moves("a place asked for", 0, 8, 32, MAYMOVE | DONTUNMAP);
    several();
    errno = 0;
    void *got = mremap(AT(0), 8 * PAGE, 7 * PAGE, MAYMOVE | FIXED, TO);
    printf("shorter: %s\n", got == MAP_FAILED ? strerror(errno) : "moved");
    got = mremap(AT(0), 7 * PAGE, 8 * PAGE, MAYMOVE | FIXED, TO);
    printf("longer: %s\n", got == MAP_FAILED ? strerror(errno) : "moved");
    several();
    moves("over itself", 0, 8, 7, MAYMOVE | FIXED);
    several();
    moves("onto what follows", 0, 4, 4, MAYMOVE | FIXED);
    several();
    syscall(SEAL, AT(5), PAGE, 0);
    moves("one of them sealed", 0, 8, 32, MAYMOVE | FIXED);
    wipe();
    map(8, 2, PROT_READ, MAP_PRIVATE, -1, 0);
    show();
    printf("those sealed stay: %s\n", munmap(AT(5), PAGE) ? strerror(errno) : "gone");
    return 0;
}
