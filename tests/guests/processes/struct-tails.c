/* What a call that takes a structure with its size answers when the structure
   is longer than the kernel's, which byte of it is not 0 and which page of it
   is not there: one table, the same rows for each call. The bytes the rows set
   lie far past what any kernel knows, so an older one answers the same. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
#include <signal.h>
/* Output, and the structures put together. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { PAGE = 4096, SHORT = -1, LEAST = -2 };

/* The first version's size, and where the structure holds its own size (-1:
   the call takes it apart). */
static const struct {
    const char *name;
    int least, holds;
} calls[] = {
    {"openat2", 24, -1},     {"clone3", 64, -1},    {"mount_setattr", 32, -1},
    {"setxattrat", 16, -1},  {"getxattrat", 16, -1}, {"file_setattr", 24, -1},
    {"landlock", 8, -1},     {"addfd", 24, -1},      {"listmount", 24, 0},
    {"statmount", 24, 0},    {"listns", 32, 0},      {"sched_setattr", 48, 0},
    {"perf", 64, 4},         {"perf-modify", 64, 4},
    {"bpf", 32, -1},
};

/* The size given, how many of its bytes lie before the edge of two pages,
   which one byte is not 0 (-1: none), and what the pages before and after the
   edge are: writable, read-only or not there. */
static const struct {
    const char *name;
    int size, before, one;
    char first, second;
} rows[] = {
    {"short", SHORT, 1024, -1, 'w', 'w'},
    {"least, then no page", LEAST, LEAST, -1, 'w', '-'},
    {"zeros, then no page", 1024, 1024, -1, 'w', '-'},
    {"last byte", 1024, 1024, 1023, 'w', '-'},
    {"zeros to no page", 1088, 1024, -1, 'w', '-'},
    {"byte before no page", 1088, 1024, 1023, 'w', '-'},
    {"byte far before no page", 1088, 1024, 512, 'w', '-'},
    {"byte in the next page", 1088, 1024, 1060, 'w', 'w'},
    {"zeros in two pages", 1088, 1024, -1, 'w', 'w'},
    {"no start, zeros", 1024, 7, -1, '-', 'w'},
    {"no start, a byte", 1024, 7, 1000, '-', 'w'},
    {"start cut by no page", 1024, 8, -1, 'w', '-'},
    {"nothing there", 1024, 1024, -1, '-', '-'},
    {"read-only, a byte", 1024, 1024, 1000, 'r', 'w'},
    {"read-only, zeros", 1024, 1024, -1, 'r', 'w'},
    {"read-only, short", SHORT, 1024, -1, 'r', 'w'},
    {"a page", PAGE, 2048, -1, 'w', 'w'},
    {"a page, last byte", PAGE, 2048, PAGE - 1, 'w', 'w'},
    {"over a page", PAGE + 1, 2048, -1, 'w', 'w'},
    {"over a page, nothing there", PAGE + 1, 2048, -1, '-', '-'},
    {"short, nothing there", SHORT, 1024, -1, '-', '-'},
    {"size 0", 0, 1024, -1, 'w', 'w'},
};

static char *pages;
static int listener, counter;

static int protection(char c) {
    return c == 'w' ? PROT_READ | PROT_WRITE : c == 'r' ? PROT_READ : PROT_NONE;
}

/* A structure the call takes, or one with a wrong field in what it knows. */
static void fill(int call, char *at, int size, int wrong) {
    uint32_t *w = (uint32_t *)at;
    uint64_t *d = (uint64_t *)at;
    if (calls[call].holds >= 0) w[calls[call].holds / 4] = size;
    switch (call) {
    case 0: d[0] = wrong ? 1ull << 40 : 0; break;
    case 1: d[4] = wrong ? 0x100 : SIGCHLD; break;
    case 2: d[2] = wrong ? 3 << 17 : 0; break;
    case 3:
    case 4: w[3] = wrong ? 8 : 0; break;
    case 5: d[0] = wrong ? 1ull << 40 : 0; break;
    case 6: d[0] = wrong ? 1ull << 63 : 1; break;
    case 7: w[2] = wrong ? 8 : 0, w[3] = listener; break;
    case 8:
    case 9: d[1] = wrong ? 0 : ~0ull; break;
    case 10: w[1] = wrong; break;
    case 11: w[1] = wrong ? ~0u : 0; break;
    /* A lookup in a map that is no descriptor, or with a field it has not. */
    case 14: w[0] = ~0u, d[5] = wrong; break;
    default: w[0] = 1, d[5] = wrong ? 1ull << 63 : 0x61; break;
    }
}

static long ask(int call, void *at, long size) {
    static uint64_t out[512];
    switch (call) {
    case 0: return syscall(437, -100, "/", at, size);
    case 1: {
        long pid = syscall(435, at, size);
        if (!pid) _exit(0);
        if (pid > 0) waitpid(pid, 0, 0);
        return pid;
    }
    case 2: return syscall(442, -100, "/", 0, at, size);
    case 3: return syscall(463, -100, "/none", 0, "user.none", at, size);
    case 4: return syscall(464, -100, "/none", 0, "user.none", at, size);
    case 5: return syscall(469, -100, "/none", at, size, 0);
    case 6: return syscall(444, at, size, 0L);
    case 7: return ioctl(listener, (int)(0x40002103u | (unsigned)size << 16), at);
    case 8: return syscall(458, at, out, 4L, 0L);
    case 9: return syscall(457, at, out, sizeof out, 0L);
    case 10: return syscall(470, at, out, 4L, 0L);
    case 11: return syscall(314, 0L, at, 0L);
    case 12: return syscall(298, at, 0L, -1L, -1L, 0L);
    case 13: return ioctl(counter, 0x4008240b, at);
    default: return syscall(321, 1, at, size);
    }
}

static void one(int call, unsigned row, int wrong) {
    int least = calls[call].least, holds = calls[call].holds;
    int size = rows[row].size, before = rows[row].before;
    if (size < 0) size = size == SHORT ? least - 1 : least;
    if (before < 0) before = least;
    mprotect(pages, 2 * PAGE, PROT_READ | PROT_WRITE);
    memset(pages, 0, 3 * PAGE);
    char *at = pages + PAGE - before;
    /* A field at an odd address is no matter on x86-64. */
    fill(call, at, size, wrong);
    if (rows[row].one >= 0) at[rows[row].one] = 1;
    mprotect(pages, PAGE, protection(rows[row].first));
    mprotect(pages + PAGE, PAGE, protection(rows[row].second));
    errno = 0;
    long r = ask(call, at, size);
    int error = r < 0 ? errno : 0;
    mprotect(pages, 2 * PAGE, PROT_READ | PROT_WRITE);
    printf(" %d", error);
    /* Whether the kernel wrote its own size back. */
    int now = size;
    if (holds >= 0) memcpy(&now, at + holds, 4);
    if (now != size) printf("+");
    if (r >= 0 && (call == 0 || call == 6 || call == 12)) close((int)r);
}

/* The listener's receive takes 80 bytes of 0; it is not asked with them all
   there, as it would wait. */
static void receive(void) {
    static const struct {
        int before, one;
        char first, second;
    } all[] = {
        {80, 0, 'w', 'w'}, {80, 79, 'w', '-'}, {40, 60, 'w', 'w'}, {40, 39, 'w', '-'},
        {40, 0, 'w', '-'}, {40, -1, 'w', '-'}, {40, 60, '-', 'w'}, {80, -1, '-', '-'},
    };
    printf("receive:");
    for (unsigned i = 0; i < COUNT(all); i++) {
        mprotect(pages, 2 * PAGE, PROT_READ | PROT_WRITE);
        memset(pages, 0, 3 * PAGE);
        char *at = pages + PAGE - all[i].before;
        if (all[i].one >= 0) at[all[i].one] = 1;
        mprotect(pages, PAGE, protection(all[i].first));
        mprotect(pages + PAGE, PAGE, protection(all[i].second));
        printf(" %d", ioctl(listener, 0xc0502100u, at) < 0 ? errno : 0);
    }
    printf("\n");
}

/* Structures at the end of the addresses, some of which end past the last one,
   and of no size at all. */
static void ends(void) {
    static const long at[] = {-1, -40, -168, -576, -PAGE, -2 * PAGE, 0, 8};
    static const int sizes[] = {0, 1, 40, 576, PAGE, PAGE + 1};
    printf("the end of the addresses, for each address the sizes 0, 1, 40, 576, a page and more\n");
    for (unsigned call = 0; call < COUNT(calls); call++) {
        printf("  %s:", calls[call].name);
        for (unsigned i = 0; i < COUNT(at); i++)
            for (unsigned j = 0; j < COUNT(sizes); j++) {
                int error = ask(call, (void *)at[i], sizes[j]) < 0 ? errno : 0;
                printf("%s%d", j ? "/" : " ", error);
            }
        printf("\n");
    }
    /* What bpf tells of a map: its structure is named in another. */
    uint32_t make[16] = {2, 4, 4, 1};
    int map = syscall(321, 0, make, sizeof make);
    printf("bpf info, a map %d:", map >= 0);
    for (unsigned i = 0; i < COUNT(at); i++)
        for (unsigned j = 0; j < COUNT(sizes); j++) {
            struct {
                uint32_t fd, size;
                uint64_t at;
            } asked = {map, sizes[j], at[i]};
            int error = syscall(321, 15, &asked, sizeof asked) < 0 ? errno : 0;
            printf("%s%d", j ? "/" : " ", error);
        }
    printf("\n");
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    pages = mmap(0, 3 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    /* A filter of one instruction, which returns SECCOMP_RET_ALLOW, set with
       SECCOMP_FILTER_FLAG_NEW_LISTENER. */
    struct {
        uint16_t code;
        uint8_t yes, no;
        uint32_t value;
    } allow = {0x06, 0, 0, 0x7fff0000};
    struct {
        uint16_t count;
        void *first;
    } program = {1, &allow};
    listener = syscall(SYS_seccomp, 1, 8, &program);
    memset(pages, 0, PAGE);
    ((uint32_t *)pages)[0] = 1, ((uint32_t *)pages)[1] = 64, ((uint64_t *)pages)[5] = 0x61;
    counter = syscall(298, pages, 0L, -1L, -1L, 0L);
    printf("listener %d, counter %d\n", listener >= 0, counter >= 0);
    for (unsigned row = 0; row < COUNT(rows); row++) {
        printf("%s\n", rows[row].name);
        for (unsigned call = 0; call < COUNT(calls); call++) {
            printf("  %s:", calls[call].name);
            for (int wrong = 0; wrong < 2; wrong++) one(call, row, wrong);
            printf("\n");
        }
    }
    receive();
    ends();
    return 0;
}
