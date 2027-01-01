/* Which addresses arch_prctl(ARCH_SET_FS) and (ARCH_SET_GS) take as a base,
 * and what is read back. Each in a child, which a signal may end.
 *
 * Left out are the bases that Linux takes with five levels of page tables
 * and refuses with four: from a page under bit 47 to two pages under bit
 * 56. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARCH_SET_GS 0x1001
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#define ARCH_GET_GS 0x1004

/* With no use of the thread's own storage, which a new fs base takes away. */
static long raw(long number, long a, long b) {
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(number), "D"(a), "S"(b) : "rcx", "r11", "memory");
    return result;
}
static void put(const char *line, int n) {
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(1L), "D"(1L), "S"(line), "d"((long)n) : "rcx", "r11", "memory");
}
static void prctl_row(int fs, uint64_t base) {
    uint64_t old = 0, now = 0;
    raw(158, fs ? ARCH_GET_FS : ARCH_GET_GS, (long)&old);
    long result = raw(158, fs ? ARCH_SET_FS : ARCH_SET_GS, (long)base);
    raw(158, fs ? ARCH_GET_FS : ARCH_GET_GS, (long)&now);
    raw(158, fs ? ARCH_SET_FS : ARCH_SET_GS, (long)old);
    char line[160];
    int n = snprintf(line, sizeof line, "result %ld, %s\n", result, now == base ? "read back" : now == old ? "as before" : "another");
    put(line, n);
}
static void row(const char *what, const char *name, void (*go)(int, uint64_t), int fs, uint64_t base) {
    printf("%s %s: ", what, name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        go(fs, base);
        _exit(0);
    }
    int status = 0;
    waitpid(p, &status, 0);
    if (WIFSIGNALED(status)) printf("ended by signal %d\n", WTERMSIG(status));
    else if (WEXITSTATUS(status)) printf("status %#x\n", status);
    fflush(stdout);
}
int main(void) {
    static const struct { const char *name; uint64_t base; } bases[] = {
        {"0", 0},
        {"a page", 0x10000},
        {"two pages under bit 47", 0x7fffffffe000ull},
        {"a page and a byte under bit 47", 0x7fffffffefffull},
        {"a page under bit 56", 0xfffffffffff000ull},
        {"bit 56", 0x100000000000000ull},
        {"bit 60", 0x1000000000000000ull},
        {"bit 63", 0x8000000000000000ull},
        {"the first of the kernel's half", 0xffff800000000000ull},
        {"the last page", 0xfffffffffffff000ull},
        {"all ones", ~0ull},
    };
    for (unsigned i = 0; i < sizeof bases / sizeof *bases; i++) {
        row("ARCH_SET_GS", bases[i].name, prctl_row, 0, bases[i].base);
        row("ARCH_SET_FS", bases[i].name, prctl_row, 1, bases[i].base);
    }
    puts("done");
    return 0;
}
