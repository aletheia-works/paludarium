/* A run of memory that may not be run: what the fault says of the page, which
 * a fetch brings in first as a read does, whether the page is there after it,
 * and what a write then is. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#endif
static sigjmp_buf back;
static siginfo_t info;
static long long err, rip;
static long faults;

static long minor(void) {
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    return usage.ru_minflt;
}
static void fault(int sig, siginfo_t *i, void *context) {
    long long *r = ((ucontext_t *)context)->uc_mcontext.gregs;
    faults = minor() - faults;
    info = *i, err = r[REG_ERR], rip = r[REG_RIP];
    siglongjmp(back, sig);
}
static int there(char *page) {
    unsigned char state = 0;
    return mincore(page, 4096, &state) ? -1 : state & 1;
}
static void run(const char *name, char *at) {
    char *page = (char *)(((uintptr_t)at + 4095) & ~4095ul);
    int before = there(page);
    printf("%s: ", name);
    fflush(stdout);
    int sig = sigsetjmp(back, 1);
    if (sig == 0) {
        faults = minor();
        ((void (*)(void))at)();
        puts("runs");
        return;
    }
    printf("signal %d, code %d, err %#llx, address +%ld, at +%ld, faults %ld, there %d, then %d\n", sig, info.si_code, err,
           (long)((char *)info.si_addr - at), (long)(rip - (intptr_t)at), faults, before, there(page));
}
static void twice(const char *name, char *page) {
    run(name, page);
    run("  again", page);
    int sig = sigsetjmp(back, 1);
    if (sig == 0) *(volatile char *)page = 1;
    if (sig) printf("  a write: signal %d, code %d, err %#llx\n", sig, info.si_code, err);
    else puts("  a write: done");
}
/* One page, with none beside it. */
static char *page_of(int prot) {
    char *room = mmap(NULL, 3 * 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return mmap(room + 4096, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
}

/* The stack below the caller's, more of it than a handler takes: a page of it
 * that comes in with the signal's frame is a fault too. */
__attribute__((noinline)) static void touch_stack(void) {
    volatile char below[1 << 16];
    for (unsigned at = 0; at < sizeof below; at += 1024) below[at] = 1;
}

int main(void) {
    struct sigaction a = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &a, NULL);
    sigaction(SIGBUS, &a, NULL);
    /* The handler's own pages come in. */
    touch_stack();
    if (sigsetjmp(back, 1) == 0) *(volatile char *)page_of(PROT_READ) = 1;
    twice("may be read", page_of(PROT_READ));
    twice("may be read and written", page_of(PROT_READ | PROT_WRITE));
    twice("may be written", page_of(PROT_WRITE));
    twice("may be nothing", page_of(PROT_NONE));
    int file = memfd_create("file", 0);
    if (write(file, "a", 1) != 1) return 1;
    twice("of a file, shared", mmap(NULL, 4096, PROT_READ, MAP_SHARED, file, 0));
    twice("of a file, its own", mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 0));
    char *map = mmap(NULL, 8192, PROT_READ, MAP_SHARED, file, 0);
    twice("past a file's end", map + 4096);
    mprotect(map + 4096, 4096, PROT_NONE);
    twice("past a file's end, nothing", map + 4096);
    char *gone = page_of(PROT_READ);
    munmap(gone, 4096);
    twice("not mapped", gone);
    /* `movabs` to rax, its last eight bytes on the next page. */
    char *code = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    code[4094] = 0x48, code[4095] = (char)0xb8;
    mprotect(code, 4096, PROT_READ | PROT_EXEC);
    mprotect(code + 4096, 4096, PROT_READ);
    run("an instruction that runs on into it", code + 4094);
    static const struct {
        const char *name;
        int prot;
    } guards[] = {{"a guard that may be read", PROT_READ}, {"a guard that may be written", PROT_READ | PROT_WRITE}, {"a guard that may be nothing", PROT_NONE}};
    static int i;
    for (i = 0; i < 3; i++) {
        char *guard = page_of(guards[i].prot);
        if (madvise(guard, 4096, MADV_GUARD_INSTALL)) puts("no guards");
        twice(guards[i].name, guard);
        int sig = sigsetjmp(back, 1);
        if (sig == 0) (void)*(volatile char *)guard;
        if (sig) printf("  a read: signal %d, code %d, err %#llx\n", sig, info.si_code, err);
    }
    return 0;
}
