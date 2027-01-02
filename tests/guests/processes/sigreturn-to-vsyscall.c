/* A return from a handler into the vsyscall page: an entry runs as if it were
 * called, going on where the frame's stack pointer says; with no entry there,
 * or a stack or a pointer that is no good, it is the page's SIGSEGV. And what
 * a signal that waits does before. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define PAGE 0xffffffffff600000ull
enum { GETTIMEOFDAY, TIME, GETCPU, WILD };

static sigjmp_buf back;
static uint64_t cell[64], to, stack;
static int what, lower_ran;
static struct timeval now;
static unsigned cpu, node;
static uint64_t landed_with[4];
static siginfo_t info;
static long long seen[NGREG];
extern char landed[];

static void fault(int sig, siginfo_t *i, void *context) {
    info = *i;
    memcpy(seen, ((ucontext_t *)context)->uc_mcontext.gregs, sizeof seen);
    siglongjmp(back, sig);
}
static void lower(int sig) {
    (void)sig;
    lower_ran++;
}
static void returns(int sig, siginfo_t *i, void *context) {
    (void)sig, (void)i;
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    r[REG_RIP] = (long long)to;
    r[REG_RSP] = (long long)stack;
    r[REG_RAX] = 7;
    r[REG_RCX] = 0x1111, r[REG_R11] = 0x2222;
    r[REG_RDI] = what == GETTIMEOFDAY ? (intptr_t)&now : what == GETCPU ? (intptr_t)&cpu : 0;
    if (what == WILD) r[REG_RDI] = 8;
    r[REG_RSI] = what == GETCPU ? (intptr_t)&node : 0;
    r[REG_RDX] = 0;
    sigdelset(&u->uc_sigmask, SIGUSR2);
}
__attribute__((noinline)) static void row(const char *name, uint64_t address, int call, uint64_t at, int waits) {
    to = address, what = call, lower_ran = 0;
    stack = at ? at : (uint64_t)(uintptr_t)&cell[32];
    cell[32] = (uint64_t)(uintptr_t)landed;
    memset(&now, 0, sizeof now);
    cpu = node = 99999;
    printf("%s: ", name);
    int sig = sigsetjmp(back, 1);
    if (sig == 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR2);
        sigprocmask(SIG_BLOCK, &set, NULL);
        if (waits) raise(SIGUSR2);
        raise(SIGUSR1);
        /* Only by the entry's return, on the stack of `cell`. */
        __asm__ volatile("landed:\n"
                         "mov %%rax, %0\n"
                         "mov %%rcx, %1\n"
                         "mov %%r11, %2\n"
                         "mov %%rsp, %3\n"
                         : "=m"(landed_with[0]), "=m"(landed_with[1]), "=m"(landed_with[2]), "=m"(landed_with[3]));
        siglongjmp(back, 1000);
    }
    if (sig == 1000) {
        long long rax = (long long)landed_with[0];
        printf("lands, rax %s%lld, a time %d, cpu %d, node %d, rcx %#llx, r11 %#llx, stack %+lld",
               rax > 1000000000 ? "a time " : "", rax > 1000000000 ? 0 : rax, now.tv_sec > 1000000000,
               cpu != 99999, node != 99999, (unsigned long long)landed_with[1],
               (unsigned long long)landed_with[2], (long long)(landed_with[3] - stack));
    } else {
        printf("signal %d, code %d, address %#llx, at %#llx, rax %lld, stack %+lld", sig, info.si_code,
               (unsigned long long)(uintptr_t)info.si_addr, (unsigned long long)seen[REG_RIP], seen[REG_RAX],
               (long long)((uint64_t)seen[REG_RSP] - stack));
        /* The page's own SIGSEGV is no fault's: these are of the last one. */
        if (info.si_code != SI_KERNEL)
            printf(", err %#llx, trap %lld, cr2 %#llx", (unsigned long long)seen[REG_ERR], seen[REG_TRAPNO],
                   (unsigned long long)seen[REG_CR2]);
    }
    printf(", the other ran %d\n", lower_ran);
}

int main(void) {
    static char other[65536];
    stack_t alt = {.ss_sp = other, .ss_size = sizeof other};
    sigaltstack(&alt, NULL);
    struct sigaction a = {.sa_sigaction = fault, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER};
    sigaction(SIGSEGV, &a, NULL);
    sigaction(SIGBUS, &a, NULL);
    a.sa_sigaction = returns;
    a.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &a, NULL);
    struct sigaction l = {.sa_handler = lower, .sa_flags = SA_ONSTACK};
    sigaction(SIGUSR2, &l, NULL);
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int waits = 0; waits < 2; waits++) {
        printf("-- %s\n", waits ? "another signal waits" : "nothing waits");
        row("gettimeofday", PAGE, GETTIMEOFDAY, 0, waits);
        row("time", PAGE + 0x400, TIME, 0, waits);
        row("getcpu", PAGE + 0x800, GETCPU, 0, waits);
        row("no entry, the fourth", PAGE + 0xc00, TIME, 0, waits);
        row("no entry, a byte in", PAGE + 1, GETTIMEOFDAY, 0, waits);
        row("no entry, the last byte", PAGE + 0xfff, TIME, 0, waits);
        row("time, to nowhere", PAGE + 0x400, WILD, 0, waits);
        row("time, a stack that is not there", PAGE + 0x400, TIME, 0x10000, waits);
        row("time, a stack at no canonical address", PAGE + 0x400, TIME, 0x8000000000000000ull, waits);
        row("the byte before the page", PAGE - 1, TIME, 0, waits);
        row("the page after", PAGE + 0x1000, TIME, 0, waits);
    }
    /* The page's SIGSEGV as one that the thread blocks waits: the end, though
       it has a handler. */
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGSEGV);
        sigprocmask(SIG_BLOCK, &set, NULL);
        raise(SIGSEGV);
        alarm(5);
        ((long (*)(void))(PAGE + 0xc00))();
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("with a SIGSEGV that waits, blocked: signal %d\n", WTERMSIG(status));
    return 0;
}
