/* A return from a handler to an instruction pointer in the kernel's half,
 * where the thread cannot run, to one that is no canonical address, with four
 * levels of page tables and with five, and to one that is not mapped: what it gets,
 * in which order with the signals that wait, and what a handler of it sees
 * and returns to. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

enum {
    WAITS = 1,          /* a SIGSEGV waits already */
    HANDLED = 2,        /* SIGSEGV has a handler */
    IGNORED = 4,        /* SIGSEGV is ignored */
    OPEN = 8,           /* the frame's mask does not block SIGSEGV */
    LOWER_HANDLED = 16, /* the other signal has a handler */
    LOWER_KEPT = 32,    /* the frame's mask blocks the other signal too */
    LOWER_RETURNS = 64, /* the other signal's handler returns */
    SEGV_RETURNS = 128, /* SIGSEGV's handler returns, the first time */
    STACK_TOO = 256,    /* the frame's stack pointer is no canonical address either */
};
static int how, lower, segvs;
static uint64_t target;
static long long left_at, left_stack;

static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(3);
}
static const char *place(long long rip) {
    return rip == left_at ? "where it was" : (uint64_t)rip == target ? "the address" : "elsewhere";
}
static void on_segv(int sig, siginfo_t *info, void *context) {
    (void)sig;
    char line[320];
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    int blocked = sigismember(&now, SIGUSR2);
    const char *to = place(r[REG_RIP]);
    snprintf(line, sizeof line, "[SIGSEGV code %d, address %s, trap %lld, err %#llx, cr2 %s, SIGUSR2 blocked %d, to %s, stack %s, r12 %s, rax %lld] ",
             info->si_code, info->si_code <= 0 ? "none" : (uint64_t)info->si_addr == target ? "the address" : info->si_addr ? "some" : "0",
             r[REG_TRAPNO], r[REG_ERR], (uint64_t)r[REG_CR2] == target ? "the address" : r[REG_CR2] ? "some" : "0",
             blocked, to,
             r[REG_RSP] == left_stack ? "as it was" : "another", r[REG_R12] == 0x1234 ? "the frame's" : "another",
             (r[REG_RAX] >= 0 && r[REG_RAX] <= 15) ? r[REG_RAX] : -1);
    say(line);
    if ((how & SEGV_RETURNS) && !segvs++) return;
    _exit(2);
}
static void on_lower(int sig, siginfo_t *info, void *context) {
    (void)sig, (void)info;
    ucontext_t *u = context;
    char line[96];
    snprintf(line, sizeof line, "[the other, to %s, rax %lld] ", place(u->uc_mcontext.gregs[REG_RIP]),
             (u->uc_mcontext.gregs[REG_RAX] >= 0 && u->uc_mcontext.gregs[REG_RAX] <= 15) ? u->uc_mcontext.gregs[REG_RAX] : -1);
    say(line);
    if (how & LOWER_RETURNS) return;
    _exit(4);
}
static void bad_return(int sig, siginfo_t *info, void *context) {
    (void)sig, (void)info;
    ucontext_t *u = context;
    left_at = u->uc_mcontext.gregs[REG_RIP], left_stack = u->uc_mcontext.gregs[REG_RSP];
    u->uc_mcontext.gregs[REG_R12] = 0x1234;
    u->uc_mcontext.gregs[REG_RAX] = 7;
    sigemptyset(&u->uc_sigmask);
    sigaddset(&u->uc_sigmask, SIGUSR2);
    if (!(how & OPEN)) sigaddset(&u->uc_sigmask, SIGSEGV);
    if (how & LOWER_KEPT) sigaddset(&u->uc_sigmask, lower);
    u->uc_mcontext.gregs[REG_RIP] = (long long)target;
    if (how & STACK_TOO) u->uc_mcontext.gregs[REG_RSP] = (long long)0x8000000000000000ULL;
}
static void row(const char *name, uint64_t address, int flags, int other) {
    if (other) printf("%s, %d waits: ", name, other);
    else printf("%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        how = flags, lower = other, target = address;
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(10);
        static char stack[32768];
        stack_t alt = {.ss_sp = stack, .ss_size = sizeof stack};
        sigaltstack(&alt, NULL);
        struct sigaction a = {.sa_sigaction = bad_return, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &a, NULL);
        if (how & HANDLED) {
            struct sigaction s = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO | (how & STACK_TOO ? SA_ONSTACK : 0)};
            sigaction(SIGSEGV, &s, NULL);
        }
        if (how & IGNORED) signal(SIGSEGV, SIG_IGN);
        if (how & LOWER_HANDLED) {
            struct sigaction s = {.sa_sigaction = on_lower, .sa_flags = SA_SIGINFO | (how & STACK_TOO ? SA_ONSTACK : 0)};
            sigaction(lower, &s, NULL);
        } else if (lower) signal(lower, SIG_DFL);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGSEGV);
        if (lower) sigaddset(&set, lower);
        sigprocmask(SIG_BLOCK, &set, NULL);
        long self = syscall(SYS_gettid);
        if (how & WAITS) syscall(SYS_tgkill, getpid(), self, SIGSEGV);
        if (lower) syscall(SYS_tgkill, getpid(), self, lower);
        raise(SIGUSR1);
        _exit(1);
    }
    int status = 0;
    waitpid(p, &status, 0);
    if (WIFSIGNALED(status)) printf("signal %d\n", WTERMSIG(status));
    else printf("status %#x\n", status);
    fflush(stdout);
}

int main(void) {
    static const struct { const char *name; uint64_t address; } places[] = {
        {"the last page", 0xfffffffffffff000ull},
        {"the kernel's first", 0xffff800000000000ull},
        {"no canonical address", 0x8000000000000000ull},
        {"no canonical address, below", 0x4000000000000000ull},
        {"unmapped", 0x10000ull},
    };
    char name[128];
#define ROW(text, flags, other) (snprintf(name, sizeof name, "%s, %s", places[i].name, text), row(name, places[i].address, flags, other))
    for (unsigned i = 0; i < sizeof places / sizeof *places; i++) {
        /* Nothing waits. */
        ROW("no handler", OPEN, 0);
        ROW("no handler, blocked by the frame", 0, 0);
        ROW("handled", HANDLED | OPEN, 0);
        ROW("handled, it returns", HANDLED | OPEN | SEGV_RETURNS, 0);
        ROW("handled, blocked by the frame", HANDLED, 0);
        ROW("ignored", IGNORED | OPEN, 0);
        /* A SIGSEGV waits already. */
        ROW("one waits", WAITS | OPEN, 0);
        ROW("one waits, handled", WAITS | HANDLED | OPEN, 0);
        ROW("one waits, handled, it returns", WAITS | HANDLED | OPEN | SEGV_RETURNS, 0);
        ROW("one waits, handled, blocked by the frame", WAITS | HANDLED, 0);
        /* Another signal waits. */
        static const int others[] = {SIGFPE, SIGTERM, SIGUSR2};
        for (int k = 0; k < 2; k++) {
            ROW("no handler", OPEN, others[k]);
            ROW("handled", HANDLED | OPEN, others[k]);
            ROW("the other handled", LOWER_HANDLED | OPEN, others[k]);
            ROW("the other handled and returns", LOWER_HANDLED | LOWER_RETURNS | OPEN, others[k]);
            ROW("both handled, the other returns", LOWER_HANDLED | LOWER_RETURNS | HANDLED | OPEN, others[k]);
            ROW("both handled, both return", LOWER_HANDLED | LOWER_RETURNS | HANDLED | OPEN | SEGV_RETURNS, others[k]);
            ROW("the other kept blocked, handled", LOWER_KEPT | HANDLED | OPEN, others[k]);
            ROW("one waits, no handler", WAITS | OPEN, others[k]);
            ROW("one waits, both handled, the other returns", WAITS | LOWER_HANDLED | LOWER_RETURNS | HANDLED | OPEN, others[k]);
        }
    }
    return 0;
}
