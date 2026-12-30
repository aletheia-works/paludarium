/* A return from a handler that cannot be done: the frame's mask is taken
 * first, and SIGSEGV then comes as a forced signal, ahead of those that wait.
 *
 * Where a SIGSEGV waits for the thread already, that one takes the forced
 * one in and goes in its own turn among the others, so a SIGFPE or SIGILL
 * with no action that waits ends the process first.
 *
 * Left out, as the emulator is not as Linux there (docs/guide/limitations.md):
 * the rows of a frame whose instruction pointer is no canonical address in
 * which Linux restores the frame, takes the signals that wait and lets the
 * return fault (the emulator takes the frame's mask and forces SIGSEGV as
 * for any other frame, so a handler sees the thread's registers and not the
 * frame's), and the rows in which a SIGSEGV with a handler waits that the
 * frame does not block and no SIGFPE or SIGILL ends the process first, where
 * Linux runs the handler and the emulator ends the process at once. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

enum {
    FP = 1,         /* a floating-point state that cannot be read */
    RIP = 2,        /* an instruction pointer outside user space */
    NO_FRAME = 4,   /* no frame that can be read */
    WAITS = 8,      /* a SIGSEGV waits already */
    HANDLED = 16,   /* SIGSEGV has a handler */
    IGNORED = 32,   /* SIGSEGV is ignored */
    OPEN = 64,      /* the frame's mask does not block SIGSEGV */
    LOWER_HANDLED = 128, /* the other signal has a handler */
    LOWER_KEPT = 256,    /* the frame's mask blocks the other signal too */
};
static int how, lower;
static long long left_at, left_stack;

static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(3);
}
static void on_segv(int sig, siginfo_t *info, void *context) {
    (void)sig;
    char line[224];
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    /* One that was sent has its sender where a fault has its address. */
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    /* What its frame returns to: the frame that could not be restored, or not. */
    snprintf(line, sizeof line, "[SIGSEGV code %d, address %s, SIGUSR2 blocked %d, to %s, stack %s, r12 %s, rax %lld] ",
             info->si_code, info->si_code <= 0 ? "none" : info->si_addr ? "some" : "0", sigismember(&now, SIGUSR2),
             r[REG_RIP] == left_at ? "where it was" : (unsigned long long)r[REG_RIP] == 0x8000000000000000ULL ? "the address" : "elsewhere",
             r[REG_RSP] == left_stack ? "as it was" : "another", r[REG_R12] == 0x1234 ? "the frame's" : "another",
             (r[REG_RAX] >= 0 && r[REG_RAX] <= 15) ? r[REG_RAX] : -1);
    say(line);
    _exit(2);
}
static void on_lower(int sig) {
    (void)sig;
    say("[the other] ");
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
    if (how & FP) u->uc_mcontext.fpregs = (void *)8;
    if (how & RIP) u->uc_mcontext.gregs[REG_RIP] = (long long)0x8000000000000000ULL;
}
static void row(const char *name, int flags, int other) {
    if (other) printf("%s, %d waits: ", name, other);
    else printf("%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        how = flags, lower = other;
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(10);
        if (how & NO_FRAME) {
            static char stack[16384];
            stack_t alt = {.ss_sp = stack, .ss_size = sizeof stack};
            sigaltstack(&alt, NULL);
        }
        struct sigaction a = {.sa_sigaction = bad_return, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &a, NULL);
        if (how & HANDLED) {
            struct sigaction s = {.sa_sigaction = on_segv, .sa_flags = SA_SIGINFO | (how & NO_FRAME ? SA_ONSTACK : 0)};
            sigaction(SIGSEGV, &s, NULL);
        }
        if (how & IGNORED) signal(SIGSEGV, SIG_IGN);
        /* Not what the test was started with: a SIGINT that is ignored, say. */
        if (lower) signal(lower, how & LOWER_HANDLED ? on_lower : SIG_DFL);
        sigset_t set;
        sigemptyset(&set);
        if (!(how & NO_FRAME) || !(how & OPEN)) sigaddset(&set, SIGSEGV);
        if (lower) sigaddset(&set, lower);
        sigprocmask(SIG_BLOCK, &set, NULL);
        long self = syscall(SYS_gettid);
        if (how & WAITS) syscall(SYS_tgkill, getpid(), self, SIGSEGV);
        if (lower) syscall(SYS_tgkill, getpid(), self, lower);
        if (how & NO_FRAME) __asm__ volatile("mov $16, %rsp\n\tmov $15, %eax\n\tsyscall");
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
    static const int others[] = {SIGFPE, SIGILL, SIGTERM, SIGINT};
    row("state", FP, 0);
    row("state, handled", FP | HANDLED | OPEN, 0);
    row("state, handled, blocked by the frame", FP | HANDLED, 0);
    row("state, ignored", FP | IGNORED | OPEN, 0);
    row("state, ignored, blocked by the frame", FP | IGNORED, 0);
    row("state, one waits", FP | WAITS, 0);
    row("state, one waits, handled, blocked by the frame", FP | WAITS | HANDLED, 0);
    row("state, one waits, ignored", FP | WAITS | IGNORED | OPEN, 0);
    for (int i = 0; i < 4; i++) {
        row("state", FP, others[i]);
        row("state, open", FP | OPEN, others[i]);
        row("state, one waits", FP | WAITS, others[i]);
        row("state, handled", FP | HANDLED | OPEN, others[i]);
        if (others[i] == SIGFPE || others[i] == SIGILL)
            row("state, one waits, handled", FP | WAITS | HANDLED | OPEN, others[i]);
        row("state, the other kept blocked", FP | LOWER_KEPT, others[i]);
        row("state, the other handled", FP | LOWER_HANDLED, others[i]);
        row("state, both handled", FP | LOWER_HANDLED | HANDLED | OPEN, others[i]);
        row("state, both handled, the other kept blocked", FP | LOWER_HANDLED | LOWER_KEPT | HANDLED | OPEN, others[i]);
    }
    row("address", RIP, 0);
    static const int more[] = {SIGTRAP, SIGBUS};
    for (int i = 0; i < 2; i++) {
        row("state, one waits", FP | WAITS, more[i]);
        row("state, one waits, handled", FP | WAITS | HANDLED | OPEN, more[i]);
    }
    row("state, one waits, ignored", FP | WAITS | IGNORED | OPEN, SIGFPE);
    row("state, one waits, handled, blocked by the frame", FP | WAITS | HANDLED, SIGFPE);
    row("state, one waits, the other handled", FP | WAITS | LOWER_HANDLED, SIGFPE);
    row("state, one waits, the other kept blocked", FP | WAITS | LOWER_KEPT, SIGFPE);
    row("address, handled, blocked by the frame", RIP | HANDLED, 0);
    row("address, one waits", RIP | WAITS, 0);
    row("no frame", NO_FRAME, 0);
    row("no frame, handled", NO_FRAME | HANDLED | OPEN, 0);
    row("no frame, handled, blocked", NO_FRAME | HANDLED, 0);
    row("no frame", NO_FRAME, SIGFPE);
    row("no frame, one waits", NO_FRAME | WAITS, SIGFPE);
    return 0;
}
