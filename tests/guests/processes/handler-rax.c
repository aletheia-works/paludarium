/* What a signal handler starts with in rax, and what its frame keeps of the
 * rax it interrupted: after a fault, for the second of two handlers set up
 * one after the other, and for a system call that lets the signal in; and
 * what a tracer reads as it steps into a handler. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

/* Every handler is entered here, so that rax is read before any code of
 * the compiler's runs. */
__attribute__((visibility("hidden"))) long long entry_rax;
/* Set in a tracee, whose handler prints nothing. */
static volatile int quiet;
__attribute__((visibility("hidden"))) void entered(int number, siginfo_t *info, void *context);
void enter(void);
__asm__(".text\n.globl enter\n.hidden enter\nenter:\n\tmov %rax, entry_rax(%rip)\n\tjmp entered\n");

static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(3);
}
static const char *value(long long rax, char *text, size_t size) {
    /* The numbers the rows use; anything else is an address or the like. */
    if (rax >= -600 && rax <= 600) snprintf(text, size, "%lld", rax);
    else snprintf(text, size, "another");
    return text;
}
void entered(int number, siginfo_t *info, void *context) {
    (void)info;
    long long at = entry_rax;
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    char line[160], a[24], b[24];
    if (quiet) return;
    const char *started = value(at, a, sizeof a), *kept = value(r[REG_RAX], b, sizeof b);
    snprintf(line, sizeof line, "[signal %d: rax %s, its frame's rax %s, returns to %s] ", number, started, kept, r[REG_RIP] == (long long)(uintptr_t)enter ? "a handler's start" : "the program");
    say(line);
    if (number == SIGILL) r[REG_RIP] += 2;
    if (number == SIGUSR1) {
        /* The return lets two signals in, with 7 in rax. */
        r[REG_RAX] = 7;
        sigemptyset(&u->uc_sigmask);
    }
}
static void handle(int number, int nests) {
    struct sigaction a = {.sa_sigaction = (void (*)(int, siginfo_t *, void *))enter, .sa_flags = SA_SIGINFO};
    /* One that nests lets the other signals in as it starts. */
    if (!nests) sigfillset(&a.sa_mask);
    sigaction(number, &a, NULL);
}
/* What a tracer reads of a tracee it steps into a handler: at a trap with 7
 * in rax, and in a sigsuspend that the signal ends. */
static void stepped_into(pid_t child, const char *name) {
    int status = 0;
    char line[200], a[24], b[24];
    struct user_regs_struct regs;
    say(name);
    if (ptrace(PTRACE_SINGLESTEP, child, 0, SIGUSR1) || waitpid(child, &status, 0) != child || !WIFSTOPPED(status) ||
        ptrace(PTRACE_GETREGS, child, 0, &regs))
        _exit(4);
    long kept = ptrace(PTRACE_PEEKDATA, child, (void *)(regs.rsp + 48 + 13 * 8), 0);
    const char *started = value((long long)regs.rax, a, sizeof a), *frame = value(kept, b, sizeof b);
    snprintf(line, sizeof line, "stops with signal %d %s, rax %s, its frame's rax %s\n", WSTOPSIG(status),
             regs.rip == (uintptr_t)enter ? "at the handler's start" : "elsewhere", started, frame);
    say(line);
}
static void traced(void) {
    sigset_t one, none;
    sigemptyset(&none), sigemptyset(&one), sigaddset(&one, SIGUSR1);
    pid_t child = fork();
    if (child == 0) {
        quiet = 1;
        handle(SIGUSR1, 0);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(5);
        __asm__ volatile("mov $7, %%eax\n\tint3" : : : "rax");
        sigprocmask(SIG_BLOCK, &one, NULL);
        raise(SIGSTOP);
        sigsuspend(&none);
        _exit(0);
    }
    int status = 0;
    char line[80], a[24];
    struct user_regs_struct regs;
    if (waitpid(child, &status, 0) != child || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) _exit(6);
    stepped_into(child, "a tracer steps into a handler, 7 in rax: ");
    if (ptrace(PTRACE_CONT, child, 0, 0) || waitpid(child, &status, 0) != child || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP)
        _exit(7);
    /* The signal waits, blocked, until the sigsuspend lets it in. */
    if (kill(child, SIGUSR1) || ptrace(PTRACE_CONT, child, 0, 0) || waitpid(child, &status, 0) != child || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGUSR1 || ptrace(PTRACE_GETREGS, child, 0, &regs))
        _exit(8);
    snprintf(line, sizeof line, "a tracee stopped in its sigsuspend: rax %s\n", value((long long)regs.rax, a, sizeof a));
    say(line);
    stepped_into(child, "a tracer steps into a handler from a sigsuspend: ");
    if (ptrace(PTRACE_CONT, child, 0, 0) || waitpid(child, &status, 0) != child) _exit(9);
    snprintf(line, sizeof line, "the tracee: status %#x\n", status);
    say(line);
}
int main(void) {
    alarm(20);
    say("a fault with 7 in rax: ");
    handle(SIGILL, 0);
    __asm__ volatile("mov $7, %%eax\n\tud2" : : : "rax");
    say("\n");

    say("two signals after a return with 7 in rax: ");
    handle(SIGUSR1, 0), handle(SIGUSR2, 1), handle(SIGWINCH, 1);
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2), sigaddset(&set, SIGWINCH);
    sigprocmask(SIG_BLOCK, &set, &old);
    long self = syscall(SYS_gettid);
    syscall(SYS_tgkill, getpid(), self, SIGUSR2);
    syscall(SYS_tgkill, getpid(), self, SIGWINCH);
    syscall(SYS_tgkill, getpid(), self, SIGUSR1);
    say("\n");

    /* The same two, let in by the call that unblocks them, and by one
     * that waits for them. */
    handle(SIGUSR2, 0), handle(SIGWINCH, 0);
    say("a signal as sigprocmask unblocks it: ");
    sigprocmask(SIG_BLOCK, &set, NULL);
    syscall(SYS_tgkill, getpid(), self, SIGUSR2);
    sigprocmask(SIG_SETMASK, &old, NULL);
    say("\n");
    say("a signal that sigsuspend waits for: ");
    sigprocmask(SIG_BLOCK, &set, NULL);
    syscall(SYS_tgkill, getpid(), self, SIGWINCH);
    sigsuspend(&old);
    sigprocmask(SIG_SETMASK, &old, NULL);
    say("\n");
    traced();
    return 0;
}
