/* The frame of a handler that cannot be written, the stack pointer being in
 * the kernel's half: a SIGSEGV from the kernel in place of the signal, which
 * its own handler takes where it has another stack, with what the thread had;
 * and what becomes of that SIGSEGV blocked, ignored or with no handler. */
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

/* tgkill(r12, r13, r14), and then getpid, on the stack of r15. */
__asm__(".text\nsent: mov %r12, %rdi\n mov %r13, %rsi\n mov %r14, %rdx\n mov %r15, %rsp\n mov $234, %eax\n syscall\n"
        "called: mov $39, %eax\n syscall\n ud2\n"
        /* rt_sigsuspend(r12, 8) */
        "suspended: mov %r12, %rdi\n mov $8, %esi\n mov %r15, %rsp\n mov $130, %eax\n syscall\n"
        "woken: ud2\n");
extern char sent[], called[], suspended[], woken[];
#define BAD 0xfffffffffffff800ull
#define BIT(n) (1ull << ((n) - 1))

static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(3);
}
static char *where(uint64_t at, char *to) {
    if (at == (uintptr_t)called) return "after the send";
    if (at == (uintptr_t)woken) return "after the wait";
    sprintf(to, "elsewhere");
    return to;
}
static void handler(int sig, siginfo_t *info, void *context) {
    char line[400], place[32];
    ucontext_t *u = context;
    struct sigaction usr2;
    sigset_t now;
    sigaction(SIGUSR2, NULL, &usr2);
    sigprocmask(SIG_BLOCK, NULL, &now);
    uint64_t masks[2];
    memcpy(&masks[0], &u->uc_sigmask, 8);
    memcpy(&masks[1], &now, 8);
    snprintf(line, sizeof line,
             "[signal %d, code %d, address %#lx, trap %lld, err %lld, %s, rax %lld, stack %s, mask %#lx, in it %#lx, SIGUSR2's %s] ",
             sig, sig == SIGUSR2 ? 0 : info->si_code, sig == SIGUSR2 ? 0 : (unsigned long)(uintptr_t)info->si_addr,
             u->uc_mcontext.gregs[REG_TRAPNO], u->uc_mcontext.gregs[REG_ERR],
             where(u->uc_mcontext.gregs[REG_RIP], place), u->uc_mcontext.gregs[REG_RAX],
             (unsigned long long)u->uc_mcontext.gregs[REG_RSP] == BAD ? "the bad one" : "another", masks[0], masks[1],
             usr2.sa_handler == SIG_DFL ? "default" : "handler");
    say(line);
    if (sig != SIGUSR1) _exit(2);
}

enum { HANDLED, HANDLED_THERE, IGNORED, DEFAULT };
static void action(int sig, int how, int flags) {
    struct sigaction a = {.sa_flags = SA_SIGINFO | flags};
    a.sa_sigaction = handler;
    if (how == HANDLED) a.sa_flags |= SA_ONSTACK;
    if (how == IGNORED) a.sa_flags = 0, a.sa_handler = SIG_IGN;
    if (how == DEFAULT) a.sa_flags = 0, a.sa_handler = SIG_DFL;
    sigaction(sig, &a, NULL);
}
/* SIGSEGV's action, the flags of SIGUSR2's, what is blocked, and what else
   waits as the send is done; or a wait with another mask. */
static void row(const char *name, int segv, int flags, uint64_t blocked, int first, int sends, int suspends) {
    printf("%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(10);
        static char stack[65536];
        stack_t alt = {.ss_sp = stack, .ss_size = sizeof stack};
        sigaltstack(&alt, NULL);
        action(SIGUSR2, HANDLED_THERE, flags);
        action(SIGUSR1, HANDLED, 0);
        action(SIGSEGV, segv, 0);
        uint64_t mask = blocked | (suspends ? BIT(SIGUSR2) | BIT(SIGTERM) : 0);
        sigset_t set;
        memset(&set, 0, sizeof set);
        memcpy(&set, &mask, 8);
        sigprocmask(SIG_SETMASK, &set, NULL);
        long pid = getpid(), tid = syscall(SYS_gettid);
        if (suspends) syscall(SYS_tgkill, pid, tid, SIGUSR2);
        if (first) {
            sigset_t one;
            sigemptyset(&one);
            sigaddset(&one, first);
            sigprocmask(SIG_BLOCK, &one, NULL);
            syscall(SYS_tgkill, pid, tid, first);
        }
        register long r12 __asm__("r12") = suspends ? (long)&blocked : pid;
        register long r13 __asm__("r13") = tid;
        register long r14 __asm__("r14") = sends;
        register long r15 __asm__("r15") = (long)BAD;
        __asm__ volatile("jmp *%0" : : "r"(suspends ? suspended : sent), "r"(r12), "r"(r13), "r"(r14), "r"(r15));
        __builtin_unreachable();
    }
    int status = 0;
    waitpid(p, &status, 0);
    if (WIFSIGNALED(status)) printf("signal %d\n", WTERMSIG(status));
    else printf("status %#x\n", status);
    fflush(stdout);
}

int main(void) {
    row("a handler of SIGSEGV with another stack", HANDLED, 0, 0, 0, SIGUSR2, 0);
    row("a handler of SIGSEGV on the same stack", HANDLED_THERE, 0, 0, 0, SIGUSR2, 0);
    row("SIGSEGV ignored", IGNORED, 0, 0, 0, SIGUSR2, 0);
    row("SIGSEGV with no handler", DEFAULT, 0, 0, 0, SIGUSR2, 0);
    row("SIGSEGV blocked, with a handler", HANDLED, 0, BIT(SIGSEGV), 0, SIGUSR2, 0);
    row("SA_RESETHAND", HANDLED, SA_RESETHAND, 0, 0, SIGUSR2, 0);
    row("SA_RESTART", HANDLED, SA_RESTART, 0, 0, SIGUSR2, 0);
    row("another signal blocked", HANDLED, 0, BIT(SIGTERM), 0, SIGUSR2, 0);
    row("another signal blocked and sent", HANDLED, 0, 0, SIGUSR1, SIGUSR2, 0);
    row("SIGSEGV itself sent, on the same stack", HANDLED_THERE, 0, 0, 0, SIGSEGV, 0);
    row("in rt_sigsuspend", HANDLED, 0, BIT(SIGHUP), 0, 0, 1);
    row("in rt_sigsuspend, SIGSEGV blocked by its mask", HANDLED, 0, BIT(SIGSEGV), 0, 0, 1);
    row("in rt_sigsuspend, SA_RESTART", HANDLED, SA_RESTART, BIT(SIGHUP), 0, 0, 1);
    row("in rt_sigsuspend, another signal too", HANDLED, 0, 0, SIGUSR1, 0, 1);
    puts("the end");
    return 0;
}
