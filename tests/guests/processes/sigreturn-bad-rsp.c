/* A return from a handler with a stack pointer above user space: the thread
 * has it, and what follows is what the instruction there or the delivery of
 * a signal that waits makes of it. Each address is no user address with four
 * levels of page tables and with five, and so is the one 128 below it. Not
 * one just above user space, which is there with five. */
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

/* What the thread runs at the stack pointer; the last is no instruction's. */
#define CODE(name, text) __asm__(".text\n.globl " #name "\n" #name ":\n" text "\n")
CODE(at_push, "push %rax\n ud2");
CODE(at_pop, "pop %rax\n ud2");
CODE(at_call, "call at_call\n ud2");
CODE(at_ret, "ret");
CODE(at_load, "mov (%rsp), %rax\n ud2");
CODE(at_store, "mov %rax, 8(%rsp)\n ud2");
CODE(at_enter, "push %rbp\n ud2");
CODE(at_pushf, "pushf\n ud2");
CODE(at_sse, "movups (%rsp), %xmm0\n ud2");
CODE(at_lock, "lock incl (%rsp)\n ud2");
/* No use of the stack: getpid, then exit_group(the low bits of the stack
   pointer's top byte). */
CODE(at_calls, "mov $39, %eax\n syscall\n mov %rsp, %rdi\n shr $60, %rdi\n mov $231, %eax\n syscall\n ud2");
CODE(at_trap, "int3\n ud2");
extern char at_push[], at_pop[], at_call[], at_ret[], at_load[], at_store[], at_enter[], at_pushf[], at_sse[], at_lock[],
    at_calls[], at_trap[];

enum { PLAIN = 1, ALT = 2, WAITS = 4, RETURNS = 8, OTHER_PLAIN = 16 /* but for SIGUSR2, whose handler is on the same stack */ };
static uint64_t stack_pointer, code;
static int how, told;
static long long left_at, left_stack;

static void say(const char *text) {
    if (write(1, text, strlen(text)) < 0) _exit(3);
}
static void told_of(int sig, siginfo_t *info, void *context) {
    char line[320];
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    /* A child of its own each row: addresses as differences. */
    long long address = sig == SIGUSR2 ? 0 : (long long)(uintptr_t)info->si_addr, cr2 = r[REG_CR2];
    int faults = sig == SIGSEGV || sig == SIGBUS;
    snprintf(line, sizeof line, "[signal %d, code %d, address %s%+lld, trap %lld, err %#llx, cr2 %s%+lld, at +%lld, stack %+lld, alt %d] ",
             sig, info->si_code, faults && address ? "stack" : "", faults && address ? (long long)(address - stack_pointer) : 0,
             faults ? r[REG_TRAPNO] : 0, faults ? r[REG_ERR] : 0, faults && r[REG_TRAPNO] == 14 ? "stack" : "",
             faults && r[REG_TRAPNO] == 14 ? (long long)(cr2 - stack_pointer) : 0, (long long)(r[REG_RIP] - code),
             (long long)(r[REG_RSP] - stack_pointer), u->uc_stack.ss_flags);
    say(line);
    if ((how & RETURNS) && !told++) {
        if (faults || sig == SIGTRAP) r[REG_RIP] = left_at, r[REG_RSP] = left_stack;
        return;
    }
    _exit(2);
}
static void bad_return(int sig, siginfo_t *info, void *context) {
    (void)sig, (void)info;
    ucontext_t *u = context;
    left_at = u->uc_mcontext.gregs[REG_RIP], left_stack = u->uc_mcontext.gregs[REG_RSP];
    u->uc_mcontext.gregs[REG_RSP] = (long long)stack_pointer;
    u->uc_mcontext.gregs[REG_RIP] = (long long)code;
    sigemptyset(&u->uc_sigmask);
}
static void row(const char *name, uint64_t address, char *at, int flags) {
    printf("%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        how = flags, stack_pointer = address, code = (uintptr_t)at;
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(10);
        static char stack[65536];
        stack_t alt = {.ss_sp = stack, .ss_size = sizeof stack};
        sigaltstack(&alt, NULL);
        struct sigaction a = {.sa_sigaction = bad_return, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &a, NULL);
        if (how & (PLAIN | ALT)) {
            struct sigaction s = {.sa_sigaction = told_of, .sa_flags = SA_SIGINFO | (how & ALT ? SA_ONSTACK : 0)};
            int of[] = {SIGSEGV, SIGBUS, SIGTRAP, SIGUSR2};
            for (int i = 0; i < 4; i++) {
                if (of[i] == SIGUSR2 && (how & OTHER_PLAIN)) s.sa_flags = SA_SIGINFO;
                sigaction(of[i], &s, NULL);
            }
        }
        if (how & WAITS) {
            sigset_t set;
            sigemptyset(&set);
            sigaddset(&set, SIGUSR2);
            sigprocmask(SIG_BLOCK, &set, NULL);
            syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR2);
        }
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
        {"the last page", 0xfffffffffffff800ull},
        {"the kernel's text", 0xffffffff81000000ull},
        {"no canonical address", 0x8000000000000000ull},
        {"no canonical address, below", 0x4000000000000000ull},
    };
    static const struct { const char *name; char *at; } codes[] = {
        {"push", at_push}, {"pop", at_pop}, {"call", at_call}, {"ret", at_ret}, {"load", at_load}, {"store", at_store},
        {"push of rbp", at_enter}, {"pushf", at_pushf}, {"an SSE load", at_sse}, {"a locked add", at_lock},
    };
    char name[160];
#define ROW(text, at, flags) (snprintf(name, sizeof name, "%s, %s", places[i].name, text), row(name, places[i].address, at, flags))
    for (unsigned i = 0; i < sizeof places / sizeof *places; i++) {
        for (unsigned k = 0; k < sizeof codes / sizeof *codes; k++) ROW(codes[k].name, codes[k].at, ALT);
        ROW("push, no handler", at_push, 0);
        ROW("load, no handler", at_load, 0);
        ROW("push, its handler on the same stack", at_push, PLAIN);
        ROW("load, its handler on the same stack", at_load, PLAIN);
        ROW("push, its handler returns", at_push, ALT | RETURNS);
        ROW("calls alone", at_calls, 0);
        ROW("calls alone, handled", at_calls, ALT);
        ROW("int3, handled", at_trap, ALT);
        ROW("int3, its handler on the same stack", at_trap, PLAIN);
        ROW("a signal waits", at_calls, ALT | WAITS);
        ROW("a signal waits, its handler on the same stack", at_calls, PLAIN | WAITS);
        ROW("a signal waits, its handler alone on the same stack", at_calls, ALT | WAITS | OTHER_PLAIN);
        ROW("a signal waits, its handler returns", at_calls, ALT | WAITS | RETURNS);
        ROW("a signal waits with no handler", at_calls, WAITS);
        ROW("a return to the kernel's last page", (char *)0xfffffffffffff000ull, ALT);
        ROW("a return to the kernel's last page, its handler on the same stack", (char *)0xfffffffffffff000ull, PLAIN);
    }
    puts("the end");
    return 0;
}
