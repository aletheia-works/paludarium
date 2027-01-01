/* A return from a handler through a frame whose floating-point state cannot be
 * read, or whose cs or ss does not load, to where the thread was and to
 * addresses above user space: what SIGSEGV's handler sees of it, and what the
 * signals that wait do first. And a tracer that gives such a cs or ss. */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

enum { STRICT = 4 }; /* UC_STRICT_RESTORE_SS */
struct kind {
    const char *name;
    int cs, ss; /* -1: as it was */
    enum { GOOD, AT_8, ODD, MXCSR, NONE } state;
    int lax;
};
static const struct kind kinds[] = {
    {"nothing", -1, -1, GOOD, 0},
    {"the state at 8", -1, -1, AT_8, 0},
    {"the state at an odd address", -1, -1, ODD, 0},
    {"the state's mxcsr", -1, -1, MXCSR, 0},
    {"no state", -1, -1, NONE, 0},
    {"cs 0", 0, -1, GOOD, 0},
    {"cs of data", 0x2b, -1, GOOD, 0},
    {"cs past the table", 0xfff8, -1, GOOD, 0},
    {"ss 0", -1, 0, GOOD, 0},
    {"ss of code", -1, 0x33, GOOD, 0},
    {"ss of code, not strictly", -1, 0x33, GOOD, 1},
    {"ss past the table", -1, 0xfff8, GOOD, 0},
    {"cs 0 and the state", 0, -1, AT_8, 0},
    {"ss of code and the state", -1, 0x33, AT_8, 0},
};
static const struct {
    const char *name;
    uint64_t at;
} places[] = {
    {"back", 0},
    {"the kernel's half", 0xffffffffff5ffff0},
    {"the last page", 0xfffffffffffff000},
    {"no canonical address", 0x8000000000000000},
    {"the vsyscall page", 0xffffffffff600c00},
    {"no memory", 0x10000},
};
enum { KINDS = sizeof kinds / sizeof *kinds, PLACES = sizeof places / sizeof *places };

static const struct kind *kind;
static uint64_t to, stack;
static int blocks, printed;
static char line[2048];
#define SAY(...) (printed += snprintf(line + printed, sizeof line - printed, __VA_ARGS__))
static void done(void) {
    if (write(1, line, printed) != printed) _exit(9);
    printed = 0;
}

static void spoils(int sig, siginfo_t *info, void *context) {
    (void)sig, (void)info;
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    stack = r[REG_RSP];
    r[REG_R12] = 0x1234;
    r[REG_RAX] = 7;
    if (to) r[REG_RIP] = (long long)to;
    to = r[REG_RIP];
    uint64_t s = r[REG_CSGSFS];
    if (kind->cs >= 0) s = (s & ~0xffffull) | (uint64_t)kind->cs;
    if (kind->ss >= 0) s = (s & 0xffffffffffffull) | (uint64_t)kind->ss << 48;
    r[REG_CSGSFS] = (long long)s;
    if (kind->lax) u->uc_flags &= ~(unsigned long)STRICT;
    u->uc_mcontext.fpregs->mxcsr = 0x1fa0;
    memset(&u->uc_mcontext.fpregs->_xmm[9], 0x42, 16);
    if (kind->state == AT_8) u->uc_mcontext.fpregs = (void *)8;
    if (kind->state == ODD) u->uc_mcontext.fpregs = (void *)((char *)u->uc_mcontext.fpregs + 1);
    if (kind->state == MXCSR) u->uc_mcontext.fpregs->mxcsr = 0xffffffff;
    if (kind->state == NONE) u->uc_mcontext.fpregs = NULL;
    sigemptyset(&u->uc_sigmask);
    if (blocks) sigaddset(&u->uc_sigmask, SIGSEGV);
}
static void sees(int sig, siginfo_t *info, void *context) {
    ucontext_t *u = context;
    long long *r = u->uc_mcontext.gregs;
    uint64_t s = r[REG_CSGSFS];
    int own = kind->state != GOOD && kind->state != NONE;
    SAY("; %d, code %d, rip %s, rsp %s, r12 %#llx, rax %lld, cs %#x, ss %#x, blocks %d%d", sig, info->si_code,
        (uint64_t)r[REG_RIP] == to ? "its" : "another", (uint64_t)r[REG_RSP] == stack ? "its" : "another", r[REG_R12],
        r[REG_RAX], (unsigned)(s & 0xffff), (unsigned)(s >> 48), sigismember(&u->uc_sigmask, SIGSEGV),
        sigismember(&u->uc_sigmask, SIGUSR2));
    SAY(", mxcsr %#x, xmm9 %#x", u->uc_mcontext.fpregs->mxcsr, *(unsigned *)&u->uc_mcontext.fpregs->_xmm[9]);
    if (sig != SIGSEGV) return;
    /* Not what the last fault left, where this one is none. */
    if (!own) {
        /* A return that refuses a selector names it, but not where the CPU
           returns by FRED's instruction. */
        unsigned cs = s & 0xfffc, ss = (unsigned)(s >> 48) & 0xfffc;
        unsigned long long err = (unsigned long long)r[REG_ERR];
        int names = r[REG_TRAPNO] == 13 && (cs != 0x30 || ss != 0x28) && (err == 0 || err == cs || err == ss);
        if (names) SAY(", err of the selector or none, trap 13");
        else SAY(", err %#llx, trap %lld", err, r[REG_TRAPNO]);
    }
    if (info->si_code == SEGV_MAPERR) SAY(", at %#llx, cr2 %#llx", (unsigned long long)(uintptr_t)info->si_addr, r[REG_CR2]);
    done();
    _exit(0);
}
static void ends(pid_t child) {
    int status;
    waitpid(child, &status, 0);
    printf(": %s %d\n", WIFSIGNALED(status) ? "signal" : "exit", WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
}
static void row(const struct kind *k, int place, int waits, int handled, int action) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        static char other[65536];
        stack_t alt = {.ss_sp = other, .ss_size = sizeof other};
        sigaltstack(&alt, NULL);
        kind = k, to = places[place].at;
        struct sigaction a = {.sa_sigaction = sees, .sa_flags = SA_SIGINFO | SA_ONSTACK};
        if (action == 0) sigaction(SIGSEGV, &a, NULL);
        else signal(SIGSEGV, action == 1 ? SIG_DFL : SIG_IGN);
        if (handled) sigaction(waits, &a, NULL);
        sigset_t all;
        sigfillset(&all);
        sigdelset(&all, SIGUSR1);
        sigprocmask(SIG_SETMASK, &all, NULL);
        if (waits) raise(waits);
        a.sa_sigaction = spoils;
        sigaction(SIGUSR1, &a, NULL);
        raise(SIGUSR1);
        SAY("; goes on");
        done();
        _exit(0);
    }
    ends(child);
}
static void traced(const char *name, int cs, int ss) {
    printf("a tracer, %s", name);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS, child, NULL, &r);
    uint64_t rip = r.rip;
    if (cs >= 0) r.cs = cs;
    if (ss >= 0) r.ss = ss;
    errno = 0;
    long set = ptrace(PTRACE_SETREGS, child, NULL, &r);
    printf("; %s", set ? strerror(errno) : "set");
    ptrace(PTRACE_CONT, child, NULL, NULL);
    waitpid(child, &status, 0);
    if (WIFSTOPPED(status)) {
        siginfo_t info;
        ptrace(PTRACE_GETSIGINFO, child, NULL, &info);
        ptrace(PTRACE_GETREGS, child, NULL, &r);
        printf("; stops with %d, code %d, rip %s, cs %#llx, ss %#llx", WSTOPSIG(status), info.si_code,
               r.rip == rip ? "its" : "another", (unsigned long long)r.cs, (unsigned long long)r.ss);
        /* Mended, it goes on. */
        r.cs = 0x33, r.ss = 0x2b;
        ptrace(PTRACE_SETREGS, child, NULL, &r);
        ptrace(PTRACE_CONT, child, NULL, NULL);
        ends(child);
    } else {
        printf(": exit %d\n", WEXITSTATUS(status));
    }
}

int main(void) {
    for (int k = 0; k < KINDS; k++)
        for (int p = 0; p < PLACES; p++) {
            printf("%s, to %s", kinds[k].name, places[p].name);
            row(&kinds[k], p, 0, 0, 0);
        }
    static const int shown[] = {0, 1, 6, 9, 12};
    static const char *const actions[] = {"a handler", "the default", "ignored"};
    for (unsigned k = 0; k < sizeof shown / sizeof *shown; k++)
        for (int p = k ? 0 : 2; p < 5; p += 2)
            for (blocks = 0; blocks < 2; blocks++)
                for (int action = 0; action < 3; action++) {
                    static const struct {
                        int sig, handled;
                    } waits[] = {{0, 0}, {SIGUSR2, 0}, {SIGUSR2, 1}, {SIGFPE, 0}, {SIGFPE, 1}, {SIGTERM, 0}};
                    for (unsigned w = action || blocks ? 0 : 1; w < sizeof waits / sizeof *waits; w++) {
                        printf("%s, to %s, %s%s, %d%s waits", kinds[shown[k]].name, places[p].name, actions[action],
                               blocks ? " and blocked" : "", waits[w].sig, waits[w].handled ? " with a handler" : "");
                        row(&kinds[shown[k]], p, waits[w].sig, waits[w].handled, action);
                    }
                }
    traced("nothing", -1, -1);
    traced("cs 0", 0, -1);
    traced("cs of data", 0x2b, -1);
    traced("cs past the table", 0xfffb, -1);
    traced("ss 0", -1, 0);
    traced("ss 3", -1, 3);
    traced("ss of code", -1, 0x33);
    traced("ss past the table", -1, 0xfffb);
    return 0;
}
