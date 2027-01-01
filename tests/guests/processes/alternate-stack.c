/* The alternate signal stack: what sigaltstack takes, says and refuses, with
 * the stack pointer in and about it; what a handler's frame says of it; what
 * of a frame the handler changed its return takes; and a signal whose frame
 * would leave the stack. */
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>
#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1u << 31)
#endif
#define SIZE 65536
static char *one, *two;
static const char *name(const void *p) {
    return !p ? "0" : p == one ? "one" : p == two ? "two" : p == (void *)0x8000000000000000 ? "kernel"
        : p == (void *)-4096l ? "the last page" : p == one + 4096 ? "one + 4096" : "other";
}
static void print(const char *what, int r, const stack_t *s) {
    char line[200];
    const char *error = r ? strerror(errno) : "0", *where = name(s->ss_sp);
    int n = snprintf(line, sizeof line, "%s: %s, sp %s size %zx flags %x\n", what, error, where, s->ss_size, s->ss_flags);
    if (write(1, line, n) != n) _exit(9);
}
static void show(const char *what) { stack_t s = {0}; errno = 0; int r = syscall(SYS_sigaltstack, 0, &s); print(what, r, &s); }
static stack_t stack(void *sp, size_t size, unsigned flags) { stack_t s = {.ss_sp = sp, .ss_size = size, .ss_flags = (int)flags}; return s; }
static void set(const char *what, void *sp, size_t size, unsigned flags) {
    stack_t s = stack(sp, size, flags), old = {0}; errno = 0;
    int r = syscall(SYS_sigaltstack, &s, &old); print(what, r, &old); show("  now");
}
/* sigaltstack with the stack pointer `sp`. */
static long with_sp(void *sp, const stack_t *new, stack_t *old) {
    long r;
    __asm__ volatile("mov %%rsp, %%rbx\n mov %[sp], %%rsp\n syscall\n mov %%rbx, %%rsp" : "=a"(r)
        : "a"(SYS_sigaltstack), "D"(new), "S"(old), [sp] "d"(sp) : "rbx", "rcx", "r11", "memory");
    return r;
}
static void at(const char *what, void *sp, const stack_t *new) {
    stack_t old = {0}; long r = with_sp(sp, new, &old); char line[100];
    int n = snprintf(line, sizeof line, "%s: %ld flags %x\n", what, r, old.ss_flags);
    if (write(1, line, n) != n) _exit(9);
}
static stack_t given; static int gives, kills, ends;
static void handler(int sig, siginfo_t *i, void *c) {
    ucontext_t *u = c; (void)i; (void)sig;
    print("  frame", 0, &u->uc_stack); show("  handler");
    if (ends) _exit((char *)c > one + SIZE && (char *)c <= one + 2 * SIZE);
    if (gives) u->uc_stack = given;
    if (kills) u->uc_mcontext.fpregs = (void *)8;
}
static void nests(int sig) { (void)sig; show("  outer"); raise(SIGUSR1); show("  outer after"); }
static sigjmp_buf back;
static void segv(int sig) { (void)sig; siglongjmp(back, 1); }
static void row(const char *what, stack_t base, int flags, stack_t give) {
    struct sigaction a = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | flags}; sigaction(SIGUSR1, &a, 0);
    printf("%s\n", what); fflush(stdout);
    if (sigaltstack(&base, 0)) printf("  base: %s\n", strerror(errno)), fflush(stdout);
    given = give; gives = 1;
    if (!sigsetjmp(back, 1)) raise(SIGUSR1); else show("  SIGSEGV");
    show("  after");
    stack_t none = stack(0, 0, SS_DISABLE); sigaltstack(&none, 0); gives = 0;
}
static void rows(const char *what, stack_t give) {
    char line[100]; stack_t base = stack(one, SIZE, 0), none = stack(0, 0, SS_DISABLE), disarm = stack(one, SIZE, SS_AUTODISARM);
    snprintf(line, sizeof line, "%s, from another", what); row(line, base, 0, give);
    snprintf(line, sizeof line, "%s, on it", what); row(line, base, SA_ONSTACK, give);
    snprintf(line, sizeof line, "%s, from none", what); row(line, none, SA_ONSTACK, give);
    snprintf(line, sizeof line, "%s, on one that disarms", what); row(line, disarm, SA_ONSTACK, give);
    snprintf(line, sizeof line, "%s, off one that disarms", what); row(line, disarm, 0, give);
}
static char *inner;
static void overflow(int sig) { /* raises with the stack pointer at `inner` */
    (void)sig; pid_t me = getpid(); long r;
    __asm__ volatile("mov %%rsp, %%rbx\n mov %[sp], %%rsp\n syscall\n mov %%rbx, %%rsp" : "=a"(r)
        : "a"(SYS_kill), "D"(me), "S"(SIGUSR1), [sp] "d"(inner) : "rbx", "rcx", "r11", "memory");
}
static void deep(const char *what, long offset, int flags, unsigned disarm, int off) {
    fflush(stdout); pid_t p = fork();
    if (!p) {
        struct sigaction a = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | flags}; sigaction(SIGUSR1, &a, 0);
        a.sa_handler = overflow; a.sa_flags = SA_ONSTACK; sigaction(SIGUSR2, &a, 0);
        signal(SIGSEGV, SIG_DFL); ends = 1;
        stack_t s = stack(one + SIZE, SIZE, disarm); sigaltstack(&s, 0);
        inner = one + SIZE + offset;
        if (off) overflow(0); else raise(SIGUSR2);
        _exit(0);
    }
    int status; waitpid(p, &status, 0);
    printf("%s: %s %d\n", what, WIFSIGNALED(status) ? "signal" : "exit", WIFSIGNALED(status) ? WTERMSIG(status) : WEXITSTATUS(status));
}
/* A program run by one with a stack has none, but its flags still. */
static void executed(void) {
    show("  executed");
    struct sigaction a = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO}; sigaction(SIGUSR1, &a, 0); raise(SIGUSR1);
    set("  nothing of no flags", 0, 0, 0); set("  nothing of SS_ONSTACK", 0, 0, SS_ONSTACK); set("  nothing that disarms", 0, 0, SS_AUTODISARM);
    _exit(0);
}
static void executes(unsigned flags) {
    printf("flags %x, and exec\n", flags); fflush(stdout);
    pid_t child = fork(); int status;
    if (!child) { stack_t s = stack(one, SIZE, flags); syscall(SYS_sigaltstack, &s, 0); execl("/proc/self/exe", "alternate-stack", "executed", (char *)0); _exit(9); }
    waitpid(child, &status, 0); if (status) printf("  status %x\n", status);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "executed")) executed();
    setvbuf(stdout, 0, _IOFBF, 65536);
    one = mmap(0, 3 * SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); two = one + 2 * SIZE;
    show("at first");
    set("one", one, SIZE, 0); set("with SS_ONSTACK", two, SIZE, SS_ONSTACK); set("none", two, SIZE, SS_DISABLE);
    set("none that disarms", two, SIZE, SS_DISABLE | SS_AUTODISARM); set("disarms", one, SIZE, SS_AUTODISARM);
    set("disarms with SS_ONSTACK", two, SIZE, SS_AUTODISARM | SS_ONSTACK);
    set("mode 3", one, SIZE, 3); set("mode 4", one, SIZE, 4); set("mode 4, small", one, 1, 4); set("small", one, 2047, 0);
    set("kernel", (void *)0x8000000000000000, SIZE, 0); set("the last page", (void *)-4096l, SIZE, 0); set("none", 0, 0, SS_DISABLE);
    /* The old one is written after the new one is set; the new one is read first. */
    stack_t s = stack(one, SIZE, 0);
    errno = 0; int r = syscall(SYS_sigaltstack, &s, 8); printf("old not written: %d %s\n", r, strerror(errno)); fflush(stdout); show("  now");
    /* On it, by the stack pointer. */
    at("below", one - 8, 0); at("its lowest address", one, 0); at("8 above", one + 8, 0); at("its top", one + SIZE, 0); at("8 past", one + SIZE + 8, 0);
    at("new, its lowest address", one, &s); at("new, 8 above", one + 8, &s); at("new, its top", one + SIZE, &s);
    at("no address, on it", one + 64, (void *)8); stack_t odd = stack(one, 1, 7); at("mode 7, on it", one + 64, &odd);
    s = stack(one, SIZE, SS_AUTODISARM); sigaltstack(&s, 0);
    at("disarms, on it", one + 64, 0); at("disarms, new, on it", one + 64, &s);
    s = stack(0, 0, SS_DISABLE); sigaltstack(&s, 0);
    struct sigaction a = {.sa_handler = segv}; sigaction(SIGSEGV, &a, 0);
    rows("same", stack(one, SIZE, 0)); rows("another", stack(two, SIZE, 0)); rows("with SS_ONSTACK", stack(two, SIZE, 1)); rows("none", stack(two, SIZE, SS_DISABLE));
    rows("disarms", stack(two, SIZE, SS_AUTODISARM)); rows("none that disarms", stack(two, SIZE, SS_DISABLE | SS_AUTODISARM));
    rows("small", stack(two, 1000, 0)); rows("mode 4", stack(two, SIZE, 4)); rows("kernel", stack((void *)0x8000000000000000, SIZE, 0)); rows("the last page", stack((void *)-4096l, SIZE, 0));
    kills = 1; rows("another, no floating-point state", stack(two, SIZE, 0)); kills = 0;
    /* A signal on the stack of another: the frame stays on it, or the process ends. */
    struct sigaction o = {.sa_handler = nests, .sa_flags = SA_ONSTACK}; sigaction(SIGUSR2, &o, 0);
    for (unsigned d = 0; d < 2; d++) { s = stack(one, SIZE, d ? SS_AUTODISARM : 0); sigaltstack(&s, 0); printf("nested %u\n", d); fflush(stdout); raise(SIGUSR2); show("  now"); }
    for (int f = 0; f < 2; f++) for (unsigned d = 0; d < 2; d++) for (int off = 0; off < 2; off++) {
        printf("onstack %d disarms %u off %d\n", f, d, off); int g = f ? SA_ONSTACK : 0; unsigned q = d ? SS_AUTODISARM : 0;
        deep(" half", SIZE / 2, g, q, off); deep(" 256 left", 256, g, q, off); deep(" 128 left", 128, g, q, off); deep(" 64 left", 64, g, q, off); deep(" the top", SIZE, g, q, off); deep(" none left", 0, g, q, off);
    }
    static const unsigned flags[] = {0, SS_ONSTACK, SS_AUTODISARM, SS_DISABLE, SS_DISABLE | SS_AUTODISARM};
    for (unsigned i = 0; i < 5; i++) executes(flags[i]);
    fflush(stdout); return 0;
}
