/* The x87 and SSE state that a signal handler starts with, which is that of a
   new program, whatever it interrupts; the one its frame keeps; and the one
   that is there after it, if it returns or jumps out; and whether the time
   stamp counter may be read after a handler that set it. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static unsigned char starts[3][512] __attribute__((aligned(16))), keeps[3][512], after[512] __attribute__((aligned(16)));
static const unsigned char ones[16] __attribute__((aligned(16))) = {17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17};
static const uint32_t rounds_up = 0x5f80;
static const uint16_t single = 0x27f;
static volatile int depth;
static int deep, jumps;
static sigjmp_buf back;

/* Every XMM register of ones, two numbers on the x87 stack, and a system call
   or a fault with them. */
#define FILL \
    "fninit\n\tfldpi\n\tfld1\n\tfldcw %[cw]\n\tldmxcsr %[mx]\n\t" \
    "movaps %[ones], %%xmm0\n\tmovaps %%xmm0, %%xmm1\n\tmovaps %%xmm0, %%xmm2\n\tmovaps %%xmm0, %%xmm3\n\t" \
    "movaps %%xmm0, %%xmm4\n\tmovaps %%xmm0, %%xmm5\n\tmovaps %%xmm0, %%xmm6\n\tmovaps %%xmm0, %%xmm7\n\t" \
    "movaps %%xmm0, %%xmm8\n\tmovaps %%xmm0, %%xmm9\n\tmovaps %%xmm0, %%xmm10\n\tmovaps %%xmm0, %%xmm11\n\t" \
    "movaps %%xmm0, %%xmm12\n\tmovaps %%xmm0, %%xmm13\n\tmovaps %%xmm0, %%xmm14\n\tmovaps %%xmm0, %%xmm15\n\t"
#define ALL \
    "rcx", "r11", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", \
        "xmm12", "xmm13", "xmm14", "xmm15"
static long call(long number, long a, long b) {
    long r = number;
    __asm__ volatile(FILL "syscall\n\tfxsave64 %[after]\n\tfninit"
                     : "+a"(r), [after] "=m"(after)
                     : "D"(a), "S"(b), [cw] "m"(single), [mx] "m"(rounds_up), [ones] "m"(ones)
                     : ALL);
    return r;
}
static void faults(void) {
    __asm__ volatile(FILL "ud2\n\tfxsave64 %[after]\n\tfninit"
                     : [after] "=m"(after)
                     : [cw] "m"(single), [mx] "m"(rounds_up), [ones] "m"(ones)
                     : ALL);
}
static void handler(int sig, siginfo_t *info, void *context) {
    __asm__ volatile("fxsave64 %0" : "=m"(starts[depth]));
    mcontext_t *m = &((ucontext_t *)context)->uc_mcontext;
    memcpy(keeps[depth], m->fpregs, 512);
    (void)info;
    if (sig == SIGILL) m->gregs[REG_RIP] += 2;
    if (++depth < deep) call(SYS_tkill, syscall(SYS_gettid), SIGUSR1);
    if (jumps) siglongjmp(back, 1);
}
static void show(const char *name, const unsigned char *fx) {
    uint16_t word[4];
    uint32_t mxcsr;
    int stack = 0, set = 0;
    memcpy(word, fx, 8), memcpy(&mxcsr, fx + 24, 4);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 10; j++) stack += fx[32 + 16 * i + j] != 0;
    for (int i = 0; i < 256; i++) set += fx[160 + i] != 0;
    printf("  %s: control %#x, status %#x, tags %#x, mxcsr %#x, %d bytes of x87 registers, %d of xmm\n", name, word[0], word[1], word[2], mxcsr, stack, set);
}
static void shown(const char *name) {
    puts(name);
    for (int i = 0; i < depth; i++) show("starts with", starts[i]), show("its frame", keeps[i]);
    show("after", after);
    depth = 0;
}
/* PR_SET_TSC in a handler, which the thread keeps. */
static int counter;
static void sets(int sig) {
    if (sig == SIGSEGV) siglongjmp(back, 1);
    prctl(PR_SET_TSC, counter, 0, 0, 0);
}
static void counted(int set) {
    int is = 0;
    counter = set;
    raise(SIGUSR2);
    prctl(PR_GET_TSC, &is, 0, 0, 0);
    int faulted = sigsetjmp(back, 1);
    if (!faulted) __asm__ volatile("rdtsc" : : : "rax", "rdx");
    printf("PR_SET_TSC %d in a handler: %d, and rdtsc %s\n", set, is, faulted ? "faults" : "runs");
}

int main(void) {
    static char stack[65536];
    stack_t other = {.ss_sp = stack, .ss_size = sizeof stack};
    sigaltstack(&other, NULL);
    struct sigaction a = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_NODEFER};
    sigaction(SIGUSR1, &a, NULL);
    sigaction(SIGILL, &a, NULL);
    long tid = syscall(SYS_gettid);
    call(SYS_tkill, tid, SIGUSR1);
    shown("a system call");
    faults();
    shown("a fault");
    deep = 3;
    call(SYS_tkill, tid, SIGUSR1);
    shown("in a handler, in a handler");
    deep = 0, a.sa_flags |= SA_ONSTACK;
    sigaction(SIGUSR1, &a, NULL);
    call(SYS_tkill, tid, SIGUSR1);
    shown("on another stack");
    /* One that waits for its signal. */
    sigset_t none, set;
    sigemptyset(&none), sigemptyset(&set), sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    syscall(SYS_tkill, tid, SIGUSR1);
    call(SYS_rt_sigsuspend, (long)&none, 8);
    shown("in sigsuspend");
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    jumps = 1;
    if (!sigsetjmp(back, 1)) call(SYS_tkill, tid, SIGUSR1);
    __asm__ volatile("fxsave64 %0" : "=m"(after));
    memset(after + 160, 0, 256);
    shown("jumps out");
    signal(SIGUSR2, sets);
    signal(SIGSEGV, sets);
    counted(PR_TSC_SIGSEGV);
    counted(PR_TSC_ENABLE);
    return 0;
}
