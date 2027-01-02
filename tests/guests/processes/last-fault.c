/* What every handler's frame says of exceptions (trapno, err and cr2): those
 * of the last one of the thread's own code that gave a signal, whatever its
 * own signal is of; kept by a new thread, a new process and an exec. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static sigjmp_buf back;
static char *page, *file;

static const char *name(uint64_t address) {
    static char text[20];
    if (address - (uintptr_t)page < 4096) return "the page";
    if (address - (uintptr_t)file < 4096) return "the file";
    snprintf(text, sizeof text, "%#llx", (unsigned long long)address);
    return text;
}
static void says(const char *of, int sig, siginfo_t *info, void *context) {
    long long *r = ((ucontext_t *)context)->uc_mcontext.gregs;
    printf("  %s: %d, code %d, trap %lld, err %#llx, cr2 %s\n", of, sig, info->si_code, r[REG_TRAPNO], r[REG_ERR],
           name((uint64_t)r[REG_CR2]));
    fflush(stdout);
}
static void other(int sig, siginfo_t *info, void *context) { says("another signal", sig, info, context); }
static void fault(int sig, siginfo_t *info, void *context) {
    says("its own", sig, info, context);
    siglongjmp(back, 1);
}
static void *thread(void *unused) {
    raise(SIGUSR1);
    return unused;
}
#define ROW(what, ...)                                                                                                 \
    do {                                                                                                               \
        puts(what);                                                                                                    \
        if (sigsetjmp(back, 1) == 0) {                                                                                 \
            __VA_ARGS__;                                                                                               \
        }                                                                                                              \
        raise(SIGUSR1);                                                                                                \
    } while (0)
#define READ(address) (void)*(volatile char *)(address)

int main(int argc, char **argv) {
    (void)argv;
    setvbuf(stdout, NULL, _IOLBF, 0);
    page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    file = mmap(NULL, 4096, PROT_READ, MAP_SHARED, memfd_create("empty", 0), 0);
    READ(page);
    struct sigaction a = {.sa_sigaction = other, .sa_flags = SA_SIGINFO};
    sigaction(SIGUSR1, &a, NULL);
    a.sa_sigaction = fault;
    static const int faults[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP};
    for (int i = 0; i < 5; i++) sigaction(faults[i], &a, NULL);
    if (argc > 1) {
        ROW("after an exec", );
        return 0;
    }
    /* Not what there is before: the program that ran this one may have had
       one. */
    ROW("a read at 8", READ(8));
    ROW("a write to what may be read", *(volatile char *)page = 1);
    ROW("a run of what may be read", ((void (*)(void))page)());
    ROW("a read at no canonical address", READ(0x8000000000000000));
    ROW("no instruction", __asm__ volatile("ud2"));
    ROW("a read at 0x10000", READ(0x10000));
    ROW("a division by 0", __asm__ volatile("xor %%ecx, %%ecx\n mov $1, %%eax\n cltd\n idiv %%ecx" ::: "eax", "ecx", "edx"));
    ROW("int3", __asm__ volatile("int3"));
    ROW("hlt", __asm__ volatile("hlt"));
    ROW("a write at 0x10000", *(volatile char *)0x10000 = 1);
    ROW("a step", __asm__ volatile("pushf\n orl $0x100, (%%rsp)\n popf\n nop\n pushf\n andl $~0x100, (%%rsp)\n popf" ::: "cc"));
    ROW("a floating-point exception", {
        static const unsigned all = 0x1f00;
        __asm__ volatile("ldmxcsr %0\n pxor %%xmm0, %%xmm0\n divsd %%xmm0, %%xmm0" ::"m"(all) : "xmm0");
    });
    static const unsigned none = 0x1f80;
    __asm__ volatile("ldmxcsr %0" ::"m"(none));
    ROW("an ss that does not load", __asm__ volatile("mov $0x33, %%eax\n mov %%eax, %%ss" ::: "eax"));
    ROW("a read past the end of a file", READ(file));
    /* None of these is one of the thread's own code. */
    ROW("a system call's fault", printf("  %ld\n", syscall(SYS_write, 1, 8, 1)));
    ROW("raise", raise(SIGSEGV));
    ROW("the vsyscall page with no entry", ((long (*)(long))0xffffffffff600c00)(0));
    ROW("a vsyscall at 8", ((long (*)(long))0xffffffffff600400)(8));
    /* As one of a write, though the kernel's. */
    ROW("a vsyscall above user space", ((long (*)(long))0xffffffffff600400)(-4096));
    pthread_t t;
    puts("in a new thread");
    pthread_create(&t, NULL, thread, NULL);
    pthread_join(t, NULL);
    puts("in a new process");
    if (fork() == 0) {
        raise(SIGUSR1);
        _exit(0);
    }
    wait(NULL);
    if (fork() == 0) {
        execl("/proc/self/exe", "last-fault", "again", (char *)NULL);
        _exit(1);
    }
    wait(NULL);
    /* A tracer's step over an instruction and over a call: each is #DB. */
    for (int call = 0; call < 2; call++) {
        printf("a tracer's step over %s\n", call ? "a call" : "an instruction");
        pid_t child = fork();
        if (child == 0) {
            ptrace(PTRACE_TRACEME, 0, NULL, NULL);
            long rax = call ? SYS_getppid : 0;
            if (call) __asm__ volatile("int3\n syscall" : "+a"(rax)::"rcx", "r11");
            else __asm__ volatile("int3\n nop");
            raise(SIGUSR1);
            _exit(0);
        }
        int status;
        waitpid(child, &status, 0);
        ptrace(PTRACE_SINGLESTEP, child, NULL, NULL);
        waitpid(child, &status, 0);
        printf("  stops with %d\n", WSTOPSIG(status));
        ptrace(PTRACE_CONT, child, NULL, NULL);
        while (waitpid(child, &status, 0) == child && WIFSTOPPED(status)) ptrace(PTRACE_CONT, child, NULL, (long)WSTOPSIG(status));
    }
    return 0;
}
