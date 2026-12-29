/* A fault of a thread that blocks the fault's signal: it ends the thread,
 * also where a signal like it waits already, which is then the one taken. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void handler(int sig) {
    (void)sig;
    static const char said[] = "[handler] ";
    if (write(1, said, sizeof said - 1) < 0) _exit(3);
    _exit(2);
}
static void fault(int sig) {
    if (sig == SIGILL) __asm__ volatile("ud2");
    if (sig == SIGFPE) __asm__ volatile("xorl %%ecx, %%ecx\n\tdivl %%ecx" ::: "eax", "ecx", "edx", "cc");
    if (sig == SIGTRAP) __asm__ volatile("int3");
    if (sig == SIGSEGV) *(volatile char *)8;
}
/* The entry of time in the vsyscall page, with a pointer it cannot write. */
static void old_time(void) {
    long at = 8, result;
    __asm__ volatile("call *%2" : "=a"(result), "+D"(at) : "r"(0xffffffffff600400UL) : "rcx", "r11", "memory", "cc");
}
enum { SENT = 1, HANDLED = 2, OPEN = 4, TRACED = 8, OLD = 16, PROCESS = 32 };
static void row(const char *name, int sig, int how) {
    printf("%s %d: ", name, sig);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(5);
        if (how & HANDLED) signal(sig, handler);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, sig);
        if (how & TRACED) ptrace(PTRACE_TRACEME, 0, 0, 0);
        if (!(how & OPEN)) sigprocmask(SIG_BLOCK, &set, NULL);
        if (how & PROCESS) kill(getpid(), sig);
        else if (how & SENT) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sig);
        if (how & OLD) old_time();
        else fault(sig);
        _exit(1);
    }
    int status = 0;
    for (int i = 0; i < 4 && waitpid(p, &status, 0) == p && WIFSTOPPED(status); i++) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        ptrace(PTRACE_GETSIGINFO, p, 0, &info);
        int own = info.si_pid == p;
        printf("stop %d code %d%s, ", WSTOPSIG(status), info.si_code, info.si_code <= 0 && own ? " its own" : "");
        ptrace(PTRACE_CONT, p, 0, (long)WSTOPSIG(status));
    }
    if (WIFSIGNALED(status)) printf("signal %d\n", WTERMSIG(status));
    else printf("status %#x\n", status);
    fflush(stdout);
}

int main(void) {
    static const int signals[] = {SIGSEGV, SIGFPE, SIGILL, SIGTRAP};
    for (int i = 0; i < 4; i++) {
        int sig = signals[i];
        row("open", sig, OPEN);
        row("open, handler", sig, OPEN | HANDLED);
        row("blocked", sig, 0);
        row("blocked, handler", sig, HANDLED);
        row("blocked, sent", sig, SENT);
        row("blocked, sent, handler", sig, SENT | HANDLED);
        row("blocked, sent to the process", sig, PROCESS);
        row("blocked, sent, traced", sig, SENT | TRACED);
        row("blocked, sent, handler, traced", sig, SENT | HANDLED | TRACED);
    }
    row("vsyscall", SIGSEGV, OLD | OPEN);
    row("vsyscall, blocked", SIGSEGV, OLD);
    row("vsyscall, blocked, sent", SIGSEGV, OLD | SENT);
    return 0;
}
