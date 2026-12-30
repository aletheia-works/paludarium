/* A fault of a thread that blocks the fault's signal: it ends the thread,
 * also where a signal like it waits already, which is then taken in its turn. */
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
#include <time.h>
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
enum { SENT = 1, HANDLED = 2, OPEN = 4, TRACED = 8, OLD = 16, PROCESS = 32, CANCELLED = 64, IGNORED = 128 };
static void row(const char *name, int sig, int how) {
    printf("%s %d: ", name, sig);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(5);
        if (how & HANDLED) signal(sig, handler);
        if (how & IGNORED) signal(sig, SIG_IGN);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, sig);
        if (how & TRACED) ptrace(PTRACE_TRACEME, 0, 0, 0);
        if (!(how & OPEN)) sigprocmask(SIG_BLOCK, &set, NULL);
        if (how & PROCESS) kill(getpid(), sig);
        else if (how & SENT) syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sig);
        if (how & OLD) old_time();
        else fault(sig);
        /* Only an int3 whose signal the tracer took away goes on. */
        struct sigaction now;
        sigaction(sig, NULL, &now);
        sigprocmask(SIG_BLOCK, NULL, &set);
        printf("action %s, blocked %d, ", now.sa_handler == SIG_DFL ? "default" : now.sa_handler == SIG_IGN ? "ignore" : "handler", sigismember(&set, sig));
        fflush(stdout);
        _exit(1);
    }
    int status = 0;
    for (int i = 0; i < 4 && waitpid(p, &status, 0) == p && WIFSTOPPED(status); i++) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        ptrace(PTRACE_GETSIGINFO, p, 0, &info);
        int own = info.si_pid == p;
        printf("stop %d code %d%s, ", WSTOPSIG(status), info.si_code, info.si_code <= 0 && own ? " its own" : "");
        ptrace(PTRACE_CONT, p, 0, how & CANCELLED ? 0L : (long)WSTOPSIG(status));
    }
    if (WIFSIGNALED(status)) printf("signal %d\n", WTERMSIG(status));
    else printf("status %#x\n", status);
    fflush(stdout);
}

/* A fault as the signals of timers wait: of one, of one that has expired
 * again since, of one set anew, and of two of which the first is. */
enum { AGAIN = 1, ANEW = 2, TWO = 4, STEP = 8 };
static void timed(const char *name, int how) {
    int sig = how & STEP ? SIGTRAP : SIGSEGV;
    printf("timer%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(5);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, sig);
        sigprocmask(SIG_BLOCK, &set, NULL);
        timer_t timers[2];
        for (int i = 0; i < (how & TWO ? 2 : 1); i++) {
            struct sigevent e;
            memset(&e, 0, sizeof e);
            e.sigev_notify = 4; /* SIGEV_THREAD_ID, whose field musl names otherwise */
            e.sigev_signo = sig;
            e.sigev_value.sival_int = 5 + i;
            ((int *)&e)[4] = (int)syscall(SYS_gettid);
            int id;
            if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &e, &id)) _exit(4);
            struct itimerspec t = {{0, how & AGAIN ? 1000000 : 0}, {0, 1000000}};
            syscall(SYS_timer_settime, id, 0, &t, NULL);
            timers[i] = (timer_t)(long)id;
            struct timespec pause = {0, 20000000};
            nanosleep(&pause, NULL);
        }
        if (how & ANEW) {
            struct itimerspec far = {{0, 0}, {1000, 0}};
            syscall(SYS_timer_settime, (int)(long)timers[0], 0, &far, NULL);
        }
        fault(sig);
        _exit(1);
    }
    int status = 0;
    for (int i = 0; i < 4 && waitpid(p, &status, 0) == p && WIFSTOPPED(status); i++) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        ptrace(PTRACE_GETSIGINFO, p, 0, &info);
        printf("stop %d code %d", WSTOPSIG(status), info.si_code);
        if (info.si_code == SI_TIMER) printf(" value %d, overrun %s", info.si_value.sival_int, info.si_overrun > 0 ? "some" : "none");
        printf(", ");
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
    row("ignored", SIGTRAP, OPEN | IGNORED);
    row("cancelled", SIGTRAP, OPEN | HANDLED | TRACED | CANCELLED);
    row("blocked, cancelled", SIGTRAP, HANDLED | TRACED | CANCELLED);
    row("blocked, sent, cancelled", SIGTRAP, SENT | HANDLED | TRACED | CANCELLED);
    timed("", 0);
    timed(", expired again", AGAIN);
    timed(", set anew", ANEW);
    timed("s, the first set anew", ANEW | TWO);
    timed(", int3", STEP);
    timed(", set anew, int3", ANEW | STEP);
    timed("s, the first set anew, int3", ANEW | TWO | STEP);
    return 0;
}
