/* A fault of a thread that blocks the fault's signal and has one like it
 * waiting: it ends the process, whatever the signal's action. */
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static void handler(int sig) {
    _exit(sig);
}

static void fault(int sig) {
    if (sig == SIGILL) __asm__ volatile("ud2");
    if (sig == SIGFPE) __asm__ volatile("xorl %%ecx, %%ecx\n\tdivl %%ecx" ::: "eax", "ecx", "edx", "cc");
    if (sig == SIGTRAP) __asm__ volatile("int3");
    if (sig == SIGSEGV) *(volatile char *)8;
}

static void row(int sig, int sent, const char *name, void (*action)(int)) {
    printf("%d, %s, %s: ", sig, sent ? "sent" : "none", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(5);
        signal(sig, action);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, sig);
        sigprocmask(SIG_BLOCK, &set, NULL);
        if (sent) raise(sig);
        fault(sig);
        _exit(1);
    }
    int status = 0;
    waitpid(p, &status, 0);
    if (WIFSIGNALED(status)) printf("signal %d\n", WTERMSIG(status));
    else printf("status %#x\n", status);
}

int main(void) {
    static const int signals[] = {SIGSEGV, SIGFPE, SIGILL, SIGTRAP};
    for (int i = 0; i < 4; i++) {
        for (int sent = 0; sent < 2; sent++) {
            row(signals[i], sent, "default", SIG_DFL);
            row(signals[i], sent, "ignored", SIG_IGN);
            row(signals[i], sent, "handler", handler);
        }
    }
    return 0;
}
