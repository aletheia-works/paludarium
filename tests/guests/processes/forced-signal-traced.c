/* What a tracer sees of a fault's SIGSEGV that its thread blocks or ignores:
   Linux unblocks it and sets its action to the default as it forces it
   (force_sig_info_to_task), so that one sent before comes in its place. The
   tracer lets each through or takes it away; the fault then comes again. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum { GETSIGMASK = 0x420a, TRIES = 4 };
static void hears(int sig) {
    (void)sig;
    _exit(3);
}

/* The states of SIGSEGV from `path`: blocked, ignored, caught. */
static void state(pid_t pid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "SigBlk:", 7) || !strncmp(line, "SigIgn:", 7) || !strncmp(line, "SigCgt:", 7))
            if (strtoull(line + 7, NULL, 16) >> (SIGSEGV - 1) & 1) printf(" %.6s", line);
    if (f) fclose(f);
}

static void row(const char *what, void (*action)(int), int blocks, int sent, int cancels) {
    printf("%s%s%s%s:", what, blocks ? ", blocked" : "", sent ? ", one sent before" : "", cancels ? ", taken away" : "");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGSEGV);
        int *nowhere = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        signal(SIGSEGV, action);
        if (blocks) sigprocmask(SIG_BLOCK, &mask, NULL);
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        if (sent) syscall(SYS_tgkill, getpid(), getpid(), SIGSEGV);
        *(volatile int *)nowhere = 1;
        _exit(0);
    }
    int status, stops = 0;
    while (waitpid(child, &status, 0) == child && WIFSTOPPED(status)) {
        siginfo_t info;
        int sig = WSTOPSIG(status);
        memset(&info, 0, sizeof info);
        ptrace(PTRACE_GETSIGINFO, child, NULL, &info);
        if (sig != SIGSTOP) {
            printf(" signal %d, code %d,", sig, info.si_code);
            state(child);
            printf(";");
        }
        int lets = sig != SIGSTOP && (!cancels || ++stops == TRIES);
        ptrace(PTRACE_CONT, child, NULL, (long)(lets ? sig : 0));
    }
    printf(" ends with %#x\n", status);
}

int main(void) {
    static const struct {
        const char *name;
        void (*action)(int);
    } actions[] = {{"the default", SIG_DFL}, {"ignored", SIG_IGN}, {"caught", hears}};
    for (unsigned a = 0; a < 3; a++)
        for (int blocks = 0; blocks < 2; blocks++)
            for (int sent = 0; sent <= blocks; sent++)
                for (int cancels = 0; cancels < 2; cancels++) row(actions[a].name, actions[a].action, blocks, sent, cancels);
    return 0;
}
