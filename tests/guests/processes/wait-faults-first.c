// Which of the signals that wait rt_sigtimedwait and a signalfd take first: those that faults raise (SIGSEGV, SIGBUS,
// SIGILL, SIGTRAP, SIGFPE and SIGSYS), then the lowest number (next_signal), the thread's own before the process's.
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <sys/signalfd.h>
#include <time.h>
#include <unistd.h>

static void order(const char *what, int by_file, int to_thread) {
    const int sent[] = {SIGTERM,      SIGRTMIN + 3, SIGSYS,  SIGHUP, SIGFPE, SIGSEGV,
                        SIGRTMIN + 3, SIGTRAP,      SIGUSR1, SIGILL, SIGBUS, SIGCONT};
    sigset_t all, some;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &some);
    int fd = signalfd(-1, &all, SFD_NONBLOCK);
    for (unsigned i = 0; i < sizeof sent / sizeof *sent; i++) {
        // In turn to the thread, whose signals go first, and to the process.
        if (to_thread == 2 ? (int)i % 2 : to_thread)
            raise(sent[i]);
        else
            kill(getpid(), sent[i]);
    }
    printf("%s:", what);
    for (;;) {
        struct signalfd_siginfo told;
        struct timespec none = {0};
        int number = by_file ? (read(fd, &told, sizeof told) == sizeof told ? (int)told.ssi_signo : -1)
                             : sigtimedwait(&all, NULL, &none);
        if (number < 0) break;
        printf(" %d", number);
    }
    printf("\n");
    close(fd);
    sigprocmask(SIG_SETMASK, &some, NULL);
}

int main(void) {
    order("rt_sigtimedwait, to the process", 0, 0);
    order("rt_sigtimedwait, to the thread", 0, 1);
    order("rt_sigtimedwait, to both", 0, 2);
    order("a signalfd, to the process", 1, 0);
    order("a signalfd, to the thread", 1, 1);
    order("a signalfd, to both", 1, 2);
    return 0;
}
