#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* What the init of a nested PID namespace does with signals it has no handler
 * for: a CPU timer's, which the kernel sends, and one it blocked as it came
 * and then lets through for a wait's mask or for good. The init is a child's
 * child, in a user and PID namespace of its own, so no root is needed. Every
 * wait has a timeout, as a signal to the init with no handler ends nothing. */

static void say(const char *format, ...) {
    va_list list;
    va_start(list, format);
    vprintf(format, list);
    va_end(list);
    putchar('\n');
    fflush(stdout);
}

static int pending(int number) {
    sigset_t set;
    sigemptyset(&set);
    sigpending(&set);
    return sigismember(&set, number);
}

static long cpu_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Runs for 300 ms of the process's CPU time. */
static void *burn(void *unused) {
    (void)unused;
    long from = cpu_ms();
    while (cpu_ms() - from < 300) {}
    return NULL;
}

/* SIGUSR1 blocked, sent by the init to itself (from inside its namespace, so
 * not forced), and pending. */
static sigset_t pend_usr1(void) {
    sigset_t usr1, empty;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, NULL);
    kill(getpid(), SIGUSR1);
    sigemptyset(&empty);
    return empty;
}

static int init_main(void) {
    say("init is 1 %d", getpid() == 1);
    /* A CPU timer's SIGPROF, which the kernel sends to the thread that runs;
       neither blocked nor handled. */
    setitimer(ITIMER_PROF, &(struct itimerval){{0, 0}, {0, 20000}}, NULL);
    long start = cpu_ms();
    while (cpu_ms() - start < 200) {}
    say("prof survived pending=%d", pending(SIGPROF));

    /* The same, expiring as another thread runs while this one sleeps in an
       epoll_wait, which a signal ends with EINTR and does not restart. */
    int ep = epoll_create1(0);
    struct epoll_event event;
    setitimer(ITIMER_PROF, &(struct itimerval){{0, 0}, {0, 20000}}, NULL);
    pthread_t thread;
    pthread_create(&thread, NULL, burn, NULL);
    errno = 0;
    int r = epoll_wait(ep, &event, 1, 500);
    say("prof in epoll_wait %d errno=%d", r, r < 0 ? errno : 0);
    pthread_join(thread, NULL);
    say("prof after pending=%d", pending(SIGPROF));

    /* Pending as it was blocked, then let through by each wait's mask. */
    sigset_t empty = pend_usr1();
    say("blocked pending=%d", pending(SIGUSR1));
    struct timespec brief = {0, 200000000};
    errno = 0;
    r = ppoll(NULL, 0, &brief, &empty);
    say("ppoll %d errno=%d pending=%d", r, r < 0 ? errno : 0, pending(SIGUSR1));

    empty = pend_usr1();
    errno = 0;
    r = epoll_pwait(ep, &event, 1, 200, &empty);
    say("epoll_pwait %d errno=%d pending=%d", r, r < 0 ? errno : 0, pending(SIGUSR1));

    empty = pend_usr1();
    struct timespec brief_select = {0, 200000000};
    errno = 0;
    r = pselect(0, NULL, NULL, NULL, &brief_select, &empty);
    say("pselect %d errno=%d pending=%d", r, r < 0 ? errno : 0, pending(SIGUSR1));

    /* Let through for good: it goes, and nothing it ended is seen. */
    pend_usr1();
    sigprocmask(SIG_SETMASK, &empty, NULL);
    say("unblocked pending=%d", pending(SIGUSR1));
    errno = 0;
    r = epoll_wait(ep, &event, 1, 100);
    say("then epoll_wait %d errno=%d", r, r < 0 ? errno : 0);
    return 7;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (strcmp(mode, "init-signals")) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    pid_t outer = fork();
    if (outer == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID)) _exit(90);
        pid_t init = fork();
        if (init == 0) _exit(init_main());
        int status = 0;
        waitpid(init, &status, 0);
        say("init %s %d", WIFEXITED(status) ? "exited" : "killed",
            WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status));
        _exit(0);
    }
    int status = 0;
    waitpid(outer, &status, 0);
    say("outer %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
