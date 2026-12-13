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

#ifndef SI_SIGIO
#define SI_SIGIO -5
#endif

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

/* Queued siginfos from outside the init's namespace: one whose layout names
 * the sender (SI_QUEUE) loses its si_pid and is forced, while a POSIX
 * timer's (SI_TIMER) or SI_SIGIO's keeps those bytes and is not, so its
 * SIGKILL does not reach the init. Pipes keep the two in step: `go` tells
 * the init to go on, `back` answers, and ends when the init is gone. */
static int queue_to(pid_t pid, int number, int code) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    info.si_code = code;
    int given = 4321;
    memcpy((char *)&info + 16, &given, sizeof given);
    return syscall(SYS_rt_sigqueueinfo, pid, number, &info) ? errno : 0;
}

static int queued_init(int go, int back) {
    sigset_t rt;
    sigemptyset(&rt);
    sigaddset(&rt, 40);
    sigprocmask(SIG_BLOCK, &rt, NULL);
    char byte = 'r';
    if (write(back, &byte, 1) != 1 || read(go, &byte, 1) != 1) return 90;
    for (int i = 0; i < 3; i++) {
        siginfo_t info;
        struct timespec second = {1, 0};
        int r = sigtimedwait(&rt, &info, &second);
        int pid;
        memcpy(&pid, (char *)&info + 16, sizeof pid);
        say("init took %d code=%d pid=%d", r, r > 0 ? info.si_code : 0, r > 0 ? pid : 0);
    }
    /* Each byte asks whether the init is still there. */
    while (read(go, &byte, 1) == 1) {
        byte = 'a';
        if (write(back, &byte, 1) != 1) return 91;
    }
    return 7;
}

/* What the init answers to a byte: alive, gone or none. An init already
 * gone when the byte is written leaves the pipe no reader (EPIPE); one that
 * goes after it closes its end (end of file): which comes first is a race. */
static const char *ask(int go, int back) {
    char byte = 'k';
    if (write(go, &byte, 1) != 1) return errno == EPIPE ? "gone" : "unwritten";
    struct pollfd answer = {back, POLLIN, 0};
    if (poll(&answer, 1, 5000) != 1) return "none";
    ssize_t n = read(back, &byte, 1);
    return n == 1 ? "alive" : n == 0 ? "gone" : "error";
}

static int init_queued(void) {
    pid_t outer = fork();
    if (outer == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID)) _exit(90);
        signal(SIGPIPE, SIG_IGN);
        int go[2], back[2];
        if (pipe(go) || pipe(back)) _exit(91);
        pid_t init = fork();
        if (init == 0) {
            close(go[1]);
            close(back[0]);
            _exit(queued_init(go[0], back[1]));
        }
        close(go[0]);
        close(back[1]);
        char byte;
        if (read(back[0], &byte, 1) != 1) _exit(92);
        int codes[] = {SI_QUEUE, SI_TIMER, SI_SIGIO};
        for (int i = 0; i < 3; i++)
            say("queued code=%d %d", codes[i], queue_to(init, 40, codes[i]));
        if (write(go[1], &byte, 1) != 1) _exit(93);
        for (int i = 1; i < 3; i++) {
            int r = queue_to(init, SIGKILL, codes[i]);
            say("sigkill code=%d %d %s", codes[i], r, ask(go[1], back[0]));
        }
        int r = queue_to(init, SIGKILL, SI_QUEUE);
        say("sigkill code=%d %d %s", SI_QUEUE, r, ask(go[1], back[0]));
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

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(mode, "init-queued")) return init_queued();
    if (strcmp(mode, "init-signals")) return 2;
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
