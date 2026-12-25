/* SigPnd and ShdPnd of /proc/<pid>/status: which signals wait for one thread
   and which for its whole process, by who sent them, in a stop of a tracer
   and in a stopped process. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void show(const char *what, int pid, int tid) {
    char path[64], line[256], own[32] = "?", all[32] = "?";
    snprintf(path, sizeof path, "/proc/%d/task/%d/status", pid, tid);
    FILE *f = fopen(path, "re");
    if (!f) {
        printf("%s: %s\n", what, strerror(errno));
        return;
    }
    while (fgets(line, sizeof line, f)) {
        sscanf(line, "SigPnd: %31s", own);
        sscanf(line, "ShdPnd: %31s", all);
    }
    fclose(f);
    printf("%s: thread %s process %s\n", what, own, all);
    fflush(stdout);
}
static void mine(const char *what) { show(what, getpid(), gettid()); }
static void clear(void) {
    sigset_t every;
    struct timespec now = {0, 0};
    sigfillset(&every);
    while (sigtimedwait(&every, NULL, &now) > 0) {}
}
static void block(int number) {
    sigset_t set;
    sigemptyset(&set);
    if (number) sigaddset(&set, number);
    else sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, NULL);
}
static void nothing(int number) { (void)number; }
static int wait_for(int pid, const char *what) {
    int status = 0;
    long got = waitpid(pid, &status, __WALL | WUNTRACED);
    if (got != pid) printf("%s: wait %s\n", what, strerror(errno));
    return status;
}

/* The signals of one thread that blocks every one of them. */
/* Waits until blocked signal `number` is pending. */
static void arrived(int number) {
    sigset_t set;
    do {
        usleep(200);
        sigpending(&set);
    } while (!sigismember(&set, number));
}
static void sent(void) {
    block(0);
    mine("none");
    kill(getpid(), SIGUSR1);
    mine("kill");
    syscall(SYS_tkill, gettid(), SIGUSR2);
    mine("tkill too");
    clear();
    syscall(SYS_tgkill, getpid(), gettid(), SIGUSR1);
    mine("tgkill");
    kill(getpid(), SIGUSR1);
    mine("kill of the same");
    clear();
    sigqueue(getpid(), SIGRTMIN, (union sigval){0});
    mine("sigqueue");
    clear();
    kill(getpid(), SIGWINCH);
    mine("blocked but ignored by default");
    clear();
    signal(SIGUSR1, SIG_IGN);
    kill(getpid(), SIGUSR1);
    mine("blocked but ignored");
    signal(SIGUSR1, SIG_DFL);
    clear();

    int ends[2];
    if (pipe2(ends, O_CLOEXEC)) return;
    close(ends[0]);
    long n = write(ends[1], "x", 1);
    printf("write %ld\n", n);
    mine("SIGPIPE");
    clear();
    int fd = memfd_create("limited", MFD_CLOEXEC);
    struct rlimit old, small;
    getrlimit(RLIMIT_FSIZE, &old);
    small = old;
    small.rlim_cur = 1 << 20;
    setrlimit(RLIMIT_FSIZE, &small);
    n = pwrite(fd, "x", 1, 1 << 20);
    printf("pwrite %ld\n", n);
    mine("SIGXFSZ of a write");
    clear();
    n = ftruncate(fd, (1 << 20) + 1);
    printf("ftruncate %ld\n", n);
    mine("SIGXFSZ of a truncate");
    clear();
    n = fallocate(fd, 0, 0, (1 << 20) + 1);
    printf("fallocate %ld\n", n);
    mine("SIGXFSZ of an allocation");
    clear();
    setrlimit(RLIMIT_FSIZE, &old);
    close(fd);

    struct itimerval soon = {{0, 0}, {0, 1000}};
    setitimer(ITIMER_REAL, &soon, NULL);
    arrived(SIGALRM);
    mine("an interval timer");
    clear();
    struct itimerspec at = {{0, 0}, {0, 1000000}};
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    timer_t timer;
    timer_create(CLOCK_MONOTONIC, &event, &timer);
    timer_settime(timer, 0, &at, NULL);
    arrived(SIGUSR1);
    mine("a timer");
    timer_delete(timer);
    mine("the timer deleted");
    clear();
    event.sigev_notify = SIGEV_THREAD_ID;
    event.sigev_notify_thread_id = gettid();
    timer_create(CLOCK_MONOTONIC, &event, &timer);
    timer_settime(timer, 0, &at, NULL);
    arrived(SIGUSR1);
    mine("a thread's timer");
    timer_delete(timer);
    clear();
    if (pipe2(ends, O_CLOEXEC)) return;
    fcntl(ends[0], F_SETOWN, getpid());
    fcntl(ends[0], F_SETFL, O_ASYNC);
    n = write(ends[1], "x", 1);
    printf("write %ld\n", n);
    mine("SIGIO for a process");
    clear();
    struct f_owner_ex owner = {F_OWNER_TID, gettid()};
    fcntl(ends[0], F_SETOWN_EX, &owner);
    n = write(ends[1], "x", 1);
    printf("write %ld\n", n);
    mine("SIGIO for a thread");
    clear();
    int child = fork();
    if (!child) _exit(0);
    signal(SIGCHLD, nothing);
    siginfo_t info;
    waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT);
    arrived(SIGCHLD);
    mine("SIGCHLD");
    waitpid(child, NULL, 0);
    mine("the child reaped");
    clear();
}

/* A signal's stop for a tracer: the signal is taken off by then. */
static void delivery(const char *what, int own) {
    int child = fork();
    if (!child) {
        sigset_t set;
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        signal(SIGUSR1, nothing);
        sigemptyset(&set);
        sigaddset(&set, SIGUSR1);
        sigprocmask(SIG_UNBLOCK, &set, NULL);
        block(SIGUSR2);
        raise(SIGSTOP);
        kill(getpid(), SIGUSR2);
        if (own) syscall(SYS_tkill, gettid(), SIGUSR1);
        else kill(getpid(), SIGUSR1);
        _exit(0);
    }
    wait_for(child, what);
    ptrace(PTRACE_CONT, child, 0, 0);
    int status = wait_for(child, what);
    printf("%s: stopped %d by %d\n", what, WIFSTOPPED(status), WSTOPSIG(status));
    show(what, child, child);
    kill(child, SIGUSR1);
    show("the same sent again", child, child);
    ptrace(PTRACE_CONT, child, 0, SIGUSR1);
    status = wait_for(child, what);
    printf("%s: stopped %d by %d\n", what, WIFSTOPPED(status), WSTOPSIG(status));
    show("the second stop", child, child);
    kill(child, SIGKILL);
    wait_for(child, what);
}

/* A process with a worker, which alone blocks SIGWINCH, ignored by default. */
static int told[2];
static void handled(int number) {
    (void)number;
    if (write(told[1], "", 1) != 1) _exit(1);
}
static void *worker(void *unused) {
    int tid = gettid();
    (void)unused;
    block(SIGWINCH);
    if (write(told[1], &tid, sizeof tid) != sizeof tid) _exit(1);
    for (;;) pause();
}
static void group(int stopped) {
    int tid = 0;
    char byte;
    if (pipe2(told, O_CLOEXEC)) return;
    int child = fork();
    if (!child) {
        pthread_t thread;
        sigset_t none;
        sigemptyset(&none);
        signal(SIGUSR2, handled);
        sigprocmask(SIG_SETMASK, &none, NULL);
        pthread_create(&thread, NULL, worker, NULL);
        for (;;) pause();
    }
    if (read(told[0], &tid, sizeof tid) != sizeof tid) return;
    if (stopped) {
        kill(child, SIGSTOP);
        wait_for(child, "group");
    }
    printf("a worker blocks SIGWINCH, stopped %d\n", stopped);
    kill(child, SIGWINCH);
    show("kill of the leader, seen on the leader", child, child);
    show("kill of the leader, seen on the worker", child, tid);
    kill(tid, SIGWINCH);
    /* The leader, which does not block it, drops it before it runs the handler
       of another. */
    if (!stopped) {
        syscall(SYS_tkill, child, SIGUSR2);
        if (read(told[0], &byte, 1) != 1) return;
    }
    show("kill of the worker, seen on the leader", child, child);
    show("kill of the worker, seen on the worker", child, tid);
    syscall(SYS_tkill, child, SIGWINCH);
    syscall(SYS_tkill, tid, SIGWINCH);
    show("tkill of both, seen on the leader", child, child);
    show("tkill of both, seen on the worker", child, tid);
    kill(child, SIGUSR1);
    if (stopped) {
        show("SIGUSR1 to a stopped process, seen on the leader", child, child);
        show("SIGUSR1 to a stopped process, seen on the worker", child, tid);
    }
    kill(child, SIGKILL);
    wait_for(child, "group");
    close(told[0]);
    close(told[1]);
}

/* What else is pending as a signal stops a traced thread: one it ignores, which
   its tracer has yet to see, and a real-time one it blocks. */
static void others(void) {
    const char *what = "a stop with others";
    int child = fork();
    if (!child) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        block(SIGRTMIN);
        raise(SIGSTOP);
        _exit(0);
    }
    wait_for(child, what);
    syscall(SYS_tkill, child, SIGUSR1);
    syscall(SYS_tkill, child, SIGWINCH);
    syscall(SYS_tkill, child, SIGRTMIN);
    show("before the stop", child, child);
    ptrace(PTRACE_CONT, child, 0, 0);
    int status = wait_for(child, what);
    printf("%s: stopped %d by %d\n", what, WIFSTOPPED(status), WSTOPSIG(status));
    show(what, child, child);
    kill(child, SIGKILL);
    wait_for(child, what);
}

/* A signal that a sleeping thread blocks, as another ignores it. */
static void *sleeper(void *unused) {
    int tid = gettid();
    (void)unused;
    block(SIGUSR1);
    if (write(told[1], &tid, sizeof tid) != sizeof tid) _exit(1);
    for (;;) pause();
}
static void ignored(void) {
    int child = fork();
    if (!child) {
        pthread_t thread;
        int tid = 0;
        if (pipe2(told, O_CLOEXEC) || pthread_create(&thread, NULL, sleeper, NULL)) _exit(1);
        if (read(told[0], &tid, sizeof tid) != sizeof tid) _exit(1);
        syscall(SYS_tkill, tid, SIGUSR1);
        show("a sleeper's", getpid(), tid);
        signal(SIGUSR1, SIG_IGN);
        show("ignored since", getpid(), tid);
        _exit(0);
    }
    wait_for(child, "ignored");
}

/* The SIGTRAP of a traced execve without the event. */
static void executed(void) {
    int child = fork();
    if (!child) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        block(SIGTRAP);
        execl("/proc/self/exe", "status-pending", "after", (char *)NULL);
        _exit(1);
    }
    int status = wait_for(child, "execve");
    printf("execve: exited %d with %d\n", WIFEXITED(status), WEXITSTATUS(status));
}

int main(int count, char **words) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (count > 1 && !strcmp(words[1], "after")) {
        mine("after a traced execve");
        return 0;
    }
    alarm(30);
    int child = fork();
    if (!child) {
        sent();
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    delivery("a stop by kill", 0);
    delivery("a stop by tkill", 1);
    others();
    ignored();
    group(0);
    group(1);
    executed();
    puts("done");
    return 0;
}
