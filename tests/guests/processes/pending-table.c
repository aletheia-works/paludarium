/* What SigPnd and ShdPnd of /proc/<pid>/status have of one signal: by whom it
   is for, what its thread does as it comes, how the action is changed then,
   and what kind it is. Each row is "after it is sent | after the change",
   seen on the thread it is for: T for the thread's set, P for the process's.
   Each run takes a part, which `main` names, as all rows at once are slow
   where the emulator's coverage is measured. */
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
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { USUAL, IGNORED, REAL, QUEUED, PERIODIC, REAL_PERIODIC, ONCE, KINDS };
static const char *const kinds[] = {"USR1", "WINCH", "RT", "RT queued",
                                    "timer", "RT timer", "timer once"};
enum { SLEEPS, RUNS, TRACED, STATES };
static const char *const states[] = {"sleeps", "runs", "traced"};
/* The first action, and those that take its place. */
static const char *const changes[] = {"H", "I", "D", "HI", "HD", "HIH", "HDH", "HR", "HRH",
                                      "IH", "IHI", "DH", "DI", "DIH", "ID"};
#define COUNT(a) (int)(sizeof(a) / sizeof *(a))

/* What a child and its parent tell each other. */
struct shared {
    int worker, step, done, ready, met;
};
static struct shared *at;

static void until(int *word, int value) {
    while (__atomic_load_n(word, __ATOMIC_SEQ_CST) != value) usleep(50);
}
static void tell(int *word, int value) { __atomic_store_n(word, value, __ATOMIC_SEQ_CST); }
/* Waits until the child did `step`; 0 if a signal ended it. */
static int did(int child, int step) {
    for (;;) {
        siginfo_t info;
        info.si_pid = 0;
        waitid(P_PID, child, &info, WEXITED | WNOHANG | WNOWAIT);
        if (info.si_pid) return 0;
        if (__atomic_load_n(&at->done, __ATOMIC_SEQ_CST) == step) return 1;
        usleep(50);
    }
}
static int number(int kind) {
    if (kind == IGNORED) return SIGWINCH;
    return kind == REAL || kind == QUEUED || kind == REAL_PERIODIC ? SIGRTMIN : SIGUSR1;
}
static int timed(int kind) { return kind >= PERIODIC; }
static void look(int pid, int tid, int signal, char out[3]) {
    char path[64], line[256];
    unsigned long long own = 0, all = 0;
    snprintf(path, sizeof path, "/proc/%d/task/%d/status", pid, tid);
    FILE *f = fopen(path, "re");
    if (!f) {
        strcpy(out, "??");
        return;
    }
    while (fgets(line, sizeof line, f)) {
        sscanf(line, "SigPnd: %llx", &own);
        sscanf(line, "ShdPnd: %llx", &all);
    }
    fclose(f);
    out[0] = own >> (signal - 1) & 1 ? 'T' : '-';
    out[1] = all >> (signal - 1) & 1 ? 'P' : '-';
    out[2] = 0;
}
static void handled(int n) { (void)n; }
static void only(int how, int signal) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, signal);
    pthread_sigmask(how, &set, NULL);
}
/* Makes `signal`'s action the one `letter` names. For R, a handler that is
   there for one signal runs in this thread. */
static void act(int signal, char letter) {
    struct sigaction to;
    memset(&to, 0, sizeof to);
    to.sa_handler = letter == 'I' ? SIG_IGN : letter == 'D' ? SIG_DFL : handled;
    if (letter == 'R') to.sa_flags = SA_RESETHAND;
    sigaction(signal, &to, NULL);
    if (letter == 'R') {
        syscall(SYS_tkill, gettid(), signal);
        /* It takes no other, which it blocks again as the handler ends. */
        sigset_t set;
        sigfillset(&set);
        sigdelset(&set, signal);
        sigsuspend(&set);
    }
}
/* A timer that is up at once, for thread `tid` or with 0 the process, and
   waits until it was. */
static void arm(int signal, int tid, int periodic) {
    struct sigevent event;
    struct itimerspec set = {{periodic ? 1000 : 0, 0}, {0, 1000}}, left;
    timer_t timer;
    memset(&event, 0, sizeof event);
    event.sigev_signo = signal;
    event.sigev_notify = tid ? SIGEV_THREAD_ID : SIGEV_SIGNAL;
    if (tid) event.sigev_notify_thread_id = tid;
    if (timer_create(CLOCK_MONOTONIC, &event, &timer)) _exit(9);
    timer_settime(timer, 0, &set, NULL);
    do {
        usleep(200);
        timer_gettime(timer, &left);
    } while (periodic ? left.it_value.tv_sec < 500 : left.it_value.tv_nsec != 0);
    usleep(500);
}
/* Sends `signal` to thread `tid`, or its process `pid` if `all`. */
static void post(int kind, int pid, int tid, int all) {
    int signal = number(kind);
    siginfo_t info;
    memset(&info, 0, sizeof info);
    info.si_code = SI_QUEUE;
    if (kind == QUEUED) {
        if (all) syscall(SYS_rt_sigqueueinfo, pid, signal, &info);
        else syscall(SYS_rt_tgsigqueueinfo, pid, tid, signal, &info);
    } else if (all) {
        kill(pid, signal);
    } else {
        syscall(SYS_tgkill, pid, tid, signal);
    }
}
/* The worker meets its parent: it has taken what it was to take by now, as a
   thread runs a handler only once it has none left to take. */
static void meet(int n) {
    (void)n;
    syscall(SYS_getppid);
    __atomic_add_fetch(&at->met, 1, __ATOMIC_SEQ_CST);
}
static int state, blocks, wanted;
static void *worker(void *unused) {
    (void)unused;
    if (!blocks) only(SIG_UNBLOCK, wanted);
    at->worker = gettid();
    tell(&at->ready, 1);
    if (state == RUNS) for (;;) __asm__ volatile("pause");
    for (;;) syscall(SYS_pause);
}
/* The leader changes the action as its parent says; the worker is the one the
   signal is for. */
static void leader(int kind, int all, const char *change) {
    pthread_t thread;
    only(SIG_BLOCK, wanted);
    act(wanted, change[0]);
    struct sigaction to;
    memset(&to, 0, sizeof to);
    to.sa_handler = meet;
    sigaction(SIGUSR2, &to, NULL);
    pthread_create(&thread, NULL, worker, NULL);
    for (int step = 1;; step++) {
        until(&at->step, step);
        if (step == 1 && timed(kind)) arm(wanted, all ? 0 : at->worker, kind != ONCE);
        if (step > 1) act(wanted, change[step - 1]);
        tell(&at->done, step);
    }
}
/* Waits until the worker took what it is to take, or a signal ended it. */
static void settle(int child, int tid) {
    int met = __atomic_load_n(&at->met, __ATOMIC_SEQ_CST);
    syscall(SYS_tgkill, child, tid, SIGUSR2);
    while (__atomic_load_n(&at->met, __ATOMIC_SEQ_CST) == met) {
        siginfo_t info;
        info.si_pid = 0;
        waitid(P_PID, child, &info, WEXITED | WNOHANG | WNOWAIT);
        if (info.si_pid) return;
        usleep(50);
    }
}
/* Ends the child and its thread, which is traced no more. */
static void killed(int child) {
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
}
static void row(int kind, int all, const char *change) {
    char sent[3], changed[6];
    int steps = (int)strlen(change);
    wanted = number(kind);
    memset(at, 0, sizeof *at);
    int child = fork();
    if (!child) leader(kind, all, change);
    until(&at->ready, 1);
    int tid = at->worker;
    if (state == TRACED) {
        ptrace(PTRACE_SEIZE, tid, 0, 0);
        ptrace(PTRACE_INTERRUPT, tid, 0, 0);
        waitpid(tid, NULL, __WALL);
    }
    tell(&at->step, 1);
    int lives = did(child, 1);
    if (!timed(kind)) post(kind, child, tid, all);
    /* A thread that is to take one it ignores, or that came again, does so a
       little later. A traced one stays in its stop. */
    int takes = !blocks && state != TRACED;
    if (lives && takes) settle(child, tid);
    look(child, tid, wanted, sent);
    for (int step = 2; lives && step <= steps; step++) {
        tell(&at->step, step);
        lives = did(child, step);
    }
    if (lives && takes) settle(child, tid);
    look(child, tid, wanted, changed);
    if (!lives || !did(child, steps)) strcpy(changed, "ended");
    printf(" %s|%s", steps > 1 ? sent : "", changed);
    if (state == TRACED) ptrace(PTRACE_DETACH, tid, 0, 0);
    killed(child);
}
/* Of one sent to the thread, to the process, or both. */
static void rows(int from, int to) {
    for (int kind = 0; kind < KINDS; kind++)
        for (int all = from; all <= to; all++) {
            printf("%s, %s, %s, %s:", states[state], blocks ? "blocks" : "open", kinds[kind],
                   all ? "process" : "thread");
            for (int i = 0; i < COUNT(changes); i++) {
                char first = changes[i][0];
                /* One that would be taken, or end the process. */
                if (!blocks && state != TRACED && first != 'I' &&
                    !(first == 'D' && kind == IGNORED))
                    continue;
                printf(" %s", changes[i]);
                row(kind, all, changes[i]);
            }
            puts("");
            fflush(stdout);
        }
}
/* A process that exits with the signal pending, seen before it is reaped, as
   is one sent then; and a stopped one, sent before it stops and after. */
static void ended(const char *what, int kind, int all, char first) {
    char before[3], after[3];
    int signal = number(kind), none[2];
    if (pipe2(none, O_CLOEXEC)) return;
    int child = fork();
    if (!child) {
        only(SIG_BLOCK, signal);
        act(signal, first);
        if (what[0] != 'l') {
            if (timed(kind)) arm(signal, all ? 0 : gettid(), kind != ONCE);
            else post(kind, getpid(), gettid(), all);
        }
        if (what[0] == 's') raise(SIGSTOP);
        _exit(0);
    }
    siginfo_t info;
    waitid(P_PID, child, &info, WEXITED | WSTOPPED | WNOWAIT);
    look(child, child, signal, before);
    if (!timed(kind)) post(kind, child, child, all);
    look(child, child, signal, after);
    printf(" %c %s|%s", first, before, after);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    close(none[0]);
    close(none[1]);
}
/* The leader exits and its thread goes on: seen on the leader. */
static void *left(void *unused) {
    (void)unused;
    char stat[256], path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", getpid());
    do {
        usleep(100);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        long got = read(fd, stat, sizeof stat - 1);
        close(fd);
        stat[got > 0 ? got : 0] = 0;
    } while (!strstr(stat, ") Z "));
    tell(&at->ready, 1);
    for (;;) syscall(SYS_pause);
}
static void alone(int kind, int all, char first) {
    char before[3], after[3];
    int signal = number(kind);
    memset(at, 0, sizeof *at);
    int child = fork();
    if (!child) {
        pthread_t thread;
        only(SIG_BLOCK, signal);
        act(signal, first);
        pthread_create(&thread, NULL, left, NULL);
        if (timed(kind)) arm(signal, all ? 0 : gettid(), kind != ONCE);
        else post(kind, getpid(), gettid(), all);
        syscall(SYS_exit, 0);
    }
    until(&at->ready, 1);
    look(child, child, signal, before);
    if (!timed(kind)) post(kind, child, child, all);
    look(child, child, signal, after);
    printf(" %c %s|%s", first, before, after);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
}
static void ends(void) {
    static const char *const what[] = {"exited", "later", "stopped", "the leader exited"};
    for (int i = 0; i < COUNT(what); i++)
        for (int kind = 0; kind < KINDS; kind++)
            for (int all = 0; all < 2; all++) {
                /* Not one sent to the process itself once it has exited, which
                   is not dropped here yet. */
                if (what[i][0] == 'l' && (all || timed(kind))) continue;
                printf("%s, %s, %s:", what[i], kinds[kind], all ? "process" : "thread");
                for (const char *first = "HID"; *first; first++) {
                    if (i == 3) alone(kind, all, *first);
                    else ended(what[i], kind, all, *first);
                }
                puts("");
                fflush(stdout);
            }
}
int main(int argc, char **argv) {
    /* "pending-table-" and "ends", or what the thread does as the signal
       comes, whether it blocks it, and whom it is for if not both in turn:
       "sleeps-blocks", "sleeps-open", "runs-blocks-thread" ... */
    const char *part = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(100);
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (strstr(part, "-ends")) {
        ends();
    } else {
        blocks = strstr(part, "-blocks") != NULL;
        if (!blocks && !strstr(part, "-open")) return 2;
        while (state < STATES && !strstr(part, states[state])) state++;
        if (state == STATES) return 2;
        rows(strstr(part, "-process") != NULL, strstr(part, "-thread") == NULL);
    }
    puts("done");
    return 0;
}
