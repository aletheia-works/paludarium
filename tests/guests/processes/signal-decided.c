/* Whether a signal ends its process as it is sent, whoever sends it, and
   what taking its handler away does while it waits: by who sends it, how the
   leader waits, and whether another thread leaves it open. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { BY_KILL, BY_TGKILL, BY_TIMER, BY_THREAD_TIMER, BY_ITIMER, BY_CHILD, BY_PARENT, BY_FILE,
       BY_ASIDE, BY_THREAD_ASIDE, SENDERS };
static const char *const senders[] = {"kill", "tgkill leader", "timer", "timer for the leader", "itimer",
                                      "ended child", "dead parent", "file",
                                      "ignored timer", "ignored timer for the leader"};
enum { PAUSES, POLLS, POLLS_OPEN, WAITS, READS, BLOCKS, IN_VFORK, TRACED, WAYS };
static const char *const ways[] = {"open in pause", "open in ppoll", "opened by ppoll", "in sigwaitinfo",
                                   "reading a signalfd", "blocked", "open in vfork", "open in a ptrace stop"};
struct shared {
    int pid, ready, send, gone, unhandle, unhandled, handled, taken, go;
};
static struct shared *at;
static int sender, way, sibling, keeps, number;

static int get(int *word) { return __atomic_load_n(word, __ATOMIC_SEQ_CST); }
static void set(int *word, int value) { __atomic_store_n(word, value, __ATOMIC_SEQ_CST); }
static void add(int *word) { __atomic_add_fetch(word, 1, __ATOMIC_SEQ_CST); }
static void handler(int n) {
    (void)n;
    add(&at->handled);
}
static void masks(int how, int all) {
    sigset_t some;
    if (all) {
        sigfillset(&some);
    } else {
        sigemptyset(&some);
        sigaddset(&some, number);
    }
    pthread_sigmask(how, &some, NULL);
}
static void *leaves_open(void *x) {
    masks(SIG_UNBLOCK, 0);
    add(&at->ready);
    for (;;) pause();
    return x;
}
static int aside(void) { return sender == BY_ASIDE || sender == BY_THREAD_ASIDE; }
/* What /proc says of the leader: its state, and whether the signal is
   pending, for it or its process. */
static char state(int pid, int *pending) {
    char path[64], line[256], is = '-';
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *file = fopen(path, "r");
    *pending = 0;
    if (!file) return is;
    while (fgets(line, sizeof line, file)) {
        if (!strncmp(line, "State:\t", 7)) is = line[7];
        if (!strncmp(line, "SigPnd:\t", 8) || !strncmp(line, "ShdPnd:\t", 8))
            if (strtoull(line + 8, NULL, 16) >> (number - 1) & 1) *pending = 1;
    }
    fclose(file);
    return is;
}
/* Sends it, or has it sent, and takes the handler away, with every signal
   blocked. An ignored timer's comes as it ignores the signal no more. */
static void *helps(void *x) {
    int timer = 0, pending;
    int child_go[2], ends[2];
    char byte = 0;
    if (pipe(child_go) || pipe(ends)) _exit(3);
    if (sender == BY_TIMER || sender == BY_THREAD_TIMER || aside()) {
        /* struct sigevent: value, signo, notify, tid. */
        int event[16] = {0, 0, number, sender == BY_TIMER || sender == BY_ASIDE ? 0 : 4,
                         getpid()};
        if (syscall(SYS_timer_create, CLOCK_MONOTONIC, event, &timer)) _exit(4);
    } else if (sender == BY_CHILD) {
        long child = syscall(SYS_clone, (long)number, 0L, 0L, 0L, 0L);
        if (!child) {
            close(child_go[1]);
            if (read(child_go[0], &byte, 1) != 1) _exit(5);
            _exit(0);
        }
    } else if (sender == BY_FILE) {
        fcntl(ends[0], F_SETOWN, getpid());
        fcntl(ends[0], F_SETSIG, number);
        fcntl(ends[0], F_SETFL, O_ASYNC);
    }
    struct itimerspec soon = {.it_value = {.tv_nsec = 100000}};
    if (aside()) {
        /* It expires once, as the leader waits. */
        while (get(&at->ready) < 1 + sibling || state(getpid(), &pending) != (way == IN_VFORK ? 'D' : 'S'))
            usleep(50);
        soon.it_interval.tv_sec = 1000;
        syscall(SYS_timer_settime, timer, 0, &soon, NULL);
        do usleep(100);
        while (!syscall(SYS_timer_gettime, timer, &soon) && !soon.it_value.tv_sec);
        usleep(1000);
    }
    add(&at->ready);
    while (!get(&at->send)) usleep(50);
    struct itimerval soon_too = {{0, 0}, {0, 100}};
    if (sender == BY_TIMER || sender == BY_THREAD_TIMER) {
        syscall(SYS_timer_settime, timer, 0, &soon, NULL);
    } else if (sender == BY_ITIMER) {
        setitimer(ITIMER_REAL, &soon_too, NULL);
    } else if (sender == BY_CHILD) {
        if (write(child_go[1], &byte, 1) != 1) _exit(6);
    } else if (sender == BY_FILE) {
        if (write(ends[1], &byte, 1) != 1) _exit(7);
    } else if (aside()) {
        signal(number, keeps ? SIG_DFL : handler);
    }
    while (!get(&at->unhandle)) usleep(50);
    signal(number, SIG_DFL);
    set(&at->unhandled, 1);
    for (;;) pause();
    return x;
}
static void target(void) {
    pthread_t threads[2];
    struct pollfd none = {-1, 0, 0};
    sigset_t only, but;
    if (sender == BY_PARENT) prctl(PR_SET_PDEATHSIG, number);
    masks(SIG_BLOCK, 1);
    signal(number, aside() ? SIG_IGN : keeps ? SIG_DFL : handler);
    pthread_create(&threads[0], NULL, helps, NULL);
    if (sibling) pthread_create(&threads[1], NULL, leaves_open, NULL);
    sigemptyset(&only);
    sigaddset(&only, number);
    sigfillset(&but);
    sigdelset(&but, number);
    if (way == PAUSES || way == POLLS || way == IN_VFORK || way == TRACED) masks(SIG_UNBLOCK, 0);
    set(&at->pid, getpid());
    if (way == IN_VFORK && !vfork()) {
        add(&at->ready);
        while (!get(&at->go)) usleep(50);
        _exit(0);
    }
    int fd = way == READS ? signalfd(-1, &only, 0) : -1;
    if (way != IN_VFORK) add(&at->ready);
    for (;;) {
        struct signalfd_siginfo info;
        if (way == POLLS) ppoll(&none, 1, NULL, NULL);
        else if (way == POLLS_OPEN) ppoll(&none, 1, NULL, &but);
        else if (way == WAITS) {
            if (sigwaitinfo(&only, NULL) == number) add(&at->taken);
        } else if (way == READS) {
            if (read(fd, &info, sizeof info) > 0) add(&at->taken);
        } else pause();
    }
}
static int over(int pid) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    return !waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT | __WALL) && info.si_pid == pid;
}
static int acted(int pid) { return get(&at->handled) || get(&at->taken) || over(pid); }
/* Gives it 100 ms to act on the signal. */
static void settles(int pid) {
    for (int i = 0; i < 100 && !acted(pid); i++) usleep(1000);
}
static void one(int handled) {
    int status = 0, pending = 0;
    keeps = !handled;
    number = sender == BY_ITIMER ? SIGALRM : SIGTERM;
    memset(at, 0, sizeof *at);
    int middle = fork();
    if (!middle) {
        if (sender == BY_PARENT) {
            if (!fork()) target();
            while (!get(&at->send)) usleep(50);
            _exit(0);
        }
        target();
    }
    while (get(&at->ready) < 2 + sibling || !get(&at->pid)) usleep(50);
    int pid = get(&at->pid);
    while (state(pid, &pending) != (way == IN_VFORK ? 'D' : 'S')) usleep(50);
    usleep(1000);
    if (way == TRACED) {
        ptrace(PTRACE_SEIZE, pid, 0, 0);
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        waitpid(pid, &status, __WALL);
    }
    set(&at->send, 1);
    if (sender == BY_KILL) kill(pid, number);
    if (sender == BY_TGKILL) syscall(SYS_tgkill, pid, pid, number);
    if (sender == BY_PARENT) waitpid(middle, &status, 0);
    while (state(pid, &pending), !pending && !acted(pid)) usleep(50);
    settles(pid);
    const char *then = over(pid) ? "ended" : get(&at->handled) ? "handled" : get(&at->taken) ? "taken" : "waits";
    /* Its reader and the thread that has it open are as fast. */
    if (handled && way == READS && sibling && acted(pid) && !over(pid)) then = "handled or taken";
    printf("%s%s", handled ? "; with a handler " : ": ", then);
    /* A timer's is asked as a wait looks at it, in the emulator. */
    int by_timer = sender == BY_TIMER || sender == BY_THREAD_TIMER || sender == BY_ITIMER ||
                   sender == BY_ASIDE || sender == BY_THREAD_ASIDE;
    if (handled && !strcmp(then, "waits") && !(by_timer && way == IN_VFORK)) {
        set(&at->unhandle, 1);
        while (!get(&at->unhandled)) usleep(50);
        settles(pid);
        printf(", taken away %s", over(pid) ? "ended" : "waits on");
    }
    kill(pid, SIGKILL);
    do waitpid(pid, &status, __WALL);
    while (WIFSTOPPED(status));
    printf(" (%d)", WTERMSIG(status));
    set(&at->go, 1);
    while (waitpid(-1, NULL, __WALL) > 0 || errno != ECHILD) continue;
}
/* A timer's signal that only the wait's own mask leaves open ends the process,
   though what the wait is for comes with it: a timerfd that runs out just after
   the timer, both by the time a thread of the emulator looks. */
static int timer_file;
static void *arms(void *x) {
    struct itimerval soon = {{0, 0}, {0, 20000}};
    struct itimerspec then = {.it_value = {.tv_nsec = 20000000}};
    int pending;
    /* Once the leader sleeps in its call. */
    while (state(getpid(), &pending) != 'S') usleep(50);
    usleep(1000);
    if (setitimer(ITIMER_REAL, &soon, NULL) || timerfd_settime(timer_file, 0, &then, NULL)) _exit(4);
    /* Over before they fire: the leader alone is there for the signal. */
    return x;
}
static void with_a_file(int which) {
    static const char *const calls[] = {"epoll_pwait", "ppoll", "pselect"};
    int status = 0, pid = fork();
    if (!pid) {
        pthread_t thread;
        struct epoll_event event = {.events = EPOLLIN};
        sigset_t none;
        sigemptyset(&none);
        signal(SIGALRM, SIG_DFL);
        number = SIGALRM;
        masks(SIG_BLOCK, 0);
        int fd = timerfd_create(CLOCK_MONOTONIC, 0), epoll = epoll_create1(0);
        if (fd < 0 || epoll < 0 || epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event)) _exit(3);
        struct pollfd one = {fd, POLLIN, 0};
        fd_set in;
        FD_ZERO(&in);
        FD_SET(fd, &in);
        timer_file = fd;
        if (pthread_create(&thread, NULL, arms, NULL)) _exit(5);
        int n = which == 0 ? epoll_pwait(epoll, &event, 1, -1, &none)
                : which == 1 ? ppoll(&one, 1, NULL, &none)
                             : pselect(fd + 1, &in, NULL, NULL, NULL, &none);
        _exit(n == 1 ? 10 : 11);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid || (WIFEXITED(status) && WEXITSTATUS(status) < 10)) {
        fprintf(stderr, "cut short: %s: status %x\n", calls[which], status);
        exit(1);
    }
    printf("itimer in %s with a timerfd: ", calls[which]);
    if (WIFSIGNALED(status)) printf("ended (%d)\n", WTERMSIG(status));
    else printf("returned %d\n", WEXITSTATUS(status) == 10);
}
int main(int count, char **args) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int part = count > 1 && !strcmp(args[1], "signal-decided-timer")  ? BY_TIMER
               : count > 1 && !strcmp(args[1], "signal-decided-notice") ? BY_CHILD
               : count > 1 && !strcmp(args[1], "signal-decided-aside") ? BY_ASIDE
                                                                       : BY_KILL;
    int end = part == BY_KILL ? BY_TIMER : part == BY_TIMER ? BY_CHILD
              : part == BY_CHILD ? BY_ASIDE : SENDERS;
    for (sender = part; sender < end; sender++)
        for (way = 0; way < WAYS; way++)
            for (sibling = 0; sibling < 2; sibling++) {
                /* A thread that has it open takes an ignored one away that waits
                   as the leader blocks it. */
                if (sender == BY_ASIDE && sibling && (way == READS || way == BLOCKS)) continue;
                /* In the emulator either takes a timer's, decided as it is taken. */
                if ((sender == BY_TIMER || sender == BY_ITIMER) && sibling && way == READS) continue;
                printf("%s, leader %s%s", senders[sender], ways[way], sibling ? ", another open" : "");
                one(0);
                one(1);
                printf("\n");
            }
    for (int which = 0; part == BY_TIMER && which < 3; which++) with_a_file(which);
    puts("done");
    return 0;
}
