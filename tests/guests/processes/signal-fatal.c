/* When a signal whose action is to end the process does so: at once as it is
   sent, or not, by how it is sent, to whom, and what the threads do with it.
   "signal-fatal": SIGTERM and SIGQUIT for a process whose leader and other
   thread, if any, leave the signal open, block it, wait for it or read it
   from a signalfd; then a signal with a handler, which finds the process
   ended, or not; and SIGTERM with a SIGKILL right behind.
   "signal-fatal-core": SIGKILL for a process that a signal ends which writes
   a core, or may not, or that exits, while a thread is in its tracer's stop
   for its exit; also where no core can be made.
   "signal-fatal-race": signals that never end a process, as it opens them only
   while it has a handler, sent all the while; and SIGKILL to a thread as it
   exits.
   "signal-fatal-full": the same with room for no more queued signals, with a
   leader that lives or is gone.
   "signal-fatal-again": a signal sent while one of its number waits, or was
   taken, by where the first is. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { OPEN, BLOCKS, WAITS, READS, NONE };
static const char *const states[] = {"open", "blocks", "waits", "reads", "none"};
enum { KILL, QUEUE, LEADER, WORKER, OWN_KILL, OWN_LEADER, OWN_WORKER, WAYS };
static const char *const ways[] = {"kill", "sigqueue", "tgkill leader", "tgkill other",
                                   "own kill", "own tgkill leader", "own tgkill other"};
struct shared {
    int tid[3], taken, handled, send, sent, go, left;
};
static struct shared *at;
static int number, state_of[2], way;

static int get(int *word) { return __atomic_load_n(word, __ATOMIC_SEQ_CST); }
static void set(int *word, int value) { __atomic_store_n(word, value, __ATOMIC_SEQ_CST); }
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void handled(int n) {
    (void)n;
    __atomic_add_fetch(&at->handled, 1, __ATOMIC_SEQ_CST);
}
static void sends(int how, int pid, int n) {
    if (how == KILL) {
        kill(pid, n);
    } else if (how == QUEUE) {
        union sigval value = {.sival_int = 1};
        sigqueue(pid, n, value);
    } else {
        syscall(SYS_tgkill, pid, at->tid[how == WORKER], n);
    }
}
static void *acts(void *which) {
    int who = *(int *)which, state = who < 2 ? state_of[who] : BLOCKS, fd = -1;
    sigset_t only;
    sigemptyset(&only);
    sigaddset(&only, number);
    pthread_sigmask(state == OPEN ? SIG_UNBLOCK : SIG_BLOCK, &only, NULL);
    if (state == READS) fd = signalfd(-1, &only, 0);
    set(&at->tid[who], (int)syscall(SYS_gettid));
    for (;;) {
        if (who == 2) {
            while (!get(&at->send)) usleep(50);
            int n = get(&at->send);
            static const int as[] = {KILL, LEADER, WORKER};
            sends(as[way - OWN_KILL], getpid(), n & 255);
            if (n >> 8) sends(as[way - OWN_KILL], getpid(), n >> 8);
            set(&at->send, 0);
            set(&at->sent, 1);
        } else if (state == WAITS) {
            if (sigwaitinfo(&only, NULL) == number) set(&at->taken, who + 1);
        } else if (state == READS) {
            struct signalfd_siginfo info;
            if (read(fd, &info, sizeof info) > 0) set(&at->taken, who + 1);
        } else {
            pause();
        }
    }
    return NULL;
}
static char shown(int pid, int tid) {
    char name[64], line[256] = "";
    snprintf(name, sizeof name, "/proc/%d/task/%d/stat", pid, tid);
    FILE *file = fopen(name, "r");
    if (!file) return '-';
    if (!fgets(line, sizeof line, file)) line[0] = 0;
    fclose(file);
    char *end = strrchr(line, ')');
    return end ? end[2] : '-';
}
static int starts(void) {
    static int zero = 0, one = 1, two = 2;
    memset(at, 0, sizeof *at);
    int pid = fork();
    if (!pid) {
        pthread_t thread;
        sigset_t all;
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        signal(SIGUSR1, handled);
        sigemptyset(&all);
        sigaddset(&all, number);
        sigprocmask(SIG_BLOCK, &all, NULL);
        if (state_of[1] != NONE) pthread_create(&thread, NULL, acts, &one);
        if (way >= OWN_KILL) pthread_create(&thread, NULL, acts, &two);
        acts(&zero);
    }
    for (int i = 0; i < 2; i++) {
        if (state_of[i] == NONE) continue;
        while (!get(&at->tid[i])) usleep(50);
        double end = now() + 1;
        while (shown(pid, at->tid[i]) != 'S' && now() < end) usleep(50);
    }
    if (way >= OWN_KILL)
        while (!get(&at->tid[2])) usleep(50);
    return pid;
}
static void gives(int pid, int first, int second) {
    if (way >= OWN_KILL) {
        set(&at->send, first | second << 8);
        return;
    }
    sends(way, pid, first);
    if (second) sends(way, pid, second);
}
/* Whether process `pid` ended, within `most` seconds or until `word` is set. */
static int ended(int pid, int *status, int *word, double most) {
    double end = now() + most;
    for (;;) {
        int set_now = word && get(word);
        if (waitpid(pid, status, WNOHANG) == pid) return 1;
        if (set_now || now() > end) return 0;
        usleep(50);
    }
}
static int by(int status) { return WIFSIGNALED(status) ? WTERMSIG(status) : -1; }
/* Whether a thread that the signal is for is in `state`. */
static int any(int state) {
    int to = way == LEADER || way == OWN_LEADER ? 0 : way == WORKER || way == OWN_WORKER ? 1 : 2;
    return (to != 1 && state_of[0] == state) || (to && state_of[1] == state);
}
/* Whether a thread reads the signal, sent to the process. */
static int races(void) { return (way == KILL || way == QUEUE || way == OWN_KILL) && any(READS); }
static void one(int n) {
    int status;
    number = n;
    int pid = starts();
    gives(pid, n, 0);
    int over = 0;
    if (any(OPEN) || any(WAITS) || any(READS)) over = ended(pid, &status, &at->taken, 3);
    else if (way >= OWN_KILL) over = ended(pid, &status, &at->sent, 3);
    int taken = get(&at->taken);
    if (!over) {
        kill(pid, SIGUSR1);
        over = ended(pid, &status, &at->handled, 3);
        if (!over) printf(" %s", get(&at->handled) ? "lives" : "stuck");
    }
    if (over) printf(" ended by %d", by(status));
    /* Which thread is first to one for the process, read from a file, is a
       race. */
    if (taken && races()) printf(" (taken)");
    else if (taken) printf(" (taken by the %s)", taken == 1 ? "leader" : "other");
    if (!over) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        printf(", then by %d", by(status));
    }
}
static void rows(void) {
    for (int leader = 0; leader < NONE; leader++)
        for (int other = 0; other <= NONE; other++)
            for (way = 0; way < WAYS; way++) {
                int status;
                if (other == NONE && (way == WORKER || way == OWN_WORKER)) continue;
                state_of[0] = leader;
                state_of[1] = other;
                printf("%s, %s, %s: SIGTERM", states[leader], states[other], ways[way]);
                one(SIGTERM);
                /* A reader takes it from the thread it ends, or not. */
                if (races() && any(OPEN)) {
                    printf("; SIGQUIT not asked");
                } else {
                    printf("; SIGQUIT");
                    one(SIGQUIT);
                }
                number = SIGTERM;
                int pid = starts();
                gives(pid, SIGTERM, SIGKILL);
                waitpid(pid, &status, 0);
                printf("; both by %d\n", by(status));
            }
}
/* A process of one or two threads that a signal ends, its thread `traced` in
   its exit stop as a SIGKILL comes. */
static void leaves(int n) {
    (void)n;
    _exit(5);
}
static void core(int n, int threads, int traced, int may) {
    int status;
    unsigned long code = 0;
    memset(at, 0, sizeof *at);
    number = SIGUSR2;
    state_of[0] = state_of[1] = OPEN;
    way = KILL;
    int pid = fork();
    if (!pid) {
        static int zero = 0, one_ = 1;
        pthread_t thread;
        struct rlimit limit = {may ? RLIM_INFINITY : 0, RLIM_INFINITY};
        if (may > 1 && chdir("/proc")) _exit(6);
        setrlimit(RLIMIT_CORE, &limit);
        signal(SIGUSR1, leaves);
        if (threads > 1) pthread_create(&thread, NULL, acts, &one_);
        acts(&zero);
    }
    for (int i = 0; i < threads; i++)
        while (!get(&at->tid[i])) usleep(50);
    int tid = at->tid[traced];
    ptrace(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACEEXIT);
    kill(pid, n);
    /* The tracer sees the signal first, if that thread takes it. */
    int seen = waitpid(tid, &status, __WALL);
    if (seen == tid && WIFSTOPPED(status) && status >> 16 == 0) {
        printf(" sees %d,", WSTOPSIG(status));
        ptrace(PTRACE_CONT, tid, 0, WSTOPSIG(status));
        waitpid(tid, &status, __WALL);
    }
    ptrace(PTRACE_GETEVENTMSG, tid, 0, &code);
    printf(" event %d code %#lx,", status >> 16, code);
    kill(pid, SIGKILL);
    /* Its stop lasts, or not. */
    double end = now() + 0.2;
    int left = 0;
    while (!left && now() < end) {
        left = shown(pid, tid) != 't';
        if (!left) usleep(200);
    }
    printf(" %s,", left ? "leaves" : "stays");
    ptrace(PTRACE_CONT, tid, 0, 0);
    if (tid != pid) waitpid(tid, &status, __WALL);
    if (tid != pid) printf(" its %#x", status);
    waitpid(pid, &status, 0);
    printf(" the process's %#x\n", status);
    unlink("core");
}
static void cores(void) {
    static const int numbers[] = {SIGTERM, SIGQUIT, SIGKILL, SIGUSR1};
    static const char *const names[] = {"SIGTERM", "SIGQUIT", "SIGKILL", "exit_group"};
    if (chdir("/tmp")) puts("no /tmp");
    for (int i = 0; i < 4; i++)
        for (int may = 0; may < (numbers[i] == SIGQUIT ? 3 : 2); may++)
            for (int threads = 1; threads <= 2; threads++)
                for (int traced = 0; traced < threads; traced++) {
                    printf("%s, core %s, %d thread%s, the %s traced:", names[i],
                           may > 1 ? "in /proc" : may ? "allowed" : "limit 0", threads, threads > 1 ? "s" : "",
                           traced ? "other" : "leader");
                    core(numbers[i], threads, traced, may);
                }
}
/* Opens the signal only while it has a handler, again and again. */
static void *toggles(void *x) {
    sigset_t only;
    sigemptyset(&only);
    sigaddset(&only, number);
    set(&at->tid[1], (int)syscall(SYS_gettid));
    for (;;) {
        signal(number, handled);
        pthread_sigmask(SIG_UNBLOCK, &only, NULL);
        pthread_sigmask(SIG_BLOCK, &only, NULL);
        signal(number, SIG_DFL);
    }
    return x;
}
/* Whether any of the signals sent for a while ends the process: none may. */
static void race(int n, int leader, int how) {
    int status;
    memset(at, 0, sizeof *at);
    number = n;
    state_of[0] = leader;
    int pid = fork();
    if (!pid) {
        static int zero = 0;
        pthread_t thread;
        sigset_t only;
        sigemptyset(&only);
        sigaddset(&only, number);
        sigprocmask(SIG_BLOCK, &only, NULL);
        /* Real-time ones would pile up faster than they are taken. */
        struct rlimit few = {16, 16};
        setrlimit(RLIMIT_SIGPENDING, &few);
        if (leader == NONE) {
            set(&at->tid[0], getpid());
            toggles(NULL);
        }
        pthread_create(&thread, NULL, toggles, NULL);
        acts(&zero);
    }
    while (!get(&at->tid[0]) || !get(&at->tid[1])) usleep(50);
    int over = 0;
    /* By number: the time a test gives stands still while nothing waits. */
    for (int round = 0; !over && round < 200; round++) {
        for (int i = 0; i < 50; i++) sends(how, pid, number);
        over = waitpid(pid, &status, WNOHANG) == pid;
    }
    /* Whether one was handled goes by the time each side gets. */
    if (over) printf(" ended by %d", by(status));
    else printf(" lives");
    if (!over) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
}
static void *leaves_soon(void *x) {
    set(&at->tid[1], (int)syscall(SYS_gettid));
    while (!get(&at->send)) __builtin_ia32_pause();
    syscall(SYS_exit, 0);
    return x;
}
/* How many of the SIGKILLs that found no such thread ended the process. */
static void exits(void) {
    int wrong = 0, status;
    for (int i = 0; i < 100; i++) {
        memset(at, 0, sizeof *at);
        int pid = fork();
        if (!pid) {
            pthread_t thread;
            pthread_create(&thread, NULL, leaves_soon, NULL);
            for (;;) pause();
        }
        while (!get(&at->tid[1])) usleep(20);
        set(&at->send, 1);
        for (volatile int spin = 0; spin < i * 80; spin++) {}
        int got = syscall(SYS_tgkill, pid, at->tid[1], SIGKILL);
        if (got) {
            usleep(500);
            wrong += waitpid(pid, &status, WNOHANG) == pid;
        }
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    printf("SIGKILL to a thread as it exits: %d ended the process though it was gone\n", wrong);
}
static void races_all(void) {
    static const int leaders[] = {NONE, BLOCKS, WAITS};
    for (int i = 0; i < 3; i++)
        for (int how = KILL; how <= WORKER; how++) {
            if (leaders[i] == NONE && how == WORKER) continue;
            printf("leader %s, %s:", leaders[i] == NONE ? "opens" : states[leaders[i]], ways[how]);
            race(SIGTERM, leaders[i], how);
            printf(";");
            race(SIGRTMIN, leaders[i], how);
            puts("");
        }
    exits();
}
/* A thread that opens the signals or blocks them; the leader may exit. */
enum { OPENS, HOLDS, GONE };
static void stays(int at_, int does) {
    sigset_t all;
    sigfillset(&all);
    if (does == HOLDS) pthread_sigmask(SIG_BLOCK, &all, NULL);
    set(&at->tid[at_], (int)syscall(SYS_gettid));
    if (does == GONE) syscall(SYS_exit, 0);
    for (;;) pause();
}
static void *stays_too(void *x) {
    stays(1, *(int *)x);
    return x;
}
static void full(int leader, int other, int room) {
    static const char *const does[] = {"opens", "blocks", "gone"};
    static const char *const by_[] = {"kill SIGTERM", "sigqueue SIGTERM", "kill SIGRTMIN", "sigqueue SIGRTMIN",
                                      "queue SIGRTMIN to other"};
    for (int how = 0; how < 5; how++) {
        int status, n = how < 2 ? SIGTERM : SIGRTMIN;
        memset(at, 0, sizeof *at);
        int pid = fork();
        if (!pid) {
            pthread_t thread;
            struct rlimit limit = {room ? 1000 : 0, room ? 1000 : 0};
            setrlimit(RLIMIT_SIGPENDING, &limit);
            pthread_create(&thread, NULL, stays_too, &other);
            stays(0, leader);
        }
        while (!get(&at->tid[0]) || !get(&at->tid[1])) usleep(50);
        if (leader == GONE)
            while (shown(pid, pid) != 'Z') usleep(50);
        siginfo_t info;
        memset(&info, 0, sizeof info);
        info.si_signo = n;
        info.si_code = SI_QUEUE;
        info.si_pid = getpid();
        errno = 0;
        int got = how == 1 || how == 3 ? syscall(SYS_rt_sigqueueinfo, pid, n, &info)
                  : how == 4           ? syscall(SYS_rt_tgsigqueueinfo, pid, at->tid[1], n, &info)
                                       : kill(pid, n);
        int error = errno;
        /* What was fatal as it was sent stays what ended it. */
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        printf("leader %s, other %s, %s, %s: %d errno %d, ended by %s\n", does[leader], does[other],
               room ? "room" : "full", by_[how], got, got ? error : 0, by(status) == SIGKILL ? "SIGKILL" : "it");
    }
}
static void fulls(void) {
    for (int leader = OPENS; leader <= GONE; leader++)
        for (int other = OPENS; other <= HOLDS; other++)
            for (int room = 0; room < 2; room++) full(leader, other, room);
}
/* The first signal comes while it has a handler, the second once it has none:
   `first` says where the first is by then. The other thread leaves the signal
   open, but where both hold it. */
enum { NO_FIRST, IN_VFORK, IN_HANDLER, HELD, LEADERS, TRACED, FIRSTS };
static int first_is;
static void takes(int n) {
    (void)n;
    set(&at->taken, syscall(SYS_gettid) == getpid() ? 1 : 2);
    for (;;) pause();
}
static void masks(int how) {
    sigset_t all;
    sigfillset(&all);
    pthread_sigmask(how, &all, NULL);
}
static void *second_thread(void *x) {
    masks(first_is == HELD ? SIG_BLOCK : SIG_UNBLOCK);
    set(&at->tid[1], (int)syscall(SYS_gettid));
    for (;;) pause();
    return x;
}
static void *unhandles(void *x) {
    set(&at->tid[2], (int)syscall(SYS_gettid));
    while (!get(&at->send)) usleep(50);
    signal(number, SIG_DFL);
    set(&at->sent, 1);
    for (;;) pause();
    return x;
}
static void again(int second, int n) {
    static const char *const firsts[] = {"none", "for a leader in vfork", "in the leader's handler",
                                         "held by both", "the leader's own, held", "leader traced"};
    static const char *const seconds[] = {"kill", "tgkill leader", "tgkill other"};
    int status;
    number = n;
    memset(at, 0, sizeof *at);
    int pid = fork();
    if (!pid) {
        pthread_t threads[2];
        masks(SIG_BLOCK);
        signal(n, takes);
        pthread_create(&threads[0], NULL, second_thread, NULL);
        pthread_create(&threads[1], NULL, unhandles, NULL);
        if (first_is != HELD && first_is != LEADERS) masks(SIG_UNBLOCK);
        if (first_is == IN_VFORK && !vfork()) {
            set(&at->tid[0], 1);
            while (!get(&at->go)) usleep(50);
            set(&at->left, 1);
            _exit(0);
        }
        set(&at->tid[0], 1);
        for (;;) pause();
    }
    for (int i = 0; i < 3; i++)
        while (!get(&at->tid[i])) usleep(50);
    while (shown(pid, get(&at->tid[1])) != 'S') usleep(50);
    while (shown(pid, pid) != (first_is == IN_VFORK ? 'D' : 'S')) usleep(50);
    if (first_is == TRACED) {
        ptrace(PTRACE_SEIZE, pid, 0, 0);
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        waitpid(pid, &status, __WALL);
    }
    if (first_is == LEADERS) syscall(SYS_tgkill, pid, pid, n);
    else if (first_is != NO_FIRST) kill(pid, n);
    if (first_is == IN_HANDLER || first_is == TRACED)
        while (!get(&at->taken)) usleep(50);
    int taken = get(&at->taken);
    set(&at->send, 1);
    while (!get(&at->sent)) usleep(50);
    if (second) syscall(SYS_tgkill, pid, second == 1 ? pid : get(&at->tid[1]), n);
    else kill(pid, n);
    /* What was fatal as it was sent stays what ended it. */
    kill(pid, SIGKILL);
    do waitpid(pid, &status, __WALL);
    while (WIFSTOPPED(status));
    set(&at->go, 1);
    while (first_is == IN_VFORK && !get(&at->left)) usleep(50);
    printf("first %s, taken by %d, then %s %s: ended by %s\n", firsts[first_is], taken, seconds[second],
           n == SIGTERM ? "SIGTERM" : "SIGRTMIN", by(status) == SIGKILL ? "SIGKILL" : "it");
}
static void agains(void) {
    for (first_is = 0; first_is < FIRSTS; first_is++)
        for (int second = 0; second < 3; second++) {
            again(second, SIGTERM);
            again(second, SIGRTMIN);
        }
}
int main(int count, char **args) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* It may have been started with these ignored. */
    signal(SIGTERM, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (count > 1 && !strcmp(args[1], "signal-fatal")) rows();
    else if (count > 1 && !strcmp(args[1], "signal-fatal-core")) cores();
    else if (count > 1 && !strcmp(args[1], "signal-fatal-race")) races_all();
    else if (count > 1 && !strcmp(args[1], "signal-fatal-full")) fulls();
    else if (count > 1 && !strcmp(args[1], "signal-fatal-again")) agains();
    else {
        puts("no such mode");
        return 2;
    }
    puts("done");
    return 0;
}
