/* Each signal is decided as it is sent, after what the one before it did:
   signals for a wait that opens or waits for them, two one after the other
   for a leader in vfork, and those sent to the init of a PID namespace; and
   one sent as ppoll writes its timeout back, when its mask is over. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct shared {
    int ready, send, handled, handled_again, taken, go, left;
};
static struct shared *at;

static int get(int *word) { return __atomic_load_n(word, __ATOMIC_SEQ_CST); }
static void set(int *word, int value) { __atomic_store_n(word, value, __ATOMIC_SEQ_CST); }
static void add(int *word) { __atomic_add_fetch(word, 1, __ATOMIC_SEQ_CST); }
static void handler(int n) { add(n == SIGALRM ? &at->handled : &at->handled_again); }
static void mask(int how, int number) {
    sigset_t some;
    sigemptyset(&some);
    sigaddset(&some, number);
    sigprocmask(how, &some, NULL);
}
static struct timespec after(unsigned long long ns) {
    return (struct timespec){.tv_sec = ns / 1000000000, .tv_nsec = ns % 1000000000};
}
static char state(int pid, unsigned long long *pending) {
    char path[64], line[256], is = '-';
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *file = fopen(path, "r");
    *pending = 0;
    if (!file) return is;
    while (fgets(line, sizeof line, file)) {
        if (!strncmp(line, "State:\t", 7)) is = line[7];
        if (!strncmp(line, "SigPnd:\t", 8) || !strncmp(line, "ShdPnd:\t", 8))
            *pending |= strtoull(line + 8, NULL, 16);
    }
    fclose(file);
    return is;
}
static int over(int pid) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    return !waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT | __WALL) && info.si_pid == pid;
}
/* Ends it, if no signal has, and a child it leaves; its status. */
static int ends(int pid) {
    int status = 0;
    kill(pid, SIGKILL);
    set(&at->go, 1);
    waitpid(pid, &status, __WALL);
    while (waitpid(-1, NULL, __WALL) > 0) continue;
    return status;
}
static void tells(int status) {
    if (WIFSIGNALED(status)) printf(" (signal %d)\n", WTERMSIG(status));
    else printf(" (exit %d)\n", WEXITSTATUS(status));
    fflush(stdout);
}
/* A new process, or the end of the whole guest: a row takes no other ID to
   kill, -1 least of all. */
static int child(int pid) {
    if (pid < 0) {
        printf("no process: %s\n", strerror(errno));
        exit(1);
    }
    return pid;
}
/* Whether every thread of it sleeps. */
static int asleep(int pid, char how) {
    char path[64], stat[512];
    int all = 1;
    snprintf(path, sizeof path, "/proc/%d/task", pid);
    DIR *tasks = opendir(path);
    if (!tasks) return 0;
    for (struct dirent *task; all && (task = readdir(tasks));) {
        if (task->d_name[0] == '.') continue;
        snprintf(path, sizeof path, "/proc/%d/task/%.20s/stat", pid, task->d_name);
        FILE *file = fopen(path, "r");
        if (!file) continue;
        char *end = fgets(stat, sizeof stat, file) ? strrchr(stat, ')') : NULL;
        all = end && end[2] == how;
        fclose(file);
    }
    closedir(tasks);
    return all;
}
/* Waits until it sleeps. */
static void sleeps(int pid, char how) {
    while (!asleep(pid, how)) {
        if (over(pid)) return;
        usleep(50);
    }
    usleep(1000);
}
static timer_t made(int number) {
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = number};
    timer_t timer;
    if (timer_create(CLOCK_MONOTONIC, &event, &timer)) _exit(4);
    return timer;
}

/* One thread waits for SIGALRM. */
enum { WAITS, WAITS_BLOCKED, EPOLL, EPOLL_OPENS, SUSPENDS, SUSPENDS_OPENS, PAUSES, WAYS };
static const char *const ways[] = {"sigtimedwait, open", "sigtimedwait, blocked", "epoll_wait, open",
                                   "epoll_pwait, which opens it", "sigsuspend, open",
                                   "sigsuspend, which opens it", "pause, open"};
static void waits(int way, int handled) {
    memset(at, 0, sizeof *at);
    int pid = child(fork());
    if (!pid) {
        sigset_t none, only;
        struct epoll_event event;
        sigemptyset(&none);
        sigemptyset(&only);
        sigaddset(&only, SIGALRM);
        signal(SIGALRM, handled ? handler : SIG_DFL);
        if (way == WAITS_BLOCKED || way == EPOLL_OPENS || way == SUSPENDS_OPENS)
            mask(SIG_BLOCK, SIGALRM);
        int polled = epoll_create1(0);
        set(&at->ready, 1);
        if (way == WAITS || way == WAITS_BLOCKED) {
            if (sigtimedwait(&only, NULL, NULL) == SIGALRM) add(&at->taken);
        } else if (way == EPOLL) epoll_wait(polled, &event, 1, -1);
        else if (way == EPOLL_OPENS) epoll_pwait(polled, &event, 1, -1, &none);
        else if (way == PAUSES) pause();
        else sigsuspend(&none);
        _exit(errno == EINTR ? 1 : 0);
    }
    while (!get(&at->ready) && !over(pid)) usleep(50);
    sleeps(pid, 'S');
    kill(pid, SIGALRM);
    while (!over(pid)) usleep(100);
    printf("kill, %s, %s: %s", ways[way], handled ? "a handler" : "no handler",
           get(&at->taken) ? "taken" : get(&at->handled) ? "handled" : "neither");
    tells(ends(pid));
}

/* Two signals for a leader alone in vfork, SIGALRM and SIGUSR1, of which
   either has a handler. */
static void two(int handles, int other_first) {
    memset(at, 0, sizeof *at);
    unsigned long long pending;
    int pid = child(fork());
    if (!pid) {
        signal(handles, handler);
        if (!vfork()) {
            set(&at->ready, 1);
            while (!get(&at->go)) usleep(50);
            _exit(0);
        }
        /* A signal that waited ends or is handled before this. */
        _exit(0);
    }
    while (!get(&at->ready) && !over(pid)) usleep(50);
    sleeps(pid, 'D');
    kill(pid, other_first ? SIGUSR1 : SIGALRM);
    kill(pid, other_first ? SIGALRM : SIGUSR1);
    unsigned long long both = 1ULL << (SIGALRM - 1) | 1ULL << (SIGUSR1 - 1);
    while (state(pid, &pending), !over(pid) && (pending & both) != both) usleep(100);
    for (int i = 0; i < 100 && !over(pid); i++) usleep(1000);
    printf("two kills, %s first, %s handled: %s in vfork", other_first ? "SIGUSR1" : "SIGALRM",
           handles == SIGALRM ? "SIGALRM" : "SIGUSR1", over(pid) ? "ended" : "both wait");
    set(&at->go, 1);
    while (!over(pid)) usleep(100);
    tells(ends(pid));
}

/* SIGALRM that a thread queues for its own process with the kernel's si_code,
   while the leader is in vfork, and whose handler it then takes away. */
static void *queues(void *x) {
    int self = (int)syscall(SYS_gettid);
    siginfo_t info;
    memset(&info, 0, sizeof info);
    info.si_signo = SIGALRM;
    info.si_code = SI_KERNEL;
    mask(SIG_BLOCK, SIGALRM);
    add(&at->ready);
    while (!get(&at->send)) usleep(50);
    if (syscall(SYS_rt_sigqueueinfo, self, SIGALRM, &info)) _exit(7);
    signal(SIGALRM, SIG_DFL);
    set(&at->left, 1);
    for (;;) pause();
    return x;
}
static void queued(int handled) {
    memset(at, 0, sizeof *at);
    unsigned long long pending;
    int pid = child(fork());
    if (!pid) {
        pthread_t thread;
        signal(SIGALRM, handled ? handler : SIG_DFL);
        pthread_create(&thread, NULL, queues, NULL);
        while (!get(&at->ready)) usleep(50);
        if (!vfork()) {
            add(&at->ready);
            while (!get(&at->go)) usleep(50);
            _exit(0);
        }
        _exit(0);
    }
    while (get(&at->ready) < 2 && !over(pid)) usleep(50);
    while (state(pid, &pending) != 'D' && !over(pid)) usleep(50);
    usleep(1000);
    set(&at->send, 1);
    while (!get(&at->left) && !over(pid)) usleep(50);
    for (int i = 0; i < 100 && !over(pid); i++) usleep(1000);
    printf("queued as the kernel's, %s: %s in vfork", handled ? "its handler taken away" : "no handler",
           over(pid) ? "ended" : "waits");
    set(&at->go, 1);
    while (!over(pid)) usleep(100);
    tells(ends(pid));
}

/* SIGALRM, without a handler, for the init of a PID namespace. */
enum { OUTSIDE, INSIDE, CHILD, THREAD, TO_INIT };
static const char *const to_init[] = {"kill from outside", "kill from inside",
                                      "ended child", "tgkill of the leader"};
static void *opens(void *x) {
    mask(SIG_UNBLOCK, SIGALRM);
    add(&at->ready);
    for (;;) pause();
    return x;
}
static int init(void *x) {
    int *how = x, sender = how[0], blocks = how[1], other = how[2];
    pthread_t thread;
    char byte;
    int go[2];
    mask(SIG_BLOCK, SIGALRM);
    if (other) pthread_create(&thread, NULL, opens, NULL);
    if (pipe(go)) _exit(3);
    if (sender == INSIDE || sender == CHILD) {
        long child = syscall(SYS_clone, sender == CHILD ? (long)SIGALRM : 0L, 0L, 0L, 0L, 0L);
        if (!child) {
            while (!get(&at->send)) usleep(50);
            if (sender == INSIDE) kill(1, SIGALRM);
            set(&at->left, 1);
            _exit(0);
        }
    }
    if (!blocks) mask(SIG_UNBLOCK, SIGALRM);
    add(&at->ready);
    for (;;) if (read(go[0], &byte, 1) < 0) continue;
}
static char stack[65536] __attribute__((aligned(16)));
static void inits(int sender, int blocks, int other) {
    int how[] = {sender, blocks, other};
    unsigned long long pending = 0;
    memset(at, 0, sizeof *at);
    int pid = child(clone(init, stack + sizeof stack, CLONE_NEWPID | SIGCHLD, how));
    while (get(&at->ready) < 1 + other && !over(pid)) usleep(50);
    sleeps(pid, 'S');
    set(&at->send, 1);
    if (sender == OUTSIDE) kill(pid, SIGALRM);
    if (sender == THREAD) syscall(SYS_tgkill, pid, pid, SIGALRM);
    /* One that is dropped shows nothing: it has its time. */
    for (int i = 0; i < 500 && !over(pid); i++) {
        state(pid, &pending);
        if (pending >> (SIGALRM - 1) & 1) break;
        usleep(200);
    }
    /* A signal that ends it has as it shows, whenever it is gone. */
    int status = ends(pid);
    printf("%s to an init that %s it%s: %s", to_init[sender], blocks ? "blocks" : "opens",
           other ? ", another thread opens it" : "",
           WTERMSIG(status) == SIGALRM ? "ended" : pending >> (SIGALRM - 1) & 1 ? "waits" : "gone");
    tells(status);
}

/* A timer's SIGSTOP or SIGKILL to its own process, which tells if it goes on
   once the timer has run out. */
static int sends_itself(void *x) {
    struct itimerspec soon = {.it_value = after(5000000)};
    timer_t timer = made(*(int *)x);
    if (timer_settime(timer, 0, &soon, NULL)) _exit(5);
    do usleep(1000);
    while (!timer_gettime(timer, &soon) && (soon.it_value.tv_sec || soon.it_value.tv_nsec));
    usleep(1000);
    set(&at->left, 1);
    for (;;) usleep(200000);
}
static void forced(int nested, int number) {
    memset(at, 0, sizeof *at);
    unsigned long long pending;
    int status;
    int flags = (nested ? CLONE_NEWPID : 0) | SIGCHLD;
    int pid = child(clone(sends_itself, stack + sizeof stack, flags, &number));
    char is;
    do usleep(200);
    while ((is = state(pid, &pending)) != 'T' && !over(pid) && !get(&at->left));
    printf("a timer's signal %d to %s: %s", number, nested ? "an init" : "a process",
           over(pid) ? "ended" : is == 'T' ? "stopped" : "goes on");
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    tells(status);
}

/* SIGTERM as ppoll writes its timeout back to a page that waits for a
   userfaultfd, with the mask of the call over. */
struct uffd_api { unsigned long long api, features, ioctls; };
struct uffd_register { unsigned long long start, len, mode, ioctls; };
static int faults, ready[2];
static void *takes_away(void *page) {
    struct pollfd one = {.fd = faults, .events = POLLIN};
    unsigned long long pending;
    while (!get(&at->ready)) usleep(50);
    while (state(getpid(), &pending) != 'S') usleep(50);
    /* It has read its timeout: the page goes before what ends the wait. */
    if (madvise(page, 4096, MADV_DONTNEED) || write(ready[1], "", 1) != 1) _exit(8);
    poll(&one, 1, -1);
    set(&at->send, 1);
    for (;;) usleep(100000);
}
static void written_back(int opens) {
    memset(at, 0, sizeof *at);
    int status, pid = child(fork());
    if (!pid) {
        pthread_t thread;
        unsigned long temporary = opens ? 0 : 1UL << (SIGTERM - 1);
        struct timespec *left = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        *left = after(100000000000);
        struct pollfd one = {.events = POLLIN};
        if (pipe(ready)) _exit(9);
        one.fd = ready[0];
        faults = (int)syscall(SYS_userfaultfd, 04000);
        struct uffd_api api = {.api = 0xaa};
        struct uffd_register all = {.start = (unsigned long)left, .len = 4096, .mode = 1};
        if (faults < 0 || ioctl(faults, 0xc018aa3f, &api) || ioctl(faults, 0xc020aa00, &all)) _exit(6);
        mask(SIG_BLOCK, SIGTERM);
        pthread_create(&thread, NULL, takes_away, left);
        if (!opens) mask(SIG_UNBLOCK, SIGTERM);
        set(&at->ready, 1);
        syscall(SYS_ppoll, &one, 1, left, &temporary, 8);
        _exit(1);
    }
    while (!get(&at->send) && !over(pid)) usleep(100);
    usleep(5000);
    kill(pid, SIGTERM);
    for (int i = 0; i < 100 && !over(pid); i++) usleep(1000);
    printf("ppoll's timeout written back, SIGTERM %s: %s", opens ? "open in the call alone" : "blocked in the call alone",
           over(pid) ? "ended" : "waits");
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    tells(status);
}
int main(void) {
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int way = 0; way < WAYS; way++)
        for (int handled = 0; handled < 2; handled++) waits(way, handled);
    for (int other = 0; other < 2; other++)
        for (int handles = 0; handles < 2; handles++) two(handles ? SIGUSR1 : SIGALRM, other);
    for (int handled = 0; handled < 2; handled++) queued(handled);
    for (int sender = 0; sender < TO_INIT; sender++)
        for (int blocks = 0; blocks < 2; blocks++)
            for (int other = 0; other < 2; other++) inits(sender, blocks, other);
    static const int numbers[] = {SIGSTOP, SIGKILL};
    for (int nested = 0; nested < 2; nested++)
        for (int i = 0; i < 2; i++) forced(nested, numbers[i]);
    for (int opens = 0; opens < 2; opens++) written_back(opens);
    puts("done");
    return 0;
}
