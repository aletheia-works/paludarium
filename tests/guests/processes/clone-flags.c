/* What clone makes of each flag of a thread, among them the exit signal it
 * ignores, CLONE_VFORK, CLONE_PTRACE and CLONE_UNTRACED, and what a tracer sees
 * as a thread that it stopped, or a vfork that it follows, meets an exec. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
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

enum { SIZE = 65536, THREAD = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD };
static volatile int over;
static stack_t its;
static char *stack;

static void pause_for(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, NULL);
}
static int ends(void *wait) {
    if (wait) pause_for(50);
    over = 1;
    syscall(SYS_exit, 0);
    return 0;
}
static int shows_its_stack(void *unused) {
    (void)unused;
    syscall(SYS_sigaltstack, NULL, &its);
    over = 1;
    syscall(SYS_exit, 0);
    return 0;
}
static int execs(void *unused) {
    (void)unused;
    pause_for(50);
    execl("/proc/self/exe", "clone-flags", "again", (char *)NULL);
    _exit(1);
}
static int ends_the_process(void *unused) {
    (void)unused;
    pause_for(50);
    _exit(7);
}
static int makes_another(void *unused) {
    (void)unused;
    clone(ends, stack + SIZE / 2, THREAD, (void *)1);
    syscall(SYS_exit, 0);
    return 0;
}
/* Each row in a process of its own. */
#define ROW(...)                                                                                                       \
    do {                                                                                                               \
        fflush(stdout);                                                                                                \
        pid_t child_ = fork();                                                                                         \
        if (child_ == 0) {                                                                                             \
            stack = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);                       \
            __VA_ARGS__;                                                                                               \
            fflush(stdout);                                                                                            \
            _exit(0);                                                                                                  \
        }                                                                                                              \
        int status_;                                                                                                   \
        waitpid(child_, &status_, 0);                                                                                  \
        if (status_) printf("status %#x\n", status_);                                                                  \
    } while (0)
static void await(void) {
    for (int i = 0; i < 2000 && !over; i++) pause_for(1);
}
static void a_thread(const char *name, int flags) {
    printf("%s: ", name);
    ROW({
        static int parent_tid, child_tid;
        errno = 0;
        int tid = clone(ends, stack + SIZE, THREAD | flags, (void *)1, &parent_tid, NULL, &child_tid);
        int early = over;
        if (tid > 0) await();
        printf("%s, %s the call, in the process %d\n", tid > 0 ? "made" : strerror(errno),
               early ? "over before the end of" : over ? "over after" : "not in", tid > 0);
    });
}
static void its_stack(const char *name, int flags, unsigned how) {
    printf("the alternate stack of %s: ", name);
    ROW({
        static char other[SIZE];
        stack_t s = {.ss_sp = other, .ss_size = sizeof other, .ss_flags = (int)how};
        sigaltstack(&s, NULL);
        pid_t child = clone(shows_its_stack, stack + SIZE, CLONE_VM | flags, NULL);
        await();
        if (!(flags & CLONE_THREAD)) waitpid(child, NULL, __WALL);
        printf("size %zu, flags %#x\n", its.ss_size, its.ss_flags);
    });
}
static int heard;
static void hears(int sig) { heard = sig; }
static void a_process(int sig) {
    printf("exit signal %d: ", sig);
    ROW({
        for (int s = 1; s < 32; s++) signal(s, hears);
        errno = 0;
        pid_t child = (pid_t)syscall(SYS_clone, (long)sig, NULL, NULL, NULL, 0L);
        if (child == 0) {
            pause_for(20);
            _exit(3);
        }
        if (child < 0) {
            printf("%s\n", strerror(errno));
        } else {
            int status = 0;
            char path[64], text[1024] = "";
            snprintf(path, sizeof path, "/proc/%d/stat", child);
            FILE *f = fopen(path, "r");
            if (f && fgets(text, sizeof text, f)) fclose(f);
            char *at = strrchr(text, ')');
            for (int field = 2; at && field < 38; field++) at = strchr(at + 1, ' ');
            errno = 0;
            pid_t plain;
            do plain = waitpid(child, &status, 0);
            while (plain < 0 && errno == EINTR);
            int why = plain < 0 ? errno : 0;
            const char *wait = why ? strerror(why) : "has it";
            pid_t all = plain;
            if (plain < 0)
                do all = waitpid(child, &status, __WALL);
                while (all < 0 && errno == EINTR);
            int shown = at ? atoi(at) : -1;
            printf("made, /proc says %d, wait %s, then %d, hears %d\n", shown, wait, all == child ? WEXITSTATUS(status) : -1,
                   heard);
        }
    });
}
/* What a tracer that asks for every event sees of a thread's making. The thread
   runs `does`; without one it is left at its first stop, and its maker execs. */
static void traced(const char *name, int flags, long options, int (*does)(void *)) {
    printf("traced, %s:", name);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        stack = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        clone(does ? does : ends, stack + SIZE, THREAD | flags, NULL);
        if (!does) execs(NULL);
        await();
        _exit(0);
    }
    int status, started = 0;
    waitpid(child, &status, 0);
    ptrace(PTRACE_SETOPTIONS, child, NULL, options);
    ptrace(PTRACE_CONT, child, NULL, NULL);
    /* The new thread's stop and its maker's event come in either order. */
    int of_thread = 0, event = 0, done = 0;
    for (pid_t who; (who = waitpid(-1, &status, __WALL)) > 0;) {
        if (who != child) {
            if (WIFSTOPPED(status) && !started) of_thread = WSTOPSIG(status), started = 1;
        } else if (WIFSTOPPED(status)) {
            if (status >> 16 == PTRACE_EVENT_VFORK_DONE) done = 1;
            else if (status >> 16) event = status >> 16;
        }
        if (WIFSTOPPED(status) && (does || who == child)) ptrace(PTRACE_CONT, who, NULL, NULL);
    }
    printf(" event %d, the thread stops with %d, vfork done %d\n", event, of_thread, done);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) {
        puts("execs");
        return 0;
    }
    a_thread("no more", 0);
    for (int bit = 0; bit < 7; bit++) {
        char name[20];
        snprintf(name, sizeof name, "signal %d", 1 << bit);
        a_thread(name, 1 << bit);
    }
    a_thread("SIGCHLD", SIGCHLD);
    a_thread("CLONE_PTRACE", CLONE_PTRACE);
    a_thread("CLONE_UNTRACED", CLONE_UNTRACED);
    a_thread("CLONE_VFORK", CLONE_VFORK);
    a_thread("CLONE_VFORK and SIGCHLD", CLONE_VFORK | SIGCHLD);
    a_thread("CLONE_PARENT", CLONE_PARENT);
    a_thread("CLONE_DETACHED", CLONE_DETACHED);
    a_thread("CLONE_NEWUSER", CLONE_NEWUSER);
    a_thread("CLONE_NEWPID", CLONE_NEWPID);
    for (int disarms = 0; disarms < 2; disarms++) {
        unsigned how = disarms ? 1u << 31 : 0;
        its_stack("a thread", CLONE_SIGHAND | CLONE_THREAD, how);
        its_stack("a thread of a vfork", CLONE_SIGHAND | CLONE_THREAD | CLONE_VFORK, how);
        its_stack("a process", SIGCHLD, how);
        its_stack("a process of a vfork", CLONE_VFORK | SIGCHLD, how);
    }
    printf("a vfork thread that execs: ");
    ROW(clone(execs, stack + SIZE, THREAD | CLONE_VFORK, NULL); puts("its maker goes on"));
    printf("a vfork thread that ends the process: ");
    ROW(clone(ends_the_process, stack + SIZE, THREAD | CLONE_VFORK, NULL); puts("its maker goes on"));
    printf("a vfork thread that leaves another: ");
    ROW({
        clone(makes_another, stack + SIZE, THREAD | CLONE_VFORK, NULL);
        printf("its maker goes on, the other over %d\n", over);
        await();
    });
    static const int signals[] = {0, SIGUSR1, SIGCHLD, 64};
    for (unsigned i = 0; i < sizeof signals / sizeof *signals; i++) a_process(signals[i]);
    const long all = PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEVFORKDONE;
    for (int asks = 0; asks < 2; asks++) {
        long options = asks ? all : 0;
        printf("-- events %d\n", asks);
        traced("no more", 0, options, ends);
        traced("SIGCHLD", SIGCHLD, options, ends);
        traced("CLONE_PTRACE", CLONE_PTRACE, options, ends);
        traced("CLONE_UNTRACED", CLONE_UNTRACED, options, ends);
        traced("CLONE_VFORK", CLONE_VFORK, options, ends);
        traced("CLONE_VFORK and CLONE_UNTRACED", CLONE_VFORK | CLONE_UNTRACED, options, ends);
        traced("CLONE_VFORK, and it execs", CLONE_VFORK, options, execs);
    }
    traced("left at its stop as its maker execs", 0, all, NULL);
    return 0;
}
