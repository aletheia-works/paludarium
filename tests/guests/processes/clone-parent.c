/* CLONE_PARENT: the new process is a child of the caller's parent.
 *
 * This process makes a middle one, whose exit sends a signal of its own. The
 * middle one makes a third with CLONE_PARENT, which is this process's child:
 * only this process can wait for it, and its exit sends what the middle one's
 * would, whatever signal the call named. The middle one may be a thread, have
 * run a program since, or end first.
 *
 * Every wait for a signal ends after 10 s; a wait that should not have slept
 * ends as the harness stops the case, which then fails. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PARENT 0x8000
#define CLONE3 435

/* struct clone_args, its first version. */
struct args3 {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
};

static long clone3_of(uint64_t flags, uint64_t exit_signal) {
    struct args3 a = {.flags = flags, .exit_signal = exit_signal};
    return syscall(CLONE3, &a, sizeof a);
}

/* What the middle process does, and the descriptors it does it with: it
 * writes the third process's ID to `up`, the third ends once `gate` closes,
 * and the middle one once `hold` does. */
struct job {
    const char *name;
    int how, named, up, gate, hold;
    pid_t top;
};
enum { PLAIN, BY_CLONE3, BY_THREAD, AFTER_EXEC, ENDS_FIRST };

static void until_closed(int fd) {
    char byte;
    if (read(fd, &byte, 1) < 0) _exit(81);
}

static void *make_third(void *arg) {
    struct job *job = arg;
    long pid = job->how == BY_CLONE3 ? clone3_of(PARENT, 0)
                                     : syscall(SYS_clone, PARENT | job->named, 0, 0, 0, 0);
    if (pid == 0) {
        int right = getppid() == job->top;
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        until_closed(job->gate);
        _exit(right ? 6 : 7);
    }
    int all = waitpid(pid, NULL, WNOHANG | __WALL) < 0 ? -errno : 1;
    printf("%s: made=%d maker's wait=%d\n", job->name, pid > 0, all);
    fflush(stdout);
    int sent = pid > 0 ? (int)pid : -1;
    if (write(job->up, &sent, sizeof sent) != sizeof sent) _exit(83);
    return NULL;
}

static void middle(struct job *job) {
    if (job->how == BY_THREAD) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, make_third, job)) _exit(84);
        pthread_join(thread, NULL);
    } else {
        make_third(job);
    }
    until_closed(job->hold);
    _exit(5);
}

static void told(const char *name, const char *who, const sigset_t *set, pid_t pid) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    int got = sigtimedwait(set, &info, &(struct timespec){10, 0});
    if (got < 0) got = -errno;
    printf("%s: %s signal=%d code=%d its=%d status=%d\n", name, who, got, info.si_code,
           info.si_pid == pid, info.si_status);
}

/* What waits that take nothing find: without a flag, __WCLONE and __WALL. */
static void look(const char *name, pid_t pid) {
    static const int kinds[] = {0, __WCLONE, __WALL};
    printf("%s: waits", name);
    for (int i = 0; i < 3; i++) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        int r = waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT | kinds[i]);
        int found = r ? -errno : info.si_pid != 0;
        printf(" %d", found);
    }
    printf("\n");
}

static void reap(const char *name, const char *who, pid_t pid) {
    int status = 0;
    int got = waitpid(pid, &status, __WALL);
    if (got < 0) got = -errno;
    printf("%s: %s reaped=%d status=%#x\n", name, who, got == pid ? 1 : got, status);
}

static void family(const char *name, int how, int made_with, int named, const sigset_t *set) {
    int up[2], gate[2], hold[2], third = -1;
    if (pipe(up) || pipe(gate) || pipe(hold)) _exit(80);
    struct job job = {name, how, named, up[1], gate[0], hold[0], getpid()};
    fflush(stdout);
    pid_t pid = syscall(SYS_clone, made_with, 0, 0, 0, 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(up[0]);
        close(gate[1]);
        close(hold[1]);
        if (how == AFTER_EXEC) {
            char text[5][16];
            int values[5] = {named, up[1], gate[0], hold[0], job.top};
            for (int i = 0; i < 5; i++) snprintf(text[i], sizeof text[i], "%d", values[i]);
            execl("/proc/self/exe", "clone-parent", "middle", name, text[0], text[1], text[2],
                  text[3], text[4], NULL);
            _exit(95);
        }
        middle(&job);
    }
    close(up[1]);
    close(gate[0]);
    close(hold[0]);
    if (read(up[0], &third, sizeof third) != sizeof third) third = -1;
    close(up[0]);
    if (third > 0) look(name, third);
    if (how == ENDS_FIRST) {
        close(hold[1]);
        told(name, "maker", set, pid);
        reap(name, "maker", pid);
    }
    close(gate[1]);
    if (third > 0) {
        told(name, "third", set, third);
        reap(name, "third", third);
    }
    if (how != ENDS_FIRST) {
        close(hold[1]);
        told(name, "maker", set, pid);
        reap(name, "maker", pid);
    }
}

/* With CLONE_THREAD the flag changes nothing: a thread, with its process's
 * parent, that no one waits for. musl's clone() refuses to make one, so the
 * call is made here: the thread runs `body` on `stack` and exits, and `word`
 * is 0 from then. */
static long raw_thread(unsigned long flags, void *stack, void (*body)(void), pid_t *word) {
    long result;
    register pid_t *r10 __asm__("r10") = word;
    register long r8 __asm__("r8") = 0;
    register void (*r9)(void) __asm__("r9") = body;
    __asm__ volatile("syscall\n"
                     "test %%rax, %%rax\n"
                     "jnz 1f\n"
                     "xor %%ebp, %%ebp\n"
                     "call *%%r9\n"
                     "mov $60, %%eax\n"
                     "xor %%edi, %%edi\n"
                     "syscall\n"
                     "1:"
                     : "=a"(result)
                     : "a"(56), "D"(flags), "S"(stack), "d"(0), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "cc", "memory");
    return result;
}
static _Atomic int thread_parent, thread_group;
static pid_t thread_word;
static void thread_body(void) {
    thread_group = getpid();
    thread_parent = getppid();
}
static void threads(void) {
    static char stack[65536] __attribute__((aligned(16)));
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                          CLONE_CHILD_CLEARTID | PARENT;
    thread_word = 1;
    int tid = raw_thread(flags, stack + sizeof stack, thread_body, &thread_word);
    while (tid > 0 && __atomic_load_n(&thread_word, __ATOMIC_SEQ_CST)) sched_yield();
    int parent = getppid(), own = getpid();
    int waited = waitpid(tid, NULL, WNOHANG | __WALL) < 0 ? -errno : 1;
    printf("thread: made=%d group=%d parent=%d wait=%d\n", tid > 0, thread_group == own,
           thread_parent == parent, waited);
    long r = syscall(SYS_clone, CLONE_VM | CLONE_THREAD | PARENT, 0, 0, 0, 0);
    if (r < 0) r = -errno;
    printf("thread without its handlers=%ld\n", r);
}

static void refused(const char *name, uint64_t flags, uint64_t exit_signal) {
    long r = clone3_of(flags, exit_signal);
    if (r == 0) _exit(0);
    if (r < 0) r = -errno;
    printf("%s=%ld\n", name, r < 0 ? r : 1);
}

int main(int argc, char **argv) {
    if (argc == 8 && !strcmp(argv[1], "middle")) {
        struct job job = {argv[2],       AFTER_EXEC,    atoi(argv[3]), atoi(argv[4]),
                          atoi(argv[5]), atoi(argv[6]), atoi(argv[7])};
        middle(&job);
    }
    sigset_t set;
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, NULL);
    family("usr1 names usr2", PLAIN, SIGUSR1, SIGUSR2, &set);
    family("usr1 names chld", PLAIN, SIGUSR1, SIGCHLD, &set);
    family("chld names none", PLAIN, SIGCHLD, 0, &set);
    family("clone3", BY_CLONE3, SIGUSR1, 0, &set);
    family("thread makes", BY_THREAD, SIGUSR1, SIGUSR2, &set);
    family("after exec", AFTER_EXEC, SIGUSR1, SIGUSR2, &set);
    family("maker first", ENDS_FIRST, SIGUSR1, SIGUSR2, &set);
    threads();
    refused("clone3 with chld", PARENT, SIGCHLD);
    refused("clone3 with usr1", PARENT, SIGUSR1);
    refused("clone3 thread with chld", CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | PARENT, SIGCHLD);
    sigset_t left;
    sigpending(&left);
    printf("left:");
    for (int i = 1; i < 65; i++)
        if (sigismember(&left, i) == 1) printf(" %d", i);
    printf("\n");
    return 0;
}
