/* SIGKILL for a process with a traced thread ends it, whichever stop its
   tracer has it in: by the kind of the stop, whether another signal is pending
   too, whom the SIGKILL is sent to, and when: "unseen" is once it has stopped
   and before its tracer's wait took that. A thread that has stopped makes
   "more" stops after it, and it and its process end "not by it" if they had
   begun to exit; when the SIGKILL races the stop these are not told.
   Then what a SIGKILL does that finds the process ended by another signal, and
   one for a thread that is about to exit, or a leader that has.
   The first argument says which: "ptrace-kill" the stops but those for an
   exit, "ptrace-kill-exits" those, and "ptrace-kill-late" what comes after.
   With a number as the second it asks each stop that often and counts those
   that stay. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* As in <linux/filter.h> and <linux/seccomp.h>, which musl does not have. */
struct filter {
    unsigned short code;
    unsigned char jt, jf;
    unsigned k;
};
struct program {
    unsigned short len;
    struct filter *filter;
};
#define LOAD_WORD 0x20
#define JUMP_EQUAL 0x15
#define RETURN 0x06
#define TRACE 0x7ff00000u
#define ALLOW 0x7fff0000u

enum { SIGNAL, SECCOMP, LAST, ALL, ENTRY, LEAVE, GROUP, LISTEN, INTERRUPT, KINDS };
static const char *const kinds[] = {"signal", "seccomp event", "exit event", "exit_group event",
                                    "syscall entry", "syscall exit", "group stop",
                                    "listen", "interrupt"};
enum { BEFORE, UNSEEN, WITHIN, AFTER, WHENS };
static const char *const whens[] = {"before", "unseen", "within", "after"};
enum { PROCESS, THREAD, LEADER, WHOMS };
static const char *const whoms[] = {"process", "thread", "leader"};

struct shared {
    int worker, go, send, sent;
};
static struct shared *at;
static int kind;

static void until(int *word, int value) {
    while (__atomic_load_n(word, __ATOMIC_SEQ_CST) != value) usleep(50);
}
static void tell(int *word, int value) { __atomic_store_n(word, value, __ATOMIC_SEQ_CST); }
static void handled(int n) { (void)n; }
static void *worker(void *unused) {
    (void)unused;
    if (kind == SECCOMP) {
        /* The number is the first word of its data. */
        struct filter code[] = {{LOAD_WORD, 0, 0, 0},
                                {JUMP_EQUAL, 0, 1, SYS_getppid},
                                {RETURN, 0, 0, TRACE},
                                {RETURN, 0, 0, ALLOW}};
        struct program filter = {4, code};
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (prctl(PR_SET_SECCOMP, 2, &filter)) _exit(8);
    }
    tell(&at->worker, (int)syscall(SYS_gettid));
    until(&at->go, 1);
    if (kind == SECCOMP) syscall(SYS_getppid);
    if (kind == LAST) syscall(SYS_exit, 0);
    if (kind == ALL) syscall(SYS_exit_group, 0);
    for (;;) usleep(100);
}
static void child(int threads) {
    pthread_t thread;
    signal(SIGUSR1, handled);
    signal(SIGUSR2, handled);
    if (threads == 1) worker(NULL);
    pthread_create(&thread, NULL, worker, NULL);
    for (;;) syscall(SYS_pause);
}
/* Brings about the stop; what comes before the last step waits for it. */
static void stop(int tid) {
    int status;
    long options = kind == LAST || kind == ALL ? PTRACE_O_TRACEEXIT : PTRACE_O_TRACESECCOMP | PTRACE_O_TRACESYSGOOD;
    if (ptrace(PTRACE_SEIZE, tid, 0, options)) _exit(7);
    switch (kind) {
    case SIGNAL:
        syscall(SYS_tkill, tid, SIGUSR2);
        break;
    case SECCOMP:
    case LAST:
    case ALL:
        tell(&at->go, 1);
        break;
    case ENTRY:
    case LEAVE:
        ptrace(PTRACE_INTERRUPT, tid, 0, 0);
        waitpid(tid, &status, __WALL);
        ptrace(PTRACE_SYSCALL, tid, 0, 0);
        if (kind == LEAVE) {
            waitpid(tid, &status, __WALL);
            ptrace(PTRACE_SYSCALL, tid, 0, 0);
        }
        break;
    case GROUP:
    case LISTEN:
        syscall(SYS_tkill, tid, SIGSTOP);
        waitpid(tid, &status, __WALL);
        ptrace(PTRACE_CONT, tid, 0, SIGSTOP);
        break;
    default:
        ptrace(PTRACE_INTERRUPT, tid, 0, 0);
    }
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
/* Whether the process stays; `more` counts the stops after the SIGKILL. */
static int stays(int threads, int pending, int whom, int when, int *more, int *odd) {
    int status, tid, pid;
    memset(at, 0, sizeof *at);
    pid = fork();
    if (!pid) child(threads);
    while (!(tid = __atomic_load_n(&at->worker, __ATOMIC_SEQ_CST))) usleep(50);
    stop(tid);
    if (when == UNSEEN) {
        siginfo_t info;
        waitid(P_PID, tid, &info, WSTOPPED | WNOWAIT | __WALL);
    } else if (when != BEFORE) {
        waitpid(tid, &status, __WALL);
        if (kind == LISTEN) ptrace(PTRACE_LISTEN, tid, 0, 0);
    }
    if (pending) syscall(SYS_tkill, tid, SIGUSR1);
    if (when == AFTER) {
        if (kind == LISTEN) {
            /* It listens: PTRACE_CONT is for a stop alone. */
            ptrace(PTRACE_INTERRUPT, tid, 0, 0);
            waitpid(tid, &status, __WALL);
        }
        if (ptrace(PTRACE_CONT, tid, 0, 0)) _exit(9);
    }
    if (whom == PROCESS) kill(pid, SIGKILL);
    else syscall(SYS_tgkill, pid, whom == THREAD ? tid : pid, SIGKILL);
    /* An exit stop may be to stay. */
    double end = now() + ((when == UNSEEN || when == WITHIN) && (kind == LAST || kind == ALL) ? 1 : 10);
    for (;;) {
        /* Not any child: one of a row before may still be there. */
        int got = waitpid(tid, &status, __WALL | WNOHANG);
        /* Its thread may be gone before its process is. */
        if (got <= 0 && tid != pid) got = waitpid(pid, &status, __WALL | WNOHANG);
        if (got < 0) return 0;
        if (!got) {
            if (now() > end) {
                /* Not left behind for the next rows. */
                kill(pid, SIGKILL);
                ptrace(PTRACE_CONT, tid, 0, 0);
                if (tid != pid) waitpid(tid, &status, __WALL);
                waitpid(pid, &status, __WALL);
                return 1;
            }
            usleep(50);
        } else if (WIFSTOPPED(status)) {
            ++*more;
            ptrace(PTRACE_CONT, got, 0, 0);
        } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
            ++*odd;
        }
    }
}
/* A process of two threads or one, for `second`. */
enum { ASLEEP, RUNS, STOPPED, BLOCKS, STATES };
static const char *const states[] = {"asleep", "running", "stopped", "blocking it"};
static void *rests(void *state) {
    for (;;)
        if (*(int *)state != RUNS) syscall(SYS_pause);
}
/* The signal that ends a process that is sent SIGTERM, then SIGKILL. */
static int second(int state, int threads) {
    int status, pid;
    memset(at, 0, sizeof *at);
    pid = fork();
    if (!pid) {
        pthread_t thread;
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGTERM);
        if (state == BLOCKS) sigprocmask(SIG_BLOCK, &set, NULL);
        if (threads > 1) pthread_create(&thread, NULL, rests, &state);
        tell(&at->worker, 1);
        rests(&state);
    }
    until(&at->worker, 1);
    usleep(1000);
    if (state == STOPPED) {
        kill(pid, SIGSTOP);
        waitpid(pid, &status, WUNTRACED);
    }
    kill(pid, SIGTERM);
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
    return WIFSIGNALED(status) ? WTERMSIG(status) : -1;
}
/* The thread a SIGKILL is sent to: in its tracer's stop for its exit, or the
   leader, exited. Not another that exited and that its tracer has yet to wait
   for, which is not there here (docs/guide/limitations.md). */
enum { EXITS, FIRST, GONES };
static const char *const gones[] = {"a thread that exits", "a leader that exited"};
static void sends(int pid) {
    until(&at->send, 1);
    int got = syscall(SYS_tgkill, pid, at->worker, SIGKILL) ? errno : 0;
    tell(&at->sent, got + 1);
    for (;;) syscall(SYS_pause);
}
static void *ends(void *pid) {
    if (pid) sends(*(int *)pid);
    tell(&at->worker, (int)syscall(SYS_gettid));
    until(&at->go, 1);
    syscall(SYS_exit, 0);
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
/* Whether the SIGKILL, from another thread of the process or from its parent,
   ends the process. */
static void gone(int which, int inside) {
    int status, tid, got;
    memset(at, 0, sizeof *at);
    int pid = fork();
    if (!pid) {
        pthread_t thread;
        int self = getpid();
        pthread_create(&thread, NULL, ends, which == FIRST ? &self : NULL);
        if (which == FIRST) ends(NULL);
        sends(self);
    }
    while (!(tid = __atomic_load_n(&at->worker, __ATOMIC_SEQ_CST))) usleep(50);
    if (which != FIRST) ptrace(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACEEXIT);
    tell(&at->go, 1);
    if (which == EXITS) waitpid(tid, &status, __WALL);
    else {
        double end = now() + 1;
        while (shown(pid, tid) != 'Z' && now() < end) usleep(50);
    }
    if (inside) {
        tell(&at->send, 1);
        /* It may be ended before it tells. */
        double end = now() + 0.5;
        while (!(got = __atomic_load_n(&at->sent, __ATOMIC_SEQ_CST)) && now() < end) usleep(50);
        if (got) got--;
    } else {
        got = syscall(SYS_tgkill, pid, tid, SIGKILL) ? errno : 0;
    }
    printf(" %d", got);
    /* The other thread, as the leader's state shows it only once all ended. */
    double end = now() + 0.5;
    int ended = 0;
    while (!ended && now() < end) {
        if (which != FIRST) waitpid(tid, &status, __WALL | WNOHANG);
        ended = waitpid(pid, &status, WNOHANG) == pid;
        if (!ended) usleep(50);
    }
    printf(ended ? " ended" : " stays");
    if (!ended) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
    }
    printf(" by %d", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
}
static void late(void) {
    for (int state = 0; state < STATES; state++)
        for (int threads = 1; threads <= 2; threads++) {
            int by = second(state, threads), same = 1;
            for (int i = 1; i < 5; i++) same &= second(state, threads) == by;
            printf("SIGTERM, then SIGKILL, %s, %d thread%s:", states[state], threads,
                   threads > 1 ? "s" : "");
            if (same) printf(" by %d\n", by);
            else puts(" by either");
        }
    for (int which = 0; which < GONES; which++)
        for (int inside = 0; inside < 2; inside++) {
            printf("SIGKILL to %s, from %s:", gones[which], inside ? "a thread" : "outside");
            gone(which, inside);
            puts("");
        }
}
int main(int count, char **args) {
    static const char *const modes[] = {"ptrace-kill", "ptrace-kill-exits", "ptrace-kill-late"};
    int times = count > 2 ? atoi(args[2]) : 0, mode = 0;
    while (mode < 3 && (count < 2 || strcmp(args[1], modes[mode]))) mode++;
    if (mode == 3) {
        puts("no such mode");
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (kind = 0; kind < KINDS; kind++) {
        if (mode != (kind == LAST || kind == ALL)) continue;
        for (int threads = 1; threads <= 2; threads++)
            for (int pending = 0; pending < (kind == ALL ? 1 : 2); pending++)
                for (int whom = 0; whom < (threads == 1 ? 1 : WHOMS); whom++) {
                    printf("%s, %d thread%s, %s, to the %s:", kinds[kind], threads,
                           threads > 1 ? "s" : "", pending ? "one pending" : "none pending",
                           whoms[whom]);
                    for (int when = 0; when < WHENS; when++) {
                        /* Resumed to exit, it may be past its last signal,
                           which then does nothing, or not. */
                        if (when == AFTER && kind == LAST && threads == 2 && whom == THREAD) {
                            printf(" after not asked");
                            continue;
                        }
                        /* Until it listens it is in the group stop above. */
                        if (when < WITHIN && kind == LISTEN) {
                            printf(" %s not asked", whens[when]);
                            continue;
                        }
                        int stay = 0, more = 0, odd = 0;
                        for (int i = 0; i < (times ? times : 3); i++) {
                            stay += stays(threads, pending, whom, when, &more, &odd);
                            if (stay && !times) break;
                        }
                        if (times) printf(" %s %d/%d stay, %d more, %d odd;", whens[when], stay, times, more, odd);
                        else if (stay) printf(" %s stays", whens[when]);
                        else if (when == UNSEEN || when == WITHIN) printf(" %s ended, %d more, %d not by it", whens[when], more, odd);
                        else printf(" %s ended", whens[when]);
                    }
                    puts("");
                }
    }
    if (mode == 2) late();
    puts("done");
    return 0;
}
