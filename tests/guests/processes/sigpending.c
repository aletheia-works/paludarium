/* What RLIMIT_SIGPENDING counts and refuses, compared with Linux:
   sigpending-signals queues signals at and past the limit, sigpending-timers
   makes POSIX timers, and sigpending-namespace does it in user namespaces.
   Runs as root: every row runs in a process group of its own, as users no
   other case has, so that what else runs on the machine does not count. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* musl has no headers of Linux's own: struct __user_cap_header_struct and
   struct __user_cap_data_struct. */
struct cap_header {
    uint32_t version;
    int pid;
};
struct cap_data {
    uint32_t effective, permitted, inheritable;
};
#define CAP_VERSION_3 0x20080522
#define CAP_KILL 5
#define CAP_SYS_ADMIN 21
#define CAP_SYS_RESOURCE 24

static int next_uid;
static const char *en(int e) {
    static char b[4][16];
    static int k;
    if (!e) return "ok";
    if (e == EAGAIN) return "EAGAIN";
    if (e == EINVAL) return "EINVAL";
    if (e == EPERM) return "EPERM";
    if (e == ENOENT) return "ENOENT";
    if (e == EFAULT) return "EFAULT";
    if (e == EACCES) return "EACCES";
    if (e == EBADF) return "EBADF";
    if (e == EEXIST) return "EEXIST";
    if (e == E2BIG) return "E2BIG";
    k = (k + 1) % 4;
    snprintf(b[k], 16, "errno%d", e);
    return b[k];
}
static int rset(int r, int e) {
    return syscall(SYS_setresuid, r, e, e) ? errno : 0;
}
static void become(int uid) {
    if (rset(uid, uid)) printf("[setresuid %s] ", en(errno));
}
static void caps(uint64_t eff, uint64_t perm) {
    struct cap_header h = {CAP_VERSION_3, 0};
    struct cap_data d[2] = {{(uint32_t)eff, (uint32_t)perm, 0}, {eff >> 32, perm >> 32, 0}};
    if (syscall(SYS_capset, &h, d)) printf("[capset %s] ", en(errno));
}
#define BIT(c) (1ULL << (c))
/* As user `uid` with only capabilities `eff` effective. */
static void with_caps(int uid, uint64_t eff, uint64_t perm) {
    prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0);
    become(uid);
    caps(eff, perm);
}
static int idle(void *a) {
    (void)a;
    for (;;) syscall(SYS_pause);
    return 0;
}
static pid_t kids[64];
static int nkids;
static void reap(void) {
    while (nkids) {
        kill(kids[--nkids], SIGKILL);
        waitpid(kids[nkids], NULL, __WALL);
    }
}
static const char *run(const char *what) {
    fflush(stdout);
    char *argv[] = {"/proc/self/exe", (char *)what, NULL}, *env[] = {NULL};
    execve("/proc/self/exe", argv, env);
    return en(errno);
}
#define CASE(name) static void name(int u)

#define RT 40
static int sigq(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char l[256];
    int q = -1;
    while (f && fgets(l, 256, f))
        if (!strncmp(l, "SigQ:", 5)) q = atoi(l + 6);
    if (f) fclose(f);
    return q;
}
static int qof(pid_t p) {
    char n[64], l[256];
    snprintf(n, 64, "/proc/%d/status", p);
    FILE *f = fopen(n, "r");
    int q = -1;
    while (f && fgets(l, 256, f))
        if (!strncmp(l, "SigQ:", 5)) {
            l[strcspn(l, "\n")] = 0;
            printf("[%s]", l + 6);
            q = atoi(l + 6);
        }
    if (f) fclose(f);
    return q;
}
/* How many signals p's user has queued, said to no one. */
static int queued_for(pid_t p) {
    char n[64], l[256];
    snprintf(n, 64, "/proc/%d/status", p);
    FILE *f = fopen(n, "r");
    int q = 0;
    while (f && fgets(l, 256, f))
        if (!strncmp(l, "SigQ:", 5)) q = atoi(l + 6);
    if (f) fclose(f);
    return q;
}
/* Waits, for 5 seconds at most, until p's user has no more than most signals
   queued: paludarium lets go of one taken away from a thread as that looks. */
static void settle(pid_t p, int most) {
    for (int i = 0; i < 500 && queued_for(p) > most; i++) usleep(10000);
}
static void siglimit(pid_t p, uint64_t s, uint64_t h) {
    struct rlimit r = {s, h};
    if (prlimit(p, RLIMIT_SIGPENDING, &r, NULL)) printf("[prlimit %s] ", en(errno));
}
static void block(void) {
    sigset_t a;
    sigfillset(&a);
    sigdelset(&a, SIGALRM);
    sigdelset(&a, SIGSEGV);
    sigprocmask(SIG_SETMASK, &a, 0);
}
static const char *sq(pid_t p, int n, int v) {
    return en(sigqueue(p, n, (union sigval){v}) ? errno : 0);
}
static const char *kl(pid_t p, int n) {
    return en(kill(p, n) ? errno : 0);
}
static void take(int n) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, n);
    siginfo_t i;
    memset(&i, 0x55, sizeof i);
    struct timespec z = {0, 0};
    int r = sigtimedwait(&s, &i, &z);
    if (r < 0)
        printf("<none> ");
    else
        printf("<%d code=%d errno=%d pid=%s uid=%d val=%d> ", r, i.si_code, i.si_errno,
               i.si_pid == getpid() ? "self"
               : i.si_pid           ? "other"
                                    : "0",
               (int)i.si_uid ? 1 : 0, i.si_code == SI_USER || i.si_code == SI_TKILL ? -1 : i.si_value.sival_int);
}
static int fill(int most) {
    int n = 0;
    while (n < most && !sigqueue(getpid(), RT, (union sigval){n})) n++;
    return n;
}
/* user, blocked, and `l` signals already queued, which is the limit */
static void full(int u, int l) {
    become(u);
    block();
    siglimit(0, l, 100);
    int n = fill(l);
    if (n != l) printf("[filled %d] ", n);
}
static int raw(int n, int code, int thread) {
    siginfo_t i;
    memset(&i, 0, sizeof i);
    i.si_signo = n;
    i.si_code = code;
    i.si_pid = getpid();
    i.si_value.sival_int = 5;
    return (thread ? syscall(SYS_rt_tgsigqueueinfo, getpid(), getpid(), n, &i)
                   : syscall(SYS_rt_sigqueueinfo, getpid(), n, &i))
               ? errno
               : 0;
}
static int mk(timer_t *t, int notify, int n) {
    struct sigevent e = {.sigev_notify = notify, .sigev_signo = n};
    e.sigev_value.sival_int = 77;
    int id = -1;
    int r = syscall(SYS_timer_create, CLOCK_MONOTONIC, &e, &id);
    *t = (timer_t)(long)id;
    return r ? errno : 0;
}
/* A timer whose signal is for the calling thread alone. */
static timer_t directed(int n) {
    struct sigevent e = {.sigev_notify = SIGEV_THREAD_ID, .sigev_signo = n};
    /* sigev_notify_thread_id, which not every C library names. */
    int tid = syscall(SYS_gettid);
    memcpy((char *)&e + 16, &tid, sizeof tid);
    int id = -1;
    if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &e, &id)) printf("directed=%s ", en(errno));
    return (timer_t)(long)id;
}
static int idof(timer_t t) {
    return (int)(long)t;
}
static void arm(timer_t t) {
    struct itimerspec i = {.it_value = {0, 1000000}};
    syscall(SYS_timer_settime, idof(t), 0, &i, 0);
    usleep(50000);
}
static void seg(int n, siginfo_t *i, void *c) {
    (void)c;
    printf("sig=%d code=%d addr=%lx q=%d ", n, i->si_code, (long)i->si_addr, sigq());
    fflush(stdout);
    reap();
    _exit(0);
}
static pid_t target(int r, int e, int l) {
    int p[2];
    char c;
    (void)!pipe(p);
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        block();
        siglimit(0, l, 100);
        rset(r, e);
        (void)!write(p[1], "x", 1);
        idle(0);
    }
    (void)!read(p[0], &c, 1);
    close(p[0]);
    close(p[1]);
    kids[nkids++] = k;
    return k;
}
static void put(const char *f, const char *t) {
    int fd = open(f, O_WRONLY);
    if (fd < 0 || write(fd, t, strlen(t)) < 0) printf("[%s %s] ", f, en(errno));
    close(fd);
}
static void newuser(int u) {
    char b[64];
    prctl(PR_SET_DUMPABLE, 1);
    printf("unshare:%s ", en(unshare(CLONE_NEWUSER) ? errno : 0));
    put("/proc/self/setgroups", "deny");
    snprintf(b, 64, "0 %d 1", u);
    put("/proc/self/uid_map", b);
}
static int handled;
static void on(int n) {
    (void)n;
    handled++;
}

CASE(at_limit) {
    become(u);
    block();
    for (int l = 0; l < 4; l++) {
        siglimit(0, l, 100);
        int n = fill(9);
        printf("limit%d:n=%d %s ", l, n, en(errno));
        printf("q=%d ", sigq());
        while (n--) {
            sigset_t s;
            sigemptyset(&s);
            sigaddset(&s, RT);
            struct timespec z = {0, 0};
            sigtimedwait(&s, 0, &z);
        }
        printf("after=%d ", sigq());
    }
}
CASE(kill_standard) {
    full(u, 2);
    printf("%s ", kl(getpid(), SIGUSR1));
    printf("q=%d ", sigq());
    take(SIGUSR1);
    printf("taken:q=%d ", sigq());
}
CASE(kill_realtime) {
    full(u, 2);
    printf("%s ", kl(getpid(), RT + 1));
    printf("q=%d ", sigq());
    take(RT + 1);
    printf("again:%s,", kl(getpid(), RT + 1));
    printf("%s ", kl(getpid(), RT + 1));
    take(RT + 1);
    take(RT + 1);
}
CASE(tgkill_both) {
    full(u, 2);
    printf("std:%s ", en(syscall(SYS_tgkill, getpid(), getpid(), SIGUSR1) ? errno : 0));
    take(SIGUSR1);
    printf("rt:%s ", en(syscall(SYS_tgkill, getpid(), getpid(), RT + 1) ? errno : 0));
    take(RT + 1);
}
CASE(queue_standard) {
    full(u, 2);
    printf("%s ", sq(getpid(), SIGUSR1, 7));
    printf("q=%d ", sigq());
    take(SIGUSR1);
}
CASE(queue_pending) {
    full(u, 2);
    siglimit(0, 3, 100);
    printf("first:%s ", sq(getpid(), SIGUSR1, 7));
    printf("q=%d ", sigq());
    printf("second:%s ", sq(getpid(), SIGUSR1, 8));
    printf("q=%d ", sigq());
    siglimit(0, 2, 100);
    printf("over:%s ", sq(getpid(), SIGUSR1, 9));
    take(SIGUSR1);
}
/* A second signal of a number that waits for a sleeping process, or its one
   thread, counts no more; one the other of the two took away does. */
CASE(stop_twice) {
    become(u);
    siglimit(0, 9, 9); /* the default is the machine's */
    block();
    prctl(PR_SET_DUMPABLE, 1);
    pid_t p = fork();
    if (p == 0) {
        for (;;) pause();
    }
    int sent[] = {SIGTSTP, SIGTSTP, SIGCONT, SIGCONT, SIGTTIN, SIGTTIN, SIGTSTP, SIGCONT, SIGTTOU};
    int left[] = {1, 1, 1, 1, 1, 1, 2, 1, 1};
    for (int thread = 0; thread < 2; thread++) {
        for (unsigned i = 0; i < sizeof sent / sizeof *sent; i++) {
            int r = thread ? syscall(SYS_tgkill, p, p, sent[i]) : kill(p, sent[i]);
            printf("%d:%s", sent[i], en(r ? errno : 0));
            settle(p, left[i]);
            qof(p);
            printf(" ");
        }
        kill(p, SIGCONT);
    }
    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
}
CASE(raw_codes) {
    full(u, 2);
    int codes[] = {-1, -2, -6, -60, 0, 1, 0x80};
    for (int i = 0; i < 7; i++) {
        printf("code%d:rt=%s ", codes[i], en(raw(RT + 1, codes[i], 0)));
        take(RT + 1);
        printf("std=%s ", en(raw(SIGUSR1, codes[i], 0)));
        take(SIGUSR1);
    }
    printf("thread:rt=%s ", en(raw(RT + 1, -1, 1)));
    printf("std=%s ", en(raw(SIGUSR1, -1, 1)));
    take(SIGUSR1);
}
CASE(signal_zero) {
    full(u, 2);
    printf("kill0:%s ", kl(getpid(), 0));
    printf("queue0:%s ", sq(getpid(), 0, 0));
}
CASE(ignored) {
    full(u, 2);
    signal(RT + 1, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    printf("blocked_ignored:rt=%s ", sq(getpid(), RT + 1, 1));
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, RT + 1);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_UNBLOCK, &s, 0);
    printf("ignored:rt=%s ", sq(getpid(), RT + 1, 1));
    printf("std=%s ", sq(getpid(), SIGUSR1, 1));
}
CASE(pidfd) {
    full(u, 2);
    int fd = syscall(SYS_pidfd_open, getpid(), 0);
    printf("rt:%s ", en(syscall(SYS_pidfd_send_signal, fd, RT + 1, 0, 0) ? errno : 0));
    take(RT + 1);
    printf("std:%s ", en(syscall(SYS_pidfd_send_signal, fd, SIGUSR1, 0, 0) ? errno : 0));
    take(SIGUSR1);
}
CASE(timers) {
    become(u);
    block();
    siglimit(0, 3, 100);
    timer_t t[9];
    for (int i = 0; i < 5; i++) {
        printf("%s ", en(mk(&t[i], SIGEV_SIGNAL, RT + 1)));
        printf("q=%d ", sigq());
    }
    printf("queue:%s ", sq(getpid(), RT, 1));
    arm(t[0]);
    printf("fired:q=%d ", sigq());
    take(RT + 1);
    printf("taken:q=%d ", sigq());
    syscall(SYS_timer_delete, idof(t[1]));
    printf("deleted:q=%d ", sigq());
}
CASE(timer_none) {
    full(u, 2);
    timer_t t;
    printf("none:%s ", en(mk(&t, SIGEV_NONE, 0)));
    printf("signal:%s bad_signal:", en(mk(&t, SIGEV_SIGNAL, RT)));
    printf("%s ", en(mk(&t, SIGEV_SIGNAL, 99)));
    int id;
    printf("null_event:%s bad_clock:", en(syscall(SYS_timer_create, CLOCK_MONOTONIC, 0, &id) ? errno : 0));
    printf("%s ", en(syscall(SYS_timer_create, 99, 0, &id) ? errno : 0));
}
CASE(timer_fires_full) {
    become(u);
    block();
    siglimit(0, 3, 100);
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT + 1);
    fill(9);
    arm(t);
    printf("q=%d ", sigq());
    take(RT + 1);
}
CASE(timer_deleted_pending) {
    become(u);
    block();
    siglimit(0, 3, 100);
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT + 1);
    arm(t);
    printf("pending:q=%d ", sigq());
    syscall(SYS_timer_delete, idof(t));
    printf("deleted:q=%d ", sigq());
    take(RT + 1);
    printf("taken:q=%d ", sigq());
}
CASE(timer_exec) {
    become(u);
    siglimit(0, 3, 100);
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT + 1);
    printf("before=%d exec:", sigq());
    run("ran");
}
/* The signal of one that has fired goes with it. */
CASE(timer_exec_pending) {
    become(u);
    block();
    siglimit(0, 5, 100);
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT + 1);
    arm(t);
    fill(1);
    printf("before=%d exec:", sigq());
    run("ran");
}
/* Two timers' waiting signals of one number stay two, whatever else a handler
   that blocks everything leaves waiting beside them. */
CASE(timers_beside_handler) {
    become(u);
    block();
    struct sigaction a = {.sa_handler = on};
    sigfillset(&a.sa_mask);
    sigaction(SIGHUP, &a, NULL);
    sigaction(SIGUSR2, &a, NULL);
    timer_t t[2];
    for (int i = 0; i < 2; i++) {
        mk(&t[i], SIGEV_SIGNAL, SIGUSR1);
        arm(t[i]);
    }
    kill(getpid(), SIGHUP);
    kill(getpid(), SIGUSR2);
    printf("q=%d ", sigq());
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGHUP);
    sigaddset(&s, SIGUSR2);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
    printf("handled=%d q=%d ", handled, sigq());
    for (int i = 0; i < 3; i++) take(SIGUSR1);
}
/* A timer's signal takes the place of one that waits with its number alone. */
CASE(timer_after_bare) {
    become(u);
    block();
    int n[] = {SIGUSR1, RT + 1};
    for (int i = 0; i < 2; i++) {
        siglimit(0, 100, 100);
        timer_t t;
        mk(&t, SIGEV_SIGNAL, n[i]);
        siglimit(0, 1, 100);
        if (n[i] == SIGUSR1)
            printf("bare:%s ", sq(getpid(), n[i], 6));
        else
            printf("bare:%s ", kl(getpid(), n[i]));
        arm(t);
        for (int j = 0; j < 2; j++) take(n[i]);
        timer_delete(t);
    }
}
/* So does one for a thread, and it waits beside any other. */
CASE(directed_timers) {
    become(u);
    block();
    int n[] = {SIGUSR1, RT + 1};
    for (int i = 0; i < 2; i++) {
        siglimit(0, 100, 100);
        timer_t t[2] = {directed(n[i]), directed(n[i])};
        siglimit(0, 1, 100);
        printf("bare:%d ", raw(n[i], n[i] == SIGUSR1 ? SI_QUEUE : SI_USER, 1));
        arm(t[0]);
        for (int j = 0; j < 2; j++) take(n[i]);
        siglimit(0, 100, 100);
        printf("sent:%d ", raw(n[i], SI_QUEUE, 1));
        arm(t[0]);
        arm(t[1]);
        printf("q=%d ", sigq());
        for (int j = 0; j < 4; j++) take(n[i]);
        for (int j = 0; j < 2; j++) syscall(SYS_timer_delete, idof(t[j]));
    }
}
/* A deleted timer's signal still waits as another timer gets its ID. */
static void with_id(int id, int n, int value, int thread) {
    struct sigevent e = {.sigev_notify = thread ? SIGEV_THREAD_ID : SIGEV_SIGNAL, .sigev_signo = n};
    int tid = syscall(SYS_gettid);
    memcpy((char *)&e + 16, &tid, sizeof tid);
    e.sigev_value.sival_int = value;
    if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &e, &id)) printf("with_id=%s ", en(errno));
}
CASE(timer_id_again) {
    become(u);
    block();
    if (prctl(77 /* PR_TIMER_CREATE_RESTORE_IDS */, 1, 0, 0, 0)) printf("restore=%s ", en(errno));
    int second[] = {SIGUSR2, SIGUSR1};
    for (int thread = 0; thread < 2; thread++) {
        for (int i = 0; i < 2; i++) {
            timer_t t = (timer_t)100L;
            with_id(100, SIGUSR1, 1, thread);
            arm(t);
            syscall(SYS_timer_delete, 100);
            with_id(100, second[i], 2, thread);
            arm(t);
            printf("q=%d ", sigq());
            take(SIGUSR1);
            take(second[i]);
            printf("q=%d ", sigq());
            syscall(SYS_timer_delete, 100);
        }
    }
}
/* An interval timer on CPU time that runs out again and again while its signal
   is blocked has one signal, whenever another process looks. */
CASE(cpu_timer_again) {
    become(u);
    block();
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        struct itimerval often = {{0, 10000}, {0, 10000}};
        setitimer(ITIMER_PROF, &often, NULL);
        while (clock() < CLOCKS_PER_SEC * 3 / 10) {}
        struct itimerval none = {{0, 0}, {0, 0}};
        setitimer(ITIMER_PROF, &none, NULL);
        printf("q=%d ", sigq());
        take(SIGPROF);
        take(SIGPROF);
        fflush(stdout);
        _exit(0);
    }
    int most = 0;
    while (!waitpid(p, NULL, WNOHANG)) {
        int q = queued_for(p);
        if (q > most) most = q;
    }
    printf("most=%d ", most);
}
/* A write to a pipe no one reads sends its thread SIGPIPE: one with another for
   the thread, but not with one for the process. */
CASE(broken_pipe_beside) {
    become(u);
    block();
    int p[2];
    if (pipe(p)) return;
    close(p[0]);
    for (int thread = 1; thread >= 0; thread--) {
        printf("sent=%d ", raw(SIGPIPE, SI_QUEUE, thread));
        printf("write=%s ", en(write(p[1], "x", 1) < 0 ? errno : 0));
        printf("q=%d ", sigq());
        take(SIGPIPE);
        take(SIGPIPE);
    }
}
/* A waiting signal of a timer that is set again counts the overruns of the
   new setting alone. */
CASE(timer_set_again) {
    become(u);
    block();
    for (int i = 0; i < 2; i++) {
        timer_t t;
        if (i)
            t = directed(SIGUSR1);
        else
            mk(&t, SIGEV_SIGNAL, SIGUSR1);
        struct itimerspec often = {.it_value = {0, 1000000}, .it_interval = {0, 1000000}};
        syscall(SYS_timer_settime, idof(t), 0, &often, 0);
        usleep(50000);
        arm(t);
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGUSR1);
        siginfo_t info;
        struct timespec z = {0, 0};
        int r = sigtimedwait(&s, &info, &z);
        printf("%d code=%d overrun=%d,%ld ", r, info.si_code, info.si_overrun,
               syscall(SYS_timer_getoverrun, idof(t)));
        take(SIGUSR1);
        syscall(SYS_timer_delete, idof(t));
    }
}
/* Every way a timer's signal waits, beside what, and ends: for the process or
   one thread, by a standard and a real-time number, with room for another
   signal's siginfo or none. A signal shows as t<timer>, with + for overruns,
   or as s<si_code>. */
static struct {
    int n, thread, room;
    timer_t t[2];
} cell;
static void seen(int code, int value, int overrun) {
    if (code == SI_TIMER)
        printf(" t%d%s", value, overrun > 0 ? "+" : overrun ? "?" : "");
    else
        printf(" s%d", code);
}
static void take_all(int n) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, n);
    struct timespec z = {0, 0};
    siginfo_t i;
    for (int j = 0; j < 6 && sigtimedwait(&s, &i, &z) == n; j++) {
        seen(i.si_code, i.si_value.sival_int, i.si_overrun);
        if (i.si_code == SI_TIMER)
            printf("%s", syscall(SYS_timer_getoverrun, i.si_timerid) == i.si_overrun ? "" : "!");
    }
}
static void cell_make(int i) {
    struct sigevent e = {.sigev_notify = cell.thread ? SIGEV_THREAD_ID : SIGEV_SIGNAL, .sigev_signo = cell.n};
    e.sigev_value.sival_int = i + 1;
    int tid = syscall(SYS_gettid), id = -1;
    memcpy((char *)&e + 16, &tid, sizeof tid);
    if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &e, &id)) printf("[timer %s]", en(errno));
    cell.t[i] = (timer_t)(long)id;
}
/* Every `every` ms, if not 0. */
static void cell_arm(int i, int every) {
    struct itimerspec s = {.it_value = {0, 1000000}, .it_interval = {0, every * 1000000}};
    syscall(SYS_timer_settime, idof(cell.t[i]), 0, &s, 0);
    usleep(every ? every * 2500 : 5000);
}
static void cell_send(void) {
    /* At the limit these two are left with their number alone. */
    raw(cell.n, cell.n < 32 || cell.room ? SI_QUEUE : SI_USER, cell.thread);
}
static void cell_info(int n, siginfo_t *i, void *c) {
    (void)n;
    (void)c;
    seen(i->si_code, i->si_value.sival_int, i->si_overrun);
}
static void cell_inside(int n) {
    (void)n;
    printf(" (");
    take_all(cell.n);
    printf(" )");
}
static void cell_again(int n) {
    (void)n;
    cell_arm(0, 0);
    printf(" (");
    take_all(cell.n);
    printf(" )");
}
static void cell_leave(int n) {
    (void)n;
    cell_arm(0, 0);
}
static void unblock(int a, int b) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, a);
    if (b) sigaddset(&s, b);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
}
/* SIGHUP's handler, which blocks everything, runs before the cell's signal is
   delivered to its own. */
static void cell_first(void (*handler)(int)) {
    struct sigaction a = {.sa_handler = handler}, b = {.sa_sigaction = cell_info, .sa_flags = SA_SIGINFO};
    sigfillset(&a.sa_mask);
    sigfillset(&b.sa_mask);
    sigaction(SIGHUP, &a, NULL);
    sigaction(cell.n, &b, NULL);
    raw(SIGHUP, SI_QUEUE, cell.thread);
    unblock(SIGHUP, cell.n);
}
static void end_take(void) {}
static void end_handler(void) {
    struct sigaction a = {.sa_sigaction = cell_info, .sa_flags = SA_SIGINFO};
    sigfillset(&a.sa_mask);
    sigaction(cell.n, &a, NULL);
    unblock(cell.n, 0);
}
static void end_delete(void) {
    syscall(SYS_timer_delete, idof(cell.t[0]));
}
static void end_remake(void) {
    end_delete();
    cell_make(0);
    cell_arm(0, 0);
}
static void end_set_again(void) {
    cell_arm(0, 0);
}
static void end_set_later(void) {
    struct itimerspec s = {.it_value = {1000, 0}};
    syscall(SYS_timer_settime, idof(cell.t[0]), 0, &s, 0);
}
static void end_disarm(void) {
    struct itimerspec s = {.it_value = {0, 0}};
    syscall(SYS_timer_settime, idof(cell.t[0]), 0, &s, 0);
}
static void end_ignored(void) {
    signal(cell.n, SIG_IGN);
    signal(cell.n, SIG_DFL);
}
static void end_ignored_again(void) {
    signal(cell.n, SIG_IGN);
    cell_arm(0, 0);
    signal(cell.n, SIG_DFL);
}
static void end_inside(void) {
    cell_first(cell_inside);
}
static void end_inside_again(void) {
    cell_first(cell_again);
}
static void end_after(void) {
    cell_first(cell_leave);
}
static void end_signalfd(void) {
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, cell.n);
    int fd = signalfd(-1, &s, SFD_NONBLOCK);
    struct signalfd_siginfo i;
    for (int j = 0; j < 6 && read(fd, &i, sizeof i) == sizeof i; j++) seen(i.ssi_code, i.ssi_int, i.ssi_overrun);
    close(fd);
}
static void end_exec(void) {
    printf(" exec:%s", run(cell.n < 32 ? "left-standard" : "left-real-time"));
}
static void wait_alone(void) {
    cell_arm(0, 0);
}
static void wait_after(void) {
    cell_send();
    cell_arm(0, 0);
}
static void wait_before(void) {
    cell_arm(0, 0);
    cell_send();
}
static void wait_often(void) {
    cell_arm(0, 30);
}
static void wait_two(void) {
    cell_arm(0, 0);
    cell_arm(1, 0);
}
static void wait_between(void) {
    cell_arm(0, 0);
    cell_send();
    cell_arm(1, 0);
}
static void wait_two_after(void) {
    cell_send();
    cell_arm(0, 0);
    cell_arm(1, 0);
}
static void table(int u, int thread) {
#define WAY(name) {#name, name}
    static const struct {
        const char *name;
        void (*run)(void);
    } waits[] = {WAY(wait_alone), WAY(wait_after), WAY(wait_before), WAY(wait_often),
                 WAY(wait_two), WAY(wait_between), WAY(wait_two_after)},
      ends[] = {WAY(end_take), WAY(end_handler), WAY(end_delete), WAY(end_remake), WAY(end_set_again),
                WAY(end_set_later), WAY(end_disarm), WAY(end_ignored), WAY(end_ignored_again), WAY(end_inside),
                WAY(end_inside_again), WAY(end_after), WAY(end_signalfd), WAY(end_exec)};
    become(u);
    alarm(100);
    for (unsigned w = 0; w < sizeof waits / sizeof *waits; w++)
        for (unsigned e = 0; e < sizeof ends / sizeof *ends; e++)
            for (int i = 0; i < 4; i++) {
                fflush(stdout);
                pid_t p = fork();
                if (!p) {
                    cell.thread = thread;
                    cell.n = i & 1 ? RT : SIGUSR1;
                    cell.room = i & 2;
                    block();
                    siglimit(0, 100, 100);
                    cell_make(0);
                    cell_make(1);
                    if (!cell.room) siglimit(0, 1, 100);
                    printf("\n%s %s %s %s:", waits[w].name, ends[e].name, cell.n < 32 ? "standard" : "real-time",
                           cell.room ? "room" : "full");
                    waits[w].run();
                    ends[e].run();
                    printf(" |");
                    take_all(cell.n);
                    printf(" q=%d", sigq());
                    fflush(stdout);
                    _exit(0);
                }
                int status = -1;
                waitpid(p, &status, 0);
                if (status) printf(" [status %x]", status);
            }
}
CASE(process_table) {
    table(u, 0);
}
CASE(thread_table) {
    table(u, 1);
}
CASE(child) {
    full(u, 2);
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        printf("child:q=%d ", sigq());
        take(RT);
        fflush(stdout);
        _exit(3);
    }
    usleep(100000);
    printf("q=%d ", sigq());
    take(SIGCHLD);
    waitpid(p, 0, 0);
}
CASE(itimer) {
    full(u, 2);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGALRM);
    alarm(0);
    sigprocmask(SIG_BLOCK, &s, 0);
    struct itimerval i = {.it_value = {0, 1000}};
    setitimer(ITIMER_REAL, &i, 0);
    usleep(50000);
    printf("q=%d ", sigq());
    take(SIGALRM);
}
CASE(fault) {
    full(u, 2);
    struct sigaction a = {.sa_sigaction = seg, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &a, 0);
    *(volatile int *)0x1230 = 1;
}
CASE(pipe_signal) {
    full(u, 2);
    int p[2];
    (void)!pipe(p);
    close(p[0]);
    (void)!write(p[1], "x", 1);
    take(SIGPIPE);
}
CASE(fasync) {
    full(u, 2);
    int p[2];
    (void)!pipe(p);
    fcntl(p[0], F_SETOWN, getpid());
    fcntl(p[0], 10, RT + 1);
    fcntl(p[0], F_SETFL, O_ASYNC | O_NONBLOCK);
    (void)!write(p[1], "x", 1);
    usleep(20000);
    printf("rt:");
    take(RT + 1);
    printf("io:");
    take(SIGIO);
}
CASE(mq) {
    full(u, 2);
    char n[32];
    snprintf(n, 32, "/q%d", getpid());
    struct mq_attr at = {.mq_maxmsg = 2, .mq_msgsize = 8};
    int q = syscall(SYS_mq_open, n + 1, O_CREAT | O_RDWR, 0600, &at);
    if (q < 0) {
        printf("mq_open %s ", en(errno));
        return;
    }
    struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = RT + 1};
    e.sigev_value.sival_int = 9;
    printf("notify:%s ", en(syscall(SYS_mq_notify, q, &e) ? errno : 0));
    syscall(SYS_mq_timedsend, q, "a", 1, 0, 0);
    take(RT + 1);
    syscall(SYS_mq_unlink, n + 1);
}
CASE(stop_kill) {
    full(u, 2);
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        idle(0);
    }
    printf("stop:%s ", kl(p, SIGSTOP));
    int st;
    waitpid(p, &st, WUNTRACED);
    printf("stopped=%d ", WIFSTOPPED(st));
    printf("cont:%s ", kl(p, SIGCONT));
    printf("kill:%s ", kl(p, SIGKILL));
    waitpid(p, &st, 0);
    printf("sig=%d ", WTERMSIG(st));
}
CASE(sender_receiver) {
    int v = next_uid + 5000;
    pid_t p = target(v, v, 2);
    siglimit(0, 0, 100);
    printf("root0_to_user:%s,", sq(p, RT, 1));
    printf("%s,", sq(p, RT, 1));
    printf("%s ", sq(p, RT, 1));
    printf("receiver");
    qof(p);
    printf(" kill_rt:%s ", kl(p, RT));
    printf("std:%s ", kl(p, SIGUSR1));
    qof(p);
    (void)u;
}
CASE(effective) {
    pid_t p = target(u, 0, 2);
    int n = 0;
    while (n < 5 && !sigqueue(p, RT, (union sigval){1})) n++;
    printf("real_user_euid0:n=%d ", n);
    qof(p);
    pid_t q = target(u, u, 5);
    printf(" other_process");
    qof(q);
    n = 0;
    while (n < 9 && !sigqueue(q, RT, (union sigval){1})) n++;
    printf(" n=%d ", n);
}
CASE(cap_resource) {
    with_caps(u, BIT(CAP_SYS_RESOURCE) | BIT(CAP_SYS_ADMIN) | BIT(CAP_KILL),
              BIT(CAP_SYS_RESOURCE) | BIT(CAP_SYS_ADMIN) | BIT(CAP_KILL));
    block();
    siglimit(0, 2, 100);
    printf("n=%d ", fill(9));
    timer_t t;
    printf("timer:%s ", en(mk(&t, SIGEV_SIGNAL, RT)));
}
CASE(changes_user) {
    int v = next_uid + 6000;
    block();
    siglimit(0, 5, 100);
    rset(u, 0);
    printf("n=%d ", fill(3));
    printf("q=%d ", sigq());
    syscall(SYS_setresuid, v, 0, 0);
    printf("changed:q=%d ", sigq());
    pid_t p = target(u, u, 5);
    printf("old_user");
    qof(p);
    take(RT);
    printf("taken:");
    qof(p);
    siglimit(0, 2, 100);
    printf("more=%d ", fill(9));
}
CASE(exits) {
    pid_t p = target(u, u, 9);
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        full(u, 4);
        _exit(0);
    }
    siginfo_t si;
    waitid(P_PID, k, &si, WEXITED | WNOWAIT);
    printf("zombie");
    qof(p);
    waitpid(k, 0, 0);
    printf(" reaped");
    qof(p);
}
CASE(exec_keeps) {
    full(u, 2);
    run("ran");
}
CASE(lowered) {
    full(u, 4);
    siglimit(0, 1, 100);
    printf("q=%d ", sigq());
    printf("more:%s ", sq(getpid(), RT, 1));
    siglimit(0, 5, 100);
    printf("raised:%s ", sq(getpid(), RT, 1));
}
CASE(infinity) {
    siglimit(0, RLIM_INFINITY, RLIM_INFINITY);
    become(u);
    block();
    printf("n=%d ", fill(200));
}
CASE(signalfd_takes) {
    full(u, 2);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, RT);
    int fd = signalfd(-1, &s, SFD_NONBLOCK);
    struct signalfd_siginfo i;
    printf("read=%d ", (int)read(fd, &i, sizeof i));
    printf("q=%d ", sigq());
}
CASE(ignoring_drops) {
    full(u, 2);
    signal(RT, SIG_IGN);
    printf("q=%d ", sigq());
}
CASE(ns_inside) {
    full(u, 2);
    siglimit(0, 4, 100);
    newuser(u);
    printf("q=%d ", sigq());
    siglimit(0, 50, 100);
    printf("raised:n=%d ", fill(9));
    printf("q=%d ", sigq());
}
CASE(ns_outside_sees) {
    pid_t p = target(u, u, 4);
    fflush(stdout);
    int c[2];
    char x;
    (void)!pipe(c);
    pid_t k = fork();
    if (!k) {
        become(u);
        block();
        siglimit(0, 50, 100);
        newuser(u);
        printf("inside=%d ", fill(3));
        printf("q=%d ", sigq());
        fflush(stdout);
        (void)!write(c[1], "x", 1);
        idle(0);
    }
    kids[nkids++] = k;
    (void)!read(c[0], &x, 1);
    printf("outside");
    qof(p);
    printf(" send:%s,", sq(p, RT, 1));
    printf("%s ", sq(p, RT, 1));
}
/* None at all, as what else root has queued on the machine counts too. */
CASE(ns_root_made) {
    char b[64];
    int p[2], q[2];
    char c;
    (void)!pipe(p);
    (void)!pipe(q);
    prctl(PR_SET_DUMPABLE, 1);
    siglimit(0, 0, 100);
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        unshare(CLONE_NEWUSER);
        (void)!write(p[1], "x", 1);
        (void)!read(q[0], &c, 1);
        printf("setresuid:%s ", en(rset(1000, 1000)));
        block();
        siglimit(0, 50, 100);
        printf("raised:n=%d ", fill(9));
        fflush(stdout);
        _exit(0);
    }
    (void)!read(p[0], &c, 1);
    snprintf(b, 64, "/proc/%d/uid_map", k);
    char m[64];
    snprintf(m, 64, "0 0 1\n1000 %d 1\n", u);
    put(b, m);
    fflush(stdout);
    (void)!write(q[1], "x", 1);
    waitpid(k, 0, 0);
}
CASE(handler) {
    full(u, 3);
    signal(RT, on);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, RT);
    sigprocmask(SIG_UNBLOCK, &s, 0);
    printf("handled=%d ", handled);
    printf("q=%d ", sigq());
}
CASE(two_kills) {
    become(u);
    block();
    siglimit(0, 9, 100);
    kill(getpid(), SIGUSR1);
    printf("one:q=%d ", sigq());
    kill(getpid(), SIGUSR1);
    printf("two:q=%d ", sigq());
    kill(getpid(), RT);
    kill(getpid(), RT);
    printf("rt_two:q=%d ", sigq());
    syscall(SYS_tgkill, getpid(), getpid(), SIGUSR1);
    printf("to_thread:q=%d ", sigq());
}
CASE(user_std_over) {
    full(u, 2);
    siglimit(0, 0, 100);
    printf("std:%s ", kl(getpid(), SIGUSR1));
    printf("q=%d ", sigq());
    printf("std2:%s ", kl(getpid(), SIGUSR2));
    printf("q=%d ", sigq());
    take(SIGUSR1);
}
CASE(self_stop) {
    full(u, 2);
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        block();
        idle(0);
    }
    usleep(30000);
    kill(p, SIGTSTP);
    kill(p, SIGCONT);
    printf("child_blocked_stop_cont:q=%d ", sigq());
}
CASE(root_queue_unlimited_receiver) {
    (void)u;
    int v = next_uid + 5000;
    pid_t p = target(v, v, 0);
    printf("queue_std:%s ", sq(p, SIGUSR1, 1));
    printf("queue_rt:%s ", sq(p, RT, 1));
    printf("kill_rt:%s ", kl(p, RT));
    qof(p);
}
CASE(timer_limits_of_caller) {
    become(u);
    block();
    siglimit(0, 1, 100);
    timer_t t;
    printf("first:%s ", en(mk(&t, SIGEV_SIGNAL, RT)));
    siglimit(0, 0, 100);
    arm(t);
    take(RT);
    arm(t);
    take(RT);
    printf("q=%d ", sigq());
}
CASE(timer_ignored) {
    become(u);
    block();
    siglimit(0, 1, 100);
    signal(RT, SIG_IGN);
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, RT);
    sigprocmask(SIG_UNBLOCK, &s, 0);
    arm(t);
    printf("q=%d ", sigq());
    syscall(SYS_timer_delete, idof(t));
    printf("deleted:q=%d ", sigq());
}
CASE(timer_thread_and_user) {
    int v = next_uid + 7000;
    siglimit(0, 5, 100);
    rset(u, 0);
    block();
    timer_t t;
    mk(&t, SIGEV_SIGNAL, RT);
    printf("q=%d ", sigq());
    syscall(SYS_setresuid, v, 0, 0);
    printf("changed:q=%d ", sigq());
    pid_t p = target(u, u, 5);
    printf("old");
    qof(p);
    syscall(SYS_timer_delete, idof(t));
    printf(" deleted");
    qof(p);
}
CASE(bare_first) {
    full(u, 2);
    printf("bare:%s ", kl(getpid(), RT + 1));
    siglimit(0, 5, 100);
    printf("queued:%s ", sq(getpid(), RT + 1, 6));
    printf("q=%d ", sigq());
    take(RT + 1);
    take(RT + 1);
}
CASE(bare_second) {
    full(u, 2);
    siglimit(0, 3, 100);
    printf("queued:%s ", sq(getpid(), RT + 1, 6));
    printf("bare:%s ", kl(getpid(), RT + 1));
    printf("q=%d ", sigq());
    take(RT + 1);
    take(RT + 1);
}
CASE(both_ways) {
    full(u, 2);
    printf("process:%s ", kl(getpid(), RT + 1));
    printf("thread:%s ", en(raw(RT + 1, 0, 1)));
    take(RT + 1);
    take(RT + 1);
}
CASE(thread_pending_exits) {
    pid_t p = target(u, u, 9);
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        become(u);
        block();
        syscall(SYS_tgkill, getpid(), getpid(), RT);
        syscall(SYS_tgkill, getpid(), getpid(), SIGUSR1);
        timer_t t;
        mk(&t, SIGEV_SIGNAL, RT);
        printf("ending:q=%d ", sigq());
        fflush(stdout);
        _exit(0);
    }
    siginfo_t si;
    waitid(P_PID, k, &si, WEXITED | WNOWAIT);
    printf("zombie");
    qof(p);
    /* Not a matter of when it is read. */
    usleep(20000);
    printf(" later");
    qof(p);
    /* Nothing is queued for it any more, though each call succeeds. */
    siginfo_t i;
    memset(&i, 0, sizeof i);
    i.si_code = SI_QUEUE;
    printf(" tgkill:%s", syscall(SYS_tgkill, k, k, RT) ? en(errno) : "ok");
    printf(" tkill:%s", syscall(SYS_tkill, k, RT) ? en(errno) : "ok");
    long r = syscall(SYS_rt_tgsigqueueinfo, k, k, RT, &i);
    printf(" queue:%s", r ? en(errno) : "ok");
    qof(p);
    waitpid(k, 0, 0);
    printf(" reaped");
    qof(p);
}
/* The same of a leader whose process goes on, from its other thread. */
static void *outlives(void *leader) {
    pthread_join(*(pthread_t *)leader, NULL);
    pid_t p = getpid();
    printf("ended:q=%d ", sigq());
    printf("tgkill:%s ", syscall(SYS_tgkill, p, p, RT) ? en(errno) : "ok");
    printf("tkill:%s ", syscall(SYS_tkill, p, RT) ? en(errno) : "ok");
    printf("queue:%s ", en(raw(RT, SI_QUEUE, 1)));
    printf("q=%d ", sigq());
    printf("process:%s ", kl(p, RT));
    printf("q=%d", sigq());
    fflush(stdout);
    _exit(0);
}
CASE(leader_ended) {
    fflush(stdout);
    pid_t k = fork();
    if (!k) {
        static pthread_t leader;
        pthread_t other;
        leader = pthread_self();
        become(u);
        block();
        syscall(SYS_tgkill, getpid(), getpid(), RT);
        kill(getpid(), RT);
        printf("before:q=%d ", sigq());
        pthread_create(&other, NULL, outlives, &leader);
        pthread_exit(NULL);
    }
    waitpid(k, 0, 0);
}
/* A thread's own SIGPIPE goes with it. */
static void *breaks(void *a) {
    (void)a;
    int p[2];
    (void)!pipe(p);
    close(p[0]);
    printf("write:%s ", write(p[1], "x", 1) < 0 && errno == EPIPE ? "EPIPE" : "?");
    printf("q=%d ", sigq());
    return NULL;
}
CASE(pipe_thread_exits) {
    become(u);
    block();
    pthread_t t;
    pthread_create(&t, NULL, breaks, NULL);
    pthread_join(t, NULL);
    usleep(20000);
    printf("ended:q=%d ", sigq());
    take(SIGPIPE);
}
/* A thread whose real user is not its leader's: what the kernel sends the
   process through it counts for it. */
static int thread_user;
static void *burns(void *a) {
    (void)a;
    sigset_t s;
    time_t end = time(NULL) + 10;
    syscall(SYS_setresuid, thread_user, 0, 0);
    struct itimerval i = {.it_value = {0, 20000}};
    setitimer(ITIMER_PROF, &i, 0);
    do sigpending(&s);
    while (!sigismember(&s, SIGPROF) && time(NULL) < end);
    return NULL;
}
CASE(cpu_timer_runner) {
    pid_t p = target(u, u, 9);
    block();
    thread_user = u;
    pthread_t t;
    pthread_create(&t, NULL, burns, NULL);
    pthread_join(t, NULL);
    printf("thread's");
    qof(p);
}
static void *makes(void *a) {
    (void)a;
    syscall(SYS_setresuid, thread_user, 0, 0);
    fflush(stdout);
    pid_t k = fork();
    if (!k) _exit(0);
    siginfo_t si;
    waitid(P_PID, k, &si, WEXITED | WNOWAIT);
    usleep(20000);
    return NULL;
}
CASE(child_of_thread) {
    pid_t p = target(u, u, 9);
    block();
    thread_user = u;
    pthread_t t;
    pthread_create(&t, NULL, makes, NULL);
    pthread_join(t, NULL);
    printf("thread's");
    qof(p);
}
CASE(group) {
    pid_t p = target(u, u, 1);
    pid_t q = target(u, u, 9);
    setpgid(p, p);
    setpgid(q, p);
    printf("fill:%s ", sq(p, RT, 1));
    printf("group:%s ", kl(-p, RT + 1));
    qof(q);
    printf(" std:%s ", kl(-p, SIGUSR1));
    qof(q);
}
static const struct row {
    const char *name;
    void (*run)(int);
} signals[] = {{"at_limit", at_limit},
               {"kill_standard", kill_standard},
               {"kill_realtime", kill_realtime},
               {"tgkill_both", tgkill_both},
               {"queue_standard", queue_standard},
               {"queue_pending", queue_pending},
               {"stop_twice", stop_twice},
               {"raw_codes", raw_codes},
               {"signal_zero", signal_zero},
               {"ignored", ignored},
               {"pidfd", pidfd},
               {"child", child},
               {"itimer", itimer},
               {"fault", fault},
               {"pipe_signal", pipe_signal},
               {"fasync", fasync},
               {"mq", mq},
               {"stop_kill", stop_kill},
               {"sender_receiver", sender_receiver},
               {"effective", effective},
               {"cap_resource", cap_resource},
               {"changes_user", changes_user},
               {"exits", exits},
               {"exec_keeps", exec_keeps},
               {"lowered", lowered},
               {"infinity", infinity},
               {"signalfd_takes", signalfd_takes},
               {"ignoring_drops", ignoring_drops},
               {"handler", handler},
               {"two_kills", two_kills},
               {"user_std_over", user_std_over},
               {"self_stop", self_stop},
               {"root_queue_unlimited_receiver", root_queue_unlimited_receiver},
               {"bare_first", bare_first},
               {"bare_second", bare_second},
               {"both_ways", both_ways},
               {"thread_pending_exits", thread_pending_exits},
               {"leader_ended", leader_ended},
               {"group", group},
               {"pipe_thread_exits", pipe_thread_exits},
               {"cpu_timer_runner", cpu_timer_runner},
               {"child_of_thread", child_of_thread}},
  timers_rows[] = {{"timers", timers},
                   {"timer_none", timer_none},
                   {"timer_fires_full", timer_fires_full},
                   {"timer_deleted_pending", timer_deleted_pending},
                   {"timer_exec", timer_exec},
                   {"timer_limits_of_caller", timer_limits_of_caller},
                   {"timer_ignored", timer_ignored},
                   {"timer_thread_and_user", timer_thread_and_user},
                   {"timer_exec_pending", timer_exec_pending},
                   {"timers_beside_handler", timers_beside_handler},
                   {"timer_after_bare", timer_after_bare},
                   {"directed_timers", directed_timers},
                   {"timer_id_again", timer_id_again},
                   {"cpu_timer_again", cpu_timer_again},
                   {"broken_pipe_beside", broken_pipe_beside},
                   {"timer_set_again", timer_set_again}},
  process_rows[] = {{"process_table", process_table}}, thread_rows[] = {{"thread_table", thread_table}},
  namespaces[] = {{"ns_inside", ns_inside}, {"ns_outside_sees", ns_outside_sees}, {"ns_root_made", ns_root_made}};
#define MODE(name, rows, uid) {name, rows, sizeof rows / sizeof *rows, uid}
static const struct {
    const char *name;
    const struct row *rows;
    size_t count;
    int uid;
} modes[] = {MODE("sigpending-signals", signals, 40000), MODE("sigpending-timers", timers_rows, 41000),
             MODE("sigpending-namespace", namespaces, 42000),
             MODE("sigpending-process-timers", process_rows, 43000),
             MODE("sigpending-thread-timers", thread_rows, 44000)};

static void row(const struct row *row) {
    printf("%s: ", row->name);
    fflush(stdout);
    next_uid++;
    pid_t p = fork();
    if (p == 0) {
        setpgid(0, 0);
        alarm(20);
        row->run(next_uid);
        fflush(stdout);
        reap();
        _exit(0);
    }
    int status = 0;
    waitpid(p, &status, 0);
    kill(-p, SIGKILL);
    if (WIFSIGNALED(status)) printf("[signal %d]", WTERMSIG(status));
    printf("\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    /* The program the rows run. */
    if (!strcmp(mode, "ran")) {
        printf("ran q=%d ", sigq());
        return 0;
    }
    if (!strncmp(mode, "left-", 5)) {
        take_all(strcmp(mode, "left-standard") ? RT : SIGUSR1);
        printf(" q=%d", sigq());
        return 0;
    }
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) {
        if (strcmp(mode, modes[i].name)) continue;
        next_uid = modes[i].uid;
        for (size_t r = 0; r < modes[i].count; r++) row(&modes[i].rows[r]);
        return 0;
    }
    return 2;
}
