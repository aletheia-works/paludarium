/* What pidfd_send_signal answers for a pidfd of a task in the caller's PID
   namespace, in one below it and outside both, of one that is gone and whose
   ID the caller has, and of one not reaped yet, compared with Linux: which of
   its checks comes first, and which signals come. PIDFD_SELF_THREAD and
   PIDFD_SELF_THREAD_GROUP name the caller itself. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREAD 0x80 /* PIDFD_THREAD */

static int open_pidfd(pid_t pid, int flags) {
    return syscall(434 /* pidfd_open */, pid, flags);
}
static int send(int pidfd, int number, void *info, unsigned flags) {
    return syscall(424 /* pidfd_send_signal */, pidfd, number, info, flags) ? -errno : 0;
}
static pid_t make(unsigned long flags) {
    return syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
}
/* Whether SIGUSR1, which every process here blocks, waits, and takes it. */
static int came(void) {
    sigset_t set;
    struct timespec none = {0, 0};
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    return sigtimedwait(&set, NULL, &none) == SIGUSR1;
}

static void ask(const char *whom, int pidfd) {
    siginfo_t queued, killed;
    memset(&queued, 0, sizeof queued);
    queued.si_signo = SIGUSR1;
    queued.si_code = SI_QUEUE;
    killed = queued;
    killed.si_code = SI_USER;
    printf("%s: 0 gives %d", whom, send(pidfd, 0, NULL, 0));
    printf(", 10 %d", send(pidfd, SIGUSR1, NULL, 0));
    printf(", queued %d", send(pidfd, SIGUSR1, &queued, 0));
    printf(", as kill's %d", send(pidfd, SIGUSR1, &killed, 0));
    printf(", unreadable %d", send(pidfd, SIGUSR1, (void *)8, 0));
    printf(", 65 %d", send(pidfd, 65, NULL, 0));
    printf(", an unknown flag %d\n", send(pidfd, 0, NULL, 8));
    printf("%s: to the thread %d", whom, send(pidfd, SIGUSR1, NULL, 1));
    printf(", the process %d", send(pidfd, SIGUSR1, NULL, 2));
    printf(", its group %d\n", send(pidfd, SIGUSR1, NULL, 4));
}

/* A process that says whether the signal came once `go` ends. */
static pid_t target(const char *name, unsigned long flags, int go[2]) {
    fflush(stdout);
    pid_t pid = make(flags);
    if (!pid) {
        char byte;
        setpgid(0, 0);
        close(go[1]);
        if (read(go[0], &byte, 1)) _exit(1);
        printf("%s: a signal %s\n", name, came() ? "came" : "did not come");
        fflush(stdout);
        _exit(0);
    }
    setpgid(pid, pid);
    return pid;
}
static void finish(pid_t pid, int go[2]) {
    int status = -1;
    fflush(stdout);
    close(go[0]);
    close(go[1]);
    waitpid(pid, &status, 0);
    if (status) printf("ended with %#x\n", status);
}

/* Signals with a siginfo to a process that may have none waiting. */
static void full(const char *whom, pid_t pid, int pidfd) {
    int number = SIGRTMIN + 1;
    siginfo_t info;
    memset(&info, 0, sizeof info);
    info.si_signo = number;
    info.si_code = SI_QUEUE;
    printf("%s: queued %d", whom, send(pidfd, number, &info, 0));
    printf(", to the thread %d", send(pidfd, number, &info, 1));
    printf(", the process %d", send(pidfd, number, &info, 2));
    printf(", its group %d", send(pidfd, number, &info, 4));
    printf(", by its ID %d",
           syscall(SYS_rt_sigqueueinfo, pid, number, &info) ? -errno : 0);
    printf(", 0 gives %d", send(pidfd, 0, NULL, 0));
    printf(", 65 %d\n", send(pidfd, 65, NULL, 0));
}
static void limited(void) {
    int go[2], ready[2];
    char byte;
    siginfo_t ended;
    if (pipe(go) || pipe(ready)) return;
    fflush(stdout);
    pid_t pid = make(0);
    if (!pid) {
        struct rlimit none = {0, 0};
        sigset_t all;
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, NULL);
        setpgid(0, 0);
        close(go[1]);
        if (setrlimit(RLIMIT_SIGPENDING, &none)) _exit(1);
        close(ready[0]);
        close(ready[1]);
        _exit(read(go[0], &byte, 1) != 0);
    }
    close(ready[1]);
    if (read(ready[0], &byte, 1)) return;
    int pidfd = open_pidfd(pid, 0);
    full("no room", pid, pidfd);
    fflush(stdout);
    close(go[0]);
    close(go[1]);
    memset(&ended, 0, sizeof ended);
    waitid(P_PID, pid, &ended, WEXITED | WNOWAIT);
    printf("ended with %d\n", ended.si_status);
    full("no room and not reaped", pid, pidfd);
    waitpid(pid, NULL, 0);
    full("no room and reaped", pid, pidfd);
    close(ready[0]);
    close(pidfd);
}
/* A process with the ID of one that is gone, which `pidfd` names. */
static void again(void) {
    /* struct clone_args, up to set_tid_size. */
    unsigned long args[10] = {0};
    fflush(stdout);
    pid_t pid = make(0);
    if (!pid) _exit(0);
    int pidfd = open_pidfd(pid, THREAD);
    waitpid(pid, NULL, 0);
    args[4] = SIGCHLD;
    args[8] = (unsigned long)&pid;
    args[9] = 1;
    int status = -1;
    pid_t child = syscall(435 /* clone3 */, args, sizeof args);
    if (!child) {
        printf("with its ID: %d\n", getpid() == pid);
        ask("with its ID", pidfd);
        printf("with its ID: a signal %s\n", came() ? "came" : "did not come");
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, &status, 0);
    printf("it ended with %#x\n", status);
    close(pidfd);
}

static int inner(int outer, int thread, int gone) {
    int go[2];
    ask("outside", outer);
    ask("outside, a thread's", thread);
    ask("outside and reaped", gone);

    if (pipe(go)) return 1;
    pid_t pid = target("in the namespace", 0, go);
    int pidfd = open_pidfd(pid, 0);
    ask("in the namespace", pidfd);
    finish(pid, go);
    ask("in the namespace and reaped", pidfd);

    if (pipe(go)) return 1;
    pid = target("below", CLONE_NEWPID, go);
    pidfd = open_pidfd(pid, 0);
    ask("below", pidfd);
    finish(pid, go);
    ask("below and reaped", pidfd);

    limited();

    pidfd = open_pidfd(getpid(), 0);
    printf("itself: 0 gives %d", send(pidfd, 0, NULL, 0));
    printf(", 10 %d", send(pidfd, SIGUSR1, NULL, 0));
    printf(", came %d\n", came());
    for (int self = -10000; self >= -10001; self--) {
        printf("%d: 0 gives %d", self, send(self, 0, NULL, 0));
        printf(", 10 %d", send(self, SIGUSR1, NULL, 0));
        printf(", came %d\n", came());
    }
    printf("no pidfd: %d", send(1, 0, NULL, 0));
    printf(", closed %d\n", send(99, 0, NULL, 0));
    fflush(stdout);
    return 0;
}

int main(void) {
    sigset_t set;
    int status;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    setpgid(0, 0);

    again();
    pid_t pid = make(0);
    if (!pid) _exit(0);
    int gone = open_pidfd(pid, 0);
    waitpid(pid, NULL, 0);
    int outer = open_pidfd(getpid(), 0);
    int thread = open_pidfd(getpid(), THREAD);

    fflush(stdout);
    pid = make(CLONE_NEWPID);
    if (!pid) _exit(inner(outer, thread, gone));
    if (pid < 0) return 2;
    if (waitpid(pid, &status, 0) != pid || status) {
        printf("the namespace ended with %#x\n", status);
        return 3;
    }
    printf("outside: a signal %s\n", came() ? "came" : "did not come");

    /* One that makes its children a namespace stays in its own. */
    if (unshare(CLONE_NEWPID)) return 4;
    printf("after unshare: 0 gives %d", send(outer, 0, NULL, 0));
    printf(", 10 %d", send(outer, SIGUSR1, NULL, 0));
    printf(", came %d\n", came());
    printf("done\n");
    return 0;
}
