/* Which children a wait takes by the signal their exit sends.
 *
 * A wait without __WCLONE or __WALL takes only a child whose exit sends
 * SIGCHLD, one with __WCLONE only the others, and one with __WALL either. A
 * child the waiter traces is taken whatever its signal, and one that runs a
 * program or is adopted sends SIGCHLD from then on. No wait takes a thread
 * that does not lead its process.
 *
 * The exit-signal case: what a child's exit sends its parent, the signal clone
 * named or none, with the siginfo SIGCHLD would have. It is SIGCHLD after all
 * when the parent has run a program since, and only SIGCHLD's action decides
 * whether the child is reaped at once.
 *
 * A wait that should not have slept ends as the harness stops the case, which
 * then fails; every child dies with the one that made it. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef P_PIDFD
#define P_PIDFD 3
#endif
#define PIDFD_THREAD_FLAG 0x80

static const struct {
    const char *name;
    int options;
} kinds[] = {
    {"plain", 0}, {"clone", __WCLONE}, {"all", __WALL}, {"both", __WALL | __WCLONE}};
#define KINDS 4

/* A child whose exit sends `number`: it ends with `code` once `gate` closes. */
static int gate[2];
static pid_t make(int number, int code) {
    fflush(stdout);
    if (pipe(gate)) _exit(80);
    pid_t pid = syscall(SYS_clone, number, 0, 0, 0, 0);
    if (pid == 0) {
        char byte;
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(gate[1]);
        if (read(gate[0], &byte, 1) < 0) _exit(81);
        _exit(code);
    }
    close(gate[0]);
    return pid;
}

/* What each kind of wait for `which` finds, none of them taking it: 1 an
 * event, 0 none yet, or the error. */
static void look(const char *name, idtype_t type, id_t which, int events) {
    printf("%s", name);
    for (int i = 0; i < KINDS; i++) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        int r = waitid(type, which, &info, events | WNOHANG | WNOWAIT | kinds[i].options);
        printf(" %s=%d", kinds[i].name, r ? -errno : info.si_pid != 0);
    }
    printf("\n");
}

/* Ends the child and waits until it has, taking nothing. */
static void end(pid_t pid) {
    siginfo_t info;
    close(gate[1]);
    if (waitid(P_PID, pid, &info, WEXITED | WNOWAIT | __WALL)) _exit(82);
}

static void take(const char *name, pid_t pid, pid_t expected, int options) {
    int status = 0;
    pid_t got = waitpid(pid, &status, options);
    printf("%s=%d status=%#x\n", name, got == expected ? 1 : got < 0 ? -errno : got, status);
}

static void by_signal(const char *name, int number) {
    char line[64];
    pid_t pid = make(number, 7);
    snprintf(line, sizeof line, "%s alive", name);
    look(line, P_PID, pid, WEXITED);
    kill(pid, SIGSTOP);
    siginfo_t info;
    if (waitid(P_PID, pid, &info, WSTOPPED | WNOWAIT | __WALL)) _exit(83);
    snprintf(line, sizeof line, "%s stopped", name);
    look(line, P_PID, pid, WSTOPPED);
    kill(pid, SIGCONT);
    end(pid);
    snprintf(line, sizeof line, "%s ended", name);
    look(line, P_PID, pid, WEXITED);
    snprintf(line, sizeof line, "%s group", name);
    look(line, P_PGID, getpgrp(), WEXITED);
    /* These sleep when they find a child that has not ended. */
    snprintf(line, sizeof line, "%s wrong", name);
    take(line, pid, pid, number == SIGCHLD ? __WCLONE : 0);
    snprintf(line, sizeof line, "%s right", name);
    take(line, pid, pid, number == SIGCHLD ? 0 : __WCLONE);
}

/* One child of each sort: each wait for any child takes its own. */
static void any(void) {
    pid_t usual = make(SIGCHLD, 1);
    end(usual);
    pid_t other = make(0, 2);
    end(other);
    look("any", P_ALL, 0, WEXITED);
    take("any clone", -1, other, __WCLONE);
    look("any usual left", P_ALL, 0, WEXITED);
    take("any clone again", -1, other, __WCLONE);
    take("any plain", -1, usual, 0);
    take("any none", -1, usual, __WALL);
}

static void runs_program(void) {
    int ready[2], leave[2];
    char from[16], to[16], byte;
    if (pipe(ready) || pipe(leave)) _exit(84);
    snprintf(from, sizeof from, "%d", leave[0]);
    snprintf(to, sizeof to, "%d", ready[1]);
    fflush(stdout);
    pid_t pid = syscall(SYS_clone, 0, 0, 0, 0, 0);
    if (pid == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        close(leave[1]);
        execl("/proc/self/exe", "wait-clone", "wait-clone-program", from, to, NULL);
        _exit(85);
    }
    if (read(ready[0], &byte, 1) != 1) _exit(86);
    look("program", P_PID, pid, WEXITED);
    close(leave[1]);
    take("program taken", pid, pid, 0);
    close(leave[0]);
    close(ready[0]);
    close(ready[1]);
}

static void adopted(void) {
    int tell[2];
    pid_t orphan;
    if (pipe(tell)) _exit(87);
    prctl(PR_SET_CHILD_SUBREAPER, 1);
    fflush(stdout);
    pid_t middle = fork();
    if (middle == 0) {
        orphan = syscall(SYS_clone, 0, 0, 0, 0, 0);
        if (orphan == 0) _exit(9);
        if (write(tell[1], &orphan, sizeof orphan) != sizeof orphan) _exit(88);
        _exit(0);
    }
    if (read(tell[0], &orphan, sizeof orphan) != sizeof orphan) _exit(89);
    take("adopter's child", middle, middle, 0);
    take("adopted", orphan, orphan, 0);
    prctl(PR_SET_CHILD_SUBREAPER, 0);
}

static void traced(void) {
    pid_t pid = make(0, 4);
    printf("seize=%ld\n", ptrace(PTRACE_SEIZE, pid, 0, 0));
    look("traced alive", P_PID, pid, WEXITED);
    end(pid);
    look("traced ended", P_PID, pid, WEXITED);
    take("traced taken", pid, pid, 0);
}

static int thread_tell[2];
static void *thread_body(void *unused) {
    pid_t tid = syscall(SYS_gettid);
    if (write(thread_tell[1], &tid, sizeof tid) != sizeof tid) _exit(90);
    for (;;) pause();
    return unused;
}
static void thread_of_child(void) {
    pid_t tid;
    if (pipe(thread_tell)) _exit(91);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        pthread_t thread;
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (pthread_create(&thread, NULL, thread_body, NULL)) _exit(92);
        for (;;) pause();
    }
    if (read(thread_tell[0], &tid, sizeof tid) != sizeof tid) _exit(93);
    int pidfd = syscall(SYS_pidfd_open, tid, PIDFD_THREAD_FLAG);
    look("thread", P_PID, tid, WEXITED);
    look("thread pidfd", P_PIDFD, pidfd, WEXITED);
    /* These would sleep until the thread is gone, if they took it. */
    take("thread wait all", tid, tid, __WALL);
    take("thread wait clone", tid, tid, __WCLONE);
    kill(pid, SIGKILL);
    take("thread's process", pid, pid, 0);
    close(pidfd);
}

/* The signal of `set` that comes within 10 s, as the child's exit sent it. */
static void told(const char *name, const sigset_t *set, pid_t pid) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    int got = sigtimedwait(set, &info, &(struct timespec){10, 0});
    if (got < 0) got = -errno;
    uid_t own = getuid();
    printf("%s: signal=%d code=%d child=%d uid=%d status=%d\n", name, got, info.si_code,
           info.si_pid == pid, info.si_uid == own, info.si_status);
}
static void none_left(const char *name) {
    sigset_t pending;
    sigpending(&pending);
    printf("%s left:", name);
    for (int i = 1; i < 65; i++)
        if (sigismember(&pending, i) == 1) printf(" %d", i);
    printf("\n");
}

/* One signalfd record of a child's exit by `number`, whose fields go by the
 * signal and the code. */
static void by_signalfd(const char *name, int number, const sigset_t *set) {
    struct signalfd_siginfo record;
    memset(&record, 0, sizeof record);
    int fd = signalfd(-1, set, SFD_NONBLOCK);
    pid_t pid = make(number, 6);
    end(pid);
    long n = read(fd, &record, sizeof record);
    printf("%s signalfd: read=%ld signo=%u code=%d pid=%d status=%d band=%d fd=%d addr=%d\n", name,
           n < 0 ? -errno : n, record.ssi_signo, record.ssi_code, record.ssi_pid == (uint32_t)pid,
           record.ssi_status, record.ssi_band == (uint32_t)pid, record.ssi_fd,
           (uint32_t)record.ssi_addr == (uint32_t)pid);
    waitpid(pid, NULL, __WALL);
    close(fd);
}

/* A process whose child's exit sends it `number`, which it does not block:
 * how it ends. */
static void fatal(const char *name, int number) {
    int status = 0;
    fflush(stdout);
    pid_t parent = fork();
    if (parent == 0) {
        sigset_t empty;
        sigemptyset(&empty);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        make(number, 0);
        close(gate[1]);
        for (;;) pause();
    }
    waitpid(parent, &status, 0);
    printf("%s=%#x\n", name, status);
}

/* The child is made before its parent runs this program again. */
static void across_exec(void) {
    char pid_text[16], fd_text[16];
    fflush(stdout);
    pid_t parent = fork();
    if (parent == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        snprintf(pid_text, sizeof pid_text, "%d", make(SIGUSR1, 5));
        snprintf(fd_text, sizeof fd_text, "%d", gate[1]);
        execl("/proc/self/exe", "wait-clone", "exit-signal-after", pid_text, fd_text, NULL);
        _exit(95);
    }
    int status = 0;
    waitpid(parent, &status, 0);
    printf("after exec status=%#x\n", status);
}

static int exit_signal_case(void) {
    static const struct {
        const char *name;
        int number;
    } each[] = {{"chld", SIGCHLD}, {"usr1", SIGUSR1}, {"segv", SIGSEGV}, {"rt", 40}};
    sigset_t set;
    sigfillset(&set);
    sigprocmask(SIG_BLOCK, &set, NULL);
    for (unsigned i = 0; i < sizeof each / sizeof *each; i++) {
        char line[32];
        pid_t pid = make(each[i].number, 7);
        end(pid);
        told(each[i].name, &set, pid);
        waitpid(pid, NULL, __WALL);
        snprintf(line, sizeof line, "%s killed", each[i].name);
        pid = make(each[i].number, 7);
        int held = gate[1];
        kill(pid, SIGTERM);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, __WALL);
        close(held);
        told(line, &set, pid);
        none_left(each[i].name);
        by_signalfd(each[i].name, each[i].number, &set);
    }
    pid_t pid = make(0, 7);
    end(pid);
    none_left("none");
    waitpid(pid, NULL, __WALL);
    /* A stop always tells by SIGCHLD. */
    pid = make(SIGUSR1, 7);
    kill(pid, SIGSTOP);
    told("stopped", &set, pid);
    kill(pid, SIGCONT);
    told("continued", &set, pid);
    end(pid);
    told("ended", &set, pid);
    waitpid(pid, NULL, __WALL);
    /* Ignoring SIGCHLD reaps no child that sends another, and ignoring that
     * other signal reaps none either. */
    signal(SIGCHLD, SIG_IGN);
    pid = make(SIGUSR1, 8);
    end(pid);
    told("chld ignored", &set, pid);
    take("chld ignored wait", pid, pid, __WCLONE);
    signal(SIGCHLD, SIG_DFL);
    signal(SIGUSR1, SIG_IGN);
    pid = make(SIGUSR1, 9);
    end(pid);
    take("usr1 ignored wait", pid, pid, __WCLONE);
    signal(SIGUSR1, SIG_DFL);
    across_exec();
    fatal("term", SIGTERM);
    fatal("kill", SIGKILL);
    return 0;
}
static int exit_signal_after(const char *pid_text, const char *fd_text) {
    sigset_t set;
    sigfillset(&set);
    sscanf(fd_text, "%d", &gate[1]);
    int pid = 0;
    sscanf(pid_text, "%d", &pid);
    end(pid);
    told("after exec", &set, pid);
    take("after exec plain", pid, pid, 0);
    take("after exec clone", pid, pid, __WCLONE);
    none_left("after exec");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "exit-signal-after"))
        return exit_signal_after(argv[2], argv[3]);
    if (argc > 1 && !strcmp(argv[1], "exit-signal")) return exit_signal_case();
    if (argc == 4 && !strcmp(argv[1], "wait-clone-program")) {
        char byte;
        int from = 0, to = 0;
        sscanf(argv[2], "%d", &from);
        sscanf(argv[3], "%d", &to);
        if (write(to, "x", 1) != 1 || read(from, &byte, 1) < 0) return 94;
        return 3;
    }
    signal(SIGUSR1, SIG_IGN);
    by_signal("chld", SIGCHLD);
    by_signal("none", 0);
    by_signal("usr1", SIGUSR1);
    any();
    runs_program();
    adopted();
    traced();
    thread_of_child();
    return 0;
}
