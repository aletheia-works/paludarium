/* Which children a wait takes by the signal their exit sends.
 *
 * A wait without __WCLONE or __WALL takes only a child whose exit sends
 * SIGCHLD, one with __WCLONE only the others, and one with __WALL either. A
 * child the waiter traces is taken whatever its signal, and one that runs a
 * program or is adopted sends SIGCHLD from then on. No wait takes a thread
 * that does not lead its process.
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

int main(int argc, char **argv) {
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
