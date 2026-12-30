/* PTRACE_INTERRUPT and PTRACE_LISTEN: an interrupt that comes in a stop that
   then listens does not end it; the next one does, and one stop follows. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PTRACE_SEIZE
#define PTRACE_SEIZE 0x4206
#endif
#ifndef PTRACE_INTERRUPT
#define PTRACE_INTERRUPT 0x4207
#endif
#ifndef PTRACE_LISTEN
#define PTRACE_LISTEN 0x4208
#endif
#define EVENT_STOP 128

/* A stop that was to come did not. */
static int lost;

static void fail(const char *what) {
    printf("failed: %s (%d)\n", what, errno);
    exit(1);
}
static void must(long result, const char *what) {
    if (result) fail(what);
}
/* The tracee's next stop or end, which is to come: -1 after 10 s without. */
static int next(pid_t pid) {
    struct timespec from, now;
    int status;
    clock_gettime(CLOCK_MONOTONIC, &from);
    for (;;) {
        if (waitpid(pid, &status, WNOHANG | __WALL) == pid) return status;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - from.tv_sec > 10) return -1;
        usleep(200);
    }
}
static const char *names(int status, char *text) {
    if (status == -1) return "none";
    if (WIFEXITED(status)) {
        sprintf(text, "exited %d", WEXITSTATUS(status));
    } else if (WIFSIGNALED(status)) {
        sprintf(text, "killed by %d", WTERMSIG(status));
    } else {
        int signal = WSTOPSIG(status), event = status >> 16;
        if (event == EVENT_STOP)
            sprintf(text, "PTRACE_EVENT_STOP with %d", signal);
        else if (event)
            sprintf(text, "event %d", event);
        else if (signal == (SIGTRAP | 0x80))
            sprintf(text, "syscall stop");
        else
            sprintf(text, "signal %d", signal);
    }
    return text;
}
static int is_event_stop(int status) {
    return status != -1 && WIFSTOPPED(status) && status >> 16 == EVENT_STOP;
}
static void seize(pid_t pid, long options) {
    must(ptrace(PTRACE_SEIZE, pid, 0, options | PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD),
         "PTRACE_SEIZE");
    must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    if (!is_event_stop(next(pid))) fail("no first stop");
}
static void end(pid_t pid) {
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, __WALL) == -1 && errno == EINTR) {
    }
}
/* The tracee's stop or end 100 ms on, where none is right. */
static int soon(pid_t pid) {
    int status;
    usleep(100000);
    return waitpid(pid, &status, WNOHANG | __WALL) == pid ? status : -1;
}
/* An interrupt in a stop that then listens does not end it; the next does,
   and one stop follows for both. */
static void listen_row(void) {
    char text[48];
    pid_t pid = fork();
    if (pid == 0)
        for (;;) syscall(SYS_pause);
    seize(pid, 0);
    must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    must(ptrace(PTRACE_LISTEN, pid, 0, 0), "PTRACE_LISTEN");
    int status = soon(pid);
    printf("in a stop that then listens: %s", names(status, text));
    must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    status = next(pid);
    printf(", after a second: %s", names(status, text));
    if (status == -1) lost = 1;
    if (status != -1 && WIFSTOPPED(status)) {
        must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        status = soon(pid);
        printf(", then %s", names(status, text));
    }
    printf("\n");
    end(pid);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    listen_row();
    puts(lost ? "a stop did not come" : "done");
    return lost;
}
