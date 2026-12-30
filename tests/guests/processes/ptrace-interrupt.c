/* PTRACE_INTERRUPT that comes while the tracee is in a stop of another kind.
   It is kept: the tracee stops for it (PTRACE_EVENT_STOP) once it goes on,
   unless a stop of another kind begins first, which takes it. The calls
   tried here, pause and a read of an empty pipe, end for it as for a signal
   and run again after the stop.
   One that comes in a stop that then listens does not end it.
   Each row says where the interrupt came, the stop that followed with rax,
   orig_rax and where rip is from the call's entry, how many more stops of
   those kinds came, whether the call ran again, and what it gave. */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/user.h>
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

enum { PAUSE, READ, CALLS };
static const char *const calls[] = {"pause", "read"};
enum {
    ENTRY,
    SECCOMP,
    PASSED,
    CANCELLED,
    TRAPPED,
    BOTH,
    TWICE,
    STEPPED,
    SIGNALLED,
    RAX,
    ORIG,
    LATE,
    KINDS
};
static const char *const kinds[] = {
    "in the entry stop",
    "in the seccomp stop",
    "in the stop of a signal passed on",
    "in the stop of a signal cancelled",
    "in the stop of a signal cancelled, a signal sent in its stop",
    "in the stop of a signal cancelled, another signal pending",
    "twice in the entry stop",
    "in the entry stop, on to the next syscall stop",
    "in the entry stop with a signal sent",
    "in the entry stop, rax written at its stop",
    "in the entry stop, orig_rax written at its stop",
    "just after the entry stop",
};
enum { LEAVE, FORKED, EXECED, EXITING, EVENTS };
static const char *const events[] = {"in the syscall exit stop", "in the fork event stop",
                                     "in the exec event stop", "in the exit event stop"};

struct shared {
    long gave;
    int error;
};
static struct shared *at;
static const char *self;
/* A stop that was to come did not: the rows left are not asked. */
static int lost;

static void handled(int n) { (void)n; }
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
/* Runs the tracee to the entry stop of call `number` (of `fd`, for a read). */
static struct user_regs_struct to_entry(pid_t pid, long number, int fd) {
    struct user_regs_struct regs;
    for (;;) {
        must(ptrace(PTRACE_SYSCALL, pid, 0, 0), "PTRACE_SYSCALL");
        int status = next(pid);
        if (status == -1 || !WIFSTOPPED(status)) fail("no entry stop");
        if (WSTOPSIG(status) != (SIGTRAP | 0x80)) continue;
        must(ptrace(PTRACE_GETREGS, pid, 0, &regs), "PTRACE_GETREGS");
        if ((long)regs.orig_rax == number && (long)regs.rax == -ENOSYS &&
            (number != SYS_read || (int)regs.rdi == fd))
            return regs;
    }
}
static void end(pid_t pid) {
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, __WALL) == -1 && errno == EINTR) {
    }
}
static void traces(long number) {
    /* The number is the first word of its data. */
    struct filter code[] = {{LOAD_WORD, 0, 0, 0},
                            {JUMP_EQUAL, 0, 1, (unsigned)number},
                            {RETURN, 0, 0, TRACE},
                            {RETURN, 0, 0, ALLOW}};
    struct program filter = {4, code};
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (prctl(PR_SET_SECCOMP, 2, &filter)) _exit(8);
}
static void acts(void) {
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = handled;
    sigaction(SIGUSR1, &action, NULL);
    sigaction(SIGUSR2, &action, NULL);
}

static void row(int call, int kind) {
    int go[2], data[2], status, more = 0, again = 0;
    long number = call == PAUSE ? SYS_pause : SYS_read;
    char byte = 0, text[48];
    struct user_regs_struct entry, regs;
    if (pipe(go) || pipe(data)) fail("pipe");
    at->gave = 99;
    at->error = 99;
    pid_t pid = fork();
    if (pid == 0) {
        acts();
        if (read(go[0], &byte, 1) != 1) _exit(9);
        if (kind == SECCOMP) traces(number);
        errno = 0;
        at->gave = call == PAUSE ? syscall(SYS_pause) : syscall(SYS_read, data[0], &byte, 1);
        at->error = errno;
        _exit(0);
    }
    seize(pid, PTRACE_O_TRACESECCOMP);
    if (write(go[1], &byte, 1) != 1) fail("write");
    entry = to_entry(pid, number, data[0]);
    printf("%s, %s:", calls[call], kinds[kind]);
    switch (kind) {
    case SECCOMP:
        must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        status = next(pid);
        if (status == -1 || status >> 16 != PTRACE_EVENT_SECCOMP) fail("no seccomp stop");
        break;
    case PASSED:
    case CANCELLED:
    case TRAPPED:
    case BOTH:
        must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        syscall(SYS_tkill, pid, SIGUSR1);
        status = next(pid);
        if (status == -1 || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGUSR1 || status >> 16)
            fail("no signal stop");
        if (kind == BOTH) syscall(SYS_tkill, pid, SIGUSR2);
        break;
    case SIGNALLED:
        syscall(SYS_tkill, pid, SIGUSR1);
        break;
    case LATE:
        must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        break;
    default:
        break;
    }
    must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    if (kind == TWICE) must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    if (kind != LATE)
        must(ptrace(kind == STEPPED ? PTRACE_SYSCALL : PTRACE_CONT, pid, 0,
                    kind == PASSED ? SIGUSR1 : 0),
             "resume");
    /* The stop that is to come. */
    status = next(pid);
    printf(" %s", names(status, text));
    if (status != -1 && WIFSTOPPED(status)) {
        must(ptrace(PTRACE_GETREGS, pid, 0, &regs), "PTRACE_GETREGS");
        if (kind == LATE) {
            /* Whether the call had begun to wait is not told. */
        } else if (regs.rip == (unsigned long)handled) {
            printf(", at the handler");
        } else {
            printf(", rax %ld, orig_rax %ld, rip %+ld", (long)regs.rax, (long)regs.orig_rax,
                   (long)(regs.rip - entry.rip));
        }
        if (kind == RAX) regs.rax = 77;
        if (kind == ORIG) regs.orig_rax = (unsigned long)-1;
        if (kind == RAX || kind == ORIG) must(ptrace(PTRACE_SETREGS, pid, 0, &regs), "SETREGS");
        if (kind == TRAPPED) syscall(SYS_tkill, pid, SIGUSR2);
        /* On by syscall stops, so that the call's entry tells that it runs
           again, where what ends it is sent; no stop of the kinds counted is
           right from here on, but the seccomp stop of a call that runs again. */
        for (int request = PTRACE_SYSCALL, signal = 0;;) {
            must(ptrace(request, pid, 0, signal), "resume");
            signal = 0;
            status = next(pid);
            if (status == -1 || !WIFSTOPPED(status)) break;
            int stopped = WSTOPSIG(status);
            if (status >> 16) {
                more++;
            } else if (stopped != (SIGTRAP | 0x80)) {
                signal = stopped;
                printf(", then signal %d", stopped);
                continue;
            } else if (!again) {
                must(ptrace(PTRACE_GETREGS, pid, 0, &regs), "PTRACE_GETREGS");
                if ((long)regs.orig_rax != number || (long)regs.rax != -ENOSYS ||
                    (number == SYS_read && (int)regs.rdi != data[0]))
                    continue;
                again = 1;
                request = PTRACE_CONT;
                if (call == PAUSE)
                    syscall(SYS_tkill, pid, SIGUSR2);
                else if (write(data[1], &byte, 1) != 1)
                    fail("write");
            }
        }
    }
    printf("; %d more, the call %s, gave %ld with %d, %s\n", more,
           again ? "ran again" : "did not run again", at->gave, at->error, names(status, text));
    if (status == -1) lost = 1;
    end(pid);
    close(go[0]);
    close(go[1]);
    close(data[0]);
    close(data[1]);
}

static void event_row(int kind) {
    int go[2], status;
    char byte = 0, text[48];
    struct user_regs_struct regs;
    unsigned long result = 0, child = 0;
    if (pipe(go)) fail("pipe");
    pid_t pid = fork();
    if (pid == 0) {
        if (read(go[0], &byte, 1) != 1) _exit(9);
        if (kind == LEAVE) syscall(SYS_getppid);
        if (kind == FORKED && fork() == 0) _exit(0);
        if (kind == EXECED) execl(self, self, "ptrace-interrupt-image", (char *)NULL);
        if (kind == EXITING) _exit(5);
        for (;;) syscall(SYS_pause);
    }
    seize(pid, PTRACE_O_TRACEFORK | PTRACE_O_TRACEEXEC | PTRACE_O_TRACEEXIT);
    if (write(go[1], &byte, 1) != 1) fail("write");
    printf("%s:", events[kind]);
    if (kind == LEAVE) {
        to_entry(pid, SYS_getppid, 0);
        must(ptrace(PTRACE_SYSCALL, pid, 0, 0), "PTRACE_SYSCALL");
        status = next(pid);
        if (status == -1 || !WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80))
            fail("no exit stop");
        must(ptrace(PTRACE_GETREGS, pid, 0, &regs), "PTRACE_GETREGS");
        result = regs.rax;
    } else {
        int event = kind == FORKED ? PTRACE_EVENT_FORK
                    : kind == EXECED ? PTRACE_EVENT_EXEC
                                     : PTRACE_EVENT_EXIT;
        must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
        status = next(pid);
        if (status == -1 || status >> 16 != event) fail("no event stop");
        if (kind == FORKED) must(ptrace(PTRACE_GETEVENTMSG, pid, 0, &child), "GETEVENTMSG");
    }
    must(ptrace(PTRACE_INTERRUPT, pid, 0, 0), "PTRACE_INTERRUPT");
    must(ptrace(PTRACE_CONT, pid, 0, 0), "PTRACE_CONT");
    status = next(pid);
    printf(" %s", names(status, text));
    if (kind == LEAVE && status != -1 && WIFSTOPPED(status)) {
        must(ptrace(PTRACE_GETREGS, pid, 0, &regs), "PTRACE_GETREGS");
        printf(", rax is %s", regs.rax == result ? "the call's result" : "another");
    }
    if (status == -1) lost = 1;
    printf("\n");
    if (child) end((pid_t)child);
    end(pid);
    close(go[0]);
    close(go[1]);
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

int main(int count, char **args) {
    if (count > 1 && !strcmp(args[1], "ptrace-interrupt-image"))
        for (;;) syscall(SYS_pause);
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* The harness gives the program's path as the second argument. */
    self = count > 2 ? args[2] : "/proc/self/exe";
    at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (at == MAP_FAILED) fail("mmap");
    for (int kind = 0; kind < KINDS && !lost; kind++)
        for (int call = 0; call < CALLS && !lost; call++) row(call, kind);
    for (int kind = 0; kind < EVENTS && !lost; kind++) event_row(kind);
    if (!lost) listen_row();
    puts(lost ? "a stop did not come" : "done");
    return lost;
}
