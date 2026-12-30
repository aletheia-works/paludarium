/* ptrace's syscall stops and events, compared with native Linux on x86-64:
 * a small strace that follows a fork, PTRACE_SYSEMU, the fork, vfork,
 * exec and exit events, and the clone of a thread of a seized tracee.
 * No address or PID is printed, only which task a number names. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQ_SYSCALL 24
#define REQ_SYSEMU 31
#define REQ_SEIZE 0x4206
#define REQ_GETEVENTMSG 0x4201
#define REQ_GET_SYSCALL_INFO 0x420e
#define REQ_SET_SYSCALL_INFO 0x4212
#define O_TRACESYSGOOD 1
#define O_TRACEFORK 2
#define O_TRACEVFORK 4
#define O_TRACECLONE 8
#define O_TRACEEXEC 0x10
#define O_TRACEVFORKDONE 0x20
#define O_TRACEEXIT 0x40
#define O_EXITKILL (1 << 20)

/* struct ptrace_syscall_info, as Linux 6.16 and later have it. */
struct syscall_info {
    uint8_t op, reserved;
    uint16_t flags;
    uint32_t arch;
    uint64_t ip, sp;
    union {
        struct {
            uint64_t nr, args[6];
        } entry;
        struct {
            int64_t rval;
            uint8_t is_error;
        } exit;
        struct {
            uint64_t nr, args[6];
            uint32_t ret_data, reserved2;
        } seccomp;
    };
};

static long pt(long request, pid_t pid, unsigned long addr, unsigned long data) {
    errno = 0;
    long r = syscall(SYS_ptrace, request, pid, addr, data);
    return r < 0 ? -errno : r;
}

static int wait_status(pid_t pid, int flags) {
    int status = 0;
    pid_t r;
    do {
        r = waitpid(pid, &status, flags);
    } while (r < 0 && errno == EINTR);
    if (r != pid) return r == 0 ? 0 : -errno;
    return status;
}

/* The tasks a case names, which a value is printed as. */
static pid_t named[4];
static const char *names[4] = {"parent", "child", "second", "other"};

static void value(long v) {
    for (int i = 0; i < 4; i++) {
        if (named[i] && v == named[i]) {
            printf("%s", names[i]);
            return;
        }
    }
    printf("%ld", v);
}

static const char *who(pid_t pid) {
    for (int i = 0; i < 4; i++)
        if (named[i] == pid) return names[i];
    return "?";
}

/* --- ptrace-strace ---------------------------------------------------- */

/* The traced program: a few calls its tracer looks at or changes, then a
 * fork whose child it follows. Its exit code has a bit for each change it
 * saw as its tracer made it. */
static int strace_child(void) {
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
    raise(SIGSTOP);
    long self = syscall(SYS_getpid);
    syscall(SYS_close, -1);
    long skipped = syscall(SYS_getppid);
    long changed = syscall(SYS_getuid);
    long failed = syscall(SYS_sched_yield);
    int failed_errno = errno;
    long none = syscall(1000);
    int none_errno = errno;
    pid_t child = syscall(SYS_fork);
    if (child == 0) {
        syscall(SYS_getpid);
        _exit(2);
    }
    int status;
    syscall(SYS_wait4, child, &status, 0, NULL);
    _exit((skipped == 42) | (changed == self) << 1 | (failed == -1 && failed_errno == EPERM) << 2 |
          (none == -1 && none_errno == ENOSYS) << 3 | (WEXITSTATUS(status) == 2) << 4);
}

static int first_entry = 1;

/* What the tracer does at a syscall-entry stop of `pid`: shows it, and
 * changes the calls the case changes. */
static void strace_entry(pid_t pid, struct user_regs_struct *regs) {
    long nr = (long)regs->orig_rax;
    printf("%s enter %ld rax=%lld\n", who(pid), nr, (long long)regs->rax);
    struct syscall_info info;
    memset(&info, 0, sizeof info);
    long size = pt(REQ_GET_SYSCALL_INFO, pid, sizeof info, (unsigned long)&info);
    if (first_entry) {
        first_entry = 0;
        printf("info size=%ld op=%d arch=%#x ip=%d sp=%d nr=%d\n", size, info.op, info.arch,
               info.ip == regs->rip, info.sp == regs->rsp, info.entry.nr == regs->orig_rax);
        printf("info short=%ld\n", pt(REQ_GET_SYSCALL_INFO, pid, 8, (unsigned long)&info));
        printf("info args=%d\n", info.entry.args[0] == regs->rdi && info.entry.args[3] == regs->r10);
    }
    if (nr == SYS_getppid) {
        /* Skipped, with the value the tracer leaves in rax. */
        regs->orig_rax = -1;
        regs->rax = 42;
        printf("setregs=%ld\n", pt(PTRACE_SETREGS, pid, 0, (unsigned long)regs));
    } else if (nr == SYS_getuid) {
        struct syscall_info set = info;
        printf("set-small=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof set - 1, (unsigned long)&set));
        set.flags = 1;
        printf("set-flags=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof set, (unsigned long)&set));
        set.flags = 0;
        set.op = 2;
        printf("set-op=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof set, (unsigned long)&set));
        set.op = 1;
        set.entry.nr = 1UL << 40;
        printf("set-range=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof set, (unsigned long)&set));
        set.entry.nr = SYS_getpid;
        printf("set-entry=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof set, (unsigned long)&set));
    }
}

static void strace_exit(pid_t pid, struct user_regs_struct *regs) {
    struct syscall_info info;
    memset(&info, 0, sizeof info);
    long size = pt(REQ_GET_SYSCALL_INFO, pid, sizeof info, (unsigned long)&info);
    printf("%s exit %ld = ", who(pid), (long)regs->orig_rax);
    value(info.exit.rval);
    printf(" error=%d size=%ld op=%d\n", info.exit.is_error, size, info.op);
    if ((long)regs->orig_rax == SYS_sched_yield) {
        info.exit.is_error = 1;
        info.exit.rval = -EPERM;
        printf("set-exit=%ld\n", pt(REQ_SET_SYSCALL_INFO, pid, sizeof info, (unsigned long)&info));
    }
}

/* Follows `pid` until it exits, as `strace -f` does, a child it forks
 * first, while `pid` waits at the event. */
static void strace_follow(pid_t pid) {
    for (;;) {
        int status = wait_status(pid, __WALL);
        if (status < 0 || !WIFSTOPPED(status)) {
            printf("%s exited=%d code=%d\n", who(pid), WIFEXITED(status), WEXITSTATUS(status));
            return;
        }
        int signal = WSTOPSIG(status), event = status >> 16;
        int give = 0;
        if (event) {
            unsigned long message = 0;
            pt(REQ_GETEVENTMSG, pid, 0, (unsigned long)&message);
            if (event == 1) named[1] = message;
            printf("%s event=%d message=", who(pid), event);
            value(message);
            printf("\n");
            if (event == 1) strace_follow(message);
        } else if (signal == (SIGTRAP | 0x80) || signal == SIGTRAP) {
            struct user_regs_struct regs;
            pt(PTRACE_GETREGS, pid, 0, (unsigned long)&regs);
            struct syscall_info info;
            memset(&info, 0, sizeof info);
            long size = pt(REQ_GET_SYSCALL_INFO, pid, sizeof info, (unsigned long)&info);
            if (signal == SIGTRAP) {
                /* Without PTRACE_O_TRACESYSGOOD: a plain SIGTRAP, which
                 * syscall info cannot tell from another. */
                siginfo_t si;
                pt(PTRACE_GETSIGINFO, pid, 0, (unsigned long)&si);
                printf("%s plain nr=%ld op=%d size=%ld si-code=%d\n", who(pid), (long)regs.orig_rax,
                       info.op, size, si.si_code);
                printf("options=%ld\n", pt(PTRACE_SETOPTIONS, pid, 0, O_TRACESYSGOOD | O_TRACEFORK));
            } else if (info.op == 1) {
                strace_entry(pid, &regs);
            } else {
                strace_exit(pid, &regs);
            }
        } else {
            printf("%s signal=%d\n", who(pid), signal);
            if (signal != SIGSTOP) give = signal;
        }
        pt(REQ_SYSCALL, pid, 0, give);
    }
}

static int strace_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) strace_child();
    named[0] = child;
    strace_follow(child);
    return 0;
}

/* --- ptrace-sysemu ---------------------------------------------------- */

static int sysemu_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        raise(SIGSTOP);
        long emulated = syscall(SYS_getpid);
        long skipped = syscall(SYS_getppid);
        _exit((emulated == 77) | (skipped == -1 && errno == ENOSYS) << 1);
    }
    named[0] = child;
    int status = wait_status(child, 0);
    printf("stop=%d\n", WIFSTOPPED(status) ? WSTOPSIG(status) : -1);
    pt(PTRACE_SETOPTIONS, child, 0, O_TRACESYSGOOD);
    /* Each call stops at its entry only, and does not run. */
    for (int round = 0;; round++) {
        printf("sysemu=%ld\n", pt(REQ_SYSEMU, child, 0, 0));
        status = wait_status(child, 0);
        struct user_regs_struct regs;
        pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
        printf("entry signal=%d nr=%ld rax=%lld\n", WSTOPSIG(status), (long)regs.orig_rax,
               (long long)regs.rax);
        if ((long)regs.orig_rax == SYS_getpid) {
            regs.rax = 77;
            pt(PTRACE_SETREGS, child, 0, (unsigned long)&regs);
        }
        if ((long)regs.orig_rax == SYS_getppid || round > 8) break;
    }
    /* Skipped under PTRACE_SYSEMU, which it entered with, though the
     * tracer asks for its exit now. */
    pt(REQ_SYSCALL, child, 0, 0);
    status = wait_status(child, 0);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("exit signal=%d nr=%ld rax=%lld\n", WSTOPSIG(status), (long)regs.orig_rax,
           (long long)regs.rax);
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-events ---------------------------------------------------- */

/* The next stop of `pid`, which is to be `event` (0 for a signal stop),
 * and the event's message. */
static void expect(pid_t pid, const char *name) {
    int status = wait_status(pid, __WALL);
    if (status < 0 || !WIFSTOPPED(status)) {
        printf("%s: %s exited=%d code=%d\n", name, who(pid), WIFEXITED(status), WEXITSTATUS(status));
        return;
    }
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, pid, 0, (unsigned long)&message);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, pid, 0, (unsigned long)&regs);
    printf("%s: %s signal=%d event=%d nr=%ld rax=", name, who(pid), WSTOPSIG(status), status >> 16,
           (long)regs.orig_rax);
    value(regs.rax);
    printf(" message=");
    value(message);
    printf("\n");
}

static int events_case(const char *self) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        sigset_t chld;
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        sigprocmask(SIG_BLOCK, &chld, NULL);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        raise(SIGSTOP);
        pid_t forked = syscall(SYS_fork);
        if (forked == 0) _exit(3);
        int status;
        waitpid(forked, &status, 0);
        if (vfork() == 0) _exit(4);
        execl(self, self, "exec-child", self, (char *)NULL);
        _exit(91);
    }
    named[0] = child;
    expect(child, "start");
    printf("options=%ld\n", pt(PTRACE_SETOPTIONS, child, 0,
                               O_TRACEFORK | O_TRACEVFORK | O_TRACEEXEC | O_TRACEVFORKDONE |
                                   O_TRACEEXIT));
    pt(PTRACE_CONT, child, 0, 0);
    /* fork: the parent stops at the event, the child starts stopped. */
    int status = wait_status(child, __WALL);
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    named[1] = message;
    printf("fork event=%d\n", status >> 16);
    siginfo_t si;
    pt(PTRACE_GETSIGINFO, child, 0, (unsigned long)&si);
    printf("fork si-signo=%d si-code=%#x\n", si.si_signo, si.si_code);
    expect(named[1], "forked");
    pt(PTRACE_GETSIGINFO, named[1], 0, (unsigned long)&si);
    printf("forked si-code=%d si-pid=%d\n", si.si_code, si.si_pid);
    pt(PTRACE_CONT, named[1], 0, 0);
    expect(named[1], "forked-exit");
    pt(PTRACE_CONT, named[1], 0, 0);
    expect(named[1], "forked-gone");
    pt(PTRACE_CONT, child, 0, 0);
    /* vfork: the parent stops at the event, then once its child has
     * exited, at PTRACE_EVENT_VFORK_DONE. */
    status = wait_status(child, __WALL);
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    named[2] = message;
    printf("vfork event=%d\n", status >> 16);
    expect(named[2], "vforked");
    pt(PTRACE_CONT, named[2], 0, 0);
    expect(named[2], "vforked-exit");
    pt(PTRACE_CONT, named[2], 0, 0);
    expect(named[2], "vforked-gone");
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "vfork-done");
    pt(PTRACE_CONT, child, 0, 0);
    /* execve, then the new program's exit. */
    expect(child, "exec");
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "exit");
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "gone");
    return 0;
}

/* --- ptrace-clone ----------------------------------------------------- */

static void *clone_thread(void *arg) {
    (void)arg;
    return NULL;
}

static int clone_case(void) {
    int go[2], done[2];
    if (pipe(go) || pipe(done)) return 80;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        char byte;
        read(go[0], &byte, 1);
        pthread_t thread;
        pthread_create(&thread, NULL, clone_thread, NULL);
        pthread_join(thread, NULL);
        /* Stays until its tracer has reaped the thread. */
        read(done[0], &byte, 1);
        _exit(0);
    }
    named[0] = child;
    printf("seize=%ld\n", pt(REQ_SEIZE, child, 0, O_TRACECLONE | O_EXITKILL));
    write(go[1], "x", 1);
    int status = wait_status(child, __WALL);
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    named[2] = message;
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    struct syscall_info info;
    memset(&info, 0, sizeof info);
    long size = pt(REQ_GET_SYSCALL_INFO, child, sizeof info, (unsigned long)&info);
    printf("clone signal=%d event=%d nr=%ld rax=%lld info-op=%d size=%ld\n", WSTOPSIG(status),
           status >> 16, (long)regs.orig_rax, (long long)regs.rax, info.op, size);
    /* The new thread, seized as its maker, starts in PTRACE_EVENT_STOP. */
    expect(named[2], "thread");
    pt(PTRACE_CONT, named[2], 0, 0);
    pt(PTRACE_CONT, child, 0, 0);
    expect(named[2], "thread-gone");
    write(done[1], "x", 1);
    expect(child, "gone");
    return 0;
}

/* --- ptrace-held ------------------------------------------------------ */

/* The tasks a tracee's clone holds for its tracer, and those it does not:
 * CLONE_PTRACE traces the child with no event asked for, which starts
 * with SIGSTOP from no one; CLONE_UNTRACED makes no event and an untraced
 * child; a clone that fails makes no event either. A held child refuses
 * PTRACE_INTERRUPT, as it was not seized, and is let go with
 * PTRACE_DETACH. A zombie may not be attached to. */
#define CLONE_PTRACE_FLAG 0x2000
#define CLONE_UNTRACED_FLAG 0x800000
#define CLONE_THREAD_FLAG 0x10000

static int reaped(pid_t pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int held_child(void) {
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, NULL);
    if (pt(PTRACE_TRACEME, 0, 0, 0)) return 90;
    raise(SIGSTOP);
    int code = 0;
    pid_t made = syscall(SYS_clone, CLONE_PTRACE_FLAG | SIGCHLD, 0, 0, 0, 0);
    if (made == 0) _exit(3);
    if (reaped(made) == 3) code |= 1;
    raise(SIGSTOP);
    made = syscall(SYS_clone, CLONE_UNTRACED_FLAG | SIGCHLD, 0, 0, 0, 0);
    if (made == 0) _exit(4);
    if (reaped(made) == 4) code |= 2;
    if (syscall(SYS_clone, CLONE_THREAD_FLAG | SIGCHLD, 0, 0, 0, 0) == -1 && errno == EINVAL)
        code |= 4;
    made = syscall(SYS_fork);
    if (made == 0) _exit(5);
    if (reaped(made) == 5) code |= 8;
    return code;
}

static int held_case(void) {
    fflush(stdout);
    pid_t zombie = fork();
    if (zombie == 0) _exit(0);
    siginfo_t si;
    memset(&si, 0, sizeof si);
    waitid(P_PID, zombie, &si, WEXITED | WNOWAIT);
    printf("attach-zombie=%ld\n", pt(PTRACE_ATTACH, zombie, 0, 0));
    printf("seize-zombie=%ld\n", pt(REQ_SEIZE, zombie, 0, 0));
    wait_status(zombie, 0);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) _exit(held_child());
    named[0] = child;
    expect(child, "start");
    pt(PTRACE_CONT, child, 0, 0);
    /* The child CLONE_PTRACE made, which its parent waits for: no event. */
    int status = 0;
    pid_t held = waitpid(-1, &status, __WALL);
    named[1] = held;
    printf("ptraced: %s signal=%d event=%d\n", who(held), WSTOPSIG(status), status >> 16);
    memset(&si, 0, sizeof si);
    pt(PTRACE_GETSIGINFO, held, 0, (unsigned long)&si);
    printf("ptraced si-code=%d si-pid=%d\n", si.si_code, si.si_pid);
    pt(PTRACE_CONT, held, 0, 0);
    expect(held, "ptraced-gone");
    expect(child, "options-stop");
    printf("options=%ld\n", pt(PTRACE_SETOPTIONS, child, 0, O_TRACEFORK | O_TRACECLONE));
    pt(PTRACE_CONT, child, 0, 0);
    /* The untraced child and the clone that fails make no stop: the next
     * is the fork's. */
    status = wait_status(child, __WALL);
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    named[2] = message;
    printf("fork signal=%d event=%d\n", WSTOPSIG(status), status >> 16);
    expect(named[2], "forked");
    printf("interrupt-held=%ld\n", pt(0x4207, named[2], 0, 0));
    printf("detach-held=%ld\n", pt(PTRACE_DETACH, named[2], 0, 0));
    printf("detached=%ld\n", pt(PTRACE_CONT, named[2], 0, 0));
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "exit");
    return 0;
}

/* --- ptrace-thread-exec ----------------------------------------------- */

/* A thread other than the leader execs: its tracer sees the exec event
 * from the leader's ID, the thread's own ID as the event's message, and
 * nothing left of the thread's old ID. */
static const char *exec_self;

static void *exec_thread(void *arg) {
    (void)arg;
    execl(exec_self, exec_self, "exec-child", exec_self, (char *)NULL);
    return NULL;
}

static int thread_exec_case(const char *self) {
    exec_self = self;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        raise(SIGSTOP);
        pthread_t thread;
        pthread_create(&thread, NULL, exec_thread, NULL);
        for (;;) pause();
    }
    named[0] = child;
    expect(child, "start");
    printf("options=%ld\n", pt(PTRACE_SETOPTIONS, child, 0, O_TRACECLONE | O_TRACEEXEC));
    pt(PTRACE_CONT, child, 0, 0);
    int status = wait_status(child, __WALL);
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    named[1] = message;
    printf("clone event=%d\n", status >> 16);
    expect(named[1], "thread");
    pt(PTRACE_CONT, named[1], 0, 0);
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "exec");
    printf("old-thread=%d\n", wait_status(named[1], WNOHANG | __WALL));
    pt(PTRACE_CONT, child, 0, 0);
    expect(child, "exit");
    return 0;
}

/* --- ptrace-exec-whose ------------------------------------------------ */

/* Which trace a thread other than the leader has once it runs a program:
 * its own, and never the leader's, which goes with the leader. The tracer is
 * no parent of theirs, so that its wait ends with the last task it traces. */
struct whose {
    const char *name;
    int leader, thread, ends;
};
static int whose_go[2], whose_up[2], whose_on[2], whose_tid[2], whose_end[2];

static void whose_exec(void) {
    char up[16], on[16];
    snprintf(up, sizeof up, "%d", whose_up[1]);
    snprintf(on, sizeof on, "%d", whose_on[0]);
    execl(exec_self, exec_self, "exec-whose", up, on, (char *)NULL);
    _exit(82);
}
static void *whose_thread(void *arg) {
    char byte;
    pid_t tid = syscall(SYS_gettid);
    (void)arg;
    if (write(whose_tid[1], &tid, sizeof tid) != sizeof tid) _exit(80);
    if (read(whose_go[0], &byte, 1) != 1) _exit(81);
    whose_exec();
    return NULL;
}
/* Whether the process of that name in /proc is traced: 'y', 'n' or '?'. */
static char whose_traced(const char *process) {
    char name[64], line[256];
    int tracer = -1;
    snprintf(name, sizeof name, "/proc/%s/status", process);
    FILE *status = fopen(name, "r");
    while (status && fgets(line, sizeof line, status))
        if (sscanf(line, "TracerPid: %d", &tracer) == 1) break;
    if (status) fclose(status);
    return tracer < 0 ? '?' : tracer ? 'y' : 'n';
}
/* The program: tells whether it is traced, and ends once it may. */
static int whose_program(int up, int on) {
    char byte = whose_traced("self");
    if (write(up, &byte, 1) != 1 || read(on, &byte, 1) != 1) return 83;
    return 7;
}
static int whose_tracer(const struct whose *w, pid_t child, pid_t thread, int ready) {
    int status = 0;
    char byte = 0;
    if (w->leader && pt(REQ_SEIZE, child, 0, 0)) return 10;
    if (w->thread && pt(REQ_SEIZE, thread, 0, 0)) return 11;
    if (write(ready, &byte, 1) != 1) return 12;
    pid_t got = waitpid(-1, &status, __WALL);
    if (got < 0) return errno == ECHILD ? 1 : 13;
    return got == child && WIFEXITED(status) && WEXITSTATUS(status) == 7 ? 2 : 14;
}
/* Whether process `pid`'s leader has ended, which shows it as a zombie. */
static int whose_leader_ended(pid_t pid) {
    char name[64], line[512];
    snprintf(name, sizeof name, "/proc/%d/stat", pid);
    for (int i = 0; i < 5000; i++) {
        FILE *stat = fopen(name, "r");
        char *end = stat && fgets(line, sizeof line, stat) ? strrchr(line, ')') : NULL;
        if (stat) fclose(stat);
        if (end && end[1] == ' ' && end[2] == 'Z') return 1;
        usleep(1000);
    }
    return 0;
}
static void whose_close(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}
static int exec_whose_case(const char *self) {
    static const struct whose all[] = {
        {"neither traced", 0, 0, 0},
        {"the leader traced", 1, 0, 0},
        {"the leader traced and ended", 1, 0, 1},
        {"the thread traced", 0, 1, 0},
        {"the thread traced, the leader ended", 0, 1, 1},
        {"both traced", 1, 1, 0},
        {"both traced, the leader ended", 1, 1, 1},
    };
    exec_self = self;
    for (unsigned i = 0; i < sizeof all / sizeof *all; i++) {
        const struct whose *w = &all[i];
        int ready[2], status = -1;
        char byte = 0;
        pid_t thread = 0;
        if (pipe(whose_go) || pipe(whose_up) || pipe(whose_on) || pipe(whose_tid) ||
            pipe(whose_end) || pipe(ready))
            return 2;
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            pthread_t made;
            close(ready[1]);
            /* Any process of its user may trace it (Yama). */
            prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
            if (pthread_create(&made, NULL, whose_thread, NULL)) _exit(84);
            if (read(whose_end[0], &byte, 1) == 1) syscall(SYS_exit, 3);
            for (;;) pause();
        }
        /* A read ends once whoever is to write has gone. */
        whose_close(&whose_tid[1]);
        if (read(whose_tid[0], &thread, sizeof thread) != sizeof thread) return 3;
        pid_t tracer = fork();
        if (tracer == 0) _exit(whose_tracer(w, child, thread, ready[1]));
        whose_close(&ready[1]);
        whose_close(&whose_up[1]);
        if (read(ready[0], &byte, 1) != 1) return 4;
        if (w->ends) {
            if (write(whose_end[1], &byte, 1) != 1) return 5;
            if (!whose_leader_ended(child)) printf("the leader is still there\n");
        }
        if (write(whose_go[1], &byte, 1) != 1) return 6;
        if (read(whose_up[0], &byte, 1) != 1) return 7;
        printf("%s: the program is%s traced", w->name, byte == 'n' ? " not" : "");
        if (byte == 'n') waitpid(tracer, &status, 0);
        if (write(whose_on[1], &byte, 1) != 1) return 8;
        if (byte != 'n') waitpid(tracer, &status, 0);
        printf(", its tracer's wait %s",
               status == 0x100   ? "finds no child"
               : status == 0x200 ? "sees it end"
                                 : "is wrong");
        status = -1;
        printf(", its parent's %d", waitpid(child, &status, 0) == child);
        printf(" %#x\n", status);
        int *pipes[] = {whose_go, whose_up, whose_on, whose_tid, whose_end, ready};
        for (int p = 0; p < 6; p++) {
            whose_close(&pipes[p][0]);
            whose_close(&pipes[p][1]);
        }
    }
    printf("done\n");
    return 0;
}

/* --- ptrace-exec-owner ------------------------------------------------ */

/* A program with its owner's user ID, begun by another user: it has that ID
 * unless the thread that runs it is traced by one of that user. The trace of
 * a leader another thread's program replaces is no trace of the program. */
#define OWNER_PROGRAM "/tmp/paludarium-exec-owner"

static int owner_program(void) {
    char traced = whose_traced("self");
    return traced == '?' ? 3 : 20 + (geteuid() == 0) + 2 * (traced == 'y');
}
static int owner_copy(const char *self) {
    static char bytes[1 << 16];
    ssize_t n;
    unlink(OWNER_PROGRAM);
    int in = open(self, O_RDONLY), out = open(OWNER_PROGRAM, O_CREAT | O_EXCL | O_WRONLY, 0700);
    if (in < 0 || out < 0) return -1;
    while ((n = read(in, bytes, sizeof bytes)) > 0)
        if (write(out, bytes, n) != n) return -1;
    if (n || fchmod(out, 04755)) return -1;
    return close(in) | close(out);
}
struct owner {
    const char *name;
    int traced, thread;
};
static void *owner_runs(void *go) {
    char byte;
    if (read(*(int *)go, &byte, 1) != 1) _exit(5);
    /* A leader that has ended shares nothing with this thread, however late
     * it lets go of the working directory. */
    if (unshare(CLONE_FS)) _exit(12);
    execl(OWNER_PROGRAM, OWNER_PROGRAM, "exec-owner", (char *)NULL);
    _exit(6);
}
/* What the program ends with, run by the process's only thread or, once the
 * leader has ended, by another. Its parent traces the leader, if any does. */
static int owner_round(const struct owner *w) {
    int up[2], go[2], end[2], status = 0;
    char byte = 0;
    if (pipe(up) || pipe(go) || pipe(end)) return 4;
    pid_t child = fork();
    if (child == 0) {
        pthread_t made;
        if (w->thread && pthread_create(&made, NULL, owner_runs, &go[0])) _exit(5);
        if (write(up[1], &byte, 1) != 1) _exit(5);
        if (!w->thread) owner_runs(&go[0]);
        if (read(end[0], &byte, 1) == 1) syscall(SYS_exit, 3);
        for (;;) pause();
    }
    close(up[1]);
    int failed = 0;
    if (read(up[0], &byte, 1) != 1) failed = 7;
    else if (w->traced && pt(REQ_SEIZE, child, 0, 0)) failed = 8;
    else if (w->thread && (write(end[1], &byte, 1) != 1 || !whose_leader_ended(child))) failed = 9;
    else if (write(go[1], &byte, 1) != 1) failed = 10;
    if (failed) kill(child, SIGKILL);
    while (waitpid(child, &status, 0) == child && WIFSTOPPED(status))
        pt(PTRACE_CONT, child, 0, 0);
    close(up[0]);
    close(go[0]);
    close(go[1]);
    close(end[0]);
    close(end[1]);
    if (failed) return failed;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 11;
}
static int owner_rows(void) {
    static const struct owner all[] = {
        {"not traced", 0, 0},
        {"traced", 1, 0},
        {"a thread's, the leader ended", 0, 1},
        {"a thread's, the leader traced and ended", 1, 1},
    };
    if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) return 3;
    /* A change of IDs left it not dumpable, which its user may not trace. */
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) return 4;
    for (unsigned i = 0; i < sizeof all / sizeof *all; i++) {
        int got = owner_round(&all[i]);
        if (got < 20 || got > 23) printf("%s: failed %d\n", all[i].name, got);
        else printf("%s: its owner's %d, traced %d\n", all[i].name, (got - 20) & 1, (got - 20) >> 1);
    }
    return 0;
}
static int exec_owner_case(const char *self) {
    int status = 0;
    if (owner_copy(self)) return 2;
    fflush(stdout);
    pid_t user = fork();
    if (user == 0) {
        int code = owner_rows();
        fflush(stdout);
        _exit(code);
    }
    waitpid(user, &status, 0);
    unlink(OWNER_PROGRAM);
    printf("done %#x\n", status);
    return 0;
}

/* --- ptrace-exec-begins ----------------------------------------------- */

/* A trace asked for while a program begins. The open of its interpreter
 * waits for a lease, and by then the process has looked at who traces it.
 * Linux has the request wait for the program and answers by what the process
 * is then, so what is told is its answer, and what the program is once it
 * runs: traced or not, and with its owner's user ID or the caller's. */
#define BEGINS_LOADER "/tmp/paludarium-exec-begins-loader"
#define BEGINS_OWNERS "/tmp/paludarium-exec-begins-owners"
#define BEGINS_OWN "/tmp/paludarium-exec-begins-own"

/* A program at address `at` that names an interpreter, or the interpreter:
 * it reads a byte of its input, then ends with 21 as root, 20 as another. */
static int begins_put(const char *name, uint64_t at, const char *interpreter, uid_t owner, mode_t mode) {
    /* mov rsi, rsp; xor edi, edi; mov edx, 1; xor eax, eax; syscall (read);
     * mov eax, 107; syscall (geteuid); cmp eax, 1; sbb edi, edi; and edi, 1;
     * add edi, 20; mov eax, 231; syscall (exit_group) */
    static const unsigned char run[] = {0x48, 0x89, 0xe6, 0x31, 0xff, 0xba, 1,    0,    0,    0,    0x31, 0xc0,
                                        0x0f, 0x05, 0xb8, 107,  0,    0,    0,    0x0f, 0x05, 0x83, 0xf8, 0x01,
                                        0x19, 0xff, 0x83, 0xe7, 0x01, 0x83, 0xc7, 20,   0xb8, 231,  0,    0,
                                        0,    0x0f, 0x05};
    unsigned char image[512] = {0};
    Elf64_Ehdr head = {.e_ident = {0x7f, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT},
        .e_type = ET_EXEC,
        .e_machine = EM_X86_64,
        .e_version = EV_CURRENT,
        .e_entry = at + 0x180,
        .e_phoff = sizeof head,
        .e_ehsize = sizeof head,
        .e_phentsize = sizeof(Elf64_Phdr),
        .e_phnum = interpreter ? 2 : 1};
    Elf64_Phdr named = {.p_type = PT_INTERP, .p_flags = PF_R, .p_offset = 0x100, .p_vaddr = at + 0x100,
        .p_paddr = at + 0x100, .p_align = 1};
    Elf64_Phdr load = {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_vaddr = at, .p_paddr = at,
        .p_filesz = sizeof image, .p_memsz = sizeof image, .p_align = 0x1000};
    unsigned char *next = image + sizeof head;
    memcpy(image, &head, sizeof head);
    if (interpreter) {
        named.p_filesz = named.p_memsz = strlen(interpreter) + 1;
        memcpy(next, &named, sizeof named);
        next += sizeof named;
        memcpy(image + 0x100, interpreter, named.p_filesz);
    }
    memcpy(next, &load, sizeof load);
    memcpy(image + 0x180, run, sizeof run);
    unlink(name);
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0700);
    if (fd < 0 || write(fd, image, sizeof image) != sizeof image) return -1;
    /* The mode last: a change of owner takes the set-user-ID bit away. */
    if (fchown(fd, owner, owner) || fchmod(fd, mode)) return -1;
    return close(fd);
}
static int begins_told(int fd) {
    char byte;
    struct pollfd ready = {fd, POLLIN, 0};
    return poll(&ready, 1, 10000) == 1 && read(fd, &byte, 1) == 1;
}
/* Holds a lease of the interpreter, tells of its break, and gives it up a
 * while later, whoever waits for what by then. */
static void begins_holder(int up, int broke) {
    sigset_t breaks;
    siginfo_t info;
    char byte = 0;
    sigemptyset(&breaks);
    sigaddset(&breaks, SIGRTMIN);
    sigprocmask(SIG_BLOCK, &breaks, NULL);
    int fd = open(BEGINS_LOADER, O_RDONLY);
    if (fd < 0 || fcntl(fd, F_SETSIG, SIGRTMIN) || fcntl(fd, F_SETLEASE, F_WRLCK)) _exit(5);
    if (write(up, &byte, 1) != 1) _exit(5);
    if (sigwaitinfo(&breaks, &info) != SIGRTMIN || write(broke, &byte, 1) != 1) _exit(5);
    usleep(200000);
    fcntl(fd, F_SETLEASE, F_UNLCK);
    _exit(0);
}
/* One program begun by a process of user 1000, to which it `changes` unless
 * it is that already, which the caller asks to trace once the program's
 * interpreter is being opened. */
static void begins_round(const char *name, const char *program, int changes) {
    int up[2], go[2], broke[2], on[2], status = 0, failed = 0, refused = 0;
    char byte = 0, traced = '?', process[16];
    if (pipe(up) || pipe(go) || pipe(broke) || pipe(on)) return;
    pid_t holder = fork();
    if (holder == 0) begins_holder(up[1], broke[1]);
    pid_t child = fork();
    if (child == 0) {
        if (changes && (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000))) _exit(5);
        if (dup2(on[0], 0) || read(go[0], &byte, 1) != 1) _exit(5);
        execl(program, program, (char *)NULL);
        _exit(6);
    }
    if (!begins_told(up[0])) failed = 7;
    else if (write(go[1], &byte, 1) != 1) failed = 8;
    else if (!begins_told(broke[0])) failed = 9;
    if (!failed) {
        pt(REQ_SEIZE, child, 0, 0);
        refused = errno;
        snprintf(process, sizeof process, "%d", child);
        traced = whose_traced(process);
        if (write(on[1], &byte, 1) != 1) failed = 10;
    }
    if (failed) {
        kill(child, SIGKILL);
        kill(holder, SIGKILL);
    }
    while (waitpid(child, &status, 0) == child && WIFSTOPPED(status))
        pt(PTRACE_CONT, child, 0, 0);
    waitpid(holder, NULL, 0);
    int *pipes[] = {up, go, broke, on};
    for (unsigned p = 0; p < sizeof pipes / sizeof *pipes; p++) {
        close(pipes[p][0]);
        close(pipes[p][1]);
    }
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (failed || code < 20 || code > 21) printf("%s: failed %d, %#x\n", name, failed, status);
    else printf("%s: seize errno %d, traced %c, its owner's %d\n", name, refused, traced, code - 20);
}
static int exec_begins_case(void) {
    int status = 0;
    if (begins_put(BEGINS_LOADER, 0x10000000, NULL, 1000, 0755) ||
        begins_put(BEGINS_OWNERS, 0x400000, BEGINS_LOADER, 0, 04755) ||
        begins_put(BEGINS_OWN, 0x400000, BEGINS_LOADER, 1000, 0755))
        return 2;
    begins_round("root's program, asked by one that may trace any", BEGINS_OWNERS, 1);
    fflush(stdout);
    pid_t user = fork();
    if (user == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) _exit(3);
        /* A change of IDs left it not dumpable, which its user may not trace. */
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0)) _exit(4);
        begins_round("root's program, asked by its user", BEGINS_OWNERS, 0);
        begins_round("its user's program, asked by its user", BEGINS_OWN, 0);
        fflush(stdout);
        _exit(0);
    }
    waitpid(user, &status, 0);
    unlink(BEGINS_LOADER);
    unlink(BEGINS_OWNERS);
    unlink(BEGINS_OWN);
    printf("done %#x\n", status);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "exec-whose"))
        return whose_program(atoi(argv[2]), atoi(argv[3]));
    if (argc == 2 && !strcmp(argv[1], "exec-owner")) return owner_program();
    if (argc < 3) return 99;
    const char *mode = argv[1], *self = argv[2];
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    int code = 98;
    if (!strcmp(mode, "exec-child")) return 7;
    if (!strcmp(mode, "ptrace-strace")) code = strace_case();
    if (!strcmp(mode, "ptrace-sysemu")) code = sysemu_case();
    if (!strcmp(mode, "ptrace-events")) code = events_case(self);
    if (!strcmp(mode, "ptrace-clone")) code = clone_case();
    if (!strcmp(mode, "ptrace-held")) code = held_case();
    if (!strcmp(mode, "ptrace-thread-exec")) code = thread_exec_case(self);
    if (!strcmp(mode, "ptrace-exec-whose")) code = exec_whose_case(self);
    if (!strcmp(mode, "ptrace-exec-owner")) code = exec_owner_case(self);
    if (!strcmp(mode, "ptrace-exec-begins")) code = exec_begins_case();
    fflush(stdout);
    return code;
}
