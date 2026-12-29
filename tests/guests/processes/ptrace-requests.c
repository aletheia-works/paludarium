/* More ptrace requests, compared with native Linux on x86-64: the pending
 * signals and the mask of a stopped tracee, PTRACE_LISTEN, the stops
 * SECCOMP_RET_TRACE makes, PTRACE_ARCH_PRCTL and the rseq registration,
 * the requests' copy-outs into a buffer that runs into an unmapped page,
 * the signals a traced nested init keeps, and a tracee's seccomp filters
 * and their flags. No address or PID is printed, only whether it is the
 * one expected. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define REQ_SEIZE 0x4206
#define REQ_INTERRUPT 0x4207
#define REQ_LISTEN 0x4208
#define REQ_PEEKSIGINFO 0x4209
#define REQ_GETSIGMASK 0x420a
#define REQ_SETSIGMASK 0x420b
#define REQ_GET_RSEQ_CONFIGURATION 0x420f
#define REQ_GET_SYSCALL_INFO 0x420e
#define REQ_GETEVENTMSG 0x4201
#define REQ_ARCH_PRCTL 30
#define O_TRACESECCOMP 0x80
#define EVENT_STOP 128

/* The classic BPF and seccomp ABI, which musl's headers do not have. */
struct sock_filter {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
#define BPF_LD 0x00
#define BPF_W 0x00
#define BPF_ABS 0x20
#define BPF_JMP 0x05
#define BPF_JEQ 0x10
#define BPF_K 0x00
#define BPF_RET 0x06
#define BPF_STMT(code, k) {(uint16_t)(code), 0, 0, (k)}
#define BPF_JUMP(code, k, jt, jf) {(uint16_t)(code), (jt), (jf), (k)}
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_TRACE 0x7ff00000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
/* seccomp_data begins with the call's number. */
#define SECCOMP_DATA_NR 0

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

static void show(const char *name, int status) {
    printf("%s: stopped=%d signal=%d event=%d\n", name, WIFSTOPPED(status),
           WIFSTOPPED(status) ? WSTOPSIG(status) : -1, status >> 16);
}

/* --- ptrace-sigmask --------------------------------------------------- */

struct peek_args {
    uint64_t off;
    uint32_t flags;
    int32_t nr;
};

static volatile int handled;
static void on_signal(int number) { handled = handled * 100 + number; }

static int sigmask_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        signal(SIGUSR1, on_signal);
        signal(SIGRTMIN, on_signal);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR1);
        sigaddset(&set, SIGRTMIN);
        sigprocmask(SIG_BLOCK, &set, NULL);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        /* One for the thread, two for the process. */
        syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1);
        sigqueue(getpid(), SIGRTMIN, (union sigval){.sival_int = 1});
        sigqueue(getpid(), SIGRTMIN, (union sigval){.sival_int = 2});
        /* Not raise, which blocks every signal around the tkill and puts
         * its mask back after. */
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        _exit(handled % 1000000);
    }
    int status = wait_status(child, 0);
    show("stop", status);
    uint64_t mask = 0;
    printf("getmask-size=%ld\n", pt(REQ_GETSIGMASK, child, 4, (unsigned long)&mask));
    printf("getmask=%ld\n", pt(REQ_GETSIGMASK, child, 8, (unsigned long)&mask));
    printf("mask-usr1=%d mask-rtmin=%d\n", (int)(mask >> (SIGUSR1 - 1) & 1),
           (int)(mask >> (SIGRTMIN - 1) & 1));
    siginfo_t infos[4];
    struct peek_args args = {0, 0, 4};
    long n = pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos);
    printf("thread-queue=%ld", n);
    for (long i = 0; i < n; i++) printf(" %d/%d", infos[i].si_signo, infos[i].si_code);
    printf("\n");
    args.flags = 1;
    n = pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos);
    printf("process-queue=%ld", n);
    for (long i = 0; i < n; i++)
        printf(" %d/%d/%d", infos[i].si_signo == SIGRTMIN, infos[i].si_code, infos[i].si_value.sival_int);
    printf("\n");
    args.off = 1;
    printf("offset=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos));
    args.off = 9;
    printf("beyond=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos));
    args.off = 0;
    args.flags = 2;
    printf("bad-flags=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos));
    args.flags = 1;
    args.nr = -1;
    printf("bad-nr=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos));
    args.nr = 1;
    printf("bad-buffer=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, 8));
    /* Nothing blocked now, but SIGKILL and SIGSTOP never are. */
    uint64_t none = ~0ULL & ~(1ULL << (SIGUSR1 - 1)) & ~(1ULL << (SIGRTMIN - 1));
    printf("setmask=%ld\n", pt(REQ_SETSIGMASK, child, 8, (unsigned long)&none));
    pt(REQ_GETSIGMASK, child, 8, (unsigned long)&mask);
    printf("kill-blocked=%d stop-blocked=%d usr2-blocked=%d\n", (int)(mask >> (SIGKILL - 1) & 1),
           (int)(mask >> (SIGSTOP - 1) & 1), (int)(mask >> (SIGUSR2 - 1) & 1));
    none = 0;
    printf("setmask-size=%ld\n", pt(REQ_SETSIGMASK, child, 16, (unsigned long)&none));
    pt(REQ_SETSIGMASK, child, 8, (unsigned long)&none);
    /* The pending signals come once it goes on: the thread's first. */
    pt(PTRACE_CONT, child, 0, 0);
    for (;;) {
        status = wait_status(child, 0);
        if (!WIFSTOPPED(status)) break;
        printf("delivery=%d\n", WSTOPSIG(status));
        pt(PTRACE_CONT, child, 0, WSTOPSIG(status));
    }
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-listen ---------------------------------------------------- */

static long state_of(pid_t pid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    long state = 0;
    if (!f) return -1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "State:", 6)) state = line[7];
    fclose(f);
    return state;
}

/* The calls a child has gone into that its parent waits for it to block
 * in, which the child counts just before it makes each: a page that the
 * fork leaves shared. /proc's 'S' alone does not tell which call a task
 * sleeps in, and under an emulator that shows a task asleep in every call
 * it is in it can be the call before, such as the write of a ready byte or
 * the rt_sigreturn of a handler. */
static int *entered;

static int share_entered(void) {
    entered = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (entered == MAP_FAILED) return -1;
    *entered = 0;
    return 0;
}

static void enter(void) { __atomic_add_fetch(entered, 1, __ATOMIC_SEQ_CST); }

/* Waits until `child` sleeps in the `nth` call it counted. */
static void sleeping_in(pid_t child, int nth) {
    while (__atomic_load_n(entered, __ATOMIC_SEQ_CST) < nth) usleep(1000);
    while (state_of(child) != 'S') usleep(1000);
}

static int listen_case(void) {
    int ready[2];
    if (pipe(ready) || share_entered()) return 80;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        write(ready[1], "x", 1);
        enter();
        for (;;) pause();
    }
    char byte;
    read(ready[0], &byte, 1);
    sleeping_in(child, 1);
    printf("seize=%ld\n", pt(REQ_SEIZE, child, 0, 0));
    kill(child, SIGSTOP);
    int status = wait_status(child, 0);
    show("sigstop", status);
    printf("listen-signal=%ld\n", pt(REQ_LISTEN, child, 0, 0));
    pt(PTRACE_CONT, child, 0, SIGSTOP);
    status = wait_status(child, 0);
    show("group", status);
    printf("listen=%ld\n", pt(REQ_LISTEN, child, 0, 0));
    /* Listening: neither a wait nor a request sees it stopped. */
    printf("wait=%d\n", wait_status(child, WNOHANG));
    struct user_regs_struct regs;
    printf("getregs=%ld\n", pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs));
    printf("listen-again=%ld\n", pt(REQ_LISTEN, child, 0, 0));
    printf("state=%c\n", (char)state_of(child));
    /* The group stop ends: it traps again. */
    kill(child, SIGCONT);
    status = wait_status(child, 0);
    show("continued", status);
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    show("sigcont", status);
    pt(PTRACE_CONT, child, 0, 0);
    /* Stopped and listening again, then an interrupt. */
    kill(child, SIGSTOP);
    status = wait_status(child, 0);
    show("sigstop-2", status);
    pt(PTRACE_CONT, child, 0, SIGSTOP);
    status = wait_status(child, 0);
    show("group-2", status);
    printf("listen-2=%ld\n", pt(REQ_LISTEN, child, 0, 0));
    printf("interrupt=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    status = wait_status(child, 0);
    show("interrupted", status);
    kill(child, SIGKILL);
    status = wait_status(child, 0);
    printf("killed=%d\n", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    return 0;
}

/* --- ptrace-interrupt ------------------------------------------------- */

/* The next stop of `child`, or "none" if it has none in half a second. */
static int next_stop(const char *name, pid_t child) {
    int status = 0;
    for (int i = 0; i < 500; i++) {
        if (waitpid(child, &status, WNOHANG | __WALL) == child) {
            show(name, status);
            return 1;
        }
        usleep(1000);
    }
    printf("%s none\n", name);
    return 0;
}

/* PTRACE_INTERRUPT in each kind of stop, just after one, and before
 * PTRACE_LISTEN: what stops the tracee next. */
static int interrupt_case(void) {
    if (share_entered()) return 80;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        signal(SIGUSR1, on_signal);
        enter();
        for (;;) syscall(SYS_getppid);
    }
    while (!__atomic_load_n(entered, __ATOMIC_SEQ_CST)) usleep(1000);
    printf("seize=%ld\n", pt(REQ_SEIZE, child, 0, 0));
    printf("interrupt=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    next_stop("event", child);
    /* In its own stop, twice: it stops once more. */
    pt(REQ_INTERRUPT, child, 0, 0);
    printf("in-event=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    printf("in-event-wait=%d\n", wait_status(child, WNOHANG));
    pt(PTRACE_CONT, child, 0, 0);
    if (next_stop("after-event", child)) pt(PTRACE_CONT, child, 0, 0);
    next_stop("after-event-2", child);
    /* At the delivery of a signal, which it still gets. */
    kill(child, SIGUSR1);
    next_stop("signal", child);
    printf("in-signal=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    pt(PTRACE_CONT, child, 0, SIGUSR1);
    int stopped = next_stop("after-signal", child);
    /* At the entry of a call. */
    if (stopped) pt(PTRACE_SYSCALL, child, 0, 0);
    next_stop("entry", child);
    printf("in-entry=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    pt(PTRACE_CONT, child, 0, 0);
    stopped = next_stop("after-entry", child);
    /* Just after each of many resumes: none is lost. */
    int lost = 0;
    if (!stopped) {
        pt(REQ_INTERRUPT, child, 0, 0);
        wait_status(child, 0);
    }
    for (int round = 0; round < 300 && !lost; round++) {
        int status = 0, got = 0;
        pt(PTRACE_CONT, child, 0, 0);
        pt(REQ_INTERRUPT, child, 0, 0);
        for (int i = 0; i < 2000 && !got; i++) {
            got = waitpid(child, &status, WNOHANG | __WALL) == child;
            if (!got) usleep(500);
        }
        lost += !got;
    }
    printf("lost=%d\n", lost);
    /* In its group stop, before PTRACE_LISTEN. */
    kill(child, SIGSTOP);
    pt(PTRACE_CONT, child, 0, 0);
    next_stop("sigstop", child);
    pt(PTRACE_CONT, child, 0, SIGSTOP);
    next_stop("group", child);
    printf("in-group=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
    printf("listen=%ld\n", pt(REQ_LISTEN, child, 0, 0));
    stopped = next_stop("listening", child);
    if (!stopped) {
        printf("interrupt-2=%ld\n", pt(REQ_INTERRUPT, child, 0, 0));
        next_stop("listening-2", child);
    }
    pt(PTRACE_CONT, child, 0, 0);
    next_stop("last", child);
    kill(child, SIGKILL);
    int status = wait_status(child, 0);
    printf("killed=%d\n", WIFSIGNALED(status) ? WTERMSIG(status) : -1);
    return 0;
}

/* --- ptrace-seccomp --------------------------------------------------- */

static int install_filter(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | 0x42),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE | 7),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof code / sizeof code[0], code};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}

struct syscall_info {
    uint8_t op, reserved;
    uint16_t flags;
    uint32_t arch;
    uint64_t ip, sp;
    struct {
        uint64_t nr, args[6];
        uint32_t ret_data, reserved2;
    } seccomp;
};

static int seccomp_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (install_filter()) _exit(91);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        /* No tracer has asked for the event yet. */
        long untraced = syscall(SYS_getppid);
        int untraced_errno = errno;
        raise(SIGSTOP);
        long skipped = syscall(SYS_getppid);
        long changed = syscall(SYS_getuid);
        long rechecked = syscall(SYS_getppid);
        _exit((untraced == -1 && untraced_errno == ENOSYS) | (skipped == 99) << 1 |
              (changed == getpid()) << 2 | (rechecked > 0) << 3);
    }
    int status = wait_status(child, 0);
    show("stop", status);
    printf("options=%ld\n", pt(PTRACE_SETOPTIONS, child, 0, O_TRACESECCOMP));
    for (int round = 0; round < 3; round++) {
        pt(PTRACE_CONT, child, 0, 0);
        status = wait_status(child, 0);
        show("seccomp", status);
        unsigned long message = 0;
        pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
        struct user_regs_struct regs;
        pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
        struct syscall_info info;
        memset(&info, 0, sizeof info);
        long size = pt(REQ_GET_SYSCALL_INFO, child, sizeof info, (unsigned long)&info);
        printf("message=%#lx nr=%ld rax=%lld info-size=%ld op=%d info-nr=%ld ret-data=%#x\n", message,
               (long)regs.orig_rax, (long long)regs.rax, size, info.op, (long)info.seccomp.nr,
               info.seccomp.ret_data);
        if (round == 0) {
            regs.orig_rax = -1;
            regs.rax = 99;
            pt(PTRACE_SETREGS, child, 0, (unsigned long)&regs);
        } else if (round == 1) {
            regs.orig_rax = SYS_getpid;
            pt(PTRACE_SETREGS, child, 0, (unsigned long)&regs);
        }
    }
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-arch-rseq ------------------------------------------------- */

#define ARCH_SET_GS 0x1001
#define ARCH_SET_FS 0x1002
#define ARCH_GET_FS 0x1003
#define ARCH_GET_GS 0x1004
#define RSEQ_SIG 0x53053053

static struct {
    uint32_t cpu_id_start, cpu_id;
    uint64_t rseq_cs;
    uint32_t flags, node_id, mm_cid, padding;
} __attribute__((aligned(32))) area;

struct rseq_configuration {
    uint64_t pointer;
    uint32_t size, signature, flags, pad;
};

static int arch_rseq_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        long registered = syscall(SYS_rseq, &area, 32, 0, RSEQ_SIG);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        raise(SIGSTOP);
        unsigned long gs = 0;
        syscall(SYS_arch_prctl, ARCH_GET_GS, &gs);
        _exit((registered == 0) | (gs == 0x1234) << 1);
    }
    int status = wait_status(child, 0);
    show("stop", status);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    unsigned long fs = 0;
    printf("get-fs=%ld same=%d\n", pt(REQ_ARCH_PRCTL, child, (unsigned long)&fs, ARCH_GET_FS),
           fs == regs.fs_base);
    printf("set-gs=%ld\n", pt(REQ_ARCH_PRCTL, child, 0x1234, ARCH_SET_GS));
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("gs-base=%#llx\n", (unsigned long long)regs.gs_base);
    unsigned long gs = 0;
    printf("get-gs=%ld gs=%#lx\n", pt(REQ_ARCH_PRCTL, child, (unsigned long)&gs, ARCH_GET_GS), gs);
    printf("set-fs-high=%ld\n", pt(REQ_ARCH_PRCTL, child, 1UL << 63, ARCH_SET_FS));
    printf("get-fs-fault=%ld\n", pt(REQ_ARCH_PRCTL, child, 8, ARCH_GET_FS));
    printf("other=%ld\n", pt(REQ_ARCH_PRCTL, child, 0, 0x1fff));
    struct rseq_configuration conf;
    memset(&conf, 0, sizeof conf);
    long size = pt(REQ_GET_RSEQ_CONFIGURATION, child, sizeof conf, (unsigned long)&conf);
    printf("rseq size=%ld pointer=%d length=%u signature=%#x flags=%u\n", size,
           conf.pointer == (uint64_t)(uintptr_t)&area, conf.size, conf.signature, conf.flags);
    memset(&conf, 0, sizeof conf);
    size = pt(REQ_GET_RSEQ_CONFIGURATION, child, 8, (unsigned long)&conf);
    printf("rseq-short size=%ld pointer=%d length=%u\n", size,
           conf.pointer == (uint64_t)(uintptr_t)&area, conf.size);
    /* A detach keeps what the tracer set: the child reads its gs base. */
    printf("detach=%ld\n", pt(PTRACE_DETACH, child, 0, 0));
    status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-syscall-signal ------------------------------------------- */

#define REQ_SYSCALL 24
#define O_TRACEEXIT 0x40

static volatile int signal_code = -1;
static void record_code(int number, siginfo_t *info, void *context) {
    (void)number;
    (void)context;
    signal_code = info->si_code;
}

/* A signal the tracer gives at a syscall stop is sent to the thread from
 * the kernel: it waits in the thread's queue, not the process's. */
static int syscall_signal_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct sigaction action = {.sa_sigaction = record_code, .sa_flags = SA_SIGINFO};
        sigaction(SIGUSR1, &action, NULL);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        syscall(SYS_getppid);
        _exit(signal_code == 0x80 ? 0 : 1);
    }
    int status = wait_status(child, 0);
    show("stop", status);
    pt(REQ_SYSCALL, child, 0, 0);
    status = wait_status(child, 0);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("entry signal=%d nr=%ld\n", WSTOPSIG(status), (long)regs.orig_rax);
    pt(REQ_SYSCALL, child, 0, SIGUSR1);
    status = wait_status(child, 0);
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("exit signal=%d nr=%ld\n", WSTOPSIG(status), (long)regs.orig_rax);
    siginfo_t infos[2];
    struct peek_args args = {0, 0, 2};
    printf("thread-queue=%ld\n", pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos));
    args.flags = 1;
    long n = pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos);
    printf("process-queue=%ld", n);
    for (long i = 0; i < n; i++) printf(" %d/%#x", infos[i].si_signo, infos[i].si_code);
    printf("\n");
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    siginfo_t info;
    memset(&info, 0, sizeof info);
    pt(PTRACE_GETSIGINFO, child, 0, (unsigned long)&info);
    printf("delivery signal=%d si-code=%#x si-pid=%d\n", WSTOPSIG(status), info.si_code, info.si_pid);
    pt(PTRACE_CONT, child, 0, WSTOPSIG(status));
    status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-syscall-signal-thread ------------------------------------ */

static volatile pid_t worker_tid;
static volatile int taken[2];
static int tids[2], starts[2], ends[2];
static void record_thread(int number) {
    taken[number == SIGUSR2] = syscall(SYS_gettid) == worker_tid ? 1 : 2;
}
static void *signalled_worker(void *arg) {
    sigset_t set;
    char byte;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigprocmask(SIG_BLOCK, &set, NULL);
    pid_t tid = worker_tid = syscall(SYS_gettid);
    if (write(tids[1], &tid, sizeof tid) != sizeof tid) _exit(92);
    while (read(starts[0], &byte, 1) != 1) {}
    syscall(SYS_getppid);
    sigprocmask(SIG_UNBLOCK, &set, NULL);
    if (write(ends[1], "e", 1) != 1) _exit(93);
    return arg;
}

/* The signal is the thread's even where it blocks it and another thread of
 * the process does not. One given at the exit stop is taken before the
 * thread runs again. */
static int syscall_signal_thread_case(void) {
    if (pipe(tids) || pipe(starts) || pipe(ends)) return 80;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct sigaction action = {.sa_handler = record_thread, .sa_flags = SA_RESTART};
        sigaction(SIGUSR1, &action, NULL);
        sigaction(SIGUSR2, &action, NULL);
        pthread_t thread;
        char byte;
        if (pthread_create(&thread, NULL, signalled_worker, NULL)) _exit(91);
        while (read(ends[0], &byte, 1) != 1) {}
        _exit(taken[0] * 10 + taken[1]);
    }
    pid_t tid;
    if (read(tids[0], &tid, sizeof tid) != sizeof tid) return 81;
    printf("seize=%ld\n", pt(REQ_SEIZE, tid, 0, PTRACE_O_TRACESYSGOOD));
    printf("interrupt=%ld\n", pt(REQ_INTERRUPT, tid, 0, 0));
    show("stop", wait_status(tid, __WALL));
    if (write(starts[1], "s", 1) != 1) return 82;
    struct user_regs_struct regs;
    int status = 0;
    for (int i = 0; i < 20; i++) {
        pt(REQ_SYSCALL, tid, 0, 0);
        status = wait_status(tid, __WALL);
        pt(PTRACE_GETREGS, tid, 0, (unsigned long)&regs);
        if (regs.orig_rax == SYS_getppid) break;
    }
    printf("entry signal=%#x nr=%ld\n", WSTOPSIG(status), (long)regs.orig_rax);
    printf("resume=%ld\n", pt(REQ_SYSCALL, tid, 0, SIGUSR1));
    status = wait_status(tid, __WALL);
    pt(PTRACE_GETREGS, tid, 0, (unsigned long)&regs);
    printf("exit signal=%#x nr=%ld\n", WSTOPSIG(status), (long)regs.orig_rax);
    siginfo_t infos[2];
    memset(infos, 0, sizeof infos);
    struct peek_args args = {0, 0, 2};
    long n = pt(REQ_PEEKSIGINFO, tid, (unsigned long)&args, (unsigned long)infos);
    printf("thread-queue=%ld %d/%#x\n", n, infos[0].si_signo, infos[0].si_code);
    args.flags = 1;
    n = pt(REQ_PEEKSIGINFO, tid, (unsigned long)&args, (unsigned long)infos);
    printf("process-queue=%ld\n", n);
    unsigned long long rip = regs.rip;
    printf("resume=%ld\n", pt(REQ_SYSCALL, tid, 0, SIGUSR2));
    for (int i = 0; i < 2; i++) {
        status = wait_status(tid, __WALL);
        siginfo_t info;
        memset(&info, 0, sizeof info);
        pt(PTRACE_GETREGS, tid, 0, (unsigned long)&regs);
        pt(PTRACE_GETSIGINFO, tid, 0, (unsigned long)&info);
        printf("delivery stopped=%d signal=%d si-code=%#x", WIFSTOPPED(status), WSTOPSIG(status),
               info.si_code);
        if (i == 0) printf(" here=%d", regs.rip == rip);
        printf("\n");
        printf("resume=%ld\n", pt(i ? PTRACE_DETACH : PTRACE_CONT, tid, 0, WSTOPSIG(status)));
    }
    status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-exit-core ------------------------------------------------- */

/* PTRACE_EVENT_EXIT of a process a fatal signal ends, with a core and
 * without: the event's status has 0x80 only when it dumps one. */
static void exit_core_round(const char *name, rlim_t limit) {
    unlink("core");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct rlimit r;
        getrlimit(RLIMIT_CORE, &r);
        r.rlim_cur = limit < r.rlim_max ? limit : r.rlim_max;
        setrlimit(RLIMIT_CORE, &r);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGQUIT);
        _exit(91);
    }
    int status = wait_status(child, 0);
    pt(PTRACE_SETOPTIONS, child, 0, O_TRACEEXIT);
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    printf("%s: delivery=%d\n", name, WSTOPSIG(status));
    pt(PTRACE_CONT, child, 0, SIGQUIT);
    status = wait_status(child, 0);
    unsigned long message = 0;
    pt(REQ_GETEVENTMSG, child, 0, (unsigned long)&message);
    printf("%s: event=%d message=%#lx\n", name, status >> 16, message);
    pt(PTRACE_CONT, child, 0, 0);
    status = wait_status(child, 0);
    printf("%s: signal=%d core=%d\n", name, WIFSIGNALED(status) ? WTERMSIG(status) : -1,
           WCOREDUMP(status) ? 1 : 0);
    unlink("core");
}

static int exit_core_case(void) {
    exit_core_round("core", RLIM_INFINITY);
    exit_core_round("no-core", 0);
    return 0;
}

/* --- ptrace-restart-codes --------------------------------------------- */

/* The restart code a tracer leaves in rax at the stop for the signal that
 * interrupted a read decides whether it runs again. */
static int restart_pipe[2];
static void restart_handler(int number) { (void)number; }

static long blocked_read(void) {
    char byte;
    enter();
    long r = syscall(SYS_read, restart_pipe[0], &byte, 1);
    return r < 0 ? -errno : r;
}

/* Waits until the child sleeps in its `nth` read, then sends it `number`,
 * and stops it there; shows rax, and leaves `rax` and `orig_rax` as asked
 * (`keep` for none). A read restarted after a handler is still the same
 * read, so the next signal waits for the read after it. */
static void interrupt(pid_t child, int nth, int number, long rax, long orig, int resume) {
    sleeping_in(child, nth);
    kill(child, number);
    int status = wait_status(child, 0);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("stop=%d rax=%lld\n", WIFSTOPPED(status) ? WSTOPSIG(status) : -1,
           (long long)regs.rax);
    regs.rax = rax;
    if (orig) regs.orig_rax = orig;
    pt(PTRACE_SETREGS, child, 0, (unsigned long)&regs);
    pt(PTRACE_CONT, child, 0, resume);
}

static int restart_codes_case(void) {
    if (pipe(restart_pipe) || share_entered()) return 80;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct sigaction plain = {.sa_handler = restart_handler};
        struct sigaction restarting = {.sa_handler = restart_handler, .sa_flags = SA_RESTART};
        sigaction(SIGUSR1, &plain, NULL);
        sigaction(SIGUSR2, &restarting, NULL);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        long nointr = blocked_read();
        long nohand = blocked_read();
        long literal = blocked_read();
        long block = blocked_read();
        printf("nointr=%ld nohand=%ld literal=%ld block=%ld\n", nointr, nohand, literal, block);
        fflush(stdout);
        _exit(0);
    }
    wait_status(child, 0);
    pt(PTRACE_CONT, child, 0, 0);
    /* -ERESTARTSYS made -ERESTARTNOINTR: it runs again after the handler,
     * and reads the byte written meanwhile. */
    interrupt(child, 1, SIGUSR1, -513, 0, SIGUSR1);
    write(restart_pipe[1], "x", 1);
    /* -ERESTARTNOHAND: EINTR after a handler, even an SA_RESTART one. */
    interrupt(child, 2, SIGUSR2, -514, 0, SIGUSR2);
    /* orig_rax -1: no call to restart, and rax is what the read returns. */
    interrupt(child, 3, SIGUSR1, -512, -1, SIGUSR1);
    /* -ERESTART_RESTARTBLOCK, the signal taken back so no handler runs:
     * restart_syscall, with nothing to resume, gives EINTR. */
    interrupt(child, 4, SIGUSR1, -516, 0, 0);
    int status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-selectors -------------------------------------------------- */

static int selectors_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        _exit(0);
    }
    wait_status(child, 0);
    struct user_regs_struct regs;
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("ds=%#llx es=%#llx fs=%#llx gs=%#llx cs=%#llx ss=%#llx\n", regs.ds, regs.es, regs.fs,
           regs.gs, regs.cs, regs.ss);
    long ds = offsetof(struct user_regs_struct, ds), cs = offsetof(struct user_regs_struct, cs);
    printf("poke-ds=%ld\n", pt(PTRACE_POKEUSER, child, ds, 0x2b));
    unsigned long word = 0;
    long peeked = pt(PTRACE_PEEKUSER, child, ds, (unsigned long)&word);
    printf("peek-ds=%ld word=%#lx\n", peeked, word);
    printf("poke-ds-kernel=%ld\n", pt(PTRACE_POKEUSER, child, ds, 0x10));
    printf("poke-cs-null=%ld\n", pt(PTRACE_POKEUSER, child, cs, 0));
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    regs.es = 0x1002b;
    printf("setregs=%ld\n", pt(PTRACE_SETREGS, child, 0, (unsigned long)&regs));
    pt(PTRACE_GETREGS, child, 0, (unsigned long)&regs);
    printf("ds=%#llx es=%#llx\n", regs.ds, regs.es);
    pt(PTRACE_CONT, child, 0, 0);
    int status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-suspend-seccomp -------------------------------------------- */

/* A tracer under seccomp may not suspend its tracee's (EPERM), whatever
 * its capabilities. */
static int suspend_seccomp_case(void) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        _exit(0);
    }
    wait_status(child, 0);
    struct sock_filter code[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    struct sock_fprog program = {1, code};
    printf("no-new-privs=%d\n", prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    printf("filter=%ld\n", syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program));
    printf("setoptions=%ld\n", pt(PTRACE_SETOPTIONS, child, 0, 1 << 21));
    pt(PTRACE_CONT, child, 0, 0);
    int status = wait_status(child, 0);
    printf("exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-copy-out -------------------------------------------------- */

/* Requests whose output runs into an unmapped page. With data_is_addr the
 * buffer goes in addr and the option in data, as ARCH_PRCTL has it. Those
 * Linux copies with copy_to_user write the bytes before the page and are
 * EFAULT; those it stores with put_user write nothing. Each row runs the
 * request twice, over 0xaa and over 0x55, so that a written byte shows
 * whatever its value, and says how many bytes were written and whether
 * they are the start of what the same request writes to a mapped buffer. */
static unsigned char *copy_edge;
static unsigned char copy_whole[1024];

static void copy_row(const char *name, pid_t child, long request, unsigned long addr, int n,
                     int data_is_addr) {
    unsigned char *at = copy_edge - n;
    long whole = data_is_addr ? pt(request, child, (unsigned long)copy_whole, addr)
                              : pt(request, child, addr, (unsigned long)copy_whole);
    memset(at, 0xaa, (size_t)n);
    long r = data_is_addr ? pt(request, child, (unsigned long)at, addr)
                          : pt(request, child, addr, (unsigned long)at);
    unsigned char first[64];
    memcpy(first, at, (size_t)n);
    memset(at, 0x55, (size_t)n);
    if (data_is_addr)
        pt(request, child, (unsigned long)at, addr);
    else
        pt(request, child, addr, (unsigned long)at);
    int written = 0;
    while (written < n && (first[written] != 0xaa || at[written] != 0x55)) written++;
    printf("%s: %ld whole=%ld written=%d start=%d\n", name, r, whole < 0 ? whole : 0, written,
           !memcmp(first, copy_whole, (size_t)written));
}

static int copy_out_case(void) {
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *two =
        mmap(NULL, 2 * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, (size_t)page)) return 80;
    copy_edge = two + page;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR1);
        sigaddset(&set, SIGUSR2);
        sigprocmask(SIG_BLOCK, &set, NULL);
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1);
        syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR2);
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        _exit(0);
    }
    show("stop", wait_status(child, 0));
    /* copy_to_user. */
    copy_row("getregs", child, PTRACE_GETREGS, 0, 16, 0);
    copy_row("getfpregs", child, PTRACE_GETFPREGS, 0, 20, 0);
    copy_row("getsiginfo", child, PTRACE_GETSIGINFO, 0, 12, 0);
    copy_row("getsigmask", child, REQ_GETSIGMASK, 8, 4, 0);
    copy_row("syscall-info", child, REQ_GET_SYSCALL_INFO, 88, 12, 0);
    copy_row("rseq-configuration", child, REQ_GET_RSEQ_CONFIGURATION, 32, 12, 0);
    /* put_user. */
    copy_row("peekuser", child, PTRACE_PEEKUSER, 8 * 15, 4, 0);
    copy_row("peekdata", child, PTRACE_PEEKDATA, (unsigned long)copy_whole, 4, 0);
    copy_row("geteventmsg", child, REQ_GETEVENTMSG, 0, 4, 0);
    copy_row("arch-get-fs", child, REQ_ARCH_PRCTL, 0x1003, 4, 1);
    /* GETREGSET: its data is a copy_to_user, its length a put_user after
     * it, which a fault leaves alone. */
    struct iovec iov = {copy_edge - 16, sizeof(struct user_regs_struct)};
    memset(copy_edge - 16, 0xaa, 16);
    long r = pt(PTRACE_GETREGSET, child, 1, (unsigned long)&iov);
    int written = 0;
    while (written < 16 && copy_edge[written - 16] != 0xaa) written++;
    printf("getregset: %ld written>=%d len=%zu\n", r, written, iov.iov_len);
    /* PEEKSIGINFO: the first siginfo whole, the second up to the page: one
     * copied, which is what it gives. */
    struct peek_args args = {0, 0, 2};
    siginfo_t whole_infos[2];
    long whole = pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)whole_infos);
    unsigned char *infos = copy_edge - sizeof(siginfo_t) - 16;
    memset(infos, 0xaa, sizeof(siginfo_t) + 16);
    r = pt(REQ_PEEKSIGINFO, child, (unsigned long)&args, (unsigned long)infos);
    written = 0;
    while (written < 16 && copy_edge[written - 16] != 0xaa) written++;
    printf("peeksiginfo: %ld whole=%ld first=%d second-written>=%d second-start=%d\n", r, whole,
           !memcmp(infos, &whole_infos[0], sizeof(siginfo_t)), written,
           !memcmp(copy_edge - 16, &whole_infos[1], (size_t)written));
    kill(child, SIGKILL);
    wait_status(child, 0);
    return 0;
}

/* --- ptrace-init-signals ---------------------------------------------- */

/* The init of a nested PID namespace drops a signal it has no handler for as
 * it is sent, but a traced one keeps it for its tracer, which sees a stop for
 * each; resumed with it, the init then drops it as it takes it. SIGKILL from
 * inside the namespace still goes. The init is a child's child in a user and
 * PID namespace of its own, traced by that child, so no root is needed. */
static int init_signals_case(void) {
    fflush(stdout);
    pid_t outer = fork();
    if (outer == 0) {
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID)) _exit(90);
        pid_t init = fork();
        if (init == 0) {
            if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(91);
            pid_t self = getpid();
            kill(self, SIGUSR1);
            syscall(SYS_tgkill, self, self, SIGUSR2);
            siginfo_t info;
            memset(&info, 0, sizeof info);
            info.si_signo = SIGHUP;
            info.si_code = SI_QUEUE;
            syscall(SYS_rt_sigqueueinfo, self, SIGHUP, &info);
            kill(self, SIGKILL);
            _exit(self == 1 ? 7 : 92);
        }
        for (;;) {
            int status = 0;
            if (waitpid(init, &status, 0) != init) _exit(93);
            if (WIFSTOPPED(status)) {
                printf("stop %d\n", WSTOPSIG(status));
                ptrace(PTRACE_CONT, init, 0, WSTOPSIG(status));
                continue;
            }
            printf("init %s %d\n", WIFEXITED(status) ? "exited" : "killed",
                   WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status));
            break;
        }
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(outer, &status, 0);
    printf("outer %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}

/* --- ptrace-seccomp-dump ---------------------------------------------- */

#define REQ_SECCOMP_GET_FILTER 0x420c
#define REQ_SECCOMP_GET_METADATA 0x420d
#define SECCOMP_FILTER_FLAG_LOG 2

/* A tracee stopped with two filters on, or none: the older loads the
 * call's number with an absolute load, which Linux rewrites to run it, and
 * allows all; the newer, set with SECCOMP_FILTER_FLAG_LOG, only allows. */
static pid_t filtered_tracee(int filters) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (pt(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        if (filters) {
            struct sock_filter older[] = {BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_NR),
                                          BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
            struct sock_filter newer[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
            struct sock_fprog first = {2, older};
            struct sock_fprog second = {1, newer};
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
                syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &first) ||
                syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_LOG, &second))
                _exit(91);
        }
        syscall(SYS_tkill, syscall(SYS_gettid), SIGSTOP);
        _exit(0);
    }
    wait_status(child, 0);
    return child;
}

/* Filter `index` of `child`, newest first: its length without a buffer,
 * then what it copies. */
static void filter_row(pid_t child, unsigned long index) {
    struct sock_filter code[4];
    memset(code, 0xaa, sizeof code);
    long length = pt(REQ_SECCOMP_GET_FILTER, child, index, 0);
    long r = pt(REQ_SECCOMP_GET_FILTER, child, index, (unsigned long)code);
    printf("filter %ld: length=%ld %ld", (long)index, length, r);
    for (long i = 0; i < r && i < 4; i++)
        printf(" %04x,%u,%u,%08x", code[i].code, code[i].jt, code[i].jf, code[i].k);
    printf("\n");
}

/* struct seccomp_metadata of `size` bytes: the filter's index in, its
 * flags out; and the word after it. */
static void metadata_row(pid_t child, unsigned long size, uint64_t index) {
    uint64_t meta[3] = {index, 0x5555555555555555ULL, 0x5555555555555555ULL};
    long r = pt(REQ_SECCOMP_GET_METADATA, child, size, (unsigned long)meta);
    printf("metadata %ld size=%lu: %ld index=%llx flags=%llx after=%llx\n", (long)index, size, r,
           (unsigned long long)meta[0], (unsigned long long)meta[1], (unsigned long long)meta[2]);
}

/* A tracer that is not root, or runs under a filter of its own, may not
 * read a tracee's filters. */
static void refused_row(const char *name, int nobody) {
    fflush(stdout);
    pid_t helper = fork();
    if (helper == 0) {
        struct sock_filter allow[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
        struct sock_fprog own = {1, allow};
        if (nobody ? setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)
                   : prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
                         syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &own))
            _exit(80);
        pid_t inner = filtered_tracee(1);
        printf("%s: ", name);
        filter_row(inner, 0);
        printf("%s: ", name);
        metadata_row(inner, 16, 0);
        kill(inner, SIGKILL);
        wait_status(inner, 0);
        fflush(stdout);
        _exit(0);
    }
    int status = wait_status(helper, 0);
    printf("%s exit=%d\n", name, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static int seccomp_dump_case(void) {
    pid_t child = filtered_tracee(1);
    filter_row(child, 0);
    filter_row(child, 1);
    filter_row(child, 2);
    filter_row(child, -1UL);
    metadata_row(child, 16, 0);
    metadata_row(child, 16, 1);
    metadata_row(child, 16, 2);
    metadata_row(child, 24, 0);
    metadata_row(child, 8, 1);
    metadata_row(child, 7, 0);
    metadata_row(child, 0, 0);
    printf("metadata null: %ld\n", pt(REQ_SECCOMP_GET_METADATA, child, 16, 0));
    /* Into a buffer that runs into an unmapped page: copy_to_user. */
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *two =
        mmap(NULL, 2 * (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, (size_t)page)) return 80;
    copy_edge = two + page;
    copy_row("seccomp-filter", child, REQ_SECCOMP_GET_FILTER, 0, 12, 0);
    unsigned char *at = copy_edge - 12;
    uint64_t newer = 1;
    memset(at, 0xaa, 12);
    memcpy(at, &newer, 8);
    long r = pt(REQ_SECCOMP_GET_METADATA, child, 16, (unsigned long)at);
    uint32_t low;
    memcpy(&low, at + 8, 4);
    printf("metadata edge: %ld flags-low=%x\n", r, low);
    kill(child, SIGKILL);
    wait_status(child, 0);
    child = filtered_tracee(0);
    filter_row(child, 0);
    metadata_row(child, 16, 0);
    kill(child, SIGKILL);
    wait_status(child, 0);
    uint64_t meta[2] = {0, 0};
    printf("untraced: %ld %ld\n", pt(REQ_SECCOMP_GET_FILTER, getppid(), 0, 0),
           pt(REQ_SECCOMP_GET_METADATA, getppid(), 16, (unsigned long)meta));
    refused_row("nobody", 1);
    refused_row("filtered", 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 99;
    const char *mode = argv[1];
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    int code = 98;
    if (!strcmp(mode, "ptrace-sigmask")) code = sigmask_case();
    if (!strcmp(mode, "ptrace-interrupt")) code = interrupt_case();
    if (!strcmp(mode, "ptrace-listen")) code = listen_case();
    if (!strcmp(mode, "ptrace-seccomp")) code = seccomp_case();
    if (!strcmp(mode, "ptrace-arch-rseq")) code = arch_rseq_case();
    if (!strcmp(mode, "ptrace-syscall-signal")) code = syscall_signal_case();
    if (!strcmp(mode, "ptrace-syscall-signal-thread")) code = syscall_signal_thread_case();
    if (!strcmp(mode, "ptrace-exit-core")) code = exit_core_case();
    if (!strcmp(mode, "ptrace-restart-codes")) code = restart_codes_case();
    if (!strcmp(mode, "ptrace-selectors")) code = selectors_case();
    if (!strcmp(mode, "ptrace-suspend-seccomp")) code = suspend_seccomp_case();
    if (!strcmp(mode, "ptrace-copy-out")) code = copy_out_case();
    if (!strcmp(mode, "ptrace-init-signals")) code = init_signals_case();
    if (!strcmp(mode, "ptrace-seccomp-dump")) code = seccomp_dump_case();
    fflush(stdout);
    return code;
}
