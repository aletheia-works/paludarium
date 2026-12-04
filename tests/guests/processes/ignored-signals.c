#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/ptrace.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* A signal its action ignores, which Linux queues only as it is blocked or
 * the thread traced, ends a wait as any pending signal does
 * (`signal_pending`), then goes as it is taken; a call that runs again when no
 * handler runs does so. Compared with native Linux on x86-64; every wait has
 * a timeout or is ended by the tracer, so none waits on for ever. */

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...) {
    va_list list;
    va_start(list, format);
    vprintf(format, list);
    va_end(list);
    putchar('\n');
    fflush(stdout);
}

static int pending(int number) {
    sigset_t set;
    sigemptyset(&set);
    sigpending(&set);
    return sigismember(&set, number);
}

/* --- ignored-signal-waits ------------------------------------------------
 * In a process of its own, SIGURG, ignored by default, and SIGUSR2, set to
 * SIG_IGN, each blocked as it comes and then let through by a wait's mask. */

struct io_event_raw {
    uint64_t data, obj;
    int64_t res, res2;
};
struct aio_sigset {
    const sigset_t *sigmask;
    size_t size;
};
struct uring_getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz, min_wait_usec;
    uint64_t ts;
};
#define IORING_ENTER_GETEVENTS 1U
#define IORING_ENTER_EXT_ARG 8U
#define MASKED 7

static const char *const masked_names[MASKED] = {
    "ppoll", "epoll_pwait", "epoll_pwait2", "pselect", "io_pgetevents", "io_uring_enter",
    "sigsuspend"};

static void alarmed(int number) { (void)number; }

static long masked_wait(int which, int ep, unsigned long aio, int ring, const sigset_t *empty) {
    struct timespec brief = {0, 200000000};
    struct epoll_event event;
    switch (which) {
    case 0: return ppoll(NULL, 0, &brief, empty);
    case 1: return epoll_pwait(ep, &event, 1, 200, empty);
    case 2: return syscall(441, ep, &event, 1, &brief, empty, 8);
    case 3: return pselect(0, NULL, NULL, NULL, &brief, empty);
    case 4: {
        struct io_event_raw got;
        struct aio_sigset set = {empty, 8};
        return syscall(SYS_io_pgetevents, aio, 1, 1, &got, &brief, &set);
    }
    case 5: {
        struct uring_getevents_arg arg = {(uintptr_t)empty, 8, 0, (uintptr_t)&brief};
        return syscall(426, ring, 0, 1, IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, &arg,
                       sizeof arg);
    }
    default:
        /* Only the timer's handler ends it: the ignored signal's restart
           waits on. */
        setitimer(ITIMER_REAL, &(struct itimerval){{0, 0}, {0, 200000}}, NULL);
        return sigsuspend(empty);
    }
}

static void masked_waits(int number) {
    int ep = epoll_create1(0);
    unsigned long aio = 0;
    syscall(SYS_io_setup, 1, &aio);
    char params[120] = {0};
    int ring = syscall(425, 4, params);
    sigset_t one, empty;
    sigemptyset(&one);
    sigaddset(&one, number);
    sigemptyset(&empty);
    for (int which = 0; which < MASKED; which++) {
        sigprocmask(SIG_BLOCK, &one, NULL);
        kill(getpid(), number);
        int was = pending(number);
        errno = 0;
        long r = masked_wait(which, ep, aio, ring, &empty);
        say("%d %s pending=%d %ld errno=%d pending=%d", number, masked_names[which], was, r,
            r < 0 ? errno : 0, pending(number));
        sigprocmask(SIG_UNBLOCK, &one, NULL);
    }
}

static int waits_case(void) {
    signal(SIGALRM, alarmed);
    signal(SIGUSR2, SIG_IGN);
    masked_waits(SIGURG);
    masked_waits(SIGUSR2);
    return 0;
}

/* --- ignored-signal-waited -------------------------------------------------
 * The same signals sent by another process while `sigtimedwait` waits, which
 * keeps the thread's own mask aside (Linux's `real_blocked`) and blocks no
 * signal it waits for meanwhile: one it waits for that the own mask blocks is
 * kept and taken; one it waits for that the own mask lets through is dropped
 * as it is sent; one it does not wait for that the own mask blocks stays
 * pending. */

static long state_of(pid_t pid);

static void waited_row(int number, int waited, int own) {
    sigset_t one, set, before;
    sigemptyset(&one);
    sigaddset(&one, number);
    sigemptyset(&set);
    sigaddset(&set, waited ? number : SIGUSR1);
    sigprocmask(own ? SIG_BLOCK : SIG_UNBLOCK, &one, &before);
    int go[2];
    if (pipe(go)) return;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) {
        char byte;
        read(go[0], &byte, 1);
        while (state_of(parent) != 'S') usleep(1000);
        kill(parent, number);
        _exit(0);
    }
    write(go[1], "g", 1);
    struct timespec second = {1, 0};
    errno = 0;
    int r = sigtimedwait(&set, NULL, &second);
    int error = r < 0 ? errno : 0;
    say("%d waited=%d own=%d %d errno=%d pending=%d", number, waited, own, r, error,
        pending(number));
    int status;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    close(go[0]);
    close(go[1]);
    /* Takes one left pending away before the next row. */
    sigset_t left;
    sigemptyset(&left);
    sigaddset(&left, number);
    struct timespec none = {0, 0};
    while (sigtimedwait(&left, NULL, &none) == number) {}
    sigprocmask(SIG_SETMASK, &before, NULL);
}

static int waited_case(void) {
    signal(SIGUSR2, SIG_IGN);
    /* SIGCHLD from the senders' ends is not one any row asks about. */
    signal(SIGCHLD, SIG_IGN);
    int numbers[] = {SIGURG, SIGUSR2};
    for (int i = 0; i < 2; i++) {
        waited_row(numbers[i], 1, 1);
        waited_row(numbers[i], 1, 0);
        waited_row(numbers[i], 0, 1);
    }
    return 0;
}

/* --- ignored-signal-traced -----------------------------------------------
 * A traced child, which Linux queues an ignored signal for, in each wait no
 * mask changes: SIGURG stops it in the wait for its tracer, which shows rax,
 * takes the signal back, and then ends the wait as it ends, if it runs
 * again. */

#define TRACED 10
static const char *const traced_names[TRACED] = {
    "sigtimedwait", "mq_timedreceive", "semtimedop", "msgrcv", "F_SETLKW",
    "flock",        "waitpid",         "futex",      "epoll_wait", "read"};

/* The calls the child has gone into, counted just before each in a page the
 * fork shares, and the futex word. */
static volatile int *shared;
static int lock_file, sem, queue, ep, in[2], child_pipe[2];
static mqd_t mq;
static char path[64], mq_name[64];

static long state_of(pid_t pid) {
    char name[64], line[256];
    snprintf(name, sizeof name, "/proc/%d/status", pid);
    FILE *f = fopen(name, "r");
    long state = 0;
    if (!f) return -1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "State:", 6)) state = line[7];
    fclose(f);
    return state;
}

static void enter(void) { __atomic_add_fetch(&shared[0], 1, __ATOMIC_SEQ_CST); }

/* Waits until `child` sleeps in the `nth` call it counted. */
static void sleeping_in(pid_t child, int nth) {
    while (__atomic_load_n(&shared[0], __ATOMIC_SEQ_CST) < nth) usleep(1000);
    while (state_of(child) != 'S') usleep(1000);
}

static int wait_status(pid_t pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return status;
}

static long traced_wait(int which) {
    struct timespec later;
    clock_gettime(CLOCK_REALTIME, &later);
    later.tv_sec += 5;
    struct timespec five = {5, 0};
    /* At least the queue's message size, as mq_timedreceive asks. */
    static char buffer[8192];
    switch (which) {
    case 0: {
        sigset_t usr1;
        sigemptyset(&usr1);
        sigaddset(&usr1, SIGUSR1);
        return sigtimedwait(&usr1, NULL, &five);
    }
    case 1: return mq_timedreceive(mq, buffer, sizeof buffer, NULL, &later);
    case 2: return semtimedop(sem, &(struct sembuf){0, -1, 0}, 1, &five);
    case 3: return msgrcv(queue, buffer, 8, 0, 0);
    case 4: {
        struct flock want = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        return fcntl(lock_file, F_SETLKW, &want);
    }
    case 5: {
        int own = open(path, O_RDWR);
        return flock(own, LOCK_EX);
    }
    case 6: {
        pid_t grandchild = fork();
        if (grandchild == 0) {
            char byte;
            read(child_pipe[0], &byte, 1);
            _exit(0);
        }
        enter();
        return waitpid(grandchild, NULL, 0) == grandchild;
    }
    case 7: {
        /* Woken, or the word already changed as it ran again: one answer. */
        long r = syscall(SYS_futex, &shared[1], 0 /* FUTEX_WAIT */, 0, &five, NULL, 0);
        return r == 0 || errno == EAGAIN ? 1 : r;
    }
    case 8: {
        struct epoll_event event;
        return epoll_wait(ep, &event, 1, 5000);
    }
    default: return read(in[0], buffer, 1);
    }
}

/* What the tracer does to end the `which` wait as it runs again. */
static void satisfy(int which, pid_t child) {
    char byte = 'x';
    struct flock none = {.l_type = F_UNLCK, .l_whence = SEEK_SET};
    switch (which) {
    case 0: kill(child, SIGUSR1); break;
    case 1: mq_send(mq, "m", 1, 0); break;
    case 2: semop(sem, &(struct sembuf){0, 1, 0}, 1); break;
    case 3: {
        struct {
            long type;
            char text[8];
        } message = {1, "m"};
        msgsnd(queue, &message, 8, 0);
        break;
    }
    case 4: fcntl(lock_file, F_SETLK, &none); break;
    case 5: flock(lock_file, LOCK_UN); break;
    case 6: write(child_pipe[1], &byte, 1); break;
    case 7:
        __atomic_store_n(&shared[1], 1, __ATOMIC_SEQ_CST);
        syscall(SYS_futex, &shared[1], 1 /* FUTEX_WAKE */, 1, NULL, NULL, 0);
        break;
    case 8: break;
    default: write(in[1], &byte, 1); break;
    }
}

static int traced_case(void) {
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 80;
    snprintf(path, sizeof path, "/tmp/ignored-signals-%d", getpid());
    snprintf(mq_name, sizeof mq_name, "/ignored-signals-%d", getpid());
    lock_file = open(path, O_RDWR | O_CREAT, 0600);
    sem = semget(IPC_PRIVATE, 1, 0600);
    queue = msgget(IPC_PRIVATE, 0600);
    mq = mq_open(mq_name, O_RDWR | O_CREAT, 0600, NULL);
    ep = epoll_create1(0);
    if (lock_file < 0 || sem < 0 || queue < 0 || mq == (mqd_t)-1 || ep < 0 || pipe(in) ||
        pipe(child_pipe))
        return 81;
    /* The tracer holds both locks the child asks for. */
    struct flock all = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(lock_file, F_SETLK, &all) || flock(lock_file, LOCK_EX)) return 82;
    pid_t child = fork();
    if (child == 0) {
        sigset_t usr1;
        sigemptyset(&usr1);
        sigaddset(&usr1, SIGUSR1);
        sigprocmask(SIG_BLOCK, &usr1, NULL);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0)) _exit(90);
        raise(SIGSTOP);
        for (int which = 0; which < TRACED; which++) {
            errno = 0;
            if (which != 6) enter();
            long r = traced_wait(which);
            say("%s %ld errno=%d", traced_names[which], r, r < 0 ? errno : 0);
        }
        _exit(0);
    }
    wait_status(child);
    ptrace(PTRACE_CONT, child, 0, 0);
    for (int which = 0; which < TRACED; which++) {
        sleeping_in(child, which + 1);
        kill(child, SIGURG);
        int status = wait_status(child);
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, child, 0, &regs);
        say("%s stop=%d rax=%lld", traced_names[which], WIFSTOPPED(status) ? WSTOPSIG(status) : -1,
            (long long)regs.rax);
        ptrace(PTRACE_CONT, child, 0, 0);
        satisfy(which, child);
        /* The grandchild's end sends the child SIGCHLD, which a traced child
           queues and stops for too. */
        if (which == 6) {
            status = wait_status(child);
            say("waitpid then stop=%d", WIFSTOPPED(status) ? WSTOPSIG(status) : -1);
            ptrace(PTRACE_CONT, child, 0, 0);
        }
    }
    int status = wait_status(child);
    say("exit=%d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    unlink(path);
    mq_unlink(mq_name);
    semctl(sem, 0, IPC_RMID);
    msgctl(queue, IPC_RMID, NULL);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!strcmp(mode, "ignored-signal-waited")) return waited_case();
    if (!strcmp(mode, "ignored-signal-waits")) return waits_case();
    if (!strcmp(mode, "ignored-signal-traced")) return traced_case();
    return 2;
}
