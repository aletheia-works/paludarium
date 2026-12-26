/* What RLIMIT_NPROC counts and refuses, compared with Linux: nproc-tasks makes
   tasks at and past the limit, nproc-exec changes to a user past its limit and
   runs a program, and nproc-namespace does both in user namespaces.
   nproc-machine reaches kernel.threads-max too, which it sets for the whole
   machine, so natively it runs only in the latest kernel's virtual machine
   (ci/latest-kernel/run-suites.sh). Runs as root: every row runs in a process
   group of its own, as users no other case has, so that what else runs on the
   machine does not count. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* musl has no headers of Linux's own: struct clone_args, struct
   __user_cap_header_struct and struct __user_cap_data_struct. */
struct clone3 {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls, set_tid, set_tid_size, cgroup;
};
struct cap_header {
    uint32_t version;
    int pid;
};
struct cap_data {
    uint32_t effective, permitted, inheritable;
};
#define CAP_VERSION_3 0x20080522
#define CAP_KILL 5
#define CAP_SETUID 7
#define CAP_SYS_ADMIN 21
#define CAP_SYS_RESOURCE 24
#define INTO_CGROUP 0x200000000ULL
#ifndef CLONE_PIDFD
#define CLONE_PIDFD 0x1000
#endif
#ifndef AT_EXECVE_CHECK
#define AT_EXECVE_CHECK 0x10000
#endif
#ifndef SYS_clone3
#define SYS_clone3 435
#endif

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
static void limit(uint64_t soft, uint64_t hard) {
    struct rlimit r = {soft, hard};
    if (prlimit(0, RLIMIT_NPROC, &r, NULL)) printf("[prlimit %s] ", en(errno));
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
/* A row that cannot make what it is about: left out, it would be alike on both
   sides, so the case says so and fails. */
static int cut_short;
static void cut(const char *what) {
    dprintf(2, "cut short: %s: %s\n", what, strerror(errno));
    cut_short = 1;
}
enum { FORK, VFORK, CLONE, CLONE3, THREAD };
static int idle(void *a) {
    (void)a;
    for (;;) syscall(SYS_pause);
    return 0;
}
/* A thread that runs `fn`, which does not return, on a stack of its own: its
   ID, or -1 and errno. musl's clone() refuses CLONE_THREAD with EINVAL and asks
   the kernel nothing. The thread has its maker's errno. */
static pid_t thread(int (*fn)(void *)) {
    char *stack = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) return -1;
    register int (*entry)(void *) __asm__("r12") = fn;
    long made;
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "xor %%ebp, %%ebp\n\t"
                     "xor %%edi, %%edi\n\t"
                     "call *%%r12\n\t"
                     "ud2\n\t"
                     "1:"
                     : "=a"(made)
                     : "a"((long)SYS_clone),
                       "D"((long)(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)),
                       "S"(stack + 16384), "d"(0L), "r"(entry)
                     : "rcx", "r8", "r10", "r11", "memory");
    if (made >= 0) return (pid_t)made;
    munmap(stack, 16384);
    errno = (int)-made;
    return -1;
}
static pid_t start(int kind) {
    if (kind == FORK) {
        pid_t p = syscall(SYS_fork);
        if (!p) idle(0);
        return p;
    }
    if (kind == CLONE3) {
        struct clone3 a = {.exit_signal = SIGCHLD};
        pid_t p = syscall(SYS_clone3, &a, sizeof a);
        if (!p) idle(0);
        return p;
    }
    if (kind == THREAD) return thread(idle);
    char *st = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return clone(idle, st + 16384, CLONE_VM | SIGCHLD, 0);
}
/* A task of `kind` that stays. RLIMIT_NPROC and the machine's limit refuse one
   with EAGAIN alone: any other error is not what a row asks about. */
static pid_t make(int kind) {
    pid_t p = start(kind);
    if (p < 0 && errno != EAGAIN) {
        int e = errno;
        cut("a task that stays");
        errno = e;
    }
    return p;
}
static pid_t kids[64];
static int nkids;
/* Makes up to `most` tasks that stay: how many came, and what stopped it. */
static void grow(int kind, int most) {
    int n = 0, e = 0;
    while (n < most) {
        pid_t p = make(kind);
        if (p < 0) {
            e = errno;
            break;
        }
        if (kind != THREAD) kids[nkids++] = p;
        n++;
    }
    printf("made=%d %s ", n, en(e));
}
static void reap(void) {
    while (nkids) {
        kill(kids[--nkids], SIGKILL);
        waitpid(kids[nkids], NULL, __WALL);
    }
}
/* One fork, whose child ends at once. */
static const char *once(void) {
    pid_t p = syscall(SYS_fork);
    if (!p) _exit(0);
    if (p < 0) return en(errno);
    waitpid(p, NULL, 0);
    return "ok";
}
/* `n` processes of real user `uid`, made by root, that stay. */
static void crowd(int uid, int n) {
    int p[2];
    char c;
    if (pipe(p)) return;
    while (n--) {
        pid_t k = syscall(SYS_fork);
        if (!k) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            become(uid);
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            (void)!write(p[1], "x", 1);
            idle(0);
        }
        kids[nkids++] = k;
        (void)!read(p[0], &c, 1);
    }
    close(p[0]);
    close(p[1]);
}
static const char *run(const char *what) {
    fflush(stdout);
    char *argv[] = {"nproc", (char *)what, NULL}, *env[] = {NULL};
    execve("/proc/self/exe", argv, env);
    return en(errno);
}
/* Asks whether `path` may run, and runs nothing. */
static const char *check(const char *path, int flags) {
    char *argv[] = {"nproc", NULL}, *env[] = {NULL};
    return en(syscall(SYS_execveat, AT_FDCWD, path, argv, env, AT_EXECVE_CHECK | flags) ? errno : 0);
}
/* execve in a child would lose the mark, so the case's own process does it. */
#define CASE(name) static void name(int u)
CASE(at_limit) {
    become(u);
    for (int l = 0; l < 4; l++) {
        limit(l, 100);
        printf("limit%d:", l);
        grow(FORK, 5);
        reap();
    }
}
CASE(kinds) {
    become(u);
    limit(3, 100);
    printf("clone:");
    grow(CLONE, 5);
    reap();
    printf("clone3:");
    grow(CLONE3, 5);
    reap();
    pid_t p = vfork();
    if (!p) _exit(0);
    printf("vfork:%s ", en(p < 0 ? errno : 0));
    if (p > 0) waitpid(p, 0, 0);
    limit(1, 100);
    p = vfork();
    if (!p) _exit(0);
    printf("vfork_at_1:%s ", en(p < 0 ? errno : 0));
    limit(4, 100);
    grow(FORK, 1);
    printf("then_threads:");
    grow(THREAD, 6);
    printf("then_fork:%s ", once());
    reap();
}
CASE(zombie) {
    become(u);
    limit(2, 100);
    pid_t p = syscall(SYS_fork);
    if (!p) _exit(0);
    siginfo_t si;
    waitid(P_PID, p, &si, WEXITED | WNOWAIT);
    printf("unreaped:%s ", once());
    waitpid(p, 0, 0);
    printf("reaped:%s ", once());
}
CASE(real_id) {
    int v = next_uid + 5000;
    crowd(u, 3);
    pid_t p = fork();
    if (!p) {
        rset(u, v);
        limit(2, 100);
        printf("real_crowded:%s ", once());
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, 0, 0);
    p = fork();
    if (!p) {
        rset(v, u);
        limit(2, 100);
        printf("effective_crowded:%s ", once());
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, 0, 0);
    reap();
}
CASE(root) {
    limit(1, 100);
    (void)u;
    printf("all_caps:");
    grow(FORK, 3);
    reap();
    caps(0, 0);
    printf("no_caps:");
    grow(FORK, 3);
    reap();
}
CASE(root_effective) {
    rset(u, 0);
    limit(1, 100);
    printf("real_user_euid0:");
    grow(FORK, 3);
    reap();
}
CASE(root_real) {
    limit(1, 100);
    syscall(SYS_setresuid, 0, u, u);
    printf("real0_euid_user:");
    grow(FORK, 3);
    reap();
}
CASE(cap_resource) {
    with_caps(u, BIT(CAP_SYS_RESOURCE), BIT(CAP_SYS_RESOURCE));
    limit(1, 100);
    grow(FORK, 3);
    reap();
    caps(0, BIT(CAP_SYS_RESOURCE));
    printf("permitted_only:");
    grow(FORK, 3);
    reap();
}
CASE(cap_admin) {
    with_caps(u, BIT(CAP_SYS_ADMIN), BIT(CAP_SYS_ADMIN));
    limit(1, 100);
    grow(FORK, 3);
    reap();
}
CASE(cap_other) {
    with_caps(u, BIT(CAP_SETUID) | BIT(CAP_KILL), BIT(CAP_SETUID) | BIT(CAP_KILL));
    limit(1, 100);
    grow(FORK, 3);
    reap();
}
CASE(infinity) {
    limit(RLIM_INFINITY, RLIM_INFINITY);
    become(u);
    printf("inf:");
    grow(FORK, 8);
    reap();
}
CASE(lowered) {
    become(u);
    limit(10, 10);
    grow(FORK, 4);
    limit(2, 10);
    printf("lowered:%s ", once());
    reap();
    printf("fewer:%s ", once());
}
CASE(inherit) {
    become(u);
    limit(7, 9);
    struct rlimit r;
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        getrlimit(RLIMIT_NPROC, &r);
        printf("child=%d/%d ", (int)r.rlim_cur, (int)r.rlim_max);
        fflush(stdout);
        run("show");
        _exit(1);
    }
    waitpid(p, 0, 0);
}
/* setresuid to a user with `others` processes and a limit of 3, then execve. */
static void over(int u, int others) {
    crowd(u, others);
    limit(3, 100);
    printf("setresuid:%s ", en(rset(u, u)));
}
CASE(exec_below) {
    over(u, 1);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_equal) {
    over(u, 2);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_over) {
    over(u, 5);
    printf("exec:%s ", run("ran"));
    printf("again:");
    printf("%s ", run("ran"));
}
CASE(exec_raised) {
    over(u, 5);
    limit(50, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_raised_lowered) {
    over(u, 5);
    limit(50, 100);
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_enoent) {
    char *av[] = {"x", 0};
    over(u, 5);
    limit(50, 100);
    execve("/no/such", av, av + 1);
    printf("missing:%s ", en(errno));
    limit(3, 100);
    printf("then:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_enoent_over) {
    char *av[] = {"x", 0};
    over(u, 5);
    execve("/no/such", av, av + 1);
    printf("missing_over:%s ", en(errno));
}
CASE(check_over) {
    over(u, 5);
    printf("check:%s ", check("/proc/self/exe", 0));
    printf("missing:%s ", check("/no/such", 0));
    printf("flags:%s ", check("/proc/self/exe", 1));
    printf("exec:%s ", run("ran"));
}
/* Whether a check that is let through takes the mark from the exec after. */
CASE(check_raised_lowered) {
    over(u, 5);
    limit(50, 100);
    printf("check:%s ", check("/proc/self/exe", 0));
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(check_missing_lowered) {
    over(u, 5);
    limit(50, 100);
    printf("missing:%s ", check("/no/such", 0));
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(check_flags_lowered) {
    over(u, 5);
    limit(50, 100);
    printf("flags:%s ", check("/proc/self/exe", 1));
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_fork_first) {
    over(u, 5);
    printf("fork:%s exec:", once());
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_unmarked) {
    become(u);
    limit(10, 100);
    grow(FORK, 4);
    limit(2, 100);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_same_id) {
    over(u, 5);
    printf("same:%s ", en(rset(u, u)));
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_same_raised) {
    over(u, 5);
    limit(50, 100);
    printf("same:%s ", en(rset(u, u)));
    limit(3, 100);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_effective) {
    crowd(u, 5);
    limit(3, 100);
    printf("euid:%s ", en(syscall(SYS_setresuid, -1, u, -1) ? errno : 0));
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_cap) {
    crowd(u, 5);
    limit(3, 100);
    with_caps(u, BIT(CAP_SYS_RESOURCE), BIT(CAP_SYS_RESOURCE));
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_child) {
    crowd(u, 5);
    limit(3, 100);
    with_caps(u, BIT(CAP_SYS_RESOURCE), BIT(CAP_SYS_RESOURCE));
    fflush(stdout);
    pid_t p = fork();
    if (!p) {
        printf("child_exec:");
        fflush(stdout);
        printf("%s ", run("ran"));
        fflush(stdout);
        _exit(0);
    }
    waitpid(p, 0, 0);
    printf("parent_after_fork_exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_after_exec) {
    over(u, 5);
    limit(50, 100);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("again"));
}
CASE(exec_to_root) {
    crowd(u, 5);
    limit(3, 100);
    syscall(SYS_setresuid, u, 0, 0);
    printf("back_to_0:%s ", en(syscall(SYS_setresuid, 0, 0, 0) ? errno : 0));
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
/* A user's own count follows a change of real ID, of one thread too. */
static int moved_uid;
static volatile int moved;
static int mover(void *a) {
    (void)a;
    syscall(SYS_setresuid, moved_uid, -1, -1);
    moved = 1;
    for (;;) syscall(SYS_pause);
    return 0;
}
CASE(moves) {
    int go[2], did[2];
    char c;
    (void)!pipe(go);
    (void)!pipe(did);
    moved_uid = next_uid + 6000;
    pid_t h = fork();
    if (!h) {
        rset(u, 0);
        (void)!write(did[1], "x", 1);
        (void)!read(go[0], &c, 1);
        syscall(SYS_setresuid, moved_uid, 0, 0);
        (void)!write(did[1], "x", 1);
        idle(0);
    }
    (void)!read(did[0], &c, 1);
    fflush(stdout);
    pid_t t = fork();
    if (!t) {
        become(u);
        limit(2, 100);
        printf("before:%s ", once());
        (void)!write(go[1], "x", 1);
        (void)!read(did[0], &c, 1);
        printf("after:%s ", once());
        fflush(stdout);
        _exit(0);
    }
    waitpid(t, 0, 0);
    kill(h, SIGKILL);
    waitpid(h, 0, 0);
}
CASE(thread_moves) {
    int did[2];
    char c;
    (void)!pipe(did);
    moved_uid = next_uid + 7000;
    pid_t h = fork();
    if (!h) {
        rset(u, 0);
        if (thread(mover) < 0) _exit(1);
        while (!moved) usleep(1000);
        (void)!write(did[1], "x", 1);
        idle(0);
    }
    close(did[1]);
    if (read(did[0], &c, 1) != 1) return cut("no thread that moves");
    fflush(stdout);
    pid_t t = fork();
    if (!t) {
        become(u);
        printf("leader_and_self:");
        limit(3, 100);
        grow(FORK, 4);
        reap();
        fflush(stdout);
        _exit(0);
    }
    waitpid(t, 0, 0);
    kill(h, SIGKILL);
    waitpid(h, 0, 0);
}
CASE(order) {
    become(u);
    limit(1, 100);
       pid_t p = syscall(SYS_clone, CLONE_THREAD | SIGCHLD, 0, 0, 0, 0);
    printf("thread_no_sighand:%s ", en(p < 0 ? errno : 0));
    p = syscall(SYS_clone, CLONE_NEWUSER | CLONE_FS | SIGCHLD, 0, 0, 0, 0);
    if (!p) _exit(0);
    printf("newuser_fs:%s ", en(p < 0 ? errno : 0));
    p = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
    if (!p) _exit(0);
    printf("newuser:%s ", en(p < 0 ? errno : 0));
    p = syscall(SYS_clone, CLONE_NEWNET | SIGCHLD, 0, 0, 0, 0);
    if (!p) _exit(0);
    printf("newnet_unprivileged:%s ", en(p < 0 ? errno : 0));
    p = syscall(SYS_clone, CLONE_PIDFD | SIGCHLD, 0, 8, 0, 0);
    if (!p) _exit(0);
    printf("pidfd_fault:%s ", en(p < 0 ? errno : 0));
    struct clone3 a = {.exit_signal = SIGCHLD};
    int one = 1;
    a.set_tid = (uintptr_t)&one;
    a.set_tid_size = 1;
    p = syscall(SYS_clone3, &a, sizeof a);
    if (!p) _exit(0);
    printf("set_tid_unprivileged:%s ", en(p < 0 ? errno : 0));
    a = (struct clone3){.exit_signal = SIGCHLD, .flags = INTO_CGROUP, .cgroup = 999};
    p = syscall(SYS_clone3, &a, sizeof a);
    if (!p) _exit(0);
    printf("bad_cgroup:%s ", en(p < 0 ? errno : 0));
    printf("unshare_newuser:%s ", en(unshare(CLONE_NEWUSER) ? errno : 0));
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
CASE(ns_alone) {
    become(u);
    limit(3, 100);
    newuser(u);
    grow(FORK, 6);
    reap();
}
CASE(ns_outside) {
    crowd(u, 2);
    become(u);
    limit(4, 100);
    newuser(u);
    grow(FORK, 6);
}
CASE(ns_raised) {
    become(u);
    limit(3, 100);
    newuser(u);
    limit(50, 100);
    grow(FORK, 8);
    reap();
}
CASE(ns_raised_outside) {
    crowd(u, 2);
    become(u);
    limit(4, 100);
    newuser(u);
    limit(50, 100);
    grow(FORK, 8);
}
CASE(ns_lowered) {
    crowd(u, 3);
    become(u);
    limit(50, 100);
    newuser(u);
    limit(3, 100);
    grow(FORK, 6);
}
CASE(ns_own_count) {
    become(u);
    limit(50, 100);
    fflush(stdout);
    int p[2];
    char c;
    (void)!pipe(p);
    pid_t k = fork();
    if (!k) {
        newuser(u);
        grow(FORK, 3);
        (void)!write(p[1], "x", 1);
        fflush(stdout);
        idle(0);
    }
    (void)!read(p[0], &c, 1);
    limit(5, 100);
    printf("outside_sees_inside_at_5:%s ", once());
    limit(6, 100);
    printf("at_6:%s ", once());
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
}
CASE(ns_root) {
    (void)u;
    limit(1, 100);
    newuser(0);
    grow(FORK, 3);
    reap();
}
CASE(ns_over_exec) {
    crowd(u, 5);
    become(u);
    limit(3, 100);
    printf("over_first ");
    newuser(u);
    printf("exec:");
    fflush(stdout);
    printf("%s ", run("ran"));
}
CASE(exec_far_over) {
    crowd(u, 12);
    limit(3, 100);
    printf("setresuid:%s ", en(rset(u, u)));
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_far_over_zero) {
    crowd(u, 12);
    limit(0, 0);
    printf("setresuid:%s ", en(rset(u, u)));
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(crowd_counts) {
    crowd(u, 3);
    become(u);
    limit(4, 100);
    printf("at_4:%s ", once());
    limit(5, 100);
    printf("at_5:%s ", once());
}
CASE(ns_two_users) {
    char b[64];
    limit(3, 100);
    fflush(stdout);
    prctl(PR_SET_DUMPABLE, 1);
    int p[2], q[2];
    char c;
    (void)!pipe(p);
    (void)!pipe(q);
    pid_t k = fork();
    if (!k) {
        printf("unshare:%s ", en(unshare(CLONE_NEWUSER) ? errno : 0));
        (void)!write(p[1], "x", 1);
        (void)!read(q[0], &c, 1);
        printf("inside_setresuid:%s ", en(rset(1000, 1000)));
        grow(FORK, 5);
        reap();
        limit(50, 100);
        printf("raised:");
        grow(FORK, 5);
        reap();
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
static void fewer(int n) {
    while (n--) {
        kill(kids[--nkids], SIGKILL);
        waitpid(kids[nkids], NULL, __WALL);
    }
}
CASE(exec_three) {
    over(u, 3);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_four) {
    over(u, 4);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(exec_edge) {
    over(u, 5);
    fewer(2);
    printf("left_4_of_3:%s ", run("ran"));
    fewer(1);
    printf("left_3_of_3:");
    printf("%s ", run("ran"));
}
CASE(exec_fault) {
    over(u, 5);
    printf("bad_path:%s ", en(syscall(SYS_execve, 8, 0, 0) ? errno : 0));
    printf("execveat_flags:%s ", en(syscall(SYS_execveat, -1, "", 0, 0, 0x40000000) ? errno : 0));
}
CASE(exec_fork_ok) {
    crowd(u, 5);
    limit(3, 100);
    with_caps(u, BIT(CAP_SYS_RESOURCE), BIT(CAP_SYS_RESOURCE));
    printf("before:%s fork:", run("ran"));
    printf("%s after:", once());
    printf("%s ", run("ran"));
}
CASE(exec_setreuid) {
    crowd(u, 5);
    limit(3, 100);
    syscall(SYS_setreuid, u, u);
    printf("setreuid:%s ", run("ran"));
}
CASE(exec_setuid) {
    crowd(u, 5);
    limit(3, 100);
    syscall(SYS_setuid, u);
    printf("setuid:%s ", run("ran"));
}
CASE(exec_real_only) {
    crowd(u, 5);
    limit(3, 100);
    syscall(SYS_setresuid, u, -1, -1);
    printf("real_only:%s ", run("ran"));
}
CASE(exec_unshare) {
    crowd(u, 5);
    limit(3, 100);
    become(u);
    limit(50, 100);
    newuser(u);
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
/* clone3 with `size` bytes of `args`: 0 or its errno; a child that comes ends
   at once. */
static int clone3_error(struct clone3 args, size_t size) {
    pid_t p = syscall(SYS_clone3, &args, size);
    if (!p) _exit(0);
    if (p < 0) return errno;
    waitpid(p, NULL, __WALL);
    return 0;
}
/* What clone3 says of its arguments at the limit, which is asked after them. */
CASE(clone3_arguments) {
    become(u);
    limit(1, 100);
    int one = 1;
    struct clone3 good = {.exit_signal = SIGCHLD}, a;
    printf("good:%s ", en(clone3_error(good, sizeof good)));
    printf("size_63:%s ", en(clone3_error(good, 63)));
    a = good, a.exit_signal = 65;
    printf("signal:%s ", en(clone3_error(a, sizeof a)));
    a = good, a.stack = (uintptr_t)&one;
    printf("stack:%s ", en(clone3_error(a, sizeof a)));
    a = good, a.set_tid_size = 1;
    printf("set_tid_size:%s ", en(clone3_error(a, sizeof a)));
    a.set_tid = 8;
    printf("set_tid_fault:%s ", en(clone3_error(a, sizeof a)));
    a = good, a.flags = INTO_CGROUP, a.cgroup = 999;
    printf("cgroup:%s ", en(clone3_error(a, sizeof a)));
    printf("cgroup_size_80:%s ", en(clone3_error(a, 80)));
    a.cgroup = 1ULL << 31;
    printf("cgroup_large:%s ", en(clone3_error(a, sizeof a)));
    a.set_tid = 8, a.set_tid_size = 1;
    printf("cgroup_large_set_tid_fault:%s ", en(clone3_error(a, sizeof a)));
}
/* What it says after the limit, as root: a descriptor that is no cgroup's comes
   last, and leaves neither a task nor a pidfd. */
CASE(clone3_after) {
    (void)u;
    int self = getpid(), word = -1, before = dup(0);
    close(before);
    struct clone3 good = {.exit_signal = SIGCHLD, .flags = INTO_CGROUP, .cgroup = 999}, a;
    printf("closed:%s ", en(clone3_error(good, sizeof good)));
    int file = open("/proc/self/stat", O_RDONLY);
    a = good, a.cgroup = file;
    printf("file:%s ", en(clone3_error(a, sizeof a)));
    close(file);
    a = good, a.set_tid = (uintptr_t)&self, a.set_tid_size = 1;
    printf("taken_id:%s ", en(clone3_error(a, sizeof a)));
    a = good, a.flags |= CLONE_PIDFD, a.pidfd = 8;
    printf("pidfd_fault:%s ", en(clone3_error(a, sizeof a)));
    a.pidfd = (uintptr_t)&word;
    printf("pidfd:%s ", en(clone3_error(a, sizeof a)));
    int after = dup(0);
    close(after);
    printf("written:%d left:%d ", word == before, after != before);
    a = good, a.exit_signal = 0;
    a.flags |= CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    printf("thread:%s ", en(clone3_error(a, sizeof a)));
    a = good, a.flags |= CLONE_NEWUSER | CLONE_FS;
    printf("newuser_fs:%s ", en(clone3_error(a, sizeof a)));
    printf("children:%s ", waitpid(-1, NULL, WNOHANG | __WALL) < 0 && errno == ECHILD ? "none" : "some");
}
/* The rows of each mode, and the first user of its own, which no other mode's
   rows have: they may run at once. */
/* The rows that reach kernel.threads-max. While it is 1 no one on the machine
   makes a task, so the row's body runs in a child made before, which asks this
   process, still root, to lower it and to put it back. */
static int ask[2], answer[2];
static void machine(char what) {
    char c;
    if (write(ask[1], &what, 1) != 1 || read(answer[0], &c, 1) != 1) printf("[no answer] ");
}
static void lower(void) { machine('l'); }
static void restore(void) { machine('r'); }
static void lowering(int u, void (*body)(int)) {
    char was[32] = "", now[32] = "", c;
    int fd = open("/proc/sys/kernel/threads-max", O_RDWR | O_CLOEXEC);
    ssize_t n = pread(fd, was, sizeof was - 1, 0);
    if (n <= 0 || pipe2(ask, O_CLOEXEC) || pipe2(answer, O_CLOEXEC)) {
        printf("[threads-max %s] ", en(errno));
        return;
    }
    pid_t p = fork();
    if (!p) {
        close(ask[0]);
        close(answer[1]);
        body(u);
        fflush(stdout);
        reap();
        _exit(0);
    }
    close(ask[1]);
    close(answer[0]);
    struct pollfd wait = {ask[0], POLLIN, 0};
    /* It is put back whatever the child does, before the row's alarm. */
    while (poll(&wait, 1, 10000) == 1 && read(ask[0], &c, 1) == 1) {
        if (c == 'l' ? pwrite(fd, "1", 1, 0) != 1 : pwrite(fd, was, n, 0) != n) break;
        (void)!write(answer[1], &c, 1);
    }
    int back = pwrite(fd, was, n, 0) == n && pread(fd, now, sizeof now - 1, 0) == n && !strcmp(was, now);
    close(answer[1]);
    if (!wait.revents) kill(p, SIGKILL);
    waitpid(p, NULL, 0);
    printf("back:%s ", back ? "ok" : "no");
}
static void both_reached_body(int u) {
    become(u);
    limit(1, 100);
    lower();
    printf("fork:%s ", once());
    printf("thread:%s ", en(make(THREAD) < 0 ? errno : 0));
    restore();
    printf("user_limit_only:%s ", once());
    limit(2, 100);
    printf("neither:%s ", once());
}
CASE(both_reached) { lowering(u, both_reached_body); }
static void root_at_machine_body(int u) {
    (void)u;
    limit(1, 100);
    lower();
    printf("fork:%s ", once());
    restore();
    printf("restored:%s ", once());
}
CASE(root_at_machine) { lowering(u, root_at_machine_body); }
/* A task the machine's limit refused counts for the user no more. */
static void given_back_body(int u) {
    become(u);
    limit(3, 100);
    lower();
    for (int i = 0; i < 4; i++) printf("fork:%s ", once());
    restore();
    grow(FORK, 5);
}
CASE(given_back) { lowering(u, given_back_body); }
/* The user's limit is asked first: a clone past it leaves the mark that
   setresuid made, and one the machine's limit refuses takes it away. */
static void mark_goes_body(int u) {
    over(u, 5);
    limit(50, 100);
    lower();
    printf("fork:%s ", once());
    restore();
    limit(3, 100);
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(mark_goes) { lowering(u, mark_goes_body); }
static void mark_stays_body(int u) {
    over(u, 5);
    lower();
    printf("fork:%s ", once());
    restore();
    printf("exec:");
    printf("%s ", run("ran"));
}
CASE(mark_stays) { lowering(u, mark_stays_body); }
static const struct row {
    const char *name;
    void (*run)(int);
} tasks[] = {{"at_limit", at_limit},
             {"kinds", kinds},
             {"zombie", zombie},
             {"real_id", real_id},
             {"root", root},
             {"root_effective", root_effective},
             {"root_real", root_real},
             {"cap_resource", cap_resource},
             {"cap_admin", cap_admin},
             {"cap_other", cap_other},
             {"infinity", infinity},
             {"lowered", lowered},
             {"inherit", inherit},
             {"moves", moves},
             {"thread_moves", thread_moves},
             {"order", order}, {"clone3_arguments", clone3_arguments}, {"clone3_after", clone3_after},
             {"crowd_counts", crowd_counts}},
  execs[] = {{"exec_below", exec_below},
             {"exec_equal", exec_equal},
             {"exec_over", exec_over},
             {"exec_raised", exec_raised},
             {"exec_raised_lowered", exec_raised_lowered},
             {"exec_enoent", exec_enoent},
             {"exec_enoent_over", exec_enoent_over},
             {"check_over", check_over},
             {"check_raised_lowered", check_raised_lowered},
             {"check_missing_lowered", check_missing_lowered},
             {"check_flags_lowered", check_flags_lowered},
             {"exec_fork_first", exec_fork_first},
             {"exec_unmarked", exec_unmarked},
             {"exec_same_id", exec_same_id},
             {"exec_same_raised", exec_same_raised},
             {"exec_effective", exec_effective},
             {"exec_cap", exec_cap},
             {"exec_child", exec_child},
             {"exec_after_exec", exec_after_exec},
             {"exec_to_root", exec_to_root},
             {"exec_far_over", exec_far_over},
             {"exec_far_over_zero", exec_far_over_zero},
             {"exec_three", exec_three},
             {"exec_four", exec_four},
             {"exec_edge", exec_edge},
             {"exec_fault", exec_fault},
             {"exec_fork_ok", exec_fork_ok},
             {"exec_setreuid", exec_setreuid},
             {"exec_setuid", exec_setuid},
             {"exec_real_only", exec_real_only}},
  namespaces[] = {{"ns_alone", ns_alone},         {"ns_outside", ns_outside},
                  {"ns_raised", ns_raised},       {"ns_raised_outside", ns_raised_outside},
                  {"ns_lowered", ns_lowered},     {"ns_own_count", ns_own_count},
                  {"ns_root", ns_root},           {"ns_over_exec", ns_over_exec},
                  {"ns_two_users", ns_two_users}, {"exec_unshare", exec_unshare}},
  machines[] = {{"both_reached", both_reached},
                {"root_at_machine", root_at_machine},
                {"given_back", given_back},
                {"mark_goes", mark_goes},
                {"mark_stays", mark_stays}};
#define MODE(name, rows, uid) {name, rows, sizeof rows / sizeof *rows, uid}
static const struct {
    const char *name;
    const struct row *rows;
    size_t count;
    int uid;
} modes[] = {MODE("nproc-tasks", tasks, 20000), MODE("nproc-exec", execs, 30000),
             MODE("nproc-namespace", namespaces, 35000), MODE("nproc-machine", machines, 37000)};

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
        _exit(cut_short);
    }
    int status = 0;
    waitpid(p, &status, 0);
    kill(-p, SIGKILL);
    /* The alarm too: a row that hangs says nothing of its rest. */
    if (WIFSIGNALED(status)) {
        printf("[signal %d]", WTERMSIG(status));
        dprintf(2, "cut short: %s: signal %d\n", row->name, WTERMSIG(status));
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) cut_short = 1;
    printf("\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    /* The programs the rows run. */
    if (!strcmp(mode, "ran")) {
        printf("ran ");
        return 0;
    }
    if (!strcmp(mode, "again")) {
        limit(3, 100);
        printf("ran second:");
        printf("%s ", run("ran"));
        return 0;
    }
    if (!strcmp(mode, "show")) {
        struct rlimit r;
        getrlimit(RLIMIT_NPROC, &r);
        printf("exec=%d/%d ", (int)r.rlim_cur, (int)r.rlim_max);
        return 0;
    }
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) {
        if (strcmp(mode, modes[i].name)) continue;
        next_uid = modes[i].uid;
        for (size_t r = 0; r < modes[i].count; r++) row(&modes[i].rows[r]);
        return cut_short;
    }
    return 2;
}
