/* A clone with an fs base that is refused (CLONE_SETTLS, EPERM) and another
 * fault as well: which error comes first, for a process and for a thread.
 * Each fault is shown alone too. And which addresses clone takes as the new
 * task's stack: any, as the task has nothing on it yet. Run as root, for the
 * limits on namespaces and tasks; no new task runs any C. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* No user address with four-level paging or with five-level. */
#define REFUSED 0x8000000000000000ull
#define NEWTIME 0x80
#define INTO_CGROUP 0x200000000ull
/* What a thread of this process is made with. */
#define THREAD (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD)

struct sched_attr {
    uint32_t size, sched_policy;
    uint64_t sched_flags;
    int32_t sched_nice;
    uint32_t sched_priority;
    uint64_t sched_runtime, sched_deadline, sched_period;
};
struct request {
    uint64_t flags, pidfd, child, parent, signal, stack, size, base, set_tid, set_tid_size, cgroup;
};

/* The call; the new task leaves at once. */
static long spawn(long number, long a, long b, long c, long d, long e) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    long result;
    __asm__ volatile("syscall\n"
                     "test %%rax, %%rax\n"
                     "jnz 1f\n"
                     "mov $60, %%eax\n"
                     "xor %%edi, %%edi\n"
                     "syscall\n"
                     "1:\n"
                     : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return result;
}
static long made(long result, int thread) {
    if (result > 0 && !thread) waitpid((pid_t)result, NULL, __WALL);
    return result > 0 ? 1 : result;
}
static long ask(const struct request *given, int thread, int refused) {
    struct request r = *given;
    if (thread) r.flags |= THREAD, r.signal = 0;
    if (refused) r.flags |= CLONE_SETTLS, r.base = REFUSED;
    return made(spawn(SYS_clone3, (long)&r, sizeof r, 0, 0, 0), thread);
}
static void row(const char *what, const struct request *r) {
    printf("%s: a process %ld,", what, ask(r, 0, 0));
    printf(" %ld;", ask(r, 0, 1));
    printf(" a thread %ld,", ask(r, 1, 0));
    printf(" %ld\n", ask(r, 1, 1));
}
/* The same without the good thread, which would take the process along. */
static void process(const char *what, const struct request *r) {
    printf("%s: %ld,", what, ask(r, 0, 0));
    printf(" %ld\n", ask(r, 0, 1));
}
static void put(const char *path, const char *value) {
    int f = open(path, O_WRONLY);
    if (f < 0 || write(f, value, strlen(value)) < 0) printf("%s: error %d\n", path, errno);
    close(f);
}
static const struct request plain = {.signal = SIGCHLD};

static void arguments(void) {
    struct request r = plain;
    row("nothing else", &r);
    r.flags = CLONE_SYSVSEM | CLONE_NEWIPC;
    row("an undo list for a new IPC namespace", &r);
    r = plain, r.signal = 200;
    process("a signal there is not", &r);
    int ids[1] = {1};
    r = plain, r.set_tid = (uint64_t)(uintptr_t)ids, r.set_tid_size = 1;
    row("an ID that is taken", &r);
    ids[0] = -1;
    row("an ID there is not", &r);
    r.set_tid_size = 40;
    row("IDs for too many namespaces", &r);
    int fd;
    r = plain, r.flags = CLONE_PIDFD, r.pidfd = (uint64_t)(uintptr_t)&fd;
    struct rlimit was, none;
    getrlimit(RLIMIT_NOFILE, &was);
    none = was, none.rlim_cur = 3;
    setrlimit(RLIMIT_NOFILE, &none);
    row("no descriptor left", &r);
    setrlimit(RLIMIT_NOFILE, &was);
    r.pidfd = 8;
    row("nowhere to write a pidfd", &r);
    r = plain, r.flags = INTO_CGROUP, r.cgroup = 77;
    row("a cgroup that is not open", &r);
}
static void namespaces(void) {
    static const struct {
        const char *name;
        uint64_t flag;
    } kinds[] = {{"uts", CLONE_NEWUTS}, {"ipc", CLONE_NEWIPC},   {"net", CLONE_NEWNET},
                 {"mnt", CLONE_NEWNS},  {"pid", CLONE_NEWPID},   {"user", CLONE_NEWUSER},
                 {"time", NEWTIME},     {"cgroup", CLONE_NEWCGROUP}};
    if (unshare(CLONE_NEWUSER)) printf("unshare: error %d\n", errno);
    for (unsigned i = 0; i < sizeof kinds / sizeof *kinds; i++) {
        char path[64];
        snprintf(path, sizeof path, "/proc/sys/user/max_%s_namespaces", kinds[i].name);
        put(path, "0");
        struct request r = plain;
        r.flags = kinds[i].flag;
        process(kinds[i].name, &r);
    }
}
static void limits(void) {
    struct request r = plain, uts = plain;
    uts.flags = CLONE_NEWUTS;
    int ids[1] = {5};
    syscall(SYS_setresuid, 54321, 54321, 54321);
    row("no namespace for a user", &uts);
    r.set_tid = (uint64_t)(uintptr_t)ids, r.set_tid_size = 1;
    row("no ID to name for a user", &r);
    struct rlimit none = {0, 0};
    setrlimit(RLIMIT_NPROC, &none);
    row("no task left", &plain);
    row("no task left for a namespace", &uts);
}
static void gone(void) {
    if (unshare(CLONE_NEWPID)) printf("unshare: error %d\n", errno);
    made(spawn(SYS_clone, SIGCHLD, 0, 0, 0, 0), 0);
    struct request r = plain;
    process("a PID namespace that is over", &r);
    r.flags = CLONE_NEWPID;
    process("one in it", &r);
}
static void deadline(void) {
    struct sched_attr a = {.size = sizeof a, .sched_policy = 6, .sched_runtime = 1000000,
                           .sched_deadline = 100000000, .sched_period = 100000000};
    long set = syscall(SYS_sched_setattr, 0, &a, 0);
    if (set) printf("sched_setattr: error %d\n", errno);
    row("a deadline task", &plain);
}
static void stacks(void) {
    static const uint64_t stacks[] = {1, 0x7fffffffefffull, 0x7ffffffff000ull, 0x800000000000ull,
                                      0x8000000000000000ull, 0xffff800000000000ull, ~0ull};
    for (unsigned i = 0; i < sizeof stacks / sizeof *stacks; i++) {
        long s = (long)stacks[i];
        printf("stack %#llx: a process %ld,", (unsigned long long)stacks[i],
               made(spawn(SYS_clone, SIGCHLD, s, 0, 0, 0), 0));
        printf(" a thread %ld,", made(spawn(SYS_clone, THREAD, s, 0, 0, 0), 1));
        printf(" with the base %ld\n", made(spawn(SYS_clone, SIGCHLD | CLONE_SETTLS, s, 0, 0, REFUSED), 0));
    }
}

int main(void) {
    static const struct {
        const char *name;
        void (*run)(void);
    } parts[] = {{"arguments", arguments}, {"namespaces", namespaces}, {"limits", limits},
                 {"gone", gone},           {"deadline", deadline},     {"stacks", stacks}};
    for (unsigned i = 0; i < sizeof parts / sizeof *parts; i++) {
        printf("-- %s\n", parts[i].name);
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            parts[i].run();
            fflush(stdout);
            _exit(0);
        }
        int status = 0;
        waitpid(child, &status, 0);
        printf("status %x\n", (unsigned)status);
    }
    return 0;
}
