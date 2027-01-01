/* Whether PR_GET_DUMPABLE gives 1 to processes that share their memory: they
   have one value, so each of them reads what any of them set, by
   PR_SET_DUMPABLE or by a change of its IDs. A process with memory of its
   own, after a fork or an execve, has a value of its own. One that has ended
   and is not waited for yet has the value still, as the other sets it. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* A row cannot be told, here or in a process this one made: nothing is
   compared with it. Said on the standard error, which no row is written to. */
static void cut(const char *what) {
    static const char said[] = "cut short: ";
    if (write(2, said, sizeof said - 1) < 0 || write(2, what, strlen(what)) < 0 || write(2, "\n", 1) < 0) _exit(8);
}
/* Whether the caller is dumpable as its user. What a change of IDs leaves
   instead is the machine's fs.suid_dumpable, 0 or 2. */
static int value(void) {
    return prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 1;
}
static void sets(int to) {
    if (prctl(PR_SET_DUMPABLE, to, 0, 0, 0)) cut("PR_SET_DUMPABLE");
}
/* Who owns a file of the caller's /proc directory. */
static int owner(void) {
    struct stat st;
    return stat("/proc/self/maps", &st) ? -1 : (int)st.st_uid;
}
/* And one of process `pid`'s. */
static int owner_of(pid_t pid) {
    char path[64];
    struct stat st;
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    return stat(path, &st) ? -1 : (int)st.st_uid;
}
static int ends_at_once(void *unused) {
    (void)unused;
    return 0;
}
static int waits(pid_t pid) {
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) {
        cut("a process to wait for");
        return -1;
    }
    return status;
}

static int to_sharer[2], from_sharer[2];
static volatile int sharer_read = -1;
/* A process in the caller's memory: it sets the value, and reads it again
   once the caller has set it. */
static int sharer(void *unused) {
    char byte;
    (void)unused;
    syscall(SYS_prctl, PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (write(from_sharer[1], "", 1) != 1 || read(to_sharer[0], &byte, 1) != 1) {
        cut("the turns of the process in this memory");
        return 1;
    }
    sharer_read = syscall(SYS_prctl, PR_GET_DUMPABLE, 0, 0, 0, 0) == 1;
    return 0;
}
static void shared(void) {
    char byte;
    char *stack = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED || pipe(to_sharer) || pipe(from_sharer)) {
        cut("a stack and pipes");
        return;
    }
    pid_t pid = clone(sharer, stack + 65536, CLONE_VM | SIGCHLD, 0);
    if (pid < 0) {
        cut("a process in this memory");
        return;
    }
    int told = read(from_sharer[0], &byte, 1) == 1;
    printf("after a process in its memory set 0: %d (told %d)\n", value(), told);
    sets(1);
    told = write(to_sharer[1], "", 1) == 1;
    int status = waits(pid);
    printf("that process, after this one set 1: %d (told %d, status %d)\n", sharer_read, told, status);
    printf("after that process ended: %d\n", value());
    close(to_sharer[0]);
    close(to_sharer[1]);
    close(from_sharer[0]);
    close(from_sharer[1]);
}

/* The program started again: it has memory of its own. */
static int again(const char *as) {
    if (as[0] == 'r') {
        printf("a program started from memory whose value was 0: %d\n", value());
        return 0;
    }
    sets(0);
    /* Tells its parent through descriptor 4, and waits at 3 until that one
       closes its end. */
    char byte;
    if (write(4, "", 1) != 1 || read(3, &byte, 1) != 0) {
        cut("the turns of the program");
        return 2;
    }
    return 0;
}

/* A process of user 1000: one that is not dumpable has its /proc files owned
   by root. With `ended`, a process in its memory that has ended, before it is
   waited for. */
static void as_user(int ended) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (setresgid(1000, 1000, 1000) || setresuid(1000, 1000, 1000)) {
            cut("the IDs of user 1000");
            _exit(9);
        }
        sets(1);
        if (!ended) {
            printf("as user 1000, dumpable: owner %d\n", owner());
            fflush(stdout);
            pid_t in = vfork();
            if (in == 0) {
                syscall(SYS_prctl, PR_SET_DUMPABLE, 0, 0, 0, 0);
                _exit(0);
            }
            waits(in);
            int now = value();
            printf("after a process in its memory set 0: %d, owner %d\n", now, owner());
            sets(1);
            now = value();
            printf("set to 1 again: %d, owner %d\n", now, owner());
            fflush(stdout);
            _exit(0);
        }
        char *stack = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        siginfo_t info;
        pid_t gone = stack == MAP_FAILED ? -1 : clone(ends_at_once, stack + 65536, CLONE_VM | SIGCHLD, 0);
        if (gone < 0 || waitid(P_PID, gone, &info, WEXITED | WNOWAIT)) {
            cut("a process in this memory that ends");
        } else {
            printf("a process in its memory that ended: owner %d\n", owner_of(gone));
            sets(0);
            printf("after this one set 0: owner %d\n", owner_of(gone));
            sets(1);
            printf("after this one set 1: owner %d\n", owner_of(gone));
            waits(gone);
        }
        fflush(stdout);
        _exit(0);
    }
    printf("that process: status %d\n", waits(pid));
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc > 1 && (!strcmp(argv[1], "reads") || !strcmp(argv[1], "holds"))) return again(argv[1]);
    /* The rows of a process that has ended are a case of their own: only
       Linux master keeps its files its user's. */
    if (argc > 1 && !strcmp(argv[1], "dumpable-shared-memory-ended")) {
        as_user(1);
        puts("done");
        return 0;
    }
    printf("at first: %d\n", value());

    /* A process in this one's memory changes its IDs and ends. */
    prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0);
    pid_t pid = vfork();
    if (pid == 0) {
        if (syscall(SYS_setresuid, 1000, 1000, 1000)) cut("the IDs of user 1000");
        _exit(0);
    }
    int status = waits(pid);
    int signal = -1;
    prctl(PR_GET_PDEATHSIG, &signal, 0, 0, 0);
    printf("after a process in its memory changed its IDs: %d (status %d), its parent-death signal %d\n", value(),
           status, signal);
    prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
    sets(1);
    printf("set to 1 again: %d\n", value());

    shared();

    /* A copy of the memory is another memory. */
    pid = fork();
    if (pid == 0) {
        sets(0);
        _exit(value());
    }
    status = waits(pid);
    printf("after a forked process set 0 (it read %d): %d\n", status >> 8, value());
    pid = fork();
    if (pid == 0) {
        if (setresuid(1000, 1000, 1000)) {
            cut("the IDs of user 1000");
            _exit(9);
        }
        _exit(value());
    }
    status = waits(pid);
    printf("after a forked process changed its IDs (it read %d): %d\n", status >> 8, value());

    /* So is a new program's. */
    sets(0);
    fflush(stdout);
    pid = vfork();
    if (pid == 0) {
        execl("/proc/self/exe", "dumpable-shared-memory", "reads", (char *)0);
        cut("a program to start");
        _exit(9);
    }
    status = waits(pid);
    printf("after it started a program (status %d): %d\n", status, value());
    sets(1);
    int to[2], from[2];
    char byte;
    if (pipe(to) || pipe(from) || to[0] != 3 || to[1] != 4) cut("pipes at 3 and 4");
    pid = fork();
    if (pid == 0) {
        /* Its end to write at takes the place of this one's. */
        dup2(from[1], 4);
        close(from[0]);
        close(from[1]);
        execl("/proc/self/exe", "dumpable-shared-memory", "holds", (char *)0);
        cut("a program to start");
        _exit(9);
    }
    close(to[0]);
    close(from[1]);
    int told = read(from[0], &byte, 1) == 1;
    printf("after a program it started set 0: %d (told %d)\n", value(), told);
    close(to[1]);
    printf("that program: status %d\n", waits(pid));

    as_user(0);
    puts("done");
    return 0;
}
