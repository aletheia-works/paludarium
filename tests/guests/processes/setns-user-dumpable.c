/* What a change of user namespace leaves of a process's dumpable flag and
   parent-death signal, which a change of credentials that gains a capability
   resets: a namespace of the process's own making and one a process of the
   same user made keep them, as does one within such a one; one that another
   user made resets them. So does an execve that gives the process a permitted
   capability it had dropped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Ends a process that could not be set up, which would keep the output open. */
static pid_t gone(pid_t pid) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
}
/* A process in a user namespace it made as user `uid`, which waits; with
   `within`, one more in a namespace made inside that one, whose ID it gives.
   -1 when the namespace could not be made. */
static pid_t holder(uid_t uid, int within, pid_t *inner) {
    int made[2], mapped[2];
    char byte;
    if (pipe(made) || pipe(mapped)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        pid_t below = 0;
        if (uid && (setresgid(uid, uid, uid) || setresuid(uid, uid, uid))) _exit(9);
        if (unshare(CLONE_NEWUSER)) _exit(8);
        if (write(made[1], "", 1) != 1 || read(mapped[0], &byte, 1) != 1) _exit(7);
        if (within) {
            int ready[2];
            if (pipe(ready)) _exit(6);
            below = fork();
            if (below == 0) {
                if (unshare(CLONE_NEWUSER)) _exit(5);
                if (write(ready[1], "", 1) != 1) _exit(4);
                for (;;) pause();
            }
            close(ready[1]);
            if (read(ready[0], &byte, 1) != 1) below = -1;
        }
        if (write(made[1], &below, sizeof below) != sizeof below) _exit(3);
        for (;;) pause();
    }
    close(made[1]);
    if (read(made[0], &byte, 1) != 1) return gone(pid);
    /* Its own IDs are there what they are here, so that it can make one more. */
    char path[64];
    static const char *const maps[] = {"uid_map", "gid_map"};
    for (int i = 0; i < 2 && !uid; i++) {
        sprintf(path, "/proc/%d/%s", (int)pid, maps[i]);
        int fd = open(path, O_WRONLY);
        if (fd < 0 || write(fd, "0 0 1", 5) != 5) return gone(pid);
        close(fd);
    }
    if (write(mapped[1], "", 1) != 1) return gone(pid);
    if (read(made[0], inner, sizeof *inner) != sizeof *inner || *inner < 0) return gone(pid);
    return pid;
}
static void ends(pid_t pid) {
    if (pid <= 0) return;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}
/* A child with both set makes the change, then says what it has left. */
static void row(const char *what, pid_t of) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        int signal = -1, gave = 0;
        prctl(PR_SET_PDEATHSIG, SIGUSR1);
        if (of < 0) {
            printf("%s: no namespace\n", what);
            _exit(0);
        }
        if (of == 0 && strcmp(what, "no change")) {
            gave = unshare(CLONE_NEWUSER) ? errno : 0;
        } else if (of) {
            char path[64];
            sprintf(path, "/proc/%d/ns/user", (int)of);
            int fd = open(path, O_RDONLY);
            gave = fd < 0 || setns(fd, CLONE_NEWUSER) ? errno : 0;
        }
        int dumpable = prctl(PR_GET_DUMPABLE);
        prctl(PR_GET_PDEATHSIG, &signal);
        printf("%s: %d, dumpable %s, parent-death signal %d\n", what, gave,
               dumpable == 1 ? "kept" : "reset", signal);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}

/* An execve of this program, which says what it has left: as it is, or after
   the process gave up a permitted capability that root's program has again. */
static void exec_row(const char *what, const char *self, int drops) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        struct {
            unsigned version;
            int pid;
        } header = {0x20080522, 0};
        struct {
            unsigned effective, permitted, inheritable;
        } sets[2];
        prctl(PR_SET_PDEATHSIG, SIGUSR1);
        if (drops) {
            if (syscall(SYS_capget, &header, sets)) _exit(9);
            sets[0].effective &= ~(1u << 21);
            sets[0].permitted &= ~(1u << 21);
            if (syscall(SYS_capset, &header, sets)) _exit(8);
        }
        execl(self, self, "shows", what, (char *)NULL);
        _exit(7);
    }
    waitpid(pid, NULL, 0);
}

int main(int count, char **args) {
    pid_t none, inner;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (count > 2 && !strcmp(args[1], "shows")) {
        int signal = -1, dumpable = prctl(PR_GET_DUMPABLE);
        prctl(PR_GET_PDEATHSIG, &signal);
        printf("%s: dumpable %s, parent-death signal %d\n", args[2],
               dumpable == 1 ? "kept" : "reset", signal);
        return 0;
    }
    /* The harness gives the program's path as the second argument. */
    const char *self = count > 2 ? args[2] : "/proc/self/exe";
    exec_row("an execve that gains nothing", self, 0);
    exec_row("an execve that gives back a capability it dropped", self, 1);
    row("no change", 0);
    row("a namespace of its own", 0);
    pid_t same = holder(0, 1, &inner);
    row("one a process of the same user made", same);
    row("one within that", same < 0 ? -1 : inner);
    pid_t other = holder(1000, 0, &none);
    row("one another user made", other);
    /* The one within is no child of this process, and would keep its output
       open. */
    if (same > 0 && inner > 0) kill(inner, SIGKILL);
    ends(same);
    ends(other);
    puts("done");
    return 0;
}
