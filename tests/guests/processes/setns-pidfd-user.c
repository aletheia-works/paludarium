/* What `setns` by a pidfd gives a process that enters another's user
   namespace together with other namespaces of it: every capability is asked
   of the caller as it is, in the user namespace that owns the namespace and
   in the one the caller is to be in. Root enters those the first user
   namespace owns; a mount namespace of a user namespace that another user
   made takes root's own CAP_SYS_ADMIN and CAP_SYS_CHROOT, and one that a
   process of the same user made takes neither. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x80
#endif
#define CHROOT 18
#define ADMIN 21

/* A process of user `uid` in a user namespace it made, with `more` new
   namespaces of that one, which waits. -1 when it could not be made. */
static pid_t holder(uid_t uid, int more) {
    int made[2];
    char byte;
    if (pipe(made)) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(made[0]);
        close(made[1]);
        return -1;
    }
    if (pid == 0) {
        close(made[0]);
        if (uid && (setresgid(uid, uid, uid) || setresuid(uid, uid, uid))) _exit(9);
        if (unshare(CLONE_NEWUSER | more)) _exit(8);
        if (write(made[1], "", 1) != 1) _exit(7);
        for (;;) pause();
    }
    close(made[1]);
    int ready = read(made[0], &byte, 1) == 1;
    close(made[0]);
    if (!ready) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    return pid;
}
static void ends(pid_t pid) {
    if (pid <= 0) return;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}
/* A child without capability `drops` (none if negative) enters the user
   namespace of `of` and its `kinds`, and says what it was given. */
static void row(const char *what, pid_t of, int kinds, int drops) {
    fflush(stdout);
    if (of < 0) {
        printf("%s: no namespace\n", what);
        return;
    }
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        struct {
            unsigned version;
            int pid;
        } header = {0x20080522, 0};
        struct {
            unsigned effective, permitted, inheritable;
        } sets[2];
        if (drops >= 0) {
            if (syscall(SYS_capget, &header, sets)) _exit(9);
            sets[0].effective &= ~(1u << drops);
            sets[0].permitted &= ~(1u << drops);
            if (syscall(SYS_capset, &header, sets)) _exit(8);
        }
        int fd = syscall(SYS_pidfd_open, of, 0);
        if (fd < 0) _exit(7);
        int gave = setns(fd, CLONE_NEWUSER | kinds) ? errno : 0;
        printf("%s: %d\n", what, gave);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    /* Its other namespaces are the first ones, which the first user
       namespace owns. */
    pid_t other = holder(1000, 0);
    row("with the UTS namespace", other, CLONE_NEWUTS, -1);
    row("with the IPC namespace", other, CLONE_NEWIPC, -1);
    row("with the network namespace", other, CLONE_NEWNET, -1);
    row("with the PID namespace", other, CLONE_NEWPID, -1);
    row("with the cgroup namespace", other, CLONE_NEWCGROUP, -1);
    row("with the time namespace", other, CLONE_NEWTIME, -1);
    row("with the mount namespace", other, CLONE_NEWNS, -1);
    row("with the network namespace, without CAP_SYS_ADMIN", other, CLONE_NEWNET, ADMIN);
    ends(other);
    /* A mount namespace that the user namespace owns. */
    pid_t theirs = holder(1000, CLONE_NEWNS);
    row("another user's mount namespace", theirs, CLONE_NEWNS, -1);
    row("another user's, without CAP_SYS_CHROOT", theirs, CLONE_NEWNS, CHROOT);
    row("another user's, without CAP_SYS_ADMIN", theirs, CLONE_NEWNS, ADMIN);
    ends(theirs);
    pid_t same = holder(0, CLONE_NEWNS);
    row("the same user's mount namespace", same, CLONE_NEWNS, -1);
    row("the same user's, without CAP_SYS_CHROOT", same, CLONE_NEWNS, CHROOT);
    row("the same user's, without CAP_SYS_ADMIN", same, CLONE_NEWNS, ADMIN);
    /* Its network namespace is the first one: the user namespace's step
       passes, and the one after it asks in the first user namespace. */
    row("the same user's, with the first network namespace, without CAP_SYS_ADMIN", same,
        CLONE_NEWNET, ADMIN);
    ends(same);
    puts("done");
    return 0;
}
