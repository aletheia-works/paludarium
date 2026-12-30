/* setns by a pidfd of a process whose leader has ended while another thread
   goes on: the leader has no namespaces left to enter, whichever are asked
   for; a pidfd of the thread that goes on still enters its own. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREAD 0x80 /* PIDFD_THREAD */

static int ready[2], go[2];

static int enters(int pidfd, int kinds) { return setns(pidfd, kinds) ? errno : 0; }
static void *goes_on(void *none) {
    pid_t tid = syscall(SYS_gettid);
    (void)none;
    if (write(ready[1], &tid, sizeof tid) != sizeof tid) _exit(9);
    for (;;) pause();
}
static void child(void) {
    pthread_t thread;
    char byte;
    if (unshare(CLONE_NEWUTS) || sethostname("inner", 5)) _exit(8);
    if (pthread_create(&thread, NULL, goes_on, NULL)) _exit(7);
    if (read(go[0], &byte, 1) != 1) _exit(6);
    syscall(SYS_exit, 0);
}
static void name(const char *when) {
    char host[65] = "";
    gethostname(host, sizeof host - 1);
    printf("%s the host name is %s\n", when, strcmp(host, "inner") ? "the first one" : "inner");
}

int main(void) {
    static const struct {
        const char *name;
        int kinds;
    } asked[] = {{"uts", CLONE_NEWUTS},
                 {"ipc", CLONE_NEWIPC},
                 {"net", CLONE_NEWNET},
                 {"mount", CLONE_NEWNS},
                 {"pid", CLONE_NEWPID},
                 {"user", CLONE_NEWUSER},
                 {"uts and ipc", CLONE_NEWUTS | CLONE_NEWIPC}};
    pid_t tid;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (pipe(ready) || pipe(go)) return 1;
    pid_t pid = fork();
    if (pid == 0) child();
    if (read(ready[0], &tid, sizeof tid) != sizeof tid) return 2;
    int leader = syscall(SYS_pidfd_open, pid, 0), other = syscall(SYS_pidfd_open, tid, THREAD);
    if (leader < 0 || other < 0) return 3;
    name("at first");
    if (write(go[1], "", 1) != 1) return 4;
    /* The leader ends soon: its namespaces are entered until then. */
    struct timespec from, now;
    int gave = 0;
    clock_gettime(CLOCK_MONOTONIC, &from);
    while (!gave) {
        gave = enters(leader, CLONE_NEWIPC);
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - from.tv_sec > 10) break;
        if (!gave) usleep(200);
    }
    printf("by the leader's pidfd once it ended: %d\n", gave);
    for (unsigned i = 0; i < sizeof asked / sizeof *asked; i++)
        printf("by the leader's pidfd, %s: %d\n", asked[i].name, enters(leader, asked[i].kinds));
    name("after those");
    printf("by the other thread's pidfd, uts: %d\n", enters(other, CLONE_NEWUTS));
    name("after that");
    kill(pid, SIGKILL);
    int status;
    waitpid(pid, &status, 0);
    printf("by the leader's pidfd once the process is reaped: %d\n", enters(leader, CLONE_NEWUTS));
    puts("done");
    return 0;
}
