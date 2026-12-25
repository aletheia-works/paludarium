/* The status of a process whose thread, not the leader, runs a program: the
 * new program's, never what the old leader ended with, whether that one
 * pauses or has gone already. The case ends so itself, for the first
 * process. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROUNDS 200

/* The path of this program: `/proc/self/exe` leads nowhere once the leader
 * has exited. */
static char self[4096];

/* Whether the leader has exited, which shows it as a zombie while another
 * thread is left; waits up to 5 s for that. */
static int leader_gone(void) {
    for (int i = 0; i < 5000; i++) {
        char line[512] = {0};
        FILE *stat = fopen("/proc/self/stat", "r");
        if (!stat || !fgets(line, sizeof line, stat)) return 0;
        fclose(stat);
        char *name_end = strrchr(line, ')');
        if (name_end && name_end[1] == ' ' && name_end[2] == 'Z') return 1;
        usleep(1000);
    }
    return 0;
}
static void *runs(void *leader_exits) {
    /* Shown as another status, so that no round passes for one of an exited
     * leader without one. */
    if (leader_exits && !leader_gone()) _exit(9);
    char *args[] = {"exec-thread-exit", "ends", NULL};
    char *env[] = {NULL};
    execve(self, args, env);
    perror("execve");
    _exit(1);
}
static void start(int leader_exits) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, runs, leader_exits ? self : NULL)) _exit(2);
}
static void rounds(const char *name, int leader_exits) {
    int right = 0, others = 0, other = 0;
    for (int i = 0; i < ROUNDS; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            start(leader_exits);
            if (leader_exits) syscall(SYS_exit, 3);
            for (;;) pause();
        }
        int status = -1;
        if (waitpid(pid, &status, 0) != pid) status = -2;
        if (WIFEXITED(status) && WEXITSTATUS(status) == 7)
            right++;
        else if (!others++)
            other = status;
    }
    printf("%s: %d ended with the new program's status, %d with another (%#x)\n", name, right,
           others, other);
}
int main(int argc, char **argv) {
    /* By `exit`, which ends one thread, and not `exit_group`. */
    if (argc > 1 && !strcmp(argv[1], "ends")) syscall(SYS_exit, 7);
    if (readlink("/proc/self/exe", self, sizeof self - 1) <= 0) return 3;
    rounds("the leader pauses", 0);
    rounds("the leader exits", 1);
    fflush(stdout);
    start(0);
    for (;;) pause();
}
