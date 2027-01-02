// A semop with SEM_UNDO that a set refuses: the process has its adjustments for the set all the same, and its exit,
// which has none to make, writes the set's time of the last operation.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <unistd.h>

enum { UNPRIVILEGED = 7, MOST = 32767 };
struct row {
    const char *name;
    unsigned short semaphore;
    short change;
    int user;
};
static int told(int id) {
    struct semid_ds set;
    if (semctl(id, 0, IPC_STAT, &set) != 0) return -1;
    return set.sem_otime != 0;
}
static int ask(int id, const struct row *row, int undo) {
    pid_t child = fork();
    if (child == 0) {
        struct sembuf operation = {.sem_num = row->semaphore, .sem_op = row->change};
        operation.sem_flg = (short)(IPC_NOWAIT | (undo ? SEM_UNDO : 0));
        if (row->user && setuid(UNPRIVILEGED) != 0) _exit(99);
        _exit(semop(id, &operation, 1) == 0 ? 0 : errno);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}
int main(void) {
    static const struct row ROWS[] = {{"a semaphore past the last", 9, 1, 0},
                                      {"too much taken", 0, -3, 0},
                                      {"too much given", 0, MOST, 0},
                                      {"no permission", 0, 1, 1},
                                      {"no permission past", 9, 1, 1},
                                      {"a wait for zero", 0, 0, 0},
                                      {"one given", 0, 1, 0},
                                      {"one given to the second", 1, 1, 0}};
    for (unsigned i = 0; i < sizeof ROWS / sizeof *ROWS; i++) {
        for (int undo = 0; undo < 2; undo++) {
            int id = semget(IPC_PRIVATE, 2, 0600);
            if (id < 0 || semctl(id, 0, SETVAL, 1) != 0) return 1;
            int got = ask(id, &ROWS[i], undo), time = told(id);
            int first = semctl(id, 0, GETVAL), second = semctl(id, 1, GETVAL);
            printf("%s%s: %s, %s, values %d %d\n", ROWS[i].name, undo ? " with SEM_UNDO" : "",
                   got ? strerror(got) : "done", time ? "a time" : "no time", first, second);
            semctl(id, 0, IPC_RMID);
        }
    }
    return 0;
}
