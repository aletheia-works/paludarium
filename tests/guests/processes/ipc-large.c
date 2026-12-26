// System V messages, semaphores and operations larger than the defaults
// allow, in an IPC namespace of the caller's own whose limits are raised. A
// set over INT_MAX bytes is ENOMEM.
// No semop here asks for that many: Linux warns of such a size in its log and
// is tainted until the next boot, whatever the namespace. The unit tests of
// the kernel crate have those rows, with the answers of Linux 7.4.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/syscall.h>
#include <unistd.h>

static void need(int good, int line) {
    if (good) return;
    fflush(stdout);
    fprintf(stderr, "cut short: line %d: %s\n", line, strerror(errno));
    exit(1);
}
#define NEED(x) need((x), __LINE__)

static void limit(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    NEED(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);
}

static void row(const char *name, long number, long result) {
    int error = errno;
    printf("%s %ld: ", name, number);
    if (result < 0)
        printf("errno %d\n", error);
    else
        printf("ok\n");
}

// (The C library refuses more than 65535 semaphores itself.)
static int make_set(int count) { return (int)syscall(SYS_semget, IPC_PRIVATE, (long)count, 0600L); }

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    NEED(!unshare(CLONE_NEWIPC));
    limit("/proc/sys/kernel/sem", "2147483647 2147483647 60000 32000");
    limit("/proc/sys/kernel/msgmax", "2147483647");
    limit("/proc/sys/kernel/msgmnb", "2147483647");

    static const int counts[] = {1, 32001, 100000, 1 << 25, 1 << 30, INT_MAX};
    for (unsigned i = 0; i < sizeof counts / sizeof *counts; i++) {
        int id = make_set(counts[i]);
        row("semget", counts[i], id);
        if (id >= 0) NEED(!semctl(id, 0, IPC_RMID));
    }

    int set = make_set(100000);
    NEED(set >= 0);
    unsigned short *values = calloc(100000, sizeof *values);
    NEED(values != NULL);
    for (int i = 0; i < 100000; i++) values[i] = (unsigned short)(i % 32768);
    row("SETALL", 100000, semctl(set, 0, SETALL, values));
    memset(values, 0, 100000 * sizeof *values);
    row("GETALL", 100000, semctl(set, 0, GETALL, values));
    int same = 0;
    for (int i = 0; i < 100000; i++) same += values[i] == i % 32768;
    printf("values kept: %d\n", same);

    // A semaphore's number has 16 bits.
    struct sembuf *ops = calloc(60000, sizeof *ops);
    NEED(ops != NULL);
    for (int i = 0; i < 60000; i++) ops[i] = (struct sembuf){.sem_num = (unsigned short)(i % 30000), .sem_op = 1};
    row("semop", 60000, syscall(SYS_semop, set, ops, 60000L));
    printf("semaphore 7: %d\n", semctl(set, 7, GETVAL));
    static const long many[] = {1, 1000, 60000, 60001};
    for (unsigned i = 0; i < sizeof many / sizeof *many; i++) {
        row("semop, no operations there,", many[i], syscall(SYS_semop, set, 8L, many[i]));
        row("semop, no set,", many[i], syscall(SYS_semop, -1, 8L, many[i]));
    }
    NEED(!semctl(set, 0, IPC_RMID));

    int queue = msgget(IPC_PRIVATE, 0600);
    NEED(queue >= 0);
    static const long sizes[] = {8192, 8193, 65536, 1000003, 5000000};
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        long size = sizes[i];
        char *message = malloc(sizeof(long) + size);
        NEED(message != NULL);
        *(long *)message = 1;
        for (long at = 0; at < size; at++) message[sizeof(long) + at] = (char)(at % 251);
        row("msgsnd", size, msgsnd(queue, message, size, IPC_NOWAIT));
        memset(message + sizeof(long), 0, size);
        ssize_t got = msgrcv(queue, message, size, 0, IPC_NOWAIT);
        long kept = 0;
        for (long at = 0; at < size; at++) kept += message[sizeof(long) + at] == (char)(at % 251);
        printf("msgrcv: %zd, %ld kept\n", got, kept);
        free(message);
    }
    NEED(!msgctl(queue, IPC_RMID, NULL));
    printf("done\n");
    return 0;
}
