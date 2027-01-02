// F_OFD_GETLK with F_UNLCK tells of the open file description's own record locks (posix_test_locks_conflict), as no
// other query does; what F_GETLK and F_OFD_GETLK refuse, and in which order (fcntl_getlk, flock64_to_posix_lock); and
// what flock looks at before its descriptor: LOCK_MAND, whose locks are gone, and the request.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAND = 32, BAD = 99 };

static const char *error(long result) { return result < 0 ? strerror(errno) : "done"; }
static const char *type(int type) {
    static char other[16];
    if (type == F_RDLCK) return "read";
    if (type == F_WRLCK) return "write";
    if (type == F_UNLCK) return "none";
    snprintf(other, sizeof other, "%d", type);
    return other;
}
static void ask(const char *who, int fd, int command, int kind, int whence, long start, long length, int pid) {
    struct flock lock = {
        .l_type = (short)kind, .l_whence = (short)whence, .l_start = start, .l_len = length, .l_pid = pid};
    long got = fcntl(fd, command, &lock);
    const char *how = error(got);
    printf("%s %s %s from %d, %ld, %ld, %d: ", who, command == F_GETLK ? "F_GETLK" : "F_OFD_GETLK", type(kind), whence,
           start, length, pid);
    printf("%s", how);
    if (got == 0) {
        int owner = lock.l_pid;
        if (owner > 0 && owner != pid) owner = owner == getpid() ? 1 : owner == getppid() ? 2 : BAD;
        printf(", %s from %d, %ld, %ld, %d", type(lock.l_type), lock.l_whence, (long)lock.l_start, (long)lock.l_len,
               owner);
    }
    printf("\n");
}
static void set(int fd, int command, int kind, int whence, long start, long length, int pid) {
    struct flock lock = {
        .l_type = (short)kind, .l_whence = (short)whence, .l_start = start, .l_len = length, .l_pid = pid};
    long got = fcntl(fd, command, &lock);
    const char *how = error(got);
    printf("%s %s from %d, %ld, %ld, %d: ", command == F_SETLK ? "F_SETLK" : "F_OFD_SETLK", type(kind), whence, start,
           length, pid);
    printf("%s\n", how);
}
static void all(const char *who, int fd, int other) {
    static const long ranges[][2] = {{0, 0}, {0, 10}, {5, 1}, {20, 0}, {25, 1}, {35, 1}, {40, 10}, {100, 0}, {45, -40}};
    for (int kind = 0; kind < 4; kind++)
        for (unsigned i = 0; i < sizeof ranges / sizeof *ranges; i++)
            ask(who, fd, F_OFD_GETLK, kind, SEEK_SET, ranges[i][0], ranges[i][1], 0);
    ask(who, fd, F_GETLK, F_UNLCK, SEEK_SET, 0, 0, 0);
    ask(who, fd, F_GETLK, F_WRLCK, SEEK_SET, 0, 0, 0);
    ask(who, other, F_OFD_GETLK, F_UNLCK, SEEK_SET, 0, 0, 0);
}

int main(void) {
    char name[] = "/tmp/own-lock-query-XXXXXX";
    int fd = mkstemp(name), other = open(name, O_RDWR), reading = open(name, O_RDONLY), path = open(name, O_PATH);
    unlink(name);
    if (fd < 0 || other < 0 || ftruncate(fd, 50) != 0) return 1;
    int second = dup(fd);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    all("unlocked", fd, other);
    set(fd, F_OFD_SETLK, F_WRLCK, SEEK_SET, 0, 10, 0);
    set(fd, F_OFD_SETLK, F_RDLCK, SEEK_SET, 20, 10, 0);
    set(other, F_OFD_SETLK, F_WRLCK, SEEK_SET, 40, 5, 0);
    set(fd, F_SETLK, F_RDLCK, SEEK_SET, 25, 20, 0);
    set(fd, F_SETLK, F_WRLCK, SEEK_SET, 32, 2, 0);
    all("its own", fd, other);
    ask("a copy", second, F_OFD_GETLK, F_UNLCK, SEEK_SET, 0, 0, 0);
    fflush(stdout);
    if (fork() == 0) {
        ask("a child", fd, F_OFD_GETLK, F_UNLCK, SEEK_SET, 0, 0, 0);
        ask("a child", fd, F_GETLK, F_WRLCK, SEEK_SET, 32, 2, 0);
        fflush(stdout);
        _exit(0);
    }
    wait(NULL);

    // Refused: the range, the type and the process, in which order.
    lseek(fd, 10, SEEK_SET);
    static const int commands[] = {F_GETLK, F_OFD_GETLK};
    for (int i = 0; i < 2; i++) {
        for (int kind = F_WRLCK; kind < 4; kind++) {
            ask("refused", fd, commands[i], kind, 7, 0, 0, 0);
            ask("refused", fd, commands[i], kind, SEEK_CUR, LONG_MAX, 1, 0);
            ask("refused", fd, commands[i], kind, SEEK_END, LONG_MAX - 49, 1, 0);
            ask("refused", fd, commands[i], kind, SEEK_SET, LONG_MAX, 2, 0);
            ask("refused", fd, commands[i], kind, SEEK_CUR, -11, 1, 0);
            ask("refused", fd, commands[i], kind, SEEK_SET, 5, -6, 0);
            ask("refused", fd, commands[i], kind, SEEK_SET, 90, 1, 77);
            ask("refused", fd, commands[i], kind, SEEK_SET, LONG_MAX, 1, 0);
        }
    }
    static const int setting[] = {F_SETLK, F_OFD_SETLK};
    for (int i = 0; i < 2; i++) {
        for (int kind = F_RDLCK; kind < 4; kind++) {
            set(reading, setting[i], kind, SEEK_END, LONG_MAX, 1, 77);
            set(reading, setting[i], kind, SEEK_SET, 90, 1, 77);
            set(reading, setting[i], kind, SEEK_SET, 90, 1, 0);
        }
    }

    static const int requests[] = {LOCK_SH, LOCK_EX, LOCK_UN,        0,         3, LOCK_NB, 16,
                                   64,      MAND,    MAND | LOCK_SH, MAND | 64, -1};
    int descriptors[] = {fd, reading, path, BAD};
    for (int i = 0; i < 4; i++) {
        for (unsigned j = 0; j < sizeof requests / sizeof *requests; j++) {
            int request = requests[j] < 0 ? requests[j] : requests[j] | LOCK_NB;
            printf("flock of %d, %#x: %s\n", i, (unsigned)request, error(syscall(SYS_flock, descriptors[i], request)));
            flock(descriptors[i], LOCK_UN);
        }
    }
    return 0;
}
