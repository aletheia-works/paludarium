/* lseek by a whence there is none of, on a descriptor of each kind: the
   descriptor is looked up first, then the whence, then whether the file can
   be sought in. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <unistd.h>

/* A whence is an unsigned int, so the last is SEEK_CUR. */
static const unsigned long wheres[] = {SEEK_CUR, SEEK_SET, SEEK_END, SEEK_DATA, SEEK_HOLE, 5, 6, 255, 0x7fffffff, 0xffffffff, 0x100000005, 0x100000001};

static void look(const char *name, long fd) {
    printf("%s:", name);
    if (fd < 0) {
        printf(" cannot be made, %d\n", errno);
        return;
    }
    for (unsigned i = 0; i < sizeof wheres / sizeof *wheres; i++) {
        long r = syscall(SYS_lseek, fd, 0L, wheres[i]);
        printf(" %ld", r < 0 ? -errno : r);
    }
    puts("");
}
static void opened(const char *path, int flags) {
    int fd = open(path, flags);
    look(path, fd);
    if (fd >= 0) close(fd);
}
int main(void) {
    int pipes[2], sockets[2];
    sigset_t none;
    sigemptyset(&none);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (pipe(pipes) || socketpair(AF_UNIX, SOCK_STREAM, 0, sockets)) return 1;
    look("a closed number", 700);
    look("O_PATH", open("/", O_PATH));
    look("a pipe to read", pipes[0]);
    look("a pipe to write", pipes[1]);
    look("a socket", sockets[0]);
    look("eventfd", eventfd(0, 0));
    look("epoll", epoll_create1(0));
    look("timerfd", timerfd_create(CLOCK_MONOTONIC, 0));
    look("signalfd", signalfd(-1, &none, 0));
    look("inotify", inotify_init1(0));
    look("pidfd", syscall(SYS_pidfd_open, getpid(), 0));
    look("memfd", memfd_create("sought", 0));
    look("a secret memfd", syscall(447 /* memfd_secret */, 0));
    look("fanotify", syscall(SYS_fanotify_init, 0, 0));
    look("userfaultfd", syscall(SYS_userfaultfd, 1));
    unsigned ring[30] = {0};
    look("io_uring", syscall(SYS_io_uring_setup, 1, ring));
    /* The task clock (1) of a software event (1), disabled, in the first size
       of struct perf_event_attr. */
    unsigned long event[8] = {1UL | 64UL << 32, 1, 0, 0, 0, 1};
    look("perf", syscall(SYS_perf_event_open, event, 0, -1, -1, 0));
    unsigned long execute = 1;
    look("landlock", syscall(SYS_landlock_create_ruleset, &execute, sizeof execute, 0));
    /* An array of one value of 8 bytes, and "r0 = 0; exit". */
    unsigned map[32] = {2, 4, 8, 1};
    look("a BPF map", syscall(SYS_bpf, 0, map, sizeof map));
    static const unsigned long code[] = {0xb7, 0x95};
    unsigned long program[16] = {1UL | 2UL << 32, (unsigned long)code, (unsigned long)"GPL"};
    look("a BPF program", syscall(SYS_bpf, 5, program, sizeof program));
    look("fsopen", syscall(SYS_fsopen, "tmpfs", 0));
    char sought[32];
    snprintf(sought, sizeof sought, "sought-%d", (int)getpid());
    long queue = syscall(SYS_mq_open, sought, O_CREAT | O_EXCL | O_RDWR, 0600, NULL);
    if (queue < 0 || syscall(SYS_mq_unlink, sought)) {
        printf("no message queue: %d\n", errno);
        return 2;
    }
    look("a message queue", queue);
    /* Data or a hole from a negative offset is ENXIO only since 7a5783cfac71,
       which the runner's kernel lacks: the unit tests have it. */
    static const long offsets[] = {-1, 0, 1, 79, 80, 81};
    for (int whence = SEEK_SET; whence <= SEEK_HOLE; whence++) {
        printf("a message queue by %d:", whence);
        for (unsigned i = whence > SEEK_END; i < sizeof offsets / sizeof *offsets; i++) {
            lseek(queue, 5, SEEK_SET);
            long r = lseek(queue, offsets[i], whence);
            printf(" %ld", r < 0 ? -errno : r);
            printf(" at %ld", (long)lseek(queue, 0, SEEK_CUR));
        }
        puts("");
    }
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    look("a terminal's master", master);
    char name[64] = "";
    if (master < 0 || unlockpt(master) || ptsname_r(master, name, sizeof name)) return 2;
    look("a terminal", open(name, O_RDWR | O_NOCTTY));
    opened("/proc/self/ns/net", O_RDONLY);
    opened("/dev/userfaultfd", O_RDWR);
    opened("/dev/null", O_RDWR);
    opened("/dev/zero", O_RDONLY);
    opened("/dev/full", O_RDONLY);
    opened("/dev/random", O_RDONLY);
    opened("/dev/urandom", O_RDONLY);
    /* A directory of a tmpfs, as the end of one is its file system's own. */
    opened("/dev/shm", O_RDONLY | O_DIRECTORY);
    opened("/proc", O_RDONLY | O_DIRECTORY);
    opened("/proc/self/fd", O_RDONLY | O_DIRECTORY);
    opened("/proc/self/fdinfo/1", O_RDONLY);
    opened("/proc/self/status", O_RDONLY);
    opened("/proc/self/maps", O_RDONLY);
    opened("/proc/self/mem", O_RDONLY);
    opened("/proc/self/exe", O_RDONLY);
    opened("/proc/uptime", O_RDONLY);
    opened("/proc/sys/kernel/ostype", O_RDONLY);
    puts("end");
    return 0;
}
