// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2027 aletheia-works

/* `flock` of files of every kind: a lock is the open file description's, and two of one inode are in each other's
   way (`locks_lock_file_wait`). The ends of a pipe have one inode, and so have all the files that the kernel makes
   without one of their own (`anon_inode_getfile`). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MOST = 64 };
static struct {
    const char *name;
    int fd;
} files[MOST];
static int count;
static void have(const char *name, int fd) {
    if (fd < 0) printf("%s: %s\n", name, strerror(errno));
    files[count].name = name;
    files[count++].fd = fd;
}
static void twice(const char *name, int flags) {
    have(name, open(name, flags));
    have(name, open(name, flags));
}
static int fd_of(const char *name) {
    for (int i = 0; i < count; i++)
        if (!strcmp(files[i].name, name)) return files[i].fd;
    return -1;
}
static int lock(int fd, int how) { return flock(fd, how) == 0 ? 0 : errno; }

/* The line that `fdinfo` has for the lock, as far as its process. */
static void line(int fd) {
    char path[64], text[1024] = {0};
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    int info = open(path, O_RDONLY);
    read(info, text, sizeof text - 1);
    close(info);
    char *at = strstr(text, "lock:");
    printf("  %.31s\n", at ? at : "none");
}
static void nothing(int number) { (void)number; }

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (unshare(CLONE_NEWNET) != 0) printf("unshare: %s\n", strerror(errno));
    int pipes[2], sockets[2];
    sigset_t none;
    sigemptyset(&none);
    for (int i = 0; i < 2; i++) {
        pipe(pipes);
        have("read end", pipes[0]);
        have("write end", pipes[1]);
        socketpair(AF_UNIX, SOCK_STREAM, 0, sockets);
        have("unix socket", sockets[0]);
        have("its peer", sockets[1]);
        have("inet socket", socket(AF_INET, SOCK_DGRAM, 0));
        have("netlink socket", socket(AF_NETLINK, SOCK_RAW, 0));
        have("eventfd", eventfd(0, 0));
        have("epoll", epoll_create1(0));
        have("timerfd", timerfd_create(CLOCK_MONOTONIC, 0));
        have("signalfd", signalfd(-1, &none, 0));
        have("inotify", inotify_init());
        have("pidfd", syscall(SYS_pidfd_open, getpid(), 0));
        have("memfd", memfd_create("m", 0));
    }
    twice("/dev/null", O_RDONLY);
    twice("/dev/zero", O_RDWR);
    twice("/dev/ptmx", O_RDWR | O_NOCTTY);
    twice("/proc/self/stat", O_RDONLY);
    twice("/proc/self", O_RDONLY);
    twice("/proc/version", O_RDONLY);
    twice("/proc/sys/kernel/ostype", O_RDONLY);
    twice("/proc/self/ns/net", O_RDONLY);
    twice("/sys/kernel", O_RDONLY);
    char own[] = "/tmp/flock-any-XXXXXX";
    mkdtemp(own), chdir(own);
    twice(".", O_RDONLY);
    chdir("/"), rmdir(own);
    mq_unlink("/flock-any");
    struct mq_attr sizes = {.mq_maxmsg = 1, .mq_msgsize = 8};
    have("queue", mq_open("/flock-any", O_CREAT | O_RDWR, 0600, &sizes));
    have("queue", mq_open("/flock-any", O_RDONLY));

    for (int i = 0; i < count; i++) {
        printf("%-24s", files[i].name);
        for (int how = LOCK_SH; how <= LOCK_EX; how++) {
            char others[MOST + 1] = {0};
            int error = lock(files[i].fd, how | LOCK_NB);
            for (int j = 0; j < count; j++) {
                int other = lock(files[j].fd, (how == LOCK_SH ? LOCK_EX : LOCK_SH) | LOCK_NB);
                others[j] = other == 0 ? '.' : other == EAGAIN ? 'x' : '?';
                if (j != i && other == 0) lock(files[j].fd, LOCK_UN);
                if (j == i) lock(files[i].fd, how | LOCK_NB);
            }
            printf(" %d %s", error, others);
            lock(files[i].fd, LOCK_UN);
        }
        printf("\n");
    }

    int one = fd_of("read end"), two = fd_of("write end");
    printf("none, %d\n", lock(one, LOCK_UN));
    line(one);
    printf("shared, %d", lock(one, LOCK_SH));
    printf(" and %d\n", lock(two, LOCK_SH));
    line(one), line(two);
    printf("one more than shared, %d\n", lock(one, LOCK_EX | LOCK_NB));
    line(one), line(two);
    printf("then the other, %d\n", lock(two, LOCK_EX | LOCK_NB));
    line(one), line(two);
    int same = dup(two);
    printf("by a second descriptor, %d", lock(same, LOCK_UN));
    printf(" which leaves room, %d\n", lock(one, LOCK_EX | LOCK_NB));
    if (fork() == 0) {
        printf("a child's shares it, %d", lock(one, LOCK_EX | LOCK_NB));
        printf(" and is in the way too, %d\n", lock(two, LOCK_SH | LOCK_NB));
        _exit(0);
    }
    wait(NULL);

    int tell[2];
    char c;
    pipe(tell);
    pid_t child = fork();
    if (child == 0) {
        printf("waits, %d\n", lock(two, LOCK_EX));
        write(tell[1], "x", 1);
        printf("has it, and goes\n");
        _exit(0);
    }
    usleep(50000);
    int given = lock(one, LOCK_UN);
    read(tell[0], &c, 1);
    waitpid(child, NULL, 0);
    printf("the first gave it up, %d\n", given);
    printf("the lock stays with the description, %d\n", lock(one, LOCK_EX | LOCK_NB));
    lock(two, LOCK_UN);

    lock(one, LOCK_EX);
    struct sigaction act = {.sa_handler = nothing};
    sigaction(SIGALRM, &act, NULL);
    ualarm(20000, 20000);
    printf("a signal ends a wait, %d\n", lock(two, LOCK_SH));
    ualarm(0, 0);
    close(one);
    for (int i = 0; i < count; i++)
        if (files[i].fd == one) files[i].fd = -1;
    printf("a close ends the lock, %d\n", lock(two, LOCK_EX | LOCK_NB));
    mq_unlink("/flock-any");
    return 0;
}
