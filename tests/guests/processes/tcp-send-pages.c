/* Where a TCP send whose buffer has an unreadable page stops: it copies a
   piece at a time into its thread's page fragment (current->task_frag),
   which goes on in a page while bytes copied into it before are not yet
   acknowledged or read, on any of the thread's sockets, and starts it again
   once they are; a page with fewer than 32 bytes left gives way to a new
   one, and a piece that faults moves nothing; sendfile and splice, whose
   pages a socket takes as they are, move nothing either. Each case runs in a child of
   its own, which starts with no page, kept on one CPU: Linux frees a read
   buffer at once only on the CPU that allocated it, and on another a little
   later (skb_attempt_defer_free), so a row that reads would otherwise hold
   the page or not as the scheduler moves the child. In a network namespace of its own, so
   as root. What prepares the row is told of only as it fails. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define AREA (1 << 20)

static char *area, *into;

static void need(int right, const char *what) {
    if (!right) perror(what);
}

/* A loopback connection with buffers far longer than any send here. */
static void connection(int *sender, int *peer) {
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof server;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    const int big = 4 << 20;
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 1), "listen");
    need(!getsockname(listener, (void *)&server, &len), "getsockname");
    *sender = socket(AF_INET, SOCK_STREAM, 0);
    need(!setsockopt(*sender, SOL_SOCKET, SO_SNDBUF, &big, sizeof big), "SO_SNDBUF");
    need(!connect(*sender, (void *)&server, sizeof server), "connect");
    *peer = accept(listener, NULL, NULL);
    need(*peer >= 0, "accept");
    need(!setsockopt(*peer, SOL_SOCKET, SO_RCVBUF, &big, sizeof big), "SO_RCVBUF");
    close(listener);
}

/* What a send of `len` bytes gives: its count, or its error's name. */
static void show(ssize_t sent) {
    if (sent < 0)
        printf(" %s", errno == EFAULT ? "EFAULT" : strerror(errno));
    else
        printf(" %zd", sent);
}

/* A send of hole + 8192 bytes with an unreadable page at `hole`. */
static ssize_t faulting(int fd, long hole) {
    need(!mprotect(area + hole, 4096, PROT_NONE), "mprotect");
    ssize_t sent = send(fd, area, hole + 8192, MSG_DONTWAIT);
    int error = errno;
    need(!mprotect(area + hole, 4096, PROT_READ | PROT_WRITE), "mprotect back");
    errno = error;
    return sent;
}

static void pause_a_little(void) { poll(NULL, 0, 20); }

enum before { NOTHING, UNREAD, READ, OTHER_TASK, FAULTS_FIRST, SENDFILE, SPLICE };

/* `first` bytes into `fd` by sendfile from a file, or by splice from a
   pipe. */
static void spliced(int fd, enum before how, long first) {
    if (how == SENDFILE) {
        int file = memfd_create("pages", 0);
        need(write(file, area, first) == first, "write the file");
        off_t at = 0;
        show(sendfile(fd, file, &at, first));
        close(file);
        return;
    }
    int pipe_ends[2];
    need(!pipe(pipe_ends), "pipe");
    need(write(pipe_ends[1], area, first) == first, "write the pipe");
    show(splice(pipe_ends[0], NULL, fd, NULL, first, 0));
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

/* Keeps this task on the CPU it is on. */
static void one_cpu(void) {
    int cpu = sched_getcpu();
    need(cpu >= 0, "sched_getcpu");
    if (cpu < 0) return;
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    need(!sched_setaffinity(0, sizeof one, &one), "sched_setaffinity");
}

/* A child: `first` bytes on connection A as `before` says, and with
   `on_a` 2 or 3 as many more by sendfile or splice; then the faulting send
   with a hole at `hole` on A itself (`on_a` 1) or on B. */
static void run(const char *name, enum before before, long first, int on_a, long hole) {
    int a, a_peer, b, b_peer;
    one_cpu();
    connection(&a, &a_peer);
    connection(&b, &b_peer);
    printf("%s, hole %ld:", name, hole);
    if (before == OTHER_TASK) {
        pid_t child = fork();
        if (child == 0) {
            need(send(a, area, first, MSG_DONTWAIT) == first, "send by the other task");
            _exit(0);
        }
        waitpid(child, NULL, 0);
    } else if (before == SENDFILE || before == SPLICE) {
        spliced(a, before, first);
    } else if (before != NOTHING) {
        show(send(a, area, first, MSG_DONTWAIT));
    }
    if (on_a > 1) spliced(a, on_a == 2 ? SENDFILE : SPLICE, first);
    pause_a_little();
    if (before == READ) {
        need(recv(a_peer, into, first, MSG_WAITALL) == first, "recv");
        pause_a_little();
    }
    if (before == FAULTS_FIRST) show(faulting(a, 12288));
    show(faulting(on_a == 1 ? a : b, hole));
    printf("\n");
    fflush(stdout);
}

static void in_a_child(const char *name, enum before before, long first, int on_a, long hole) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        run(name, before, first, on_a, hole);
        _exit(0);
    }
    waitpid(child, NULL, 0);
}

int main(void) {
    need(!unshare(CLONE_NEWNET), "unshare");
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(!ioctl(any, SIOCSIFFLAGS, &up), "lo up");
    area = mmap(NULL, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    into = mmap(NULL, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(area != MAP_FAILED && into != MAP_FAILED, "mmap");
    memset(area, 'x', AREA);
    for (long hole = 28672; hole <= 61440; hole += 32768) {
        in_a_child("nothing before", NOTHING, 0, 0, hole);
        in_a_child("8192 unread on A, then B", UNREAD, 8192, 0, hole);
        in_a_child("8192 unread on A, then A", UNREAD, 8192, 1, hole);
        in_a_child("8192 read on A, then B", READ, 8192, 0, hole);
        in_a_child("8192 unread on A by sendfile, then B", SENDFILE, 8192, 0, hole);
        in_a_child("8192 unread on A by splice, then B", SPLICE, 8192, 0, hole);
        in_a_child("8192 unread on A, 8192 more by sendfile, then B", UNREAD, 8192, 2, hole);
        in_a_child("8192 unread on A, 8192 more by splice, then B", UNREAD, 8192, 3, hole);
    }
    in_a_child("another task's 8192 unread on A, then B", OTHER_TASK, 8192, 0, 28672);
    in_a_child("32736 unread on A, then B", UNREAD, 32736, 0, 36864);
    in_a_child("32737 unread on A, then B", UNREAD, 32737, 0, 36864);
    in_a_child("8192 unread on A, A faults first, then B", FAULTS_FIRST, 8192, 0, 28672);
    return 0;
}
