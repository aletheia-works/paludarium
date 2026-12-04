#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Signals the kernel sends itself to the init of a nested PID namespace that
 * has no handler for them: SIGPIPE, SIGXFSZ, SIGIO, SIGXCPU and the parent
 * death signal. Each comes while another thread waits in ppoll with it
 * unblocked, and again blocked, to see whether it is kept pending. Mode
 * kernel-init-pdeath-handled gives the init a handler for the parent death
 * signal, to show it is sent at all, and kernel-init-pdeath-blocked blocks it
 * with none, to see it kept pending as the others are. Mode kernel-init-sigurg
 * does the same with the SIGURG of a loopback TCP connection's urgent byte,
 * the init named its owner by its own PID 1, in a network namespace of its
 * own whose loopback it brings up. The init is a child's child, in a user
 * and PID namespace of its own, so no root is needed. */

static void say(const char *format, ...) {
    va_list list;
    va_start(list, format);
    vprintf(format, list);
    va_end(list);
    putchar('\n');
    fflush(stdout);
}

static int pending(int number) {
    sigset_t set;
    sigemptyset(&set);
    sigpending(&set);
    return sigismember(&set, number);
}

static void block(int number, int how) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, number);
    sigprocmask(how, &set, NULL);
}

static long cpu_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

struct wait {
    int ms;
    int result;
    int error;
};

static void *waiter(void *arg) {
    struct wait *w = arg;
    sigset_t empty;
    sigemptyset(&empty);
    struct timespec t = {w->ms / 1000, (w->ms % 1000) * 1000000L};
    errno = 0;
    w->result = ppoll(NULL, 0, &t, &empty);
    w->error = w->result < 0 ? errno : 0;
    return NULL;
}

static int pipe_fds[2];
static int file_fd = -1;
static int io_fds[2];
static int ready[2];
static int urg_client = -1;
static int urg_server = -1;

static int trigger(const char *name) {
    errno = 0;
    if (!strcmp(name, "pipe")) {
        pipe(pipe_fds);
        close(pipe_fds[0]);
        int r = (int)write(pipe_fds[1], "x", 1);
        int e = errno;
        close(pipe_fds[1]);
        return r < 0 ? -e : r;
    }
    if (!strcmp(name, "xfsz")) {
        int r = ftruncate(file_fd, 4096);
        return r < 0 ? -errno : r;
    }
    if (!strcmp(name, "sigio")) {
        int r = (int)write(io_fds[1], "x", 1);
        char c;
        read(io_fds[0], &c, 1);
        return r;
    }
    if (!strcmp(name, "urg")) {
        int r = (int)send(urg_client, "!", 1, MSG_OOB);
        /* The urgent mark shows once the byte, and its SIGURG, have come. */
        struct pollfd p = {urg_server, POLLPRI, 0};
        int seen = poll(&p, 1, 2000) == 1 && (p.revents & POLLPRI);
        char c;
        recv(urg_server, &c, 1, MSG_OOB);
        return r < 0 ? -errno : seen;
    }
    if (!strcmp(name, "xcpu")) {
        long from = cpu_ms();
        while (cpu_ms() - from < 1100) {}
        return 0;
    }
    return -1;
}

static void probe(const char *name, int number, int wait_ms) {
    struct wait w = {wait_ms, 0, 0};
    pthread_t thread;
    pthread_create(&thread, NULL, waiter, &w);
    usleep(50000);
    int t = trigger(name);
    pthread_join(thread, NULL);
    say("%s unblocked trigger=%d wait=%d errno=%d pending=%d", name, t, w.result, w.error,
        pending(number));
    block(number, SIG_BLOCK);
    t = trigger(name);
    say("%s blocked trigger=%d pending=%d", name, t, pending(number));
    /* Taken away while still blocked, so that unblocking it ends nothing. */
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, number);
    struct timespec zero = {0, 0};
    sigtimedwait(&one, NULL, &zero);
    block(number, SIG_UNBLOCK);
}

static volatile sig_atomic_t caught;

static void on_usr2(int number) {
    caught = number;
}

/* The parent leaves while this thread waits, the handler set. Blocked until
 * ppoll lets it through, so it ends that wait wherever it comes. */
static int pdeath_handled(int done) {
    say("init is 1 %d", getpid() == 1);
    signal(SIGUSR2, on_usr2);
    block(SIGUSR2, SIG_BLOCK);
    prctl(PR_SET_PDEATHSIG, SIGUSR2);
    close(ready[0]);
    write(ready[1], "r", 1);
    sigset_t empty;
    sigemptyset(&empty);
    struct timespec t = {2, 0};
    errno = 0;
    int r = ppoll(NULL, 0, &t, &empty);
    say("pdeath handled wait=%d errno=%d caught=%d", r, r < 0 ? errno : 0, (int)caught);
    close(done);
    return 7;
}

/* The same with no handler, blocked: the parent's end of the ready pipe
 * closes as it exits, a moment before it sends the signal. */
static int pdeath_blocked(int done) {
    say("init is 1 %d", getpid() == 1);
    block(SIGUSR2, SIG_BLOCK);
    prctl(PR_SET_PDEATHSIG, SIGUSR2);
    close(ready[0]);
    write(ready[1], "r", 1);
    struct pollfd gone = {ready[1], 0, 0};
    poll(&gone, 1, 2000);
    struct timespec t = {0, 200000000};
    ppoll(NULL, 0, &t, NULL);
    say("pdeath blocked pending=%d", pending(SIGUSR2));
    close(done);
    return 7;
}

/* A loopback TCP connection whose server end the init owns, then SIGURG as
 * the others. */
static int sigurg(int done) {
    say("init is 1 %d", getpid() == 1);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0 || ioctl(u, SIOCGIFFLAGS, &ifr)) say("lo %d", errno);
    ifr.ifr_flags |= IFF_UP;
    if (u >= 0 && ioctl(u, SIOCSIFFLAGS, &ifr)) say("lo up %d", errno);
    if (u >= 0) close(u);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof at;
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, sizeof at) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&at, &len)) {
        say("listen %d", errno);
        return 3;
    }
    urg_client = socket(AF_INET, SOCK_STREAM, 0);
    if (urg_client < 0 || connect(urg_client, (struct sockaddr *)&at, sizeof at)) {
        say("connect %d", errno);
        return 3;
    }
    urg_server = accept(listener, NULL, NULL);
    say("owner set %d", fcntl(urg_server, F_SETOWN, getpid()));
    probe("urg", SIGURG, 300);
    /* Lets the parent leave as in the other modes. */
    close(ready[0]);
    write(ready[1], "r", 1);
    close(done);
    return 7;
}

static int init_main(int done, int kind) {
    if (kind == 1) return pdeath_handled(done);
    if (kind == 2) return pdeath_blocked(done);
    if (kind == 3) return sigurg(done);
    say("init is 1 %d", getpid() == 1);
    probe("pipe", SIGPIPE, 300);

    char path[] = "/tmp/kernel-init-XXXXXX";
    file_fd = mkstemp(path);
    unlink(path);
    struct rlimit fsize = {1024, RLIM_INFINITY};
    setrlimit(RLIMIT_FSIZE, &fsize);
    probe("xfsz", SIGXFSZ, 300);

    pipe(io_fds);
    fcntl(io_fds[0], F_SETOWN, getpid());
    fcntl(io_fds[0], F_SETFL, fcntl(io_fds[0], F_GETFL) | O_ASYNC);
    probe("sigio", SIGIO, 300);

    struct rlimit cpu = {1, 20};
    setrlimit(RLIMIT_CPU, &cpu);
    probe("xcpu", SIGXCPU, 3000);

    /* The parent leaves: the parent death signal, sent as it exits. */
    prctl(PR_SET_PDEATHSIG, SIGUSR2);
    struct wait w = {600, 0, 0};
    close(ready[0]);
    pthread_t thread;
    pthread_create(&thread, NULL, waiter, &w);
    usleep(50000);
    write(ready[1], "r", 1);
    pthread_join(thread, NULL);
    say("pdeath wait=%d errno=%d pending=%d", w.result, w.error, pending(SIGUSR2));
    close(done);
    return 7;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    int kind = !strcmp(mode, "kernel-init-pdeath-handled") ? 1
               : !strcmp(mode, "kernel-init-pdeath-blocked") ? 2
               : !strcmp(mode, "kernel-init-sigurg")         ? 3
                                                             : 0;
    if (!kind && strcmp(mode, "kernel-init-signals")) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int done[2];
    pipe(done);
    pipe(ready);
    pid_t outer = fork();
    if (outer == 0) {
        close(done[0]);
        int net = kind == 3 ? CLONE_NEWNET : 0;
        if (unshare(CLONE_NEWUSER | CLONE_NEWPID | net)) _exit(90);
        pid_t init = fork();
        if (init == 0) _exit(init_main(done[1], kind));
        close(done[1]);
        close(ready[1]);
        /* Leaves once the init waits for the parent death signal. */
        char c;
        if (read(ready[0], &c, 1) != 1) {
            int status = 0;
            waitpid(init, &status, 0);
            say("init %s %d", WIFEXITED(status) ? "exited" : "killed",
                WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status));
            _exit(1);
        }
        _exit(0);
    }
    close(done[1]);
    close(ready[0]);
    close(ready[1]);
    char c;
    while (read(done[0], &c, 1) > 0) {}
    int status = 0;
    waitpid(outer, &status, 0);
    say("outer %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
