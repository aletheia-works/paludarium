/* When a blocked call of a deadline task moves what it waits for, compared
   with Linux. The task has 10 ms of CPU time in a deadline of 20 of each
   period of 120 ms. A first event starts its period; a second one, 28 ms on, is
   past its deadline, so the task runs only as its next period starts, some 90 ms
   later: time for a slow machine to look at the file. Each row tells, by another
   process and without taking it, whether what the task waits for is still there
   just after the second event, and in which period the call was over. As
   deadline-moves-later, the second event comes 150 ms on, after that period has
   come: the task still waits then, and runs at once. As deadline-moves-signal, a
   signal with a handler comes right after the second event: on Linux the task
   finds both as it runs, and the row tells that these calls take what came. In
   the emulator many of them do not see the signal before they have: that they
   look again after one is for the unit test
   `a_call_a_signal_wakes_looks_once_more_and_no_more`, which has most of these
   kinds of call too. Runs as root, to make deadline tasks.

   As waits-made-nonblocking, nothing comes a second time: this process makes the
   files the task waits for nonblocking, then sends the signal. Most calls give
   EINTR, as they read the flag when they start or return from the wait itself; a
   few look at the flag again first, and give EAGAIN. No deadline is made.

   As waits-other-ends, something else ends the wait: `endings`.

   The kinds with ONLY_SIGNAL are in deadline-moves-signal and
   waits-made-nonblocking alone, as the emulator counts the wake-up of most of
   them only once they have moved something (docs/guide/limitations.md). Reads of an AF_UNIX stream give EINTR on Linux
   where a signal comes with a byte, and the emulator may take the byte: they are
   NO_SIGNAL. A connect, a msgsnd, and writes to TCP and a terminal, which do the
   same, are not here. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FULL 4096
/* A page of its own: a vmsplice of it then takes one buffer of a pipe. */
static _Alignas(FULL) char buffer[FULL];
/* The two ends, a third descriptor where a row needs one, and an ID. */
static int in, out, other, id;
static pid_t task;
/* When each call was over; -1 before, as the tests' clock starts at 0. */
static volatile int64_t *over;
/* What ended the last call: 0, or its error. */
static volatile int *gave;
/* As such an error: a call that gave only a part. */
#define PART -1
/* The row under way. */
static const char *doing = "none";

/* Rows left out would be alike on both sides: the guest says so and fails. */
static void cut(const char *what, int line) {
    dprintf(2, "cut short: %s, line %d: %s\n", what, line, strerror(errno));
    _exit(1);
}
#define NEED(ok) do { if (!(ok)) cut(#ok, __LINE__); } while (0)
/* A call that a signal may end, in the rows that send one (1), and the flag that
   it finds then, where that is set (2). */
static int sends;
#define MAY(ok) do { errno = 0; if (!(ok)) { if (!sends || (errno != EINTR && (errno != EAGAIN || sends < 2))) cut(#ok, __LINE__); *gave = errno; return; } } while (0)
static void late(int signal) {
    static const char said[] = "cut short: out of time in ";
    if (write(2, said, sizeof said - 1) + write(2, doing, strlen(doing)) + write(2, "\n", 1)) _exit(signal);
    _exit(signal);
}
static int64_t at(clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static int64_t now(void) { return at(CLOCK_MONOTONIC); }
static void sleep_until(int64_t when) {
    struct timespec t = {when / 1000000000, when % 1000000000};
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, NULL) == EINTR);
}
static int there(int fd, int events) {
    struct pollfd one = {fd, events, 0};
    NEED(poll(&one, 1, 0) >= 0);
    return !!(one.revents & events);
}
static int bytes(int fd) {
    int n = -1;
    NEED(!ioctl(fd, FIONREAD, &n));
    return n;
}

/* Each kind: what makes its ends, the call that blocks, the event that ends the
   block, and how much is there to see. */
static void pipes(void) {
    int p[2];
    NEED(!pipe(p));
    in = p[0], out = p[1];
}
static void full_pipe(void) {
    pipes();
    NEED(fcntl(out, F_SETPIPE_SZ, FULL) == FULL && write(out, buffer, FULL) == FULL);
}
static void call_read(void) { MAY(read(in, buffer, FULL) > 0); }
static void call_write(void) { MAY(write(out, buffer, FULL) == FULL); }
static void give_byte(void) { NEED(write(out, "x", 1) == 1); }
static void take_all(void) { NEED(read(in, buffer, FULL) == FULL); }
static int see_in(void) { return there(in, POLLIN); }
static int see_bytes(void) { return bytes(in); }

static void splices(void) {
    int p[2];
    pipes();
    NEED(!pipe(p) && (other = open("/dev/null", O_WRONLY)) >= 0);
}
static void call_splice(void) { MAY(splice(in, NULL, other, NULL, FULL, 0) == 1); }
static void call_tee(void) {
    char c;
    MAY(tee(in, other, FULL, 0) == 1 && read(in, &c, 1) == 1);
}
static void tees(void) {
    int p[2];
    pipes();
    NEED(!pipe(p));
    other = p[1];
}

static void full_splice(void) {
    int p[2];
    full_pipe();
    NEED(!pipe(p) && write(p[1], buffer, FULL) == FULL && write(p[1], buffer, FULL) == FULL);
    other = p[0];
}
static void call_splice_into(void) { MAY(splice(other, NULL, out, NULL, FULL, 0) == FULL); }
static void call_tee_into(void) { MAY(tee(other, out, FULL, 0) == FULL); }
static void full_from_file(void) {
    full_pipe();
    NEED((other = open("/dev/shm", O_TMPFILE | O_RDWR, 0600)) >= 0 && !ftruncate(other, FULL));
}
static void call_splice_file(void) {
    loff_t from = 0;
    MAY(splice(other, &from, out, NULL, FULL, 0) == FULL);
}
static void call_sendfile(void) {
    off_t from = 0;
    MAY(sendfile(out, other, &from, FULL) == FULL);
}
static void call_vmsplice(void) {
    struct iovec page = {buffer, FULL};
    MAY(vmsplice(out, &page, 1, 0) == FULL);
}
static void call_vmsplice_out(void) {
    struct iovec page = {buffer, FULL};
    MAY(vmsplice(in, &page, 1, 0) == 1);
}
/* `in` the slave's end, and `out` the master's; and the other way round. */
static void terminal(void) {
    int number, unlocked = 0;
    char path[32];
    NEED((out = open("/dev/ptmx", O_RDWR | O_NOCTTY)) >= 0 && !ioctl(out, TIOCSPTLCK, &unlocked));
    NEED(!ioctl(out, TIOCGPTN, &number));
    snprintf(path, sizeof path, "/dev/pts/%d", number);
    NEED((in = open(path, O_RDWR | O_NOCTTY)) >= 0);
}
static void master(void) {
    terminal();
    int slave = in;
    in = out, out = slave;
}
static void give_line(void) { NEED(write(out, "\n", 1) == 1); }
static void call_read_line(void) { MAY(read(in, buffer, FULL) == 1); }
static void call_poll(void) {
    struct pollfd one = {in, POLLIN, 0};
    MAY(poll(&one, 1, -1) == 1);
    MAY(read(in, buffer, 1) == 1);
}
static void epolls(void) {
    struct epoll_event one = {.events = EPOLLIN};
    pipes();
    NEED((other = epoll_create1(0)) >= 0 && !epoll_ctl(other, EPOLL_CTL_ADD, in, &one));
}
static void call_epoll(void) {
    struct epoll_event one;
    MAY(epoll_wait(other, &one, 1, -1) == 1);
    MAY(read(in, buffer, 1) == 1);
}

static void datagram(void) {
    int s[2];
    NEED(!socketpair(AF_UNIX, SOCK_DGRAM, 0, s));
    in = s[0], out = s[1];
}
static void packets(void) {
    int s[2];
    NEED(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, s));
    in = s[0], out = s[1];
}
static void stream(void) {
    int s[2];
    NEED(!socketpair(AF_UNIX, SOCK_STREAM, 0, s));
    in = s[0], out = s[1];
}
static void call_receive(void) { MAY(recv(in, buffer, FULL, 0) == 1); }
/* The second time an urgent byte is there all along, which a peek passes over. */
static void call_peek(void) {
    static int calls;
    if (calls++) NEED(send(out, "o", 1, MSG_OOB) == 1);
    MAY(recv(in, buffer, FULL, MSG_PEEK) > 0 && recv(in, buffer, FULL, 0) > 0);
}
/* The bytes a read would give, without the urgent one. */
static int see_data(void) {
    ssize_t n = recv(in, buffer, FULL, MSG_PEEK | MSG_DONTWAIT);
    NEED(n >= 0 || errno == EAGAIN);
    return n < 0 ? 0 : n;
}

static struct sockaddr_in local = {.sin_family = AF_INET};
static void listens(void) {
    socklen_t size = sizeof local;
    local.sin_port = 0;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    NEED((in = socket(AF_INET, SOCK_STREAM, 0)) >= 0 && !bind(in, (void *)&local, sizeof local));
    NEED(!listen(in, 5) && !getsockname(in, (void *)&local, &size));
}
static void call_accept(void) {
    int fd;
    MAY((fd = accept(in, NULL, NULL)) >= 0);
    close(fd);
}
static void tcp(void) {
    listens();
    int listener = in, one = 1;
    NEED((out = socket(AF_INET, SOCK_STREAM, 0)) >= 0 && !connect(out, (void *)&local, sizeof local));
    NEED((in = accept(listener, NULL, NULL)) >= 0 && !setsockopt(out, IPPROTO_TCP, 1, &one, sizeof one));
    close(listener);
}

/* A listener with room for one, which waits there. */
static struct sockaddr_un place = {.sun_family = AF_UNIX};
static void call_connect(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    NEED(fd >= 0 && !connect(fd, (void *)&place, sizeof place));
}
static void full_listener(void) {
    snprintf(place.sun_path + 1, sizeof place.sun_path - 1, "deadline-moves-%d", (int)getpid());
    NEED((in = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0 && !bind(in, (void *)&place, sizeof place));
    NEED(!listen(in, 0));
    call_connect();
}
static void unix_listener(void) {
    full_listener();
    call_accept();
}

static void counter(void) { NEED((in = out = eventfd(0, 0)) >= 0); }
static void call_count(void) {
    uint64_t n;
    MAY(read(in, &n, sizeof n) == sizeof n);
}
static void count(void) {
    uint64_t n = 1;
    NEED(write(out, &n, sizeof n) == sizeof n);
}
static void watch(void) {
    char path[] = "/dev/shm/deadline-moves-XXXXXX";
    NEED((in = inotify_init()) >= 0 && (out = mkstemp(path)) >= 0);
    int marked = inotify_add_watch(in, path, IN_MODIFY) >= 0;
    NEED(!unlink(path) && marked);
}
static void watch_mark(void) {
    char path[] = "/dev/shm/deadline-moves-XXXXXX";
    NEED((in = fanotify_init(FAN_CLASS_NOTIF, O_RDONLY)) >= 0 && (out = mkstemp(path)) >= 0);
    int marked = !fanotify_mark(in, FAN_MARK_ADD, FAN_MODIFY, AT_FDCWD, path);
    NEED(!unlink(path) && marked);
}
/* Without a yield, which on a busy machine gives up milliseconds each time. */
static void a_little(int ms) {
    int64_t spin = at(CLOCK_THREAD_CPUTIME_ID) + ms * 1000000;
    while (at(CLOCK_THREAD_CPUTIME_ID) < spin);
}
struct message { long type; char text[1]; };
static void messages(void) { NEED((id = msgget(IPC_PRIVATE, 0600)) >= 0); }
static void call_msgrcv(void) {
    struct message m;
    MAY(msgrcv(id, &m, 1, 0, 0) == 1);
}
static void send_message(void) {
    struct message m = {1, {'x'}};
    NEED(!msgsnd(id, &m, 1, IPC_NOWAIT));
}
static int see_messages(void) {
    struct msqid_ds now_there;
    NEED(!msgctl(id, IPC_STAT, &now_there));
    return (int)now_there.msg_qnum;
}
static void no_messages(void) { msgctl(id, IPC_RMID, NULL); }

static void semaphore(void) { NEED((id = semget(IPC_PRIVATE, 1, 0600)) >= 0); }
static void call_semop(void) {
    struct sembuf down = {0, -1, 0};
    MAY(!semop(id, &down, 1));
}
static void raise_semaphore(void) {
    struct sembuf up = {0, 1, 0};
    NEED(!semop(id, &up, 1));
}
static int see_semaphore(void) {
    int value = semctl(id, 0, GETVAL);
    NEED(value >= 0);
    return value;
}
static void no_semaphore(void) { semctl(id, 0, IPC_RMID); }

static void queue(void) {
    struct mq_attr one = {.mq_maxmsg = 1, .mq_msgsize = 1};
    char name[32];
    snprintf(name, sizeof name, "/deadline-moves-%d", (int)getpid());
    NEED((in = out = mq_open(name, O_RDWR | O_CREAT | O_EXCL, 0600, &one)) >= 0);
    mq_unlink(name);
}
static void call_mq_receive(void) { MAY(mq_receive(in, buffer, FULL, NULL) == 1); }
static void mq_give(void) { MAY(!mq_send(out, "x", 1, 0)); }
static int see_queue(void) {
    struct mq_attr there_now;
    NEED(!mq_getattr(in, &there_now));
    return (int)there_now.mq_curmsgs;
}
static void full_queue(void) {
    queue();
    mq_give();
}

/* The kinds with ONLY_SIGNAL. */
static void connects(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    NEED(fd >= 0 && !connect(fd, (void *)&local, sizeof local));
}
static void udp(void) {
    socklen_t size = sizeof local;
    local.sin_port = 0;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    NEED((in = socket(AF_INET, SOCK_DGRAM, 0)) >= 0 && !bind(in, (void *)&local, sizeof local));
    NEED(!getsockname(in, (void *)&local, &size));
    NEED((out = socket(AF_INET, SOCK_DGRAM, 0)) >= 0 && !connect(out, (void *)&local, sizeof local));
}
/* The most a counter holds. */
#define MOST (UINT64_MAX - 1)
static void full_counter(void) {
    uint64_t n = MOST;
    counter();
    NEED(write(out, &n, sizeof n) == sizeof n);
}
static void call_fill(void) {
    uint64_t n = MOST;
    MAY(write(out, &n, sizeof n) == sizeof n);
}
static void timers(void) { NEED((in = timerfd_create(CLOCK_MONOTONIC, 0)) >= 0); }
static void expire(void) {
    struct itimerspec soon = {.it_value = {0, 1}};
    NEED(!timerfd_settime(in, 0, &soon, NULL));
    /* The tests' clock moves only as something sleeps, and the emulator's
       reader looks every 10 ms: short sleeps, for it to have its turn. */
    for (int i = 0; i < 6; i++) usleep(2000);
}
static void signal_file(void) {
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, SIGUSR1);
    NEED(!sigprocmask(SIG_BLOCK, &one, NULL) && (in = signalfd(-1, &one, 0)) >= 0);
}
static void send_signal(void) { NEED(!kill(task, SIGUSR1)); }
static int see_signal(void) {
    char path[32], status[4096], *line;
    snprintf(path, sizeof path, "/proc/%d/status", (int)task);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = read(fd, status, sizeof status - 1);
    close(fd);
    NEED(n > 0);
    status[n] = 0;
    NEED((line = strstr(status, "ShdPnd:")));
    return !!strtoull(line + 7, NULL, 16);
}
/* The first time, the call only reads the pipe `first`, for it to fill the
   stream once. */
static int first[2], nth;
static void full_stream(void) {
    stream();
    NEED(!pipe(first));
    while (send(out, buffer, FULL, MSG_DONTWAIT) > 0);
    NEED(errno == EAGAIN);
}
static void call_full(void) {
    static int calls;
    if (!calls++) NEED(read(first[0], buffer, 1) == 1);
    else MAY(write(out, buffer, 1) == 1);
}
static void take_a_little(void) {
    if (!nth++) NEED(write(first[1], "x", 1) == 1);
    else NEED(read(in, buffer, FULL) == FULL);
}
static void empty(void) {
    if (!nth++) {
        NEED(write(first[1], "x", 1) == 1);
        return;
    }
    for (int left = bytes(in); left > 0;) {
        ssize_t n = read(in, buffer, left < FULL ? left : FULL);
        NEED(n > 0);
        left -= n;
    }
}
/* One byte is there, and the call waits for the second. */
static void call_receive_both(void) {
    NEED(send(out, "y", 1, 0) == 1);
    ssize_t n = recv(in, buffer, 2, MSG_WAITALL);
    NEED(n == 2 || (n == 1 && sends));
    if (n == 1) *gave = PART;
}
static void call_ppoll(void) {
    struct pollfd one = {in, POLLIN, 0};
    sigset_t none;
    sigemptyset(&none);
    MAY(ppoll(&one, 1, NULL, &none) == 1);
    MAY(read(in, buffer, 1) == 1);
}
static void call_select(void) {
    fd_set one;
    FD_ZERO(&one);
    FD_SET(in, &one);
    MAY(select(in + 1, &one, NULL, NULL, NULL) == 1);
    MAY(read(in, buffer, 1) == 1);
}
static void call_pselect(void) {
    fd_set one;
    sigset_t none;
    FD_ZERO(&one);
    FD_SET(in, &one);
    sigemptyset(&none);
    MAY(pselect(in + 1, &one, NULL, NULL, NULL, &none) == 1);
    MAY(read(in, buffer, 1) == 1);
}
static void call_epoll_pwait(void) {
    struct epoll_event one;
    sigset_t none;
    sigemptyset(&none);
    MAY(epoll_pwait(other, &one, 1, -1, &none) == 1);
    MAY(read(in, buffer, 1) == 1);
}

static const struct kind {
    const char *name;
    void (*make)(void), (*call)(void), (*event)(void);
    int (*see)(void);
    void (*end)(void);
    enum { ANY, ONLY_SIGNAL, NO_SIGNAL } rows;
} kinds[] = {
    {"pipe read", pipes, call_read, give_byte, see_bytes, NULL},
    {"pipe write", full_pipe, call_write, take_all, see_bytes, NULL},
    {"splice from a pipe", splices, call_splice, give_byte, see_bytes, NULL},
    {"tee, then read", tees, call_tee, give_byte, see_bytes, NULL},
    {"unix stream recv", stream, call_receive, give_byte, see_in, NULL, NO_SIGNAL},
    {"unix stream read", stream, call_read, give_byte, see_in, NULL, NO_SIGNAL},
    {"unix peek past an urgent byte", stream, call_peek, give_byte, see_data, NULL, NO_SIGNAL},
    {"TCP recv", tcp, call_receive, give_byte, see_in, NULL},
    {"TCP peek past an urgent byte", tcp, call_peek, give_byte, see_data, NULL},
    {"eventfd read", counter, call_count, count, see_in, NULL},
    {"inotify read", watch, call_read, give_byte, see_in, NULL},
    {"fanotify read", watch_mark, call_read, give_byte, see_in, NULL},
    {"unix accept", unix_listener, call_accept, call_connect, see_in, NULL},
    {"msgrcv", messages, call_msgrcv, send_message, see_messages, no_messages},
    {"semop", semaphore, call_semop, raise_semaphore, see_semaphore, no_semaphore},
    {"mq_receive", queue, call_mq_receive, mq_give, see_queue, NULL},
    {"mq_send", full_queue, mq_give, call_mq_receive, see_queue, NULL},
    {"splice into a full pipe", full_splice, call_splice_into, take_all, see_bytes, NULL, ONLY_SIGNAL},
    {"tee into a full pipe", full_splice, call_tee_into, take_all, see_bytes, NULL, ONLY_SIGNAL},
    {"splice from a file into a full pipe", full_from_file, call_splice_file, take_all, see_bytes, NULL, ONLY_SIGNAL},
    {"sendfile into a full pipe", full_from_file, call_sendfile, take_all, see_bytes, NULL, ONLY_SIGNAL},
    {"vmsplice into a full pipe", full_pipe, call_vmsplice, take_all, see_bytes, NULL, ONLY_SIGNAL},
    {"vmsplice from a pipe", pipes, call_vmsplice_out, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"terminal read", terminal, call_read_line, give_line, see_in, NULL, ONLY_SIGNAL},
    {"master read", master, call_read, give_byte, see_in, NULL, ONLY_SIGNAL},
    {"poll, then read", pipes, call_poll, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"epoll_wait, then read", epolls, call_epoll, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"ppoll, then read", pipes, call_ppoll, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"select, then read", pipes, call_select, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"pselect, then read", pipes, call_pselect, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"epoll_pwait, then read", epolls, call_epoll_pwait, give_byte, see_bytes, NULL, ONLY_SIGNAL},
    {"TCP accept", listens, call_accept, connects, see_in, NULL, ONLY_SIGNAL},
    {"TCP recv of all it asks for", tcp, call_receive_both, give_byte, see_in, NULL, ONLY_SIGNAL},
    {"UDP recv", udp, call_receive, give_byte, see_in, NULL, ONLY_SIGNAL},
    {"eventfd write", full_counter, call_fill, call_count, see_in, NULL, ONLY_SIGNAL},
    {"timerfd read", timers, call_count, expire, see_in, NULL, ONLY_SIGNAL},
    {"signalfd read", signal_file, call_read, send_signal, see_signal, NULL, ONLY_SIGNAL},
    {"unix stream write", full_stream, call_full, empty, see_in, NULL, ONLY_SIGNAL},
    /* Too little room to wake it, which the signal does. */
    {"unix stream write with a little room", full_stream, call_full, take_a_little, see_in, NULL, ONLY_SIGNAL},
    {"unix datagram recv", datagram, call_receive, give_byte, see_in, NULL, ONLY_SIGNAL},
    {"unix packet recv", packets, call_receive, give_byte, see_in, NULL, ONLY_SIGNAL},
};

static void caught(int signal) { (void)signal; }

#define PERIOD 120000000
static int set_deadline(pid_t pid) {
    struct {
        uint32_t size, policy;
        uint64_t flags;
        int32_t nice;
        uint32_t priority;
        uint64_t runtime, deadline, period;
    } attr = {.size = 48, .policy = 6, .runtime = 10000000, .deadline = 20000000, .period = PERIOD};
    return !syscall(SYS_sched_setattr, pid, &attr, 0);
}
/* Returns once it sleeps. */
static void sleeps(pid_t pid) {
    char path[32], stat[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    for (;; sched_yield()) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        ssize_t n = read(fd, stat, sizeof stat - 1);
        close(fd);
        NEED(n > 0);
        stat[n] = 0;
        NEED(!strstr(stat, ") Z "));
        if (strstr(stat, ") S ")) return;
    }
}

/* A call over later than this after what ends it, or not at all, may be a
   machine that stood still. */
#define LONG 45000000
/* What a row's process ends with to be measured again: this machine looked, or
   made the event, too late for the row to tell anything; or a call was over
   late, or not at all, which it is measured again for twice at most. */
enum { TOLD, CUT, LATE, STALLED };
/* One row, in a process of its own: `stalls` times its call was over late. */
static int row(const struct kind *kind, int beyond, int signals, int stalls, int last) {
    struct sigaction action = {.sa_handler = caught};
    NEED(!sigaction(SIGUSR2, &action, NULL));
    kind->make();
    over[0] = over[1] = -1;
    pid_t pid = fork();
    NEED(pid >= 0);
    if (!pid) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (int i = 0; i < 2; i++) {
            kind->call();
            over[i] = now();
        }
        for (;;) pause();
    }
    task = pid;
    sleeps(pid);
    NEED(set_deadline(pid));
    /* The period starts as the task wakes: past this, and before `over[0]`,
       which a slow machine has it write many milliseconds later. */
    int64_t began = now();
    kind->event();
    while (over[0] < 0) {
        NEED(!waitpid(pid, NULL, WNOHANG));
        usleep(500);
    }
    sleeps(pid);
    int64_t start = over[0];
    int early = kind->see();
    if (beyond) {
        sleep_until(start + PERIOD + 30000000);
        int64_t event = now();
        int waits = over[1] < 0;
        kind->event();
        /* From its end: a slow machine takes long to empty a file. */
        int64_t ended = now();
        for (int i = 0; i < 60 && over[1] < 0; i++) usleep(2000);
        int64_t took = over[1] - ended;
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        if (kind->end) kind->end();
        if (event - start > PERIOD + 40000000 || (took > 20000000 && took < LONG)) {
            if (last) cut("an event soon after the period", __LINE__);
            return LATE;
        }
        if ((over[1] < 0 || took >= LONG) && stalls < 2 && !last) return STALLED;
        printf("%s, a period later: waits=%d", kind->name, waits);
        printf(" %s\n", over[1] < 0 ? "not over" : took < LONG ? "over at once" : "over later");
        fflush(stdout);
        return TOLD;
    }
    sleep_until(start + 28000000);
    /* Or the row would tell nothing of a call that waited. */
    int waits = over[1] < 0;
    kind->event();
    if (signals) NEED(!kill(pid, SIGUSR2));
    /* Time to move it, without a sleep: one on the tests' virtual clock would
       race with the task's own to its next period. */
    a_little(3);
    int seen = kind->see();
    int64_t looked = now();
    sleep_until(start + PERIOD + 1000000);
    for (int i = 0; i < 30 && over[1] < 0; i++) usleep(2000);
    int64_t done = over[1];
    int after = kind->see();
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    if (kind->end) kind->end();
    /* The next period starts no sooner than this. What was seen before was
       seen in the first one, and a call over before was over in it. */
    int64_t next = began + PERIOD;
    if (looked >= next) {
        if (last) cut("a look before the next period", __LINE__);
        return LATE;
    }
    if ((done < 0 || done > next + LONG) && stalls < 2 && !last) return STALLED;
    if (signals) {
        printf("%s, with a signal: waits=%d before=%d at the end=%d", kind->name, waits, early, after);
        printf(" %s\n", done < 0 ? "not over" : *gave ? "ended by the signal" : "done");
        fflush(stdout);
        return TOLD;
    }
    printf("%s: waits=%d before=%d", kind->name, waits, early);
    printf(" just after=%d at the end=%d", seen, after);
    printf(" %s\n", done < 0 ? "not over" : done < next ? "over before its next period" : "over in its next period");
    fflush(stdout);
    return TOLD;
}

/* The call of `kind` that waits, its files made nonblocking, then a signal. */
static int made_nonblocking(const struct kind *kind) {
    struct sigaction action = {.sa_handler = caught};
    NEED(!sigaction(SIGUSR2, &action, NULL));
    kind->make();
    over[0] = over[1] = -1;
    pid_t pid = fork();
    NEED(pid >= 0);
    if (!pid) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        for (int i = 0; i < 2; i++) {
            kind->call();
            over[i] = now();
        }
        for (;;) pause();
    }
    task = pid;
    sleeps(pid);
    kind->event();
    while (over[0] < 0) {
        NEED(!waitpid(pid, NULL, WNOHANG));
        usleep(500);
    }
    sleeps(pid);
    const int files[] = {in, out, other};
    for (int i = 0; i < 3; i++)
        if (files[i] > 2) NEED(!fcntl(files[i], F_SETFL, fcntl(files[i], F_GETFL) | O_NONBLOCK));
    int waits = over[1] < 0;
    NEED(!kill(pid, SIGUSR2));
    for (int i = 0; i < 1000 && over[1] < 0; i++) usleep(2000);
    int done = over[1] >= 0;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    if (kind->end) kind->end();
    printf("%s, made nonblocking: waits=%d", kind->name, waits);
    printf(" %s\n", !done ? "not over" : *gave == EINTR ? "EINTR" : *gave == EAGAIN ? "EAGAIN" : *gave == PART ? "a part" : "done");
    fflush(stdout);
    return TOLD;
}

/* Two wait for the same: another, no deadline task, which lay down first, and
   the task. There is something for one of them 28 ms after the task's period
   began, past its deadline, and again after 150 ms. Linux wakes the first
   alone, and the task goes at once the second time; had its wake-up counted
   the first time, it would have a new deadline in its next period, past by
   then, and wait for one more.

   Not here, as the emulator does not always do as Linux: the task lying down
   first or alone, and files that wake all that wait. */
static int two(const struct kind *kind, int stalls, int last) {
    int start_task[2], start_other[2];
    char c;
    kind->make();
    NEED(!pipe(start_task) && !pipe(start_other));
    over[0] = over[1] = over[2] = -1;
    pid_t other_one = fork();
    NEED(other_one >= 0);
    if (!other_one) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        NEED(read(start_other[0], &c, 1) == 1);
        kind->call();
        over[2] = now();
        for (;;) pause();
    }
    pid_t pid = fork();
    NEED(pid >= 0);
    if (!pid) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        NEED(read(start_task[0], &c, 1) == 1);
        over[0] = now();
        kind->call();
        over[1] = now();
        for (;;) pause();
    }
    task = pid;
    sleeps(pid), sleeps(other_one);
    NEED(set_deadline(pid));
    NEED(write(start_other[1], "x", 1) == 1);
    usleep(4000);
    sleeps(other_one);
    int64_t began = now();
    NEED(write(start_task[1], "x", 1) == 1);
    while (over[0] < 0) usleep(500);
    usleep(2000);
    sleeps(pid);
    int64_t start = over[0];
    sleep_until(start + 28000000);
    int waits = over[1] < 0 && over[2] < 0;
    kind->event();
    sleep_until(start + 40000000);
    int64_t looked = now();
    int soon = over[2] >= 0 ? 1 : over[1] >= 0 ? 2 : 0;
    sleep_until(start + PERIOD + 12000000);
    int then = over[2] >= 0 ? 1 : over[1] >= 0 ? 2 : 0;
    sleep_until(start + PERIOD + 30000000);
    int64_t event = now();
    kind->event();
    for (int i = 0; i < 80 && (over[1] < 0 || over[2] < 0); i++) usleep(2000);
    int64_t took = (then == 2 ? over[2] : over[1]) - event;
    kill(pid, SIGKILL), kill(other_one, SIGKILL);
    waitpid(pid, NULL, 0), waitpid(other_one, NULL, 0);
    if (kind->end) kind->end();
    if (looked >= began + PERIOD || start - began > 8000000 || event - start > PERIOD + 40000000) {
        if (last) cut("a look in time", __LINE__);
        return LATE;
    }
    if ((!soon || took < 0 || took >= LONG) && stalls < 2 && !last) return STALLED;
    static const char *const who[] = {"no one", "the other", "the task"};
    printf("%s, another first: waits=%d", kind->name, waits);
    printf(" soon=%s by the next period=%s", who[soon], who[then]);
    printf(" the second %s\n", took < 0 ? "stays" : took < LONG ? "goes at once" : "goes a period later");
    fflush(stdout);
    return TOLD;
}

/* What else ends a wait: the other end closes, and a signal comes with that; or
   the event comes with work of the task's io_uring ring. The task sleeps past
   its deadline, as in `row`, and finds both as it runs. A tee and a splice from
   a pipe to a pipe give EINTR on Linux as the writer closes; the emulator may
   find the end of the pipe before the signal, so they are in the unit test alone. */
enum { OUT_CLOSES, IN_CLOSES, WORK };
static ssize_t end_read(void) { return read(in, buffer, FULL); }
static ssize_t end_receive(void) { return recv(in, buffer, FULL, 0); }
static ssize_t end_write(void) { return write(out, buffer, FULL); }
static ssize_t end_splice(void) { return splice(in, NULL, other, NULL, FULL, 0); }
static ssize_t end_vmsplice_out(void) {
    struct iovec page = {buffer, FULL};
    return vmsplice(in, &page, 1, 0);
}
static ssize_t end_vmsplice(void) {
    struct iovec page = {buffer, FULL};
    return vmsplice(out, &page, 1, 0);
}
static ssize_t end_splice_into(void) { return splice(other, NULL, out, NULL, FULL, 0); }
static ssize_t end_tee_into(void) { return tee(other, out, FULL, 0); }
static ssize_t end_splice_file(void) {
    loff_t from = 0;
    return splice(other, &from, out, NULL, FULL, 0);
}
static ssize_t end_sendfile(void) {
    off_t from = 0;
    return sendfile(out, other, &from, FULL);
}
static ssize_t end_poll(void) {
    struct pollfd one = {in, POLLIN, 0};
    return poll(&one, 1, 2000);
}
static ssize_t end_epoll(void) {
    struct epoll_event one;
    return epoll_wait(other, &one, 1, 2000);
}
static ssize_t end_accept(void) { return accept(in, NULL, NULL) < 0 ? -1 : 1; }
static void filled_stream(void) {
    stream();
    while (send(out, buffer, FULL, MSG_DONTWAIT) > 0);
    NEED(errno == EAGAIN);
}
/* A poll of `in` by an io_uring ring of the task, whose work comes with the
   event, as a signal would. The offsets are those of the structures of
   io_uring_setup(2). */
static void ring_poll(void) {
    uint32_t params[30] = {0};
    int ring = (int)syscall(425, 1, params);
    NEED(ring >= 0);
    char *queue = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    char *entry = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    NEED(queue != MAP_FAILED && entry != MAP_FAILED);
    uint32_t events = POLLIN;
    memset(entry, 0, 64);
    entry[0] = 6;
    memcpy(entry + 4, &in, 4);
    memcpy(entry + 28, &events, 4);
    *(uint32_t *)(queue + params[16]) = 0;
    __atomic_store_n((uint32_t *)(queue + params[11]), 1, __ATOMIC_RELEASE);
    NEED(syscall(426, ring, 1, 0, 0, NULL, 0) == 1);
}
static const struct ending {
    const char *name;
    void (*make)(void);
    ssize_t (*call)(void);
    int how;
    /* For WORK, and whether the socket has a time limit. */
    void (*event)(void);
    int limited;
} endings[] = {
    {"pipe read", pipes, end_read, OUT_CLOSES},
    {"splice from a pipe", splices, end_splice, OUT_CLOSES},
    {"vmsplice from a pipe", pipes, end_vmsplice_out, OUT_CLOSES},
    {"unix packet recv", packets, end_receive, OUT_CLOSES},
    {"TCP recv", tcp, end_receive, OUT_CLOSES},
    {"pipe write", full_pipe, end_write, IN_CLOSES},
    {"splice into a full pipe", full_splice, end_splice_into, IN_CLOSES},
    {"tee into a full pipe", full_splice, end_tee_into, IN_CLOSES},
    {"splice from a file into a full pipe", full_from_file, end_splice_file, IN_CLOSES},
    {"sendfile into a full pipe", full_from_file, end_sendfile, IN_CLOSES},
    {"vmsplice into a full pipe", full_pipe, end_vmsplice, IN_CLOSES},
    {"unix stream write", filled_stream, end_write, IN_CLOSES},
    {"pipe read", pipes, end_read, WORK, give_byte},
    {"unix stream recv", stream, end_receive, WORK, give_byte},
    {"unix stream recv, limited", stream, end_receive, WORK, give_byte, 1},
    {"unix datagram recv, limited", datagram, end_receive, WORK, give_byte, 1},
    {"TCP recv, limited", tcp, end_receive, WORK, give_byte, 1},
    {"UDP recv, limited", udp, end_receive, WORK, give_byte, 1},
    {"TCP accept", listens, end_accept, WORK, connects},
    {"TCP accept, limited", listens, end_accept, WORK, connects, 1},
    {"unix accept, limited", unix_listener, end_accept, WORK, call_connect, 1},
    {"poll", pipes, end_poll, WORK, give_byte},
    {"epoll_wait", epolls, end_epoll, WORK, give_byte},
};
static int other_end(const struct ending *ending, int stalls, int last) {
    static const char *const with[] = {"the writer closes", "the reader closes", "ring work"};
    struct sigaction action = {.sa_handler = caught};
    const struct timeval time = {2, 0};
    int start_task[2];
    char c;
    NEED(!sigaction(SIGUSR2, &action, NULL) && signal(SIGPIPE, SIG_IGN) != SIG_ERR && !pipe(start_task));
    ending->make();
    if (ending->limited)
        NEED(!setsockopt(in, SOL_SOCKET, SO_RCVTIMEO, &time, sizeof time) &&
             !setsockopt(out > 0 ? out : in, SOL_SOCKET, SO_SNDTIMEO, &time, sizeof time));
    over[0] = over[1] = -1;
    pid_t pid = fork();
    NEED(pid >= 0);
    if (!pid) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (ending->how == OUT_CLOSES) close(out);
        if (ending->how == IN_CLOSES) close(in);
        if (ending->how == WORK) ring_poll();
        NEED(read(start_task[0], &c, 1) == 1);
        over[0] = now();
        errno = 0;
        over[2] = ending->call();
        over[3] = over[2] < 0 ? errno : 0;
        over[1] = now();
        for (;;) pause();
    }
    task = pid;
    sleeps(pid);
    NEED(set_deadline(pid));
    int64_t began = now();
    NEED(write(start_task[1], "x", 1) == 1);
    while (over[0] < 0) usleep(500);
    usleep(2000);
    sleeps(pid);
    int64_t start = over[0];
    sleep_until(start + 28000000);
    int waits = over[1] < 0;
    if (ending->how == OUT_CLOSES) close(out);
    if (ending->how == IN_CLOSES) close(in);
    if (ending->how == WORK) ending->event();
    else NEED(!kill(pid, SIGUSR2));
    int64_t looked = now();
    sleep_until(start + PERIOD + 1000000);
    for (int i = 0; i < 30 && over[1] < 0; i++) usleep(2000);
    int64_t done = over[1];
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    if (looked >= began + PERIOD) {
        if (last) cut("an event before the next period", __LINE__);
        return LATE;
    }
    if (done < 0 && stalls < 2 && !last) return STALLED;
    printf("%s, %s: waits=%d", ending->name, with[ending->how], waits);
    if (done < 0) printf(" not over\n");
    else printf(" %d %d\n", (int)over[2], (int)over[3]);
    fflush(stdout);
    return TOLD;
}

int main(int argc, char **argv) {
    int later = argc > 1 && !strcmp(argv[1], "deadline-moves-later");
    int signals = argc > 1 && !strcmp(argv[1], "deadline-moves-signal");
    int flags = argc > 1 && !strcmp(argv[1], "waits-made-nonblocking");
    int both = argc > 1 && !strcmp(argv[1], "deadline-moves-two");
    int ends = argc > 1 && !strcmp(argv[1], "waits-other-ends");
    signal(SIGALRM, late);
    /* Sooner than the harness ends a run, which tells no row. */
    alarm(25);
    /* The connections are on the loopback of a network namespace of its own, and
       the queues and semaphores of a row cut short go with that of the IPC. */
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    int up;
    NEED(!unshare(CLONE_NEWNET | CLONE_NEWIPC) && (up = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    NEED(!ioctl(up, SIOCSIFFLAGS, &lo) && !close(up));
    over = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    NEED(over != MAP_FAILED);
    gave = (volatile int *)(over + 8);
    sends = flags ? 2 : signals;
    int again = 60;
    size_t rows = ends ? sizeof endings / sizeof *endings : sizeof kinds / sizeof *kinds;
    for (size_t i = 0; i < rows; i++)
        for (int stalls = 0;;) {
            const struct kind *kind = &kinds[ends ? 0 : i];
            if (both && strcmp(kind->name, "pipe read") && strcmp(kind->name, "pipe write") &&
                strcmp(kind->name, "unix accept"))
                break;
            /* A queue or a semaphore has no file. */
            if (flags && kind->end) break;
            if (!ends && !flags && kind->rows == (signals ? NO_SIGNAL : ONLY_SIGNAL)) break;
            *gave = 0;
            fflush(stdout);
            int status, last = again-- <= 0;
            doing = ends ? endings[i].name : kind->name;
            pid_t pid = fork();
            NEED(pid >= 0);
            if (!pid) {
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                if (ends) _exit(other_end(&endings[i], stalls, last));
                if (flags) _exit(made_nonblocking(kind));
                _exit(both ? two(kind, stalls, last) : row(kind, later, signals, stalls, last));
            }
            NEED(waitpid(pid, &status, 0) == pid);
            NEED(WIFEXITED(status) && WEXITSTATUS(status) != CUT);
            stalls += WEXITSTATUS(status) == STALLED;
            if (WEXITSTATUS(status) == TOLD) {
                again++;
                break;
            }
        }
    printf("the end\n");
    return 0;
}
