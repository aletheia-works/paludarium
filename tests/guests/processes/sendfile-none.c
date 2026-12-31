/* What a sendfile that has no bytes to move gives, compared with Linux: one
   asked for none, and one from the end of its file, to a pipe with room, a
   pipe with no room, a pipe with no reader, a plain file and one opened to
   append, from a plain file and from a message queue's, with what
   /proc/self/io counts of each and whether a SIGPIPE came; then one that
   waits for a pipe while its file grows, and one to a file opened to append
   whose position has no room. The queue is the machine's and is removed at
   the end. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME "/sendfile-none"
static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    mq_unlink(NAME);
    exit(1);
}
static volatile sig_atomic_t pipes_broken, alarms;
static void broken(int signal) {
    (void)signal;
    pipes_broken++;
}
static void rung(int signal) {
    (void)signal;
    alarms++;
}
/* /proc/self/io's counts of calls, less what reading them added. */
static int io_file;
static void counts(long *reads, long *writes) {
    static long own;
    char text[512] = "";
    long rchar, wchar;
    if (pread(io_file, text, sizeof text - 1, 0) <= 0) fail("pread of /proc/self/io");
    if (sscanf(text, "rchar: %ld wchar: %ld syscr: %ld syscw: %ld", &rchar, &wchar, reads, writes) != 4)
        fail("/proc/self/io's lines");
    *reads -= own++;
}
/* Whether the calls are ones that wait: a signal then comes every 0.2 s, so
   that one that came before the call is followed by another, and ends the
   wait. Without it SIGALRM ends the guest, after 40 s. */
static void waiting_calls(int waits) {
    struct sigaction on_alarm = {.sa_handler = waits ? rung : SIG_DFL};
    struct itimerval each = {.it_interval = {.tv_usec = 200000}, .it_value = {.tv_usec = 200000}}, none = {0};
    if (setitimer(ITIMER_REAL, &none, NULL) || sigaction(SIGALRM, &on_alarm, NULL)) fail("sigaction");
    if (waits ? setitimer(ITIMER_REAL, &each, NULL) : (int)alarm(40) < 0) fail("setitimer");
}
/* A sendfile of `count` bytes from `from` of `in` to `out`: its result or
   error, the calls counted, the SIGPIPEs that came, and whether a signal
   ended its wait. */
static void sent(const char *what, int out, int in, off_t from, size_t count) {
    long reads, writes, read_after, written_after;
    counts(&reads, &writes);
    pipes_broken = alarms = 0;
    long result = sendfile(out, in, &from, count);
    int error = errno;
    int waited = result < 0 && error == EINTR && alarms > 0;
    counts(&read_after, &written_after);
    printf("%s: %ld, reads %ld, writes %ld, SIGPIPE %d, waited %d\n", what, result < 0 ? -(long)error : result,
           read_after - reads, written_after - writes, (int)pipes_broken, waited);
    fflush(stdout);
}
static void to(const char *name, int out, int plain, int empty, int queue) {
    puts(name);
    sent(" none of a file", out, plain, 0, 0);
    sent(" none of a file from its end", out, plain, 100, 0);
    sent(" 10 of a file from its end", out, plain, 100, 10);
    sent(" 10 of a file from past its end", out, plain, 5000, 10);
    sent(" none of an empty file", out, empty, 0, 0);
    sent(" 10 of an empty file", out, empty, 0, 10);
    sent(" none of a queue", out, queue, 0, 0);
    sent(" 10 of a queue", out, queue, 0, 10);
}
int main(void) {
    char bytes[4096] = "";
    char path[] = "/tmp/sendfile-none-XXXXXX", empty_path[] = "/tmp/sendfile-none-XXXXXX";
    char taking_path[] = "/tmp/sendfile-none-XXXXXX";
    struct sigaction on_pipe = {.sa_handler = broken};
    alarm(40);
    if (sigaction(SIGPIPE, &on_pipe, NULL)) fail("sigaction");
    io_file = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (io_file < 0) fail("open of /proc/self/io");
    int plain = mkstemp(path), empty = mkstemp(empty_path), taking = mkstemp(taking_path);
    if (plain < 0 || empty < 0 || taking < 0) fail("mkstemp");
    if (unlink(path) || unlink(empty_path)) fail("unlink");
    if (write(plain, bytes, 100) != 100) fail("write");
    int appending = open(taking_path, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (appending < 0 || unlink(taking_path)) fail("open to append");
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    mq_unlink(NAME);
    int queue = mq_open(NAME, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (queue < 0) fail("mq_open");
    int room[2], full[2], waiting[2], closed[2], closed_full[2];
    if (pipe2(room, O_NONBLOCK) || pipe2(full, O_NONBLOCK) || pipe(waiting) || pipe2(closed, O_NONBLOCK) ||
        pipe2(closed_full, O_NONBLOCK))
        fail("pipe2");
    while (write(full[1], bytes, sizeof bytes) > 0) {
    }
    while (write(closed_full[1], bytes, sizeof bytes) > 0) {
    }
    /* The pipe that waits is filled while it does not. */
    if (fcntl(waiting[1], F_SETFL, O_NONBLOCK)) fail("fcntl");
    while (write(waiting[1], bytes, sizeof bytes) > 0) {
    }
    if (fcntl(waiting[1], F_SETFL, 0)) fail("fcntl");
    if (close(closed[0]) || close(closed_full[0])) fail("close");
    to("to a pipe with room", room[1], plain, empty, queue);
    to("to a pipe with no room", full[1], plain, empty, queue);
    waiting_calls(1);
    to("to a pipe with no room that waits", waiting[1], plain, empty, queue);
    waiting_calls(0);
    /* The file grows and the pipe is emptied while the call waits: it looks
       at the file once the pipe has room. */
    pid_t child = fork();
    if (child < 0) fail("fork");
    if (child == 0) {
        usleep(100000);
        if (pwrite(plain, bytes, 10, 100) != 10) _exit(1);
        if (fcntl(waiting[0], F_SETFL, O_NONBLOCK)) _exit(2);
        while (read(waiting[0], bytes, sizeof bytes) > 0) {
        }
        _exit(0);
    }
    sent(" 50 of a file from its end, which grows by 10 as the pipe empties", waiting[1], plain, 100, 50);
    int status;
    if (waitpid(child, &status, 0) != child || status) fail("the child that empties the pipe");
    if (ftruncate(plain, 100)) fail("ftruncate");
    to("to a pipe with no reader", closed[1], plain, empty, queue);
    to("to a full pipe with no reader", closed_full[1], plain, empty, queue);
    to("to a file", taking, plain, empty, queue);
    to("to a file opened to append", appending, plain, empty, queue);
    /* A file in memory takes any position; 10 bytes do not fit after this one. */
    int memory = memfd_create("sendfile-none", MFD_CLOEXEC);
    if (memory < 0 || fcntl(memory, F_SETFL, O_APPEND)) fail("memfd_create");
    if (lseek(memory, 0x7ffffffffffffffaLL, SEEK_SET) < 0) fail("lseek to the last position");
    puts("to a file opened to append at the last position");
    sent(" 10 of a file", memory, plain, 0, 10);
    sent(" none of a file", memory, plain, 0, 0);
    if (mq_unlink(NAME)) fail("mq_unlink");
    puts("end");
    return 0;
}
