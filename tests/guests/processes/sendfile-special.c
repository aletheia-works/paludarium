/* What a sendfile from a file that has no read to give gives, compared with
   Linux: none and 16 bytes of a namespace's file, of /proc/self/clear_refs,
   of a secret memfd with no size and with one, and of a pidfd, with an
   offset and without, to each kind of pipe and to other files, also where
   the bytes have no room after the output's position or the offset is
   2 GiB, with what /proc/self/io counts of each and whether a SIGPIPE came;
   an empty plain file is beside them. Opening clear_refs to read takes root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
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
/* The offset a call is given, and what the rows call it. */
static off_t at;
static const char *at_name = "at 0";
static void sent(const char *what, int out, int in, int positioned, size_t count) {
    long reads, writes, read_after, written_after;
    off_t from = at;
    counts(&reads, &writes);
    pipes_broken = alarms = 0;
    long result = sendfile(out, in, positioned ? &from : NULL, count);
    int error = errno;
    int waited = result < 0 && error == EINTR && alarms > 0;
    counts(&read_after, &written_after);
    printf("%s: %ld, reads %ld, writes %ld, SIGPIPE %d, waited %d\n", what, result < 0 ? -(long)error : result,
           read_after - reads, written_after - writes, (int)pipes_broken, waited);
    fflush(stdout);
}
#define INPUTS 6
static int inputs[INPUTS];
/* How many of them a section sends: all, or all but the empty file. */
static int sent_inputs = INPUTS;
static const char *names[INPUTS] = {"a namespace's file", "clear_refs",    "a secret memfd",
                                    "a secret memfd of a page", "a pidfd", "an empty file"};
static void to(const char *name, int out) {
    char what[96];
    puts(name);
    for (int i = 0; i < sent_inputs; i++) {
        if (inputs[i] < 0) {
            printf(" %s: not opened, %d\n", names[i], inputs[i]);
            continue;
        }
        snprintf(what, sizeof what, " none of %s", names[i]);
        sent(what, out, inputs[i], 0, 0);
        snprintf(what, sizeof what, " 16 of %s", names[i]);
        sent(what, out, inputs[i], 0, 16);
        snprintf(what, sizeof what, " none of %s, %s", names[i], at_name);
        sent(what, out, inputs[i], 1, 0);
        snprintf(what, sizeof what, " 16 of %s, %s", names[i], at_name);
        sent(what, out, inputs[i], 1, 16);
    }
    fflush(stdout);
}
static void fill(int out) {
    char bytes[4096] = "";
    int flags = fcntl(out, F_GETFL);
    if (fcntl(out, F_SETFL, flags | O_NONBLOCK)) fail("fcntl");
    while (write(out, bytes, sizeof bytes) > 0) {}
    if (errno != EAGAIN) fail("write to fill a pipe");
    if (fcntl(out, F_SETFL, flags)) fail("fcntl");
}
int main(void) {
    /* A name each: mkstemp makes its names of the time, which may stand. */
    char path[] = "/tmp/sendfile-special-XXXXXX", taking_path[] = "/tmp/sendfile-taking-XXXXXX";
    struct sigaction on_pipe = {.sa_handler = broken};
    int room[2], full[2], waits[2], gone[2], gone_full[2];
    alarm(40);
    if (sigaction(SIGPIPE, &on_pipe, NULL)) fail("sigaction");
    io_file = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (io_file < 0) fail("open of /proc/self/io");
    inputs[0] = open("/proc/self/ns/net", O_RDONLY);
    if (inputs[0] < 0) inputs[0] = -errno;
    inputs[1] = open("/proc/self/clear_refs", O_RDONLY);
    if (inputs[1] < 0) inputs[1] = -errno;
    inputs[2] = syscall(447, 0);
    if (inputs[2] < 0) inputs[2] = -errno;
    inputs[3] = syscall(447, 0);
    if (inputs[3] < 0 || ftruncate(inputs[3], 4096)) inputs[3] = -errno;
    inputs[4] = syscall(SYS_pidfd_open, getpid(), 0);
    if (inputs[4] < 0) inputs[4] = -errno;
    inputs[5] = mkstemp(path);
    if (inputs[5] < 0 || unlink(path)) fail("mkstemp");
    int plain = mkstemp(taking_path), null = open("/dev/null", O_WRONLY);
    int appending = open(taking_path, O_WRONLY | O_APPEND), zero = open("/dev/zero", O_WRONLY);
    int unwritten = open("/dev/null", O_RDONLY), event = eventfd(0, 0), sockets[2];
    if (plain < 0 || unlink(taking_path) || null < 0 || appending < 0 || zero < 0 || unwritten < 0 || event < 0)
        fail("the files to send to");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets)) fail("socketpair");
    /* A memfd: a file of tmpfs may be as long as a position may be far. */
    int last = memfd_create("last", 0), comm = open("/proc/self/comm", O_WRONLY);
    if (last < 0 || comm < 0) fail("the files with no room");
    long placed = lseek(last, INT64_MAX, SEEK_SET) == INT64_MAX ? 0 : -(long)errno;
    if (pipe(room) || pipe2(full, O_NONBLOCK) || pipe(waits) || pipe(gone) || pipe(gone_full)) fail("pipe");
    fill(full[1]);
    fill(waits[1]);
    fill(gone_full[1]);
    close(gone[0]);
    close(gone_full[0]);
    waiting_calls(0);
    to("to a pipe with room", room[1]);
    to("to a pipe with no room that does not wait", full[1]);
    to("to a pipe with no reader", gone[1]);
    to("to a pipe with no room and no reader", gone_full[1]);
    waiting_calls(1);
    to("to a pipe with no room", waits[1]);
    waiting_calls(0);
    to("to a plain file", plain);
    to("to /dev/null", null);
    to("to /dev/zero", zero);
    to("to a file opened to append", appending);
    to("to a socket", sockets[1]);
    to("to an eventfd", event);
    to("to a file not opened to write", unwritten);
    /* Where the bytes asked for have no room after the output's position,
       and where the offset is past what a file of /proc may be long. */
    printf("the last position of a memfd: %ld\n", placed);
    /* Not the empty file: bytes of a plain file with no room after the
       output's position, or from past what a file of /proc may be long,
       are 0 and not refused, a difference the guide lists. */
    sent_inputs = INPUTS - 1;
    if (!placed) to("to a memfd at the last position", last);
    sent_inputs = INPUTS;
    to("to a file of /proc", comm);
    at = (off_t)1 << 31;
    at_name = "at 2 GiB";
    to("to a pipe with room", room[1]);
    to("to a plain file", plain);
    sent_inputs = INPUTS - 1;
    to("to a file of /proc", comm);
    puts("done");
    return 0;
}
