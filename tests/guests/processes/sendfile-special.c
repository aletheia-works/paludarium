/* What a sendfile from a file that has no read to give gives, compared with
   Linux: none and 16 bytes of a namespace's file, of /proc/self/clear_refs,
   of a secret memfd with no size and with one, and of a pidfd, with an
   offset and without, to each kind of pipe and to other files, also where
   the bytes have no room after the output's position, and none, one and
   16 bytes at offsets about 2 GiB, with what /proc/self/io counts of each
   and whether a SIGPIPE came; and the same of an empty plain file. Opening
   clear_refs to read takes root. */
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
#include <sys/signalfd.h>
#include <sys/timerfd.h>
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
static const char *names[INPUTS] = {"a namespace's file", "clear_refs",    "a secret memfd",
                                    "a secret memfd of a page", "a pidfd", "an empty file"};
static void to(const char *name, int out) {
    char what[96];
    puts(name);
    for (int i = 0; i < INPUTS; i++) {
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
/* Rows at the greatest size of a file of /proc, and one byte to each side
   of it, for none, one and 16 bytes. */
static void edges(const char *name, int out) {
    static const char *const places[3] = {"one below the most", "the most", "one past the most"};
    static const size_t asked[3] = {0, 1, 16};
    char what[128];
    puts(name);
    at_name = "";
    for (int i = 0; i < INPUTS; i++) {
        if (inputs[i] < 0) continue;
        for (int place = 0; place < 3; place++) {
            for (int count = 0; count < 3; count++) {
                at = (off_t)INT32_MAX - 1 + place;
                snprintf(what, sizeof what, " %zu of %s, at %s", asked[count], names[i], places[place]);
                sent(what, out, inputs[i], 1, asked[count]);
            }
        }
    }
    at = 0;
    at_name = "at 0";
    fflush(stdout);
}
/* Rows that ask for one byte less than an output has left before its last
   position, for as many and for more. */
static void more(const char *name, int out, size_t left) {
    char what[128];
    puts(name);
    for (int i = 0; i < INPUTS; i++) {
        if (inputs[i] < 0) continue;
        for (int count = -1; count < 2; count++) {
            for (int positioned = 0; positioned < 2; positioned++) {
                snprintf(what, sizeof what, " %zu of %s%s", left + count, names[i], positioned ? ", at 0" : "");
                sent(what, out, inputs[i], positioned, left + count);
            }
        }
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
    int near = memfd_create("near", 0), comm_appending = open("/proc/self/comm", O_WRONLY | O_APPEND);
    int high = open("/proc/self/mem", O_WRONLY), half = open("/proc/self/mem", O_WRONLY);
    if (near < 0 || lseek(near, INT64_MAX - 5, SEEK_SET) < 0 || comm_appending < 0 || high < 0 || half < 0)
        fail("the files at far positions");
    /* A position of /proc/<pid>/mem is an address, which may have its top bit. */
    int high_placed = lseek(high, -4096, SEEK_SET) == -4096;
    int null_appending = open("/dev/null", O_WRONLY | O_APPEND), zero_appending = open("/dev/zero", O_WRONLY | O_APPEND);
    if (null_appending < 0 || zero_appending < 0) fail("the other files to send to");
    /* Other files that no open makes. */
    sigset_t some;
    sigemptyset(&some);
    sigaddset(&some, SIGUSR2);
    int pidfd = syscall(SYS_pidfd_open, getpid(), 0), timer = timerfd_create(CLOCK_MONOTONIC, 0);
    int signals = signalfd(-1, &some, 0);
    if (pidfd < 0 || timer < 0 || signals < 0) fail("the files that no open makes");
    int half_placed = lseek(half, INT64_MIN, SEEK_SET) == INT64_MIN;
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
    if (!placed) to("to a memfd at the last position", last);
    to("to a file of /proc", comm);
    at = (off_t)1 << 31;
    at_name = "at 2 GiB";
    to("to a pipe with room", room[1]);
    to("to a plain file", plain);
    to("to a file of /proc", comm);
    to("to a file opened to append", appending);
    to("to a file of /proc opened to append", comm_appending);
    at = 0;
    at_name = "at 0";
    to("to a file of /proc opened to append", comm_appending);
    to("to a memfd 5 bytes before the last position", near);
    printf("the positions of /proc/self/mem: %d %d\n", high_placed, half_placed);
    to("to /proc/self/mem at -4096", high);
    to("to /proc/self/mem at half its positions", half);
    edges("to a pipe with room", room[1]);
    edges("to a pipe with no room that does not wait", full[1]);
    edges("to a plain file", plain);
    edges("to a file of /proc", comm);
    edges("to a file opened to append", appending);
    edges("to a file of /proc opened to append", comm_appending);
    edges("to a memfd 5 bytes before the last position", near);
    edges("to a memfd at the last position", last);
    edges("to /proc/self/mem at -4096", high);
    more("to /proc/self/mem at -4096", high, 4096);
    /* The other files, at far offsets and opened to append. */
    struct named {
        const char *name;
        int out;
    } others[] = {
        {"to a pipe with no reader", gone[1]},
        {"to /dev/null", null},
        {"to /dev/zero", zero},
        {"to a socket", sockets[1]},
        {"to an eventfd", event},
        {"to /dev/null opened to append", null_appending},
        {"to /dev/zero opened to append", zero_appending},
        {"to a pidfd", pidfd},
        {"to a timerfd", timer},
        {"to a signalfd", signals},
    };
    for (size_t i = 0; i < sizeof others / sizeof *others; i++) {
        if (others[i].out < 0) continue;
        to(others[i].name, others[i].out);
        at = (off_t)1 << 31;
        at_name = "at 2 GiB";
        to(others[i].name, others[i].out);
        edges(others[i].name, others[i].out);
    }
    /* The ones that no open makes, set to append. */
    for (size_t i = 0; i < sizeof others / sizeof *others; i++) {
        char name[64];
        int out = others[i].out;
        if (out != sockets[1] && out != event && out != pidfd && out != timer && out != signals) continue;
        if (fcntl(out, F_SETFL, fcntl(out, F_GETFL) | O_APPEND)) fail("F_SETFL");
        snprintf(name, sizeof name, "%s set to append", others[i].name);
        to(name, out);
        edges(name, out);
    }
    at = (off_t)1 << 31;
    at_name = "at 2 GiB";
    waiting_calls(1);
    to("to a pipe with no room", waits[1]);
    waiting_calls(0);
    puts("done");
    return 0;
}
