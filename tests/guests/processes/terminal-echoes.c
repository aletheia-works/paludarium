// What a terminal echoes, and when: the echoes wait in a buffer of their own and are worked out as they go, by the
// output modes of then (n_tty.c's echo_buf), a stopped output holds them, and too many lose the oldest. Also EXTPROC,
// by which the line discipline takes input as it comes, bytes past ASCII by the kernel's ctype, and the room that
// PARMRK leaves.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#ifndef EXTPROC
#define EXTPROC 0200000
#endif

static int master, slave;

static void show(const char *bytes, ssize_t count) {
    for (ssize_t i = 0; i < count; i++) {
        unsigned char c = (unsigned char)bytes[i];
        if (c > ' ' && c < 0x7f && c != '\\')
            putchar(c);
        else
            printf("\\%02x", c);
    }
}
// Waits until what was typed has gone through the line discipline, which a worker of the kernel does.
static void settle(void) {
    int was[2] = {-1, -1}, same = 0;
    for (int i = 0; i < 2000 && same < 8; i++) {
        int now[2] = {0, 0};
        ioctl(slave, FIONREAD, &now[0]);
        ioctl(master, FIONREAD, &now[1]);
        same = now[0] == was[0] && now[1] == was[1] ? same + 1 : 0;
        memcpy(was, now, sizeof was);
        usleep(1500);
    }
}
static void fresh(tcflag_t input, tcflag_t output, tcflag_t local) {
    if (master > 0) close(slave), close(master);
    master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    grantpt(master);
    unlockpt(master);
    slave = open(ptsname(master), O_RDWR | O_NOCTTY | O_NONBLOCK);
    struct termios modes;
    tcgetattr(slave, &modes);
    modes.c_iflag = input;
    modes.c_oflag = output;
    modes.c_lflag = local;
    tcsetattr(slave, TCSANOW, &modes);
}
static void modes(tcflag_t input, tcflag_t output, tcflag_t local) {
    struct termios now;
    tcgetattr(slave, &now);
    now.c_iflag = input;
    now.c_oflag = output;
    now.c_lflag = local;
    tcsetattr(slave, TCSANOW, &now);
    settle();
}
static void type(const char *bytes) {
    if (write(master, bytes, strlen(bytes)) < 0) printf("(%s)", strerror(errno));
    settle();
}
static void print(const char *bytes) {
    ssize_t wrote = write(slave, bytes, strlen(bytes));
    if (wrote < 0) printf(" wrote %s,", strerror(errno));
    settle();
}
static void sees(void) {
    char bytes[512];
    ssize_t count = read(master, bytes, sizeof bytes);
    printf(" sees ");
    show(bytes, count);
    printf(",");
}
static void reads(void) {
    char bytes[512];
    ssize_t count = read(slave, bytes, sizeof bytes);
    printf(" reads ");
    show(bytes, count);
    printf(",");
}
static void row(const char *name) {
    sees();
    reads();
    printf(" %s\n", name);
}

static void processed_elsewhere(void) {
    static const tcflag_t INPUT[] = {0, ISTRIP, IUCLC, ICRNL | IXON, PARMRK};
    for (unsigned i = 0; i < sizeof INPUT / sizeof *INPUT; i++) {
        for (int canonical = 0; canonical < 2; canonical++) {
            fresh(INPUT[i], OPOST | ONLCR, EXTPROC | ECHO | ISIG | IEXTEN | (canonical ? ICANON : 0));
            type("Ab\x03\x7f\xe1\xff\r\nc");
            row(canonical ? "EXTPROC and ICANON" : "EXTPROC");
        }
    }
    // What is there as EXTPROC comes and goes.
    fresh(0, 0, ICANON | ECHO);
    type("ab\ncd");
    modes(0, 0, ICANON | ECHO | EXTPROC);
    type("ef");
    row("EXTPROC set over a line and a half");
    fresh(0, 0, ICANON | ECHO | EXTPROC);
    type("ab\ncd");
    modes(0, 0, ICANON | ECHO);
    type("ef");
    row("EXTPROC taken away");
}
static void past_ascii(void) {
    static const tcflag_t OUTPUT[] = {0, OPOST | OLCUC};
    for (int i = 0; i < 2; i++) {
        fresh(0, OUTPUT[i], ECHO | ECHOCTL);
        type("\x1f\x7f\x80\x9f\xa0\xc0\xdf\xe0\xf7\xff");
        row("echoed with ECHOCTL");
        print("\x1f\x7f\x80\x9f\xa0\xc0\xdf\xe0\xf7\xff");
        row("printed");
        fresh(0, OUTPUT[i], ICANON | ECHO | ECHOE | ECHOCTL);
        type("a\x80\x01\x7f\x7f\x7f");
        row("erased with ECHOCTL");
    }
}
static void stopped(void) {
    fresh(0, OPOST, ECHO);
    tcflow(slave, TCOOFF);
    type("abc");
    sees();
    modes(0, OPOST | OLCUC, ECHO);
    tcflow(slave, TCOON);
    settle();
    row("stopped by tcflow, and started");
    print("x");
    row("and printed to");
    fresh(IXON, OPOST, ECHO | ISIG);
    type("\x13"
         "ab\tc");
    sees();
    type("\x11");
    row("stopped by ^S, and started by ^Q");
    fresh(IXON | IXANY, OPOST | TAB3, ECHO | ISIG);
    type("\x13"
         "a");
    type("\tc");
    row("started by any byte");
    fresh(IXON, OPOST, ECHO | ISIG);
    type("\x13"
         "ab");
    modes(0, OPOST, ECHO | ISIG);
    row("started as IXON goes");
    fresh(IXON, OPOST, ECHO | ISIG);
    type("\x13"
         "ab");
    type("\x03"
         "cd");
    row("started by a signal");
    fresh(0, OPOST, ECHO);
    tcflow(slave, TCOOFF);
    type("abc");
    modes(0, OPOST, 0);
    tcflow(slave, TCOON);
    type("d");
    sees();
    print("x");
    row("echoes off before the start");
}
static void many(void) {
    char bytes[4096], line[201];
    for (int lines = 19; lines < 23; lines++) {
        fresh(0, OPOST, ECHO);
        tcflow(slave, TCOOFF);
        for (int i = 0; i < lines; i++) {
            memset(line, 'a' + i, 200);
            line[200] = 0;
            type(line);
            while (read(slave, bytes, sizeof bytes) > 0) {
            }
        }
        tcflow(slave, TCOON);
        print("!");
        long total = 0;
        char first = 0, last = 0;
        for (ssize_t count; (count = read(master, bytes, sizeof bytes)) > 0; total += count) {
            if (total == 0) first = bytes[0];
            last = bytes[count - 1];
        }
        printf(" %d bytes echoed to a stopped output: %ld come, from %c to %c\n", lines * 200, total, first, last);
    }
}
static void held(void) {
    static const tcflag_t INPUT[] = {0, PARMRK};
    char bytes[512];
    memset(bytes, 'a', sizeof bytes);
    for (int i = 0; i < 2; i++) {
        fresh(INPUT[i], 0, 0);
        for (int k = 0; k < 10; k++) {
            if (write(master, bytes, sizeof bytes) < 0) break;
            settle();
        }
        int count = -1;
        ioctl(slave, FIONREAD, &count);
        printf(" %d bytes wait%s\n", count, i ? " with PARMRK" : "");
    }
    // The next byte is still taken as it is after the input is thrown away.
    fresh(0, 0, ICANON | ISIG | IEXTEN);
    type("ab\x16");
    tcflush(slave, TCIFLUSH);
    type("\x03\n");
    row("^V, thrown away, and ^C");
}
int main(void) {
    processed_elsewhere();
    past_ascii();
    stopped();
    many();
    held();
    return 0;
}
