/* A netlink dump asked for while the reservations of mq_notify's SIGEV_THREAD
   cookies fill the socket's receive buffer, with nothing queued: what the
   socket gives then, as each reservation goes, which leaves a cookie to
   read, to a second dump asked for meanwhile, and to later dumps; and as the
   buffer grows instead, which leaves nothing to read. The generic families'
   dump too, and both with NETLINK_NO_ENOBUFS.
   netlink-dump-full-latest has the one row an older kernel answers otherwise.
   In network and IPC namespaces of its own (so as root). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define COUNT 8

static long result(long r) { return r < 0 ? -errno : r; }
static int fd, quiet, families;
/* RTM_GETLINK (18) with NLM_F_REQUEST and NLM_F_DUMP, or nlctrl's (16)
   CTRL_CMD_GETFAMILY (3), whose families are of type 16 as links are. */
static void ask(const char *label) {
    struct {
        unsigned length;
        unsigned short type, flags;
        unsigned sequence, port;
        unsigned char family[16];
    } message = {.length = sizeof message, .type = 18, .flags = 0x301, .sequence = 1};
    if (families) {
        message.length = 20;
        message.type = 16;
        message.family[0] = 3;
        message.family[1] = 2;
    }
    long sent = result(send(fd, &message, message.length, 0));
    if (sent != message.length || !quiet) printf("%s: %ld\n", label, sent);
}
/* What the socket gives until it has nothing: each message's type, a run of
   one type once, with an error's or an end's number. */
static void given(const char *label) {
    static _Alignas(8) unsigned char buffer[65536];
    int last = -1;
    printf("%s:", label);
    for (int tries = 0; tries < 200; tries++) {
        long n = result(recv(fd, buffer, sizeof buffer, MSG_DONTWAIT));
        if (n < 0) {
            printf(" recv=%ld", n);
            if (n == -EAGAIN) break;
            last = -1;
            continue;
        }
        /* A cookie is of nothing but zeros and its last byte. */
        if (n == 32 && !buffer[0]) {
            printf(" cookie");
            last = -1;
            continue;
        }
        for (long at = 0; at + 16 <= n;) {
            unsigned length;
            unsigned short type;
            int number;
            memcpy(&length, buffer + at, 4);
            memcpy(&type, buffer + at + 4, 2);
            memcpy(&number, buffer + at + 16, 4);
            if (length < 16) break;
            if (type == 2 || type == 3)
                printf(" %s=%d", type == 2 ? "error" : "done", number);
            else if (type != last)
                printf(" type %d", type);
            last = type;
            at += (length + 3) & ~3u;
        }
    }
    printf("\n");
}
static int queues[COUNT];
/* What a call gives, where `quiet` leaves out one that works. */
static void done(const char *label, long r) {
    if (r || !quiet) printf("%s=%ld\n", label, r);
}
static void receive_buffer(int size) {
    done("SO_RCVBUF", result(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size)));
}
/* The receive buffer takes COUNT reservations, and then is the least there
   is, which they fill. */
static void fill(void) {
    static char cookie[32];
    struct {
        void *value;
        int signal, notify;
        char rest[48];
    } event = {cookie, fd, 2 /* SIGEV_THREAD */, {0}};
    receive_buffer(65536);
    for (int i = 0; i < COUNT; i++) {
        char name[32];
        snprintf(name, sizeof name, "netlink-dump-full-%d", i);
        queues[i] = (int)result(syscall(SYS_mq_open, name, O_RDWR | O_CREAT | O_EXCL, 0600, NULL));
        syscall(SYS_mq_unlink, name);
        if (queues[i] < 0) done("mq_open", queues[i]);
        else done("mq_notify", result(syscall(SYS_mq_notify, queues[i], &event)));
    }
    receive_buffer(1);
}
static void rows(void) {
    fill();
    ask("full");
    given("full");
    for (int i = 0; i < COUNT; i++) {
        char label[32];
        /* One reservation alone in the least buffer is `one_left`'s. */
        if (i == COUNT - 2) receive_buffer(65536);
        close(queues[i]);
        if (i == COUNT - 3) ask("second");
        snprintf(label, sizeof label, "closed %d", i + 1);
        given(label);
    }
    ask("third");
    given("third");
    fill();
    ask("full again");
    given("full again");
    receive_buffer(65536);
    given("room, and nothing to read");
    ask("fourth");
    given("fourth");
}
/* The dump goes on beside the one reservation left in the least buffer. */
static void one_left(void) {
    fill();
    ask("one left");
    for (int i = 0; i < COUNT - 1; i++) close(queues[i]);
    given("one left");
}
/* A dump asked for at a full buffer, which then has room again. */
static void other(int protocol, int no_enobufs) {
    int size = sizeof no_enobufs;
    fd = socket(AF_NETLINK, SOCK_RAW, protocol);
    families = protocol == 16;
    printf("protocol %d, NETLINK_NO_ENOBUFS %d\n", protocol, no_enobufs);
    if (fd < 0) {
        printf("socket=%d\n", -errno);
        return;
    }
    done("setsockopt", result(setsockopt(fd, 270, 5, &no_enobufs, size)));
    fill();
    ask("full");
    given("full");
    receive_buffer(65536);
    given("room, and nothing to read");
    for (int i = 0; i < COUNT; i++) close(queues[i]);
    given("closed");
    ask("again");
    given("again");
    close(fd);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    quiet = argc > 1 && !strcmp(argv[1], "netlink-dump-full-latest");
    done("unshare", result(unshare(CLONE_NEWNET | CLONE_NEWIPC)));
    fd = socket(AF_NETLINK, SOCK_RAW, 0);
    if (quiet) one_left();
    else {
        rows();
        /* RLIMIT_MSGQUEUE has no room for as many again. */
        for (int i = 0; i < COUNT; i++) close(queues[i]);
        close(fd);
        other(16, 0);
        other(16, 1);
        other(0, 1);
    }
    return 0;
}
