/* What a netlink socket gives whose receive buffer is full as it is sent an
   answer to its request, a notification, a part of a dump, or another
   socket's message, with NETLINK_NO_ENOBUFS and without; what whoever sent
   hears; and that the same comes once there is room, as does the answer to a
   request of a socket in another network namespace.
   In network namespaces of its own (so as root). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define PORT 77
#define FILL 8

/* linux/netlink.h's, which the guests are built without. */
#define SOL_NETLINK_ 270
#define NO_ENOBUFS 5
#define REQUEST 1
#define ACK 4
#define DUMP_FLAGS 0x300
struct nl_address {
    unsigned short family, pad;
    unsigned port, groups;
};
struct nl_header {
    unsigned length;
    unsigned short type, flags;
    unsigned sequence, port;
};

static long result(long r) { return r < 0 ? -errno : r; }
static int netlink_socket(unsigned port, unsigned groups, int no_enobufs) {
    struct nl_address name = {AF_NETLINK, 0, port, groups};
    int fd = socket(AF_NETLINK, SOCK_RAW, 0 /* NETLINK_ROUTE */);
    long bound = result(bind(fd, (struct sockaddr *)&name, sizeof name));
    long set = result(setsockopt(fd, SOL_NETLINK_, NO_ENOBUFS, &no_enobufs, sizeof no_enobufs));
    if (fd < 0 || bound || set) printf("socket=%d bind=%ld option=%ld\n", fd, bound, set);
    return fd;
}
/* A request of `kind` with a payload of words. */
static void ask(int fd, int kind, int flags, const unsigned *words, int count) {
    struct {
        struct nl_header header;
        unsigned words[16];
    } message = {{sizeof(struct nl_header) + count * 4, kind, REQUEST | flags, 1, 0}, {0}};
    memcpy(message.words, words, count * 4);
    long sent = result(send(fd, &message, message.header.length, 0));
    if (sent != (long)message.header.length) printf("send=%ld\n", sent);
}
/* 1000 bytes to the socket of PORT in the namespace of `fd`. */
static long message(int fd) {
    static const char bytes[1000];
    struct nl_address name = {AF_NETLINK, 0, PORT, 0};
    return result(sendto(fd, bytes, sizeof bytes, MSG_DONTWAIT, (struct sockaddr *)&name, sizeof name));
}
static void receive_buffer(int fd, int size) {
    long r = result(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size));
    if (r) printf("SO_RCVBUF=%ld\n", r);
}
/* What the socket gives until it has nothing: how many messages of `message`
   in a run, each answer's type, a run of one type once, and errors. */
static void given(const char *label, int fd) {
    static _Alignas(8) unsigned char buffer[65536];
    int plain = 0, last = -1;
    printf(" %s:", label);
    for (int tries = 0; tries < 200; tries++) {
        long n = result(recv(fd, buffer, sizeof buffer, MSG_DONTWAIT));
        if (n == 1000 && !buffer[0]) {
            plain++;
            continue;
        }
        if (plain) printf(" %d messages", plain);
        plain = 0;
        if (n < 0) {
            printf(" recv=%ld", n);
            if (n == -EAGAIN) break;
            last = -1;
            continue;
        }
        for (long at = 0; at + 16 <= n;) {
            struct nl_header header;
            int number;
            memcpy(&header, buffer + at, sizeof header);
            memcpy(&number, buffer + at + 16, sizeof number);
            if (header.length < 16) break;
            if (header.type == 2) printf(" error=%d", number);
            else if (header.type != last) printf(" type %d", header.type);
            last = header.type;
            at += (header.length + 3) & ~3u;
        }
    }
}
enum { ANSWER, FOR_ANOTHER, NOTICE, DUMP, MESSAGE, KINDS };
static const char *const names[] = {"answer", "answer for another", "notice", "dump", "message"};
/* RTM_NEWLINK of the loopback device, up or down. */
static void loopback(int fd, int up) {
    ask(fd, 16, ACK, (unsigned[]){0, 1, up, 1}, 4);
}
static void give(int kind, int from, int other, int up) {
    switch (kind) {
    case ANSWER: /* RTM_GETLINK of the first device. */
        ask(from, 18, 0, (unsigned[]){0, 1, 0, 0}, 4);
        break;
    case FOR_ANOTHER: /* RTM_GETADDR of ::1 in the namespace of ID 5. */
        ask(from, 22, ACK, (unsigned[]){AF_INET6, 0, 20 | 1 << 16, 0, 0, 0, 1 << 24, 8 | 10 << 16, 5}, 9);
        break;
    case NOTICE:
        loopback(other, up);
        break;
    case DUMP: /* RTM_GETLINK. */
        ask(from, 18, DUMP_FLAGS, (unsigned[]){0, 0, 0, 0}, 4);
        break;
    default:
        printf(" sent=%ld", message(other));
    }
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int there = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    int setter = netlink_socket(0, 0, 0);
    loopback(setter, 1);
    given("loopback", setter);
    printf("\nunshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int here = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    int other = netlink_socket(0, 0, 0);
    /* RTM_NEWNSID: NETNSA_NSID 5 for NETNSA_FD. */
    ask(other, 88, ACK, (unsigned[]){0, 8 | 1 << 16, 5, 8 | 3 << 16, there}, 5);
    given("nsid", other);
    printf("\n");
    for (int kind = 0; kind < KINDS; kind++) {
        for (int silent = 0; silent < 2; silent++) {
            int from = netlink_socket(PORT, kind == NOTICE, silent), to = from;
            if (kind == FOR_ANOTHER) {
                if (setns(there, CLONE_NEWNET)) printf("setns=%d\n", -errno);
                to = netlink_socket(PORT, 0, silent);
                if (setns(here, CLONE_NEWNET)) printf("setns=%d\n", -errno);
            }
            printf("%s, NETLINK_NO_ENOBUFS %d:", names[kind], silent);
            receive_buffer(to, 65536);
            /* Not for another's: Linux 7.4 acknowledges the request with
               EAGAIN then, and paludarium with 0 so far (limitations.md). */
            if (kind != FOR_ANOTHER) {
                for (int i = 0; i < FILL; i++) {
                    long sent = message(to);
                    if (sent != 1000) printf(" fill=%ld", sent);
                }
                receive_buffer(to, 1);
                give(kind, from, other, 1);
                given("full", to);
                receive_buffer(to, 65536);
            }
            give(kind, from, other, 0);
            if (to != from) given("asked", from);
            given("room", to);
            given("other", other);
            printf("\n");
            if (to != from) close(to);
            close(from);
        }
    }
    return 0;
}
