// What waits in a socket that is shut for reading is still read, and then comes the end: of AF_UNIX streams, SEQPACKET
// and datagram sockets (unix_stream_read_generic, __unix_dgram_recvmsg), TCP (tcp_recvmsg_locked) and UDP
// (__skb_recv_udp).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

enum { UNIX_STREAM, UNIX_PACKETS, UNIX_DATAGRAMS, TCP, UDP, KINDS };
static const char *const names[] = {"an AF_UNIX stream", "an AF_UNIX SEQPACKET", "AF_UNIX datagrams", "TCP", "UDP"};

static int joined(int kind, int both[2]) {
    static const int types[] = {SOCK_STREAM, SOCK_SEQPACKET, SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM};
    int type = types[kind];
    if (kind < TCP) return socketpair(AF_UNIX, type, 0, both);
    struct sockaddr_in at[2] = {{.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}};
    at[1] = at[0];
    socklen_t length = sizeof at[0];
    int first = socket(AF_INET, type, 0);
    both[1] = socket(AF_INET, type, 0);
    if (bind(first, (void *)&at[0], length) != 0 || getsockname(first, (void *)&at[0], &length) != 0) return -1;
    if (kind == TCP && listen(first, 1) != 0) return -1;
    if (kind == UDP &&
        (bind(both[1], (void *)&at[1], length) != 0 || getsockname(both[1], (void *)&at[1], &length) != 0))
        return -1;
    if (connect(both[1], (void *)&at[0], length) != 0) return -1;
    if (kind == UDP) {
        both[0] = first;
        return connect(first, (void *)&at[1], length);
    }
    both[0] = accept(first, NULL, NULL);
    close(first);
    return both[0] < 0 ? -1 : 0;
}

static void got(const char *how, long count, const char *bytes) {
    const char *error = count < 0 ? strerror(errno) : "";
    printf(" %s %ld %s", how, count, error);
    if (count > 0) printf("%.*s", (int)count, bytes);
    printf(",");
}
static void events(int fd) {
    struct pollfd polled = {.fd = fd, .events = POLLIN | POLLPRI | POLLRDHUP};
    poll(&polled, 1, 0);
    printf(" poll %#x,", (unsigned)polled.revents);
}

static void reads(int fd, int way) {
    char bytes[64];
    struct iovec parts[2] = {{bytes, 2}, {bytes + 2, 3}};
    struct msghdr message = {.msg_iov = parts, .msg_iovlen = 2};
    for (int i = 0; i < 5; i++) {
        memset(bytes, 0, sizeof bytes);
        switch (way) {
        case 0: got("read", read(fd, bytes, i == 0 ? 2 : 64), bytes); break;
        case 1: got("peek", recv(fd, bytes, 64, MSG_PEEK), bytes), got("recv", recv(fd, bytes, 4, 0), bytes); break;
        case 2: got("recvmsg", recvmsg(fd, &message, 0), bytes); break;
        case 3: got("waitall", recv(fd, bytes, 8, MSG_WAITALL), bytes); break;
        default: {
            int pipes[2];
            if (pipe(pipes) != 0) return;
            long moved = splice(fd, NULL, pipes[1], NULL, 3, SPLICE_F_NONBLOCK);
            int failed = errno;
            if (moved > 0 && read(pipes[0], bytes, sizeof bytes) < 0) return;
            errno = failed;
            got("splice", moved, bytes);
            close(pipes[0]);
            close(pipes[1]);
        }
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    signal(SIGPIPE, SIG_IGN);
    struct ifreq loopback = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    if (unshare(CLONE_NEWNET) != 0 || ioctl(socket(AF_INET, SOCK_DGRAM, 0), SIOCSIFFLAGS, &loopback) != 0) return 1;
    for (int kind = 0; kind < KINDS; kind++) {
        for (int shut = SHUT_RD; shut <= SHUT_RDWR; shut++) {
            for (int way = 0; way < 5; way++) {
                for (int blocking = 0; blocking < 2; blocking++) {
                    int both[2], queued = -1;
                    // Splices need bytes that stand for themselves, and a datagram's wait ends only once shut for
                    // reading.
                    if (blocking && shut == SHUT_WR) continue;
                    if (joined(kind, both) != 0) return 1;
                    if (send(both[1], "abcdef", 6, 0) != 6 || send(both[1], "ghi", 3, 0) != 3) return 1;
                    usleep(kind < TCP ? 0 : 2000);
                    shutdown(both[0], shut);
                    if (!blocking) fcntl(both[0], F_SETFL, O_NONBLOCK);
                    printf("%s, shut %d, %s:", names[kind], shut, blocking ? "waiting" : "not waiting");
                    ioctl(both[0], FIONREAD, &queued);
                    printf(" %d queued,", queued);
                    events(both[0]);
                    reads(both[0], way);
                    events(both[0]);
                    // And what the other end sends then.
                    long sent = send(both[1], "jkl", 3, 0);
                    got("sent", sent, "");
                    usleep(kind < TCP ? 0 : 2000);
                    char bytes[64];
                    got("then", recv(both[0], bytes, sizeof bytes, MSG_DONTWAIT), bytes);
                    events(both[1]);
                    got("the other reads", recv(both[1], bytes, sizeof bytes, MSG_DONTWAIT), bytes);
                    got("sends", send(both[1], "mno", 3, 0), "");
                    printf("\n");
                    close(both[0]);
                    close(both[1]);
                }
            }
        }
    }
    // A TCP connection that is reset once its other end had ended, or had not: the end comes before the error.
    for (int ended = 0; ended < 3; ended++) {
        for (int by_option = 0; by_option < 3; by_option++) {
            int both[2], error = 0;
            socklen_t length = sizeof error;
            char bytes[64];
            if (joined(TCP, both) != 0) return 1;
            if (send(both[1], "abc", 3, 0) != 3) return 1;
            if (ended == 1) shutdown(both[1], SHUT_WR);
            usleep(2000);
            if (ended == 2) shutdown(both[0], SHUT_RD);
            struct linger now = {.l_onoff = 1};
            if (ended != 1) setsockopt(both[1], SOL_SOCKET, SO_LINGER, &now, sizeof now);
            close(both[1]);
            usleep(2000);
            printf(ended == 1 ? " ended," : ended ? " shut," : " reset,");
            if (by_option < 2) got("sent", send(both[0], "x", 1, 0), "");
            usleep(2000);
            events(both[0]);
            if (by_option == 1) {
                getsockopt(both[0], SOL_SOCKET, SO_ERROR, &error, &length);
                printf(" error %s,", strerror(error));
            }
            for (int i = 0; i < 3; i++) got("read", read(both[0], bytes, sizeof bytes), bytes);
            got("sent", send(both[0], "x", 1, 0), "");
            getsockopt(both[0], SOL_SOCKET, SO_ERROR, &error, &length);
            printf(" error %s\n", strerror(error));
            close(both[0]);
        }
    }
    // An urgent byte.
    for (int kind = UNIX_STREAM; kind <= TCP; kind += TCP) {
        for (int in_place = 0; in_place < 2; in_place++) {
            int both[2];
            if (joined(kind, both) != 0) return 1;
            setsockopt(both[0], SOL_SOCKET, SO_OOBINLINE, &in_place, sizeof in_place);
            if (send(both[1], "ab", 2, 0) != 2 || send(both[1], "!", 1, MSG_OOB) != 1 || send(both[1], "cd", 2, 0) != 2)
                return 1;
            usleep(kind < TCP ? 0 : 2000);
            shutdown(both[0], SHUT_RD);
            printf("%s with an urgent byte, %s:", names[kind], in_place ? "inline" : "apart");
            events(both[0]);
            char bytes[64];
            got("urgent", recv(both[0], bytes, 1, MSG_OOB), bytes);
            for (int i = 0; i < 4; i++) got("read", read(both[0], bytes, sizeof bytes), bytes);
            printf("\n");
            close(both[0]);
            close(both[1]);
        }
    }
    return 0;
}
