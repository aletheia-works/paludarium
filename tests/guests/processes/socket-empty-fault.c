/* What each call that sends or reads gives on each kind of socket for no
   bytes and for memory that is not there, how many SIGPIPE it raises, and
   what the other end then gets. Run as root: it makes a network namespace. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

/* linux/netlink.h, which musl's build has not. */
#define NETLINK_ROUTE 0
#define NETLINK_GENERIC 16

#define BAD ((void *)8)
static int peer = -1;
static volatile sig_atomic_t pipes;
static void piped(int number) { (void)number; pipes++; }
static long give(long result) { return result < 0 ? -errno : result; }

static int bound(int type, struct sockaddr_in *at) {
    int fd = socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    socklen_t size = sizeof *at;
    memset(at, 0, sizeof *at);
    at->sin_family = AF_INET;
    at->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (void *)at, sizeof *at)) return -1;
    if (getsockname(fd, (void *)at, &size)) return -1;
    return fd;
}
static int tcp_new(void) { return socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0); }
static int tcp_listening(void) {
    struct sockaddr_in at;
    int fd = bound(SOCK_STREAM, &at);
    return listen(fd, 1) ? -1 : fd;
}
static int tcp_connected(void) {
    struct sockaddr_in at;
    int listener = bound(SOCK_STREAM, &at), fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen(listener, 1) || connect(fd, (void *)&at, sizeof at)) return -1;
    peer = accept4(listener, NULL, NULL, SOCK_NONBLOCK);
    if (peer < 0) return -1;
    close(listener);
    fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}
/* Writes until there is no more room for a while. */
static int filled(int fd) {
    static char bytes[1000];
    for (int refused = 0; fd >= 0 && refused < 5;) {
        if (write(fd, bytes, sizeof bytes) > 0) {
            refused = 0;
            continue;
        }
        if (errno != EAGAIN) return -1;
        refused++;
        usleep(1000);
    }
    return fd;
}
static int tcp_full(void) { return filled(tcp_connected()); }
static int tcp_shut(void) {
    int fd = tcp_connected();
    return shutdown(fd, SHUT_WR) ? -1 : fd;
}
static int tcp_no_reads(void) {
    int fd = tcp_connected();
    return shutdown(fd, SHUT_RD) ? -1 : fd;
}
static int udp_new(void) { return socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0); }
static int udp_connected(void) {
    struct sockaddr_in at;
    int fd = udp_new();
    peer = bound(SOCK_DGRAM, &at);
    return peer < 0 || connect(fd, (void *)&at, sizeof at) ? -1 : fd;
}
static int udp_shut(void) {
    int fd = udp_connected();
    return shutdown(fd, SHUT_WR) ? -1 : fd;
}
static int unix_new(int type) { return socket(AF_UNIX, type | SOCK_NONBLOCK, 0); }
static int unix_pair(int type) {
    int ends[2];
    if (socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, ends)) return -1;
    peer = ends[1];
    return ends[0];
}
static int unix_shut(int type) {
    int fd = unix_pair(type);
    return shutdown(fd, SHUT_WR) ? -1 : fd;
}
static int unix_gone(int type) {
    int fd = unix_pair(type);
    close(peer);
    peer = -1;
    return fd;
}
/* The other end closes with what this one sent unread. */
static int unix_reset(int type) {
    int fd = unix_pair(type);
    if (write(fd, "x", 1) != 1) return -1;
    close(peer);
    peer = -1;
    return fd;
}
/* The same with an empty packet. */
static int packet_empty(void) {
    int fd = unix_pair(SOCK_SEQPACKET);
    if (write(fd, "", 0)) return -1;
    close(peer);
    peer = -1;
    return fd;
}
#define UNIX(name, type) \
    static int name##_reset(void) { return unix_reset(type); } \
    static int name##_full(void) { return filled(unix_pair(type)); } \
    static int name##_new(void) { return unix_new(type); } \
    static int name##_pair(void) { return unix_pair(type); } \
    static int name##_shut(void) { return unix_shut(type); } \
    static int name##_gone(void) { return unix_gone(type); }
UNIX(stream, SOCK_STREAM)
UNIX(dgram, SOCK_DGRAM)
UNIX(packet, SOCK_SEQPACKET)
static int netlink(int protocol) { return socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, protocol); }
static int route(void) { return netlink(NETLINK_ROUTE); }
static int generic(void) { return netlink(NETLINK_GENERIC); }

static long message(int fd, struct iovec *parts, size_t count, int flags) {
    struct msghdr m = {.msg_iov = parts, .msg_iovlen = count};
    return sendmsg(fd, &m, flags);
}
static char good[8] = "abcdefg";
static struct iovec none = {good, 0}, bad = {BAD, 4}, bad_none = {BAD, 0};
static struct iovec part[2] = {{good, 4}, {BAD, 4}};
static long write_0(int fd) { return write(fd, good, 0); }
static long write_null_0(int fd) { return syscall(SYS_write, fd, NULL, 0L); }
static long write_bad(int fd) { return syscall(SYS_write, fd, BAD, 4L); }
static long writev_no(int fd) { return writev(fd, &none, 0); }
static long writev_0(int fd) { return writev(fd, &none, 1); }
static long writev_bad_0(int fd) { return writev(fd, &bad_none, 1); }
static long writev_bad(int fd) { return writev(fd, &bad, 1); }
static long writev_part(int fd) { return writev(fd, part, 2); }
static long send_0(int fd) { return send(fd, good, 0, 0); }
static long send_bad(int fd) { return syscall(SYS_sendto, fd, BAD, 4L, 0L, NULL, 0L); }
static long send_quiet(int fd) {
    return syscall(SYS_sendto, fd, BAD, 4L, (long)MSG_NOSIGNAL, NULL, 0L);
}
static long send_urgent_0(int fd) { return send(fd, good, 0, MSG_OOB); }
static long send_urgent_bad(int fd) {
    return syscall(SYS_sendto, fd, BAD, 4L, (long)MSG_OOB, NULL, 0L);
}
static long sendmsg_no(int fd) { return message(fd, NULL, 0, 0); }
static long sendmsg_0(int fd) { return message(fd, &none, 1, 0); }
static long sendmsg_bad(int fd) { return message(fd, &bad, 1, 0); }
static long sendmsg_part(int fd) { return message(fd, part, 2, 0); }
static long read_0(int fd) { return read(fd, good, 0); }
static long read_bad(int fd) { return syscall(SYS_read, fd, BAD, 4L); }
static long readv_0(int fd) { return readv(fd, &none, 1); }
static long readv_bad(int fd) { return readv(fd, &bad, 1); }
static long recv_0(int fd) { return recv(fd, good, 0, 0); }
static long recv_bad(int fd) { return syscall(SYS_recvfrom, fd, BAD, 4L, 0L, NULL, NULL); }

int main(void) {
    static const struct { const char *name; int (*open)(void); } kinds[] = {
        {"tcp new", tcp_new}, {"tcp listening", tcp_listening},
        {"tcp connected", tcp_connected}, {"tcp shut", tcp_shut},
        {"tcp no reads", tcp_no_reads},
        {"tcp full", tcp_full},
        {"udp new", udp_new}, {"udp connected", udp_connected}, {"udp shut", udp_shut},
        {"stream new", stream_new}, {"stream pair", stream_pair},
        {"stream shut", stream_shut}, {"stream gone", stream_gone},
        {"stream reset", stream_reset}, {"stream full", stream_full},
        {"dgram new", dgram_new}, {"dgram pair", dgram_pair},
        {"dgram shut", dgram_shut}, {"dgram gone", dgram_gone},
        {"dgram reset", dgram_reset}, {"dgram full", dgram_full},
        {"seqpacket new", packet_new}, {"seqpacket pair", packet_pair},
        {"seqpacket shut", packet_shut}, {"seqpacket gone", packet_gone},
        {"seqpacket reset", packet_reset}, {"seqpacket empty", packet_empty},
        {"seqpacket full", packet_full},
        {"route", route}, {"generic", generic},
    };
    static const struct { const char *name; long (*call)(int); } calls[] = {
        {"write 0", write_0}, {"write null 0", write_null_0}, {"write bad", write_bad},
        {"writev no", writev_no}, {"writev 0", writev_0}, {"writev bad 0", writev_bad_0},
        {"writev bad", writev_bad}, {"writev part", writev_part},
        {"send 0", send_0}, {"send bad", send_bad}, {"send quiet", send_quiet},
        {"send oob 0", send_urgent_0}, {"send oob bad", send_urgent_bad},
        {"sendmsg no", sendmsg_no}, {"sendmsg 0", sendmsg_0},
        {"sendmsg bad", sendmsg_bad}, {"sendmsg part", sendmsg_part},
        {"read 0", read_0}, {"read bad", read_bad}, {"readv 0", readv_0},
        {"readv bad", readv_bad}, {"recv 0", recv_0}, {"recv bad", recv_bad},
    };
    struct sigaction action = {.sa_handler = piped};
    sigaction(SIGPIPE, &action, NULL);
    alarm(30);
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int control = unshare(CLONE_NEWNET) ? -1 : socket(AF_INET, SOCK_DGRAM, 0);
    if (control < 0 || ioctl(control, SIOCSIFFLAGS, &lo)) {
        perror("lo");
        return 1;
    }
    close(control);
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++)
        for (size_t i = 0; i < sizeof calls / sizeof *calls; i++) {
            char got[16];
            int fd = kinds[k].open();
            if (fd < 0) {
                printf("%s: cannot be made\n", kinds[k].name);
                break;
            }
            pipes = 0;
            errno = 0;
            long result = give(calls[i].call(fd));
            printf("%s: %s %ld", kinds[k].name, calls[i].name, result);
            if (pipes) printf(", %d SIGPIPE", (int)pipes);
            if (peer >= 0) {
                long other = give(recv(peer, got, sizeof got, MSG_DONTWAIT));
                printf(", other end %ld", other);
                close(peer);
                peer = -1;
            }
            putchar('\n');
            close(fd);
        }
    puts("done");
    return 0;
}
