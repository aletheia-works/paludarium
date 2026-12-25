/* What io_uring's writes of no bytes (WRITE, WRITEV and WRITE_FIXED from a
   registered buffer) and io_submit's (PWRITE and PWRITEV) give on each kind of
   socket, in each state, and what the other end reads of them. io_uring waits
   for room on a full datagram or packet socket, a nonblocking one too, so it
   writes to none. Run as root: it makes a network namespace. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

/* By the numbers and offsets of <linux/io_uring.h>, which musl has not. */
enum { WRITEV = 2, WRITE_FIXED = 5, WRITE = 23 };
static struct {
    int fd;
    char *shared;
    unsigned char *entries;
    uint32_t p[30];
} ring;
static int set_up(void) {
    ring.fd = (int)syscall(SYS_io_uring_setup, 1L, ring.p);
    if (ring.fd < 0) return -1;
    ring.shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd, 0);
    ring.entries = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd, 0x10000000);
    return ring.shared == MAP_FAILED || ring.entries == MAP_FAILED ? -1 : 0;
}
/* One request, waited for: its result. */
static int asked(int op, int fd, const void *from, uint32_t count) {
    uint32_t tail = *(uint32_t *)(ring.shared + ring.p[11]);
    uint64_t address = (uintptr_t)from;
    memset(ring.entries, 0, 64);
    ring.entries[0] = (unsigned char)op;
    memcpy(ring.entries + 4, &fd, 4);
    memcpy(ring.entries + 16, &address, 8);
    memcpy(ring.entries + 24, &count, 4);
    ((uint32_t *)(ring.shared + ring.p[16]))[0] = 0;
    __atomic_store_n((uint32_t *)(ring.shared + ring.p[11]), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring.fd, 1L, 1L, 1L, NULL, 0L) != 1) return -1000 - errno;
    uint32_t *head = (uint32_t *)(ring.shared + ring.p[20]);
    int32_t result;
    memcpy(&result, ring.shared + ring.p[25] + 16 * (*head & *(uint32_t *)(ring.shared + ring.p[22])) + 8, 4);
    __atomic_store_n(head, *head + 1, __ATOMIC_RELEASE);
    return result;
}
/* One request of io_submit, by the offsets of struct iocb, waited for. */
static int submitted(uint16_t op, int fd, const void *from, uint64_t count) {
    static unsigned long context;
    unsigned char block[64] = {0};
    void *list[1] = {block};
    uint64_t address = (uintptr_t)from, event[4] = {0};
    memcpy(block + 16, &op, 2);
    memcpy(block + 20, &fd, 4);
    memcpy(block + 24, &address, 8);
    memcpy(block + 32, &count, 8);
    if (!context && syscall(SYS_io_setup, 1L, &context)) return -2000 - errno;
    if (syscall(SYS_io_submit, context, 1L, list) != 1) return -3000 - errno;
    if (syscall(SYS_io_getevents, context, 1L, 1L, event, NULL) != 1) return -4000 - errno;
    return (int)event[2];
}

static int peer = -1;
static volatile sig_atomic_t pipes;
static void piped(int number) { (void)number; pipes++; }

static const char *const kinds[] = {"tcp", "udp", "stream", "dgram", "seqpacket", "route", "generic"};
enum { TCP, UDP, STREAM, DGRAM, PACKET, ROUTE, GENERIC };
static const char *const states[] = {"new", "open", "full", "shut", "gone", "unread"};
enum { NEW, OPEN, FULL, SHUT, GONE, UNREAD };
static const int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET, SOCK_RAW, SOCK_RAW};

/* Writes until there is no more room for a while. */
static int fill(int fd) {
    static char bytes[1000];
    for (int refused = 0; refused < 5;) {
        if (write(fd, bytes, sizeof bytes) > 0) {
            refused = 0;
            continue;
        }
        if (errno != EAGAIN) return -1;
        refused++;
        usleep(1000);
    }
    return 0;
}
/* Two connected ends, this one and `peer`. */
static int joined(int kind) {
    int ends[2];
    if (kind >= STREAM) {
        if (socketpair(AF_UNIX, types[kind], 0, ends)) return -1;
        peer = ends[1];
    } else {
        struct sockaddr_in at;
        socklen_t size = sizeof at;
        int other = socket(AF_INET, types[kind], 0);
        memset(&at, 0, sizeof at);
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(other, (void *)&at, sizeof at) || getsockname(other, (void *)&at, &size)) return -1;
        if (kind == TCP && listen(other, 1)) return -1;
        ends[0] = socket(AF_INET, types[kind], 0);
        if (connect(ends[0], (void *)&at, sizeof at)) return -1;
        peer = kind == TCP ? accept(other, NULL, NULL) : other;
        if (kind == TCP) close(other);
    }
    if (peer < 0 || fcntl(ends[0], F_SETFL, O_NONBLOCK) || fcntl(peer, F_SETFL, O_NONBLOCK)) return -1;
    return ends[0];
}
/* A socket of `kind` in `state`; -2 for none such. */
static int made(int kind, int state) {
    if (kind >= ROUTE && state != NEW) return -2;
    if (kind == ROUTE) return socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 0);
    if (kind == GENERIC) return socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 16);
    if (state == NEW) return socket(kind < STREAM ? AF_INET : AF_UNIX, types[kind] | SOCK_NONBLOCK, 0);
    /* A UDP end tells the other nothing but by ICMP, in its own time. */
    if (kind == UDP && state != OPEN && state != SHUT) return -2;
    int fd = joined(kind), bad = fd < 0;
    if (state == FULL) bad |= fill(fd);
    if (state == SHUT) bad |= shutdown(fd, SHUT_WR);
    if (state == UNREAD) bad |= write(fd, "x", 1) != 1;
    if (state >= GONE) {
        close(peer);
        peer = -1;
        if (kind == TCP) usleep(2000);
    }
    return bad ? -1 : fd;
}

static const char *const calls[] = {"write", "writev", "write fixed", "pwrite", "pwritev"};
int main(void) {
    static char bytes[4096];
    struct sigaction action = {.sa_handler = piped};
    struct iovec whole = {bytes, sizeof bytes}, nothing = {bytes, 0};
    sigaction(SIGPIPE, &action, NULL);
    alarm(30);
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int control = unshare(CLONE_NEWNET) ? -1 : socket(AF_INET, SOCK_DGRAM, 0);
    if (control < 0 || ioctl(control, SIOCSIFFLAGS, &lo)) {
        perror("lo");
        return 1;
    }
    close(control);
    if (set_up() || syscall(SYS_io_uring_register, ring.fd, 0L, &whole, 1L)) {
        perror("io_uring");
        return 1;
    }
    for (int kind = TCP; kind <= GENERIC; kind++)
        for (int state = NEW; state <= UNREAD; state++)
            for (int call = 0; call < 5; call++) {
                char got[16];
                int result = 0;
                if (call < 3 && state == FULL && (kind == DGRAM || kind == PACKET)) continue;
                int fd = made(kind, state);
                if (fd == -2) continue;
                if (fd < 0) {
                    printf("%s %s: cannot be made\n", kinds[kind], states[state]);
                    return 1;
                }
                pipes = 0;
                switch (call) {
                case 0: result = asked(WRITE, fd, bytes, 0); break;
                case 1: result = asked(WRITEV, fd, &nothing, 1); break;
                case 2: result = asked(WRITE_FIXED, fd, bytes, 0); break;
                case 3: result = submitted(1, fd, bytes, 0); break;
                case 4: result = submitted(8, fd, &nothing, 1); break;
                }
                printf("%s %s: %s %d", kinds[kind], states[state], calls[call], result);
                if (pipes) printf(", %d SIGPIPE", (int)pipes);
                if (peer >= 0) {
                    long other = recv(peer, got, sizeof got, 0);
                    printf(", other end %ld", other < 0 ? -errno : other);
                    close(peer);
                    peer = -1;
                }
                putchar('\n');
                fflush(stdout);
                close(fd);
            }
    puts("done");
    return 0;
}
