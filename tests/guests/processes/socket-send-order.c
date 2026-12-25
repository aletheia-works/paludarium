/* What a send looks at first: each kind of socket, in each state, sends from
   memory that is there, of no bytes, not there, there in part, or that a
   userfaultfd still has to fill, all of it or what follows a first part, by
   each call, one of them with control data that no socket takes. First on nonblocking sockets;
   then on full ones that wait, while another thread, once the sender sleeps,
   reads all that waits (room), closes the other end (gone), sends a signal,
   shuts this end for sending (shut) or the other for reading (half), or does
   nothing. The last two are on a socket with a send timeout. A row tells the
   result, whether the send waited until then, whether the page was asked for
   and the SIGPIPEs. Run as root: it makes a network namespace. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <unistd.h>

#define COUNT(list) (sizeof(list) / sizeof *(list))
/* By the numbers of <linux/userfaultfd.h>, which musl has not. */
#define UFFDIO_API 0xc018aa3f
#define UFFDIO_REGISTER 0xc020aa00
#define UFFDIO_ZEROPAGE 0xc020aa04

static int peer = -1;
static volatile sig_atomic_t pipes;
static void piped(int number) { (void)number; pipes++; }
static void woken(int number) { (void)number; }

static const char *const kinds[] = {"tcp", "udp", "stream", "dgram", "seqpacket"};
enum { TCP, UDP, STREAM, DGRAM, PACKET };
/* Not connected; connected; full; shut for sending; the other end shut for
   reading; the other end closed; closed with a byte unread; with an empty
   message unread. */
static const char *const states[] = {"new", "open", "full", "shut", "half", "gone", "unread", "empty"};
enum { NEW, OPEN, FULL, SHUT, HALF, GONE, UNREAD, EMPTY };

static int blocking(int fd, int on) {
    int flags = fcntl(fd, F_GETFL);
    return fcntl(fd, F_SETFL, on ? flags & ~O_NONBLOCK : flags | O_NONBLOCK);
}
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
/* Two connected ends, this one's nonblocking and `peer`. */
static int joined(int kind) {
    static const int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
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
    if (peer < 0 || blocking(ends[0], 0) || blocking(peer, 0)) return -1;
    return ends[0];
}
static void let_go(void) {
    if (peer >= 0) close(peer);
    peer = -1;
}
/* A socket of `kind` in `state`; -2 for none such. */
static int made(int kind, int state) {
    static const int types[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
    if (state == NEW) return socket(kind < STREAM ? AF_INET : AF_UNIX, types[kind] | SOCK_NONBLOCK, 0);
    /* A UDP end tells the other nothing but by ICMP, in its own time. */
    if (kind == UDP && state != OPEN && state != SHUT) return -2;
    if (state == EMPTY && kind != DGRAM && kind != PACKET) return -2;
    int fd = joined(kind), bad = fd < 0;
    if (state == FULL) bad |= fill(fd);
    if (state == SHUT) bad |= shutdown(fd, SHUT_WR);
    if (state == HALF) bad |= shutdown(peer, SHUT_RD);
    if (state == UNREAD) bad |= write(fd, "x", 1) != 1;
    if (state == EMPTY) bad |= write(fd, "", 0) != 0;
    if (state >= GONE) {
        /* What this end sent is there, and the close here, as they return. */
        let_go();
        if (kind == TCP) usleep(2000);
    }
    return bad ? -1 : fd;
}

/* Two pages, each missing until their userfaultfd's thread fills it, and which
   it was asked for. */
static char *page;
static int watch, asked;
static void *filler(void *unused) {
    unsigned char event[32];
    (void)unused;
    for (;;) {
        if (read(watch, event, sizeof event) != sizeof event) continue;
        uint64_t at;
        memcpy(&at, event + 16, sizeof at);
        int second = at >= (uintptr_t)page + 4096;
        __atomic_or_fetch(&asked, 1 << second, __ATOMIC_SEQ_CST);
        uint64_t range[4] = {(uintptr_t)page + 4096 * second, 4096, 0, 0};
        ioctl(watch, UFFDIO_ZEROPAGE, range);
    }
    return NULL;
}
static int watched(void) {
    pthread_t thread;
    uint64_t api[3] = {0xaa, 0, 0};
    page = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t range[4] = {(uintptr_t)page, 8192, 1, 0};
    watch = (int)syscall(SYS_userfaultfd, (long)O_CLOEXEC);
    return watch < 0 || ioctl(watch, UFFDIO_API, api) || ioctl(watch, UFFDIO_REGISTER, range) ||
           pthread_create(&thread, NULL, filler, NULL);
}

static const char *const memories[] = {"good", "none", "bad", "part", "missing", "late", "long", "far"};
enum { GOOD, NONE, BAD, PART, MISSING, LATE, LONG, FAR };
static const char *const calls[] = {"write", "send", "sendmsg", "control"};
enum { WRITE, SEND, SENDMSG, CONTROL };
/* A part of a stream's send as its send buffer is made small, which has room for
   two of them. */
enum { SMALL_BUFFER = 8192, SMALL = SMALL_BUFFER - 64 };
/* Sends 4 bytes, 8 in two parts, or none, or 4 after as many as a stream takes
   at once, or three such, the last two from a page each; -2000 for a call that
   cannot. */
static long sent(int fd, int call, int memory) {
    static char good[36544] = "abcdefg";
    struct iovec parts[5] = {{good, 4}, {(void *)8, 4}, {good, SMALL - 4}, {page + 4096, 4}, {good, SMALL - 4}};
    size_t count = memory == FAR ? 5 : memory == PART || memory >= LATE ? 2 : 1;
    if (memory == NONE) parts[0].iov_len = 0;
    if (memory == BAD) parts[0].iov_base = (void *)8;
    if (memory == MISSING) parts[0].iov_base = page;
    if (memory >= LATE) parts[1].iov_base = page;
    if (memory == LONG) parts[0].iov_len = sizeof good;
    if (memory == FAR) parts[0].iov_len = SMALL;
    struct msghdr whole = {.msg_iov = parts, .msg_iovlen = count};
    struct cmsghdr unknown = {.cmsg_len = sizeof unknown, .cmsg_level = SOL_SOCKET, .cmsg_type = 999};
    if (call == CONTROL) {
        whole.msg_control = &unknown;
        whole.msg_controllen = sizeof unknown;
    }
    if (madvise(page, 8192, MADV_DONTNEED)) return -3000;
    long result;
    errno = 0;
    __atomic_store_n(&asked, 0, __ATOMIC_SEQ_CST);
    pipes = 0;
    if (call >= SENDMSG) result = sendmsg(fd, &whole, 0);
    else if (count >= 2) result = call == WRITE ? writev(fd, parts, (int)count) : -2000;
    else if (call == WRITE) result = syscall(SYS_write, fd, parts[0].iov_base, parts[0].iov_len);
    else result = syscall(SYS_sendto, fd, parts[0].iov_base, parts[0].iov_len, 0L, NULL, 0L);
    return result == -1 ? -errno : result;
}
static void told(long result, int waited) {
    static const char *const pages[] = {"", ", asked", ", asked for the second", ", asked twice"};
    printf("%ld%s%s", result, waited ? ", waited" : "", pages[__atomic_load_n(&asked, __ATOMIC_SEQ_CST)]);
    if (pipes) printf(", %d SIGPIPE", (int)pipes);
    putchar('\n');
    fflush(stdout);
}

/* What the other thread does while a send waits. */
static const char *const events[] = {"room", "gone", "signal", "shut", "half", "nothing"};
enum { ROOM, LEFT, SIGNAL, ENDED, UNHEARD, NOTHING };
static pthread_t sender;
static int event, own, tid, calling, acted, returned;
/* Whether the sender sleeps, as its state in /proc says. */
static int asleep(void) {
    char path[64], text[256], *end;
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    int fd = open(path, O_RDONLY);
    long count = fd < 0 ? 0 : read(fd, text, sizeof text - 1);
    close(fd);
    text[count > 0 ? count : 0] = 0;
    end = strrchr(text, ')');
    return end && end[1] == ' ' && end[2] == 'S';
}
/* Does it as the send sleeps, unless it returned before. */
static void *later(void *unused) {
    static char bytes[65536];
    (void)unused;
    while (!__atomic_load_n(&calling, __ATOMIC_SEQ_CST) || !asleep()) {
        if (__atomic_load_n(&returned, __ATOMIC_SEQ_CST)) return NULL;
        usleep(500);
    }
    if (__atomic_load_n(&returned, __ATOMIC_SEQ_CST)) return NULL;
    __atomic_store_n(&acted, 1, __ATOMIC_SEQ_CST);
    if (event == SIGNAL) pthread_kill(sender, SIGUSR1);
    if (event == ENDED) shutdown(own, SHUT_WR);
    if (event == UNHEARD) shutdown(peer, SHUT_RD);
    if (event == LEFT) let_go();
    while (event == ROOM && !__atomic_load_n(&returned, __ATOMIC_SEQ_CST))
        if (read(peer, bytes, sizeof bytes) < 0) usleep(500);
    return NULL;
}
static int waits(int kind, int call, int memory) {
    struct timeval limit = {.tv_usec = event == UNHEARD ? 100000 : 10000};
    pthread_t other;
    int fd = made(kind, FULL);
    if (fd < 0 || blocking(fd, 1)) return 1;
    if (event >= UNHEARD && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit)) return 1;
    own = fd;
    calling = acted = returned = 0;
    if (event != NOTHING && pthread_create(&other, NULL, later, NULL)) return 1;
    __atomic_store_n(&calling, 1, __ATOMIC_SEQ_CST);
    long result = sent(fd, call, memory);
    int waited = __atomic_load_n(&acted, __ATOMIC_SEQ_CST);
    __atomic_store_n(&returned, 1, __ATOMIC_SEQ_CST);
    if (event != NOTHING) pthread_join(other, NULL);
    printf("waits %s %s: %s %s ", kinds[kind], events[event], calls[call], memories[memory]);
    told(result, waited);
    close(fd);
    let_go();
    return 0;
}

int main(void) {
    struct sigaction on_pipe = {.sa_handler = piped}, on_signal = {.sa_handler = woken};
    sigaction(SIGPIPE, &on_pipe, NULL);
    sigaction(SIGUSR1, &on_signal, NULL);
    alarm(50);
    sender = pthread_self();
    tid = (int)syscall(SYS_gettid);
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    int control = unshare(CLONE_NEWNET) ? -1 : socket(AF_INET, SOCK_DGRAM, 0);
    if (control < 0 || ioctl(control, SIOCSIFFLAGS, &lo)) {
        perror("lo");
        return 1;
    }
    close(control);
    if (watched()) {
        perror("userfaultfd");
        return 1;
    }
    for (int kind = TCP; kind <= PACKET; kind++)
        for (int state = NEW; state <= EMPTY; state++)
            for (int memory = GOOD; memory <= FAR; memory++)
                for (int call = WRITE; call <= CONTROL; call++) {
                    if (call == SEND && (memory == PART || memory >= LATE)) continue;
                    if (memory >= LONG && state != OPEN) continue;
                    if (memory == FAR && (kind != STREAM || call == CONTROL)) continue;
                    int fd = made(kind, state);
                    if (fd == -2) continue;
                    if (fd < 0) {
                        printf("%s %s: cannot be made\n", kinds[kind], states[state]);
                        return 1;
                    }
                    int small = SMALL_BUFFER;
                    if (memory == FAR && setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small)) return 1;
                    long result = sent(fd, call, memory);
                    printf("%s %s: %s %s ", kinds[kind], states[state], calls[call], memories[memory]);
                    told(result, 0);
                    close(fd);
                    let_go();
                }
    for (int kind = TCP; kind <= PACKET; kind++)
        for (event = ROOM; kind != UDP && event <= NOTHING; event++)
            for (int memory = GOOD; memory <= LATE; memory++)
                for (int call = WRITE; call <= CONTROL; call += call == WRITE ? 2 : 1)
                    if ((call != CONTROL || event == NOTHING) && waits(kind, call, memory)) {
                        printf("%s %s: cannot be made\n", kinds[kind], events[event]);
                        return 1;
                    }
    puts("done");
    return 0;
}
