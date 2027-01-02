#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Which error a socket call gives for a file that is no socket, one held with
 * O_PATH, and two wrong arguments at once. Connects and accepts of sockets are
 * in other guests. */

static char *bytes, *end;

/* The calls that take a socket, with the arguments after it: an address or
 * bytes, and a length. */
static const struct {
    const char *name;
    long number;
    int shape;
} calls[] = {
    {"connect", SYS_connect, 0},         {"bind", SYS_bind, 0},
    {"accept", SYS_accept, 1},           {"accept4", SYS_accept4, 1},
    {"getsockname", SYS_getsockname, 1}, {"getpeername", SYS_getpeername, 1},
    {"sendto", SYS_sendto, 2},           {"recvfrom", SYS_recvfrom, 2},
    {"sendmsg", SYS_sendmsg, 3},         {"recvmsg", SYS_recvmsg, 3},
    {"sendmmsg", SYS_sendmmsg, 4},       {"recvmmsg", SYS_recvmmsg, 4},
    {"setsockopt", SYS_setsockopt, 5},   {"getsockopt", SYS_getsockopt, 6},
    {"listen", SYS_listen, 7},           {"shutdown", SYS_shutdown, 7},
};
static long call(int which, long fd, long at, long length) {
    long n = calls[which].number;
    switch (calls[which].shape) {
    case 0: return syscall(n, fd, at, length);
    case 1: return syscall(n, fd, at, length == 16 ? (long)bytes + 512 : length, 0);
    case 2: return syscall(n, fd, at, length, MSG_DONTWAIT, 0, 0);
    case 3: return syscall(n, fd, at, MSG_DONTWAIT);
    case 4: return syscall(n, fd, at, length & 1, MSG_DONTWAIT, 0);
    case 5: return syscall(n, fd, SOL_SOCKET, SO_REUSEADDR, at, length);
    case 6: return syscall(n, fd, SOL_SOCKET, SO_TYPE, at, length == 16 ? (long)bytes + 512 : length);
    default: return syscall(n, fd, length);
    }
}

int main(void) {
    bytes = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    end = bytes + 4096;
    munmap(end, 4096);
    int path = open("/tmp", O_PATH), file = open("/tmp", O_RDONLY | O_DIRECTORY), event = eventfd(0, 0), pipes[2];
    pipe(pipes);
    const struct {
        const char *name;
        long fd;
    } files[] = {{"none", 1000}, {"O_PATH", path}, {"directory", file}, {"eventfd", event}, {"pipe", pipes[0]}};
    const struct {
        const char *name;
        long at;
    } places[] = {
        {"bytes", (long)bytes}, {"null", 0}, {"8", 8}, {"end", (long)end - 8}, {"kernel", (long)0xffff800000000000}};
    static const long lengths[] = {0, 1, 16, 128, 129, 4096, -1, 1L << 32 | 16, 1L << 47};
    for (size_t c = 0; c < sizeof calls / sizeof *calls; c++) {
        printf("%s\n", calls[c].name);
        for (size_t f = 0; f < sizeof files / sizeof *files; f++) {
            for (size_t p = 0; p < sizeof places / sizeof *places; p++) {
                printf("  %s %s:", files[f].name, places[p].name);
                for (size_t l = 0; l < sizeof lengths / sizeof *lengths; l++) {
                    memset(bytes, 0, 1024);
                    bytes[512] = 16;
                    long r = call((int)c, files[f].fd, places[p].at, lengths[l]);
                    printf(" %d", r < 0 ? errno : 0);
                }
                printf("\n");
            }
        }
    }
    long flags = syscall(SYS_accept4, file, 0, 0, 1);
    printf("accept4 with flag 1: %ld\n", flags < 0 ? (long)errno : flags);

    /* Families that there are here are in other guests, as which there are is
     * the machine's. The pairs' numbers have a place: Linux up to 7.0 looks
     * for that first. */
    static const int kinds[] = {0, 1, 7, 9, 10, 11, 15, 0x11, 0x801, 0x1001, -1};
    static const long families[] = {46, 47, 99, -1, 0, 1L << 32 | 99};
    for (size_t i = 0; i < sizeof families / sizeof *families; i++) {
        for (int pair = 0; pair < 2; pair++) {
            printf("%s of family %ld:", pair ? "socketpair" : "socket", families[i]);
            for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
                long r = syscall(pair ? SYS_socketpair : SYS_socket, families[i], kinds[k], 0, bytes);
                printf(" %d", r < 0 ? errno : 0);
            }
            printf("\n");
        }
    }
    static const long there[] = {AF_UNIX, 1L << 32 | AF_UNIX, AF_INET, AF_NETLINK};
    static const int wrong[] = {11, 12, 15, 0x11, 0x10 | 11, -1};
    for (size_t i = 0; i < sizeof there / sizeof *there; i++) {
        for (int protocol = 0; protocol < 200; protocol += 99) {
            printf("family %ld, protocol %d:", there[i], protocol);
            for (size_t k = 0; k < sizeof wrong / sizeof *wrong; k++) {
                long r = syscall(SYS_socket, there[i], wrong[k], protocol);
                printf(" %d", r < 0 ? errno : 0);
                r = syscall(SYS_socketpair, there[i], wrong[k], protocol, bytes);
                printf("/%d", r < 0 ? errno : 0);
            }
            printf("\n");
        }
    }

    unshare(CLONE_NEWNET);
    char *many = mmap(NULL, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    static const int domains[] = {AF_UNIX, AF_INET, AF_INET6, AF_NETLINK};
    for (size_t i = 0; i < sizeof domains / sizeof *domains; i++) {
        int s = socket(domains[i], SOCK_DGRAM, 0);
        printf("datagrams of family %d:", domains[i]);
        static const size_t sizes[] = {0, 1, 65507, 65508, 65535, 65536, 1 << 20};
        for (size_t k = 0; k < sizeof sizes / sizeof *sizes && domains[i] != AF_NETLINK; k++) {
            long r = sendto(s, many, sizes[k], 0, NULL, 0);
            printf(" %d", r < 0 ? errno : 0);
        }
        printf("\n  options:");
        static const int levels[] = {SOL_SOCKET, 0, 99, -2};
        for (size_t l = 0; l < sizeof levels / sizeof *levels; l++) {
            for (int length = -1; length < 2; length += 2) {
                long r = setsockopt(s, levels[l], 999, bytes, length);
                printf(" %d", r < 0 ? errno : 0);
            }
        }
        printf("\n");
    }
    return 0;
}
