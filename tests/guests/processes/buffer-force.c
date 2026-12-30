/* SO_SNDBUFFORCE and SO_RCVBUFFORCE of each kind of socket, as root: the
   sizes kept, which no maximum holds back, a negative one being 0; a value
   too short; and that only the machine's root may use them, not another
   user nor the root of a user namespace, also of a network namespace that
   one owns. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }
static int size_of(int fd, int name) {
    int got = -1;
    socklen_t len = sizeof got;
    getsockopt(fd, SOL_SOCKET, name, &got, &len);
    return got;
}
static void each(const char *who, int allowed) {
    static const int sizes[] = {0, 1, -1, -2147483647 - 1, 5000, 4194305, 1073741822, 1073741823, 1073741824, 2147483647};
    static const struct {
        const char *name;
        int family, type;
    } kinds[] = {
        {"tcp", AF_INET, SOCK_STREAM},   {"tcp6", AF_INET6, SOCK_STREAM},
        {"udp", AF_INET, SOCK_DGRAM},    {"udp6", AF_INET6, SOCK_DGRAM},
        {"stream", AF_UNIX, SOCK_STREAM}, {"datagram", AF_UNIX, SOCK_DGRAM},
        {"packet", AF_UNIX, SOCK_SEQPACKET}, {"netlink", AF_NETLINK, SOCK_RAW},
    };
    printf("%s\n", who);
    for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++)
        for (int send = 1; send >= 0; send--) {
            int fd = socket(kinds[k].family, kinds[k].type, 0);
            int force = send ? SO_SNDBUFFORCE : SO_RCVBUFFORCE, plain = send ? SO_SNDBUF : SO_RCVBUF;
            printf(" %s %s:", kinds[k].name, send ? "SO_SNDBUFFORCE" : "SO_RCVBUFFORCE");
            int before = size_of(fd, plain);
            for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
                printf(" %d=%ld", sizes[i], result(setsockopt(fd, SOL_SOCKET, force, &sizes[i], sizeof sizes[i])));
                /* What it was is the machine's rmem_default or tcp_rmem. */
                if (allowed) printf(">%d", size_of(fd, plain));
            }
            printf(" short=%ld", result(setsockopt(fd, SOL_SOCKET, force, &sizes[0], 3)));
            printf(" fault=%ld", result(setsockopt(fd, SOL_SOCKET, force, (void *)8, 4)));
            int got = 0;
            socklen_t len = sizeof got;
            printf(" get=%ld", result(getsockopt(fd, SOL_SOCKET, force, &got, &len)));
            if (!allowed) printf(" as before=%d", size_of(fd, plain) == before);
            printf("\n");
            close(fd);
        }
}
static void write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    printf("%s: %ld\n", path, result(write(fd, text, strlen(text))));
    close(fd);
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    each("root", 1);
    for (int step = 0; step < 2; step++) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            if (step == 0) {
                printf("setresuid=%ld\n", result(setresuid(65534, 65534, 65534)));
                each("another user", 0);
            } else {
                printf("unshare=%ld\n", result(unshare(CLONE_NEWUSER)));
                write_file("/proc/self/setgroups", "deny");
                write_file("/proc/self/uid_map", "0 0 1");
                write_file("/proc/self/gid_map", "0 0 1");
                each("root of a user namespace", 0);
                printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
                each("and of its network namespace", 0);
            }
            fflush(stdout);
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    return 0;
}
