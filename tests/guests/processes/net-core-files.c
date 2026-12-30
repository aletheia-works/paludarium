/* The buffer limits' files of /proc/sys/net/core: their modes, that a bad
   write is refused and changes nothing, that sockets start with the
   defaults and are held to the maximums, and all that from a new network
   namespace (so as root), where no one may write them. The values are the
   machine's, which an administrator may have set, so only what follows from
   them shows, and nothing here changes one. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const struct {
    const char *path;
    long least;
} files[] = {
    {"/proc/sys/net/core/rmem_default", 2304},
    {"/proc/sys/net/core/rmem_max", 2304},
    {"/proc/sys/net/core/wmem_default", 4608},
    {"/proc/sys/net/core/wmem_max", 4608},
};

static long result(long r) { return r < 0 ? -errno : r; }
/* The value of file `i`, whose line goes to `text`, of 32 bytes. */
static long value(int i, char *text) {
    memset(text, 0, 32);
    int fd = open(files[i].path, O_RDONLY);
    long n = result(read(fd, text, 31));
    close(fd);
    return n > 0 ? strtol(text, NULL, 10) : n;
}
static long put(int i, const char *text) {
    int fd = open(files[i].path, O_WRONLY);
    if (fd < 0) return -errno;
    long r = result(write(fd, text, strlen(text)));
    close(fd);
    return r;
}
static int option(int fd, int name) {
    int got = -1;
    socklen_t size = sizeof got;
    getsockopt(fd, SOL_SOCKET, name, &got, &size);
    return got;
}
static void shown(const char *where) {
    static const char *const bad[] = {"0", "-1", "2147483648", "x", "5000x", " "};
    printf("%s\n", where);
    for (int i = 0; i < 4; i++) {
        char before[32], after[32], line[48], less[24];
        struct stat st = {0};
        long now = value(i, before);
        long r = result(stat(files[i].path, &st));
        printf(" %s: stat=%ld mode=%o size=%ld\n", files[i].path, r, st.st_mode, (long)st.st_size);
        snprintf(line, sizeof line, "%ld\n", now);
        printf("  a line of its value=%d in range=%d\n", !strcmp(line, before), now >= files[i].least && now <= INT_MAX);
        for (size_t b = 0; b < sizeof bad / sizeof *bad; b++) printf("  '%s'=%ld", bad[b], put(i, bad[b]));
        snprintf(less, sizeof less, "%ld", files[i].least - 1);
        printf("  '%s'=%ld", less, put(i, less));
        printf("  ''=%ld\n", put(i, ""));
        /* Its own value again. */
        long wrote = put(i, before);
        printf("  its own value: %s\n", wrote == (long)strlen(before) ? "taken" : wrote == -EACCES ? "EACCES" : "?");
        value(i, after);
        int same = !strcmp(before, after), fd = open(files[i].path, O_WRONLY), writable = fd >= 0;
        if (writable) close(fd);
        printf("  as before=%d writable=%d\n", same, writable);
    }
}
static void sockets(void) {
    static const struct {
        const char *name;
        int family, type;
    } all[] = {
        {"udp", AF_INET, SOCK_DGRAM},      {"udp6", AF_INET6, SOCK_DGRAM},
        {"unix stream", AF_UNIX, SOCK_STREAM}, {"unix datagram", AF_UNIX, SOCK_DGRAM},
        {"unix packet", AF_UNIX, SOCK_SEQPACKET}, {"netlink", AF_NETLINK, SOCK_RAW},
        {"tcp", AF_INET, SOCK_STREAM},
    };
    char text[32];
    for (size_t k = 0; k < sizeof all / sizeof *all; k++) {
        int fd = socket(all[k].family, all[k].type, 0);
        printf("%s: opened=%d", all[k].name, fd >= 0);
        /* TCP starts with tcp_rmem's and tcp_wmem's. */
        if (strcmp(all[k].name, "tcp")) {
            printf(" receives rmem_default=%d", option(fd, SO_RCVBUF) == value(0, text));
            printf(" sends wmem_default=%d", option(fd, SO_SNDBUF) == value(2, text));
        }
        for (int name = SO_SNDBUF; name <= SO_RCVBUF; name++) {
            int most = -1;
            long max = value(name == SO_RCVBUF ? 1 : 3, text);
            long kept = (max < INT_MAX / 2 ? max : INT_MAX / 2) * 2;
            long r = result(setsockopt(fd, SOL_SOCKET, name, &most, sizeof most));
            printf(" -1=%ld keeps twice the maximum=%d", r, option(fd, name) == kept);
        }
        printf("\n");
        close(fd);
    }
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    shown("the first network namespace");
    sockets();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        printf("setresuid=%ld\n", result(setresuid(65534, 65534, 65534)));
        for (int i = 0; i < 4; i++) printf("nobody opens %s to write: %ld\n", files[i].path, put(i, "0"));
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    shown("a new network namespace");
    sockets();
    return 0;
}
