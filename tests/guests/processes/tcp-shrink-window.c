/* net.ipv4.tcp_shrink_window, in a network namespace of its own (so as
   root): its file, the values it takes (0 or 1, proc_dou8vec_minmax), and
   that a new namespace starts from 0. Then, with it 0 and 1, a loopback
   connection whose receiver makes its SO_RCVBUF small once a wide window
   has been offered: what comes past its room is dropped and sent again
   (tcp_data_queue), or the window shrinks to it, and either way every byte
   arrives once and in order. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SHRINK "/proc/sys/net/ipv4/tcp_shrink_window"
#define TOTAL (256 * 1024)

static long result(long r) { return r < 0 ? -errno : r; }
static void show(const char *label) {
    char text[32] = {0};
    int fd = open(SHRINK, O_RDONLY);
    long n = result(read(fd, text, sizeof text - 1));
    close(fd);
    printf("%s: read=%ld %s", label, n, n > 0 ? text : "\n");
}
static long put(const char *value) {
    int fd = open(SHRINK, O_WRONLY);
    long r = result(write(fd, value, strlen(value)));
    close(fd);
    return r;
}
static void set_buffer(int fd, int bytes) { setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof bytes); }
static unsigned char at(long i) { return (unsigned char)(i * 7 + i / 251); }

static void transfer(int shrink) {
    printf("tcp_shrink_window %d: write=%ld\n", shrink, put(shrink ? "1" : "0"));
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    set_buffer(listener, 256 * 1024);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr *to = (void *)&address;
    socklen_t size = sizeof address;
    bind(listener, to, size);
    listen(listener, 1);
    getsockname(listener, to, &size);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    long r = result(connect(client, to, size));
    int server = accept(listener, NULL, NULL);
    int accepted = server >= 0;
    printf("  connect gave %ld, accept %s\n", r, accepted ? "a socket" : "none");
    fcntl(client, F_SETFL, O_NONBLOCK);
    fcntl(server, F_SETFL, O_NONBLOCK);
    /* A first byte, read, then the buffer made small. */
    unsigned char one = at(0);
    write(client, &one, 1);
    struct pollfd first = {server, POLLIN, 0};
    poll(&first, 1, 5000);
    read(server, &one, 1);
    set_buffer(server, 4096);
    long sent = 1, got = 1, wrong = 0;
    time_t start = time(NULL);
    unsigned char buf[16384];
    while (got < TOTAL && time(NULL) - start < 60) {
        while (sent < TOTAL) {
            long n = sizeof buf < (unsigned long)(TOTAL - sent) ? (long)sizeof buf : TOTAL - sent;
            for (long i = 0; i < n; i++) buf[i] = at(sent + i);
            n = write(client, buf, n);
            if (n <= 0) break;
            sent += n;
        }
        struct pollfd p = {server, POLLIN, 0};
        poll(&p, 1, 100);
        long n;
        while ((n = read(server, buf, sizeof buf)) > 0) {
            for (long i = 0; i < n; i++) wrong += buf[i] != at(got + i);
            got += n;
        }
    }
    printf("  sent=%ld got=%ld wrong=%ld\n", sent, got, wrong);
    close(client);
    close(server);
    close(listener);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strcpy(ifr.ifr_name, "lo");
    ioctl(s, SIOCGIFFLAGS, &ifr);
    ifr.ifr_flags |= IFF_UP;
    printf("lo up=%ld\n", result(ioctl(s, SIOCSIFFLAGS, &ifr)));
    close(s);

    struct stat st = {0};
    long r = result(stat(SHRINK, &st));
    printf("stat=%ld mode=%o\n", r, (unsigned)st.st_mode);
    unsigned user = st.st_uid, group = st.st_gid;
    printf("file owned by %u and %u\n", user, group);
    show("new namespace");
    static const char *values[] = {"1", "2", "-1", "0", "1\n"};
    for (size_t i = 0; i < sizeof values / sizeof values[0]; i++) {
        char label[32];
        printf("value %zu: write=%ld\n", i, put(values[i]));
        snprintf(label, sizeof label, "value %zu", i);
        show(label);
    }
    pid_t child = fork();
    if (child == 0) {
        printf("another unshare=%ld\n", result(unshare(CLONE_NEWNET)));
        show("another namespace");
        _exit(0);
    }
    waitpid(child, NULL, 0);
    show("this namespace");

    transfer(0);
    transfer(1);
    return 0;
}
