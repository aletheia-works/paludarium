// What Landlock has in Linux master and not in 7.0 (ABI versions 9 to 11): a
// row for each, on one line with what it left, and no row that both could give.
// A ruleset that the kernel does not know ends its row with the error.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define READ_FILE (1ull << 2)
#define RESOLVE_UNIX (1ull << 16)
#define BIND_TCP (1ull << 0)
#define BIND_UDP (1ull << 2)
#define CONNECT_SEND_UDP (1ull << 3)
#define QUIET 1u
#define LOG_SUBDOMAINS_OFF (1u << 2)
#define TSYNC (1u << 3)
#define NO_NEW_PRIVS (1u << 4)

struct attributes {
    uint64_t fs, net, scoped, quiet_fs, quiet_net, quiet_scoped;
};

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

static void show(const char *what, long r) { printf(" %s %ld", what, r); }

static long result(long r) { return r < 0 ? -errno : r; }

static long create(struct attributes a, size_t size) {
    return syscall(SYS_landlock_create_ruleset, &a, size, 0);
}

// The ruleset of `a`, or the end of the row.
static int ruleset(struct attributes a) {
    int fd = create(a, sizeof a);
    if (fd < 0) {
        printf(" no ruleset %d\n", errno);
        fflush(stdout);
        _exit(0);
    }
    return fd;
}

static long beneath(int ruleset, const char *path, uint64_t access, unsigned flags) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {access, open(path, O_PATH | O_CLOEXEC)};
    need(rule.fd, path);
    long r = result(syscall(SYS_landlock_add_rule, ruleset, 1, &rule, flags));
    close(rule.fd);
    return r;
}

static long port(int ruleset, uint64_t access, uint64_t port, unsigned flags) {
    uint64_t rule[2] = {access, port};
    return result(syscall(SYS_landlock_add_rule, ruleset, 2, rule, flags));
}

static long restrict_self(int ruleset, unsigned flags) {
    return result(syscall(SYS_landlock_restrict_self, ruleset, flags));
}

static void enforce(int ruleset) {
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    if (restrict_self(ruleset, 0) < 0)
        need(-1, "restrict");
    close(ruleset);
}

// One row, in a child of its own, as a domain lasts as long as its process.
static void row(const char *name, void (*run)(void)) {
    printf("%s:", name);
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (!child) {
        alarm(20);
        run();
        putchar('\n');
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    if (status)
        printf(" ended with %x\n", status);
}

// ABI version 9: LANDLOCK_ACCESS_FS_RESOLVE_UNIX.

static struct sockaddr_un named(const char *path) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path, path);
    return a;
}

static int serve(int type, const char *path) {
    int s = socket(AF_UNIX, type, 0);
    struct sockaddr_un a = named(path);
    need(s, "socket");
    need(bind(s, (void *)&a, sizeof a), path);
    if (type != SOCK_DGRAM)
        need(listen(s, 64), "listen");
    return s;
}

static long reach(int type, const char *path) {
    int s = socket(AF_UNIX, type, 0);
    struct sockaddr_un a = named(path);
    long r = result(connect(s, (void *)&a, sizeof a));
    close(s);
    return r;
}

static long send_to(const char *path) {
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un a = named(path);
    long r = result(sendto(s, "x", 1, 0, (void *)&a, sizeof a));
    close(s);
    return r;
}

static const struct attributes unix_sockets = {.fs = RESOLVE_UNIX};

static void unix_denied(void) {
    enforce(ruleset(unix_sockets));
    show("stream", reach(SOCK_STREAM, "open/stream"));
    show("seqpacket", reach(SOCK_SEQPACKET, "open/seqpacket"));
    show("datagram", reach(SOCK_DGRAM, "open/datagram"));
    show("sendto", send_to("open/datagram"));
    // Where no server is, and where the type is another.
    show("missing", reach(SOCK_STREAM, "open/none"));
    show("type", reach(SOCK_STREAM, "open/datagram"));
    show("file", reach(SOCK_STREAM, "open/file"));
}

static void unix_beneath(void) {
    int r = ruleset(unix_sockets);
    show("rule", beneath(r, "open", RESOLVE_UNIX, 0));
    enforce(r);
    show("open", reach(SOCK_STREAM, "open/stream"));
    show("sendto", send_to("open/datagram"));
    show("shut", reach(SOCK_STREAM, "shut/stream"));
    show("sendto", send_to("shut/datagram"));
    show("a link to open", reach(SOCK_STREAM, "shut/link"));
    show("a link to shut", reach(SOCK_STREAM, "open/link"));
}

static void unix_files(void) {
    int r = ruleset(unix_sockets);
    show("on a socket", beneath(r, "shut/stream", RESOLVE_UNIX, 0));
    show("on a file", beneath(r, "shut/file", RESOLVE_UNIX, 0));
    enforce(r);
    show("the socket", reach(SOCK_STREAM, "shut/stream"));
    show("another", reach(SOCK_SEQPACKET, "shut/seqpacket"));
}

static void unix_own(void) {
    enforce(ruleset(unix_sockets));
    int s = serve(SOCK_STREAM, "own");
    show("its own", reach(SOCK_STREAM, "own"));
    show("another's", reach(SOCK_STREAM, "open/stream"));
    enforce(ruleset(unix_sockets));
    show("from a domain below", reach(SOCK_STREAM, "own"));
    close(s);
}

static void unix_connected(void) {
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un a = named("open/datagram");
    need(connect(s, (void *)&a, sizeof a), "connect");
    enforce(ruleset(unix_sockets));
    show("send", result(send(s, "x", 1, 0)));
    show("sendto", result(sendto(s, "x", 1, 0, (void *)&a, sizeof a)));
    show("connect", result(connect(s, (void *)&a, sizeof a)));
}

static void servers(const char *directory) {
    static const struct {
        const char *name;
        int type;
    } kinds[] = {{"stream", SOCK_STREAM}, {"seqpacket", SOCK_SEQPACKET}, {"datagram", SOCK_DGRAM}};
    char path[64];
    need(mkdir(directory, 0755), directory);
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", directory, kinds[i].name);
        serve(kinds[i].type, path);
    }
    snprintf(path, sizeof path, "%s/file", directory);
    need(creat(path, 0644), path);
}

static void unix_rows(void) {
    servers("open");
    servers("shut");
    need(symlink("../shut/stream", "open/link"), "symlink");
    need(symlink("../open/stream", "shut/link"), "symlink");
    row("no rule", unix_denied);
    row("a rule on a directory", unix_beneath);
    row("a rule on a socket's file", unix_files);
    row("servers of the domain", unix_own);
    row("a socket connected before", unix_connected);
}

// ABI version 10: UDP ports and the quiet masks.

static int family;
static uint16_t first, second;

static socklen_t at(struct sockaddr_storage *s, uint16_t port) {
    memset(s, 0, sizeof *s);
    s->ss_family = family;
    if (family == AF_INET) {
        struct sockaddr_in *a = (void *)s;
        a->sin_port = port;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return sizeof *a;
    }
    struct sockaddr_in6 *a = (void *)s;
    a->sin6_port = port;
    a->sin6_addr = in6addr_loopback;
    return sizeof *a;
}

static int udp(void) {
    int s = socket(family, SOCK_DGRAM, 0);
    need(s, "socket");
    return s;
}

static long bind_to(int s, uint16_t port) {
    struct sockaddr_storage a;
    socklen_t size = at(&a, port);
    return result(bind(s, (void *)&a, size));
}

static long connect_to(int s, uint16_t port) {
    struct sockaddr_storage a;
    socklen_t size = at(&a, port);
    return result(connect(s, (void *)&a, size));
}

static long sendto_to(int s, uint16_t port) {
    struct sockaddr_storage a;
    socklen_t size = at(&a, port);
    return result(sendto(s, "x", 1, 0, (void *)&a, size));
}

// sendmsg with a control buffer that is not there, if `unreadable`.
static long message_to(int s, uint16_t port, int unreadable) {
    struct sockaddr_storage a;
    struct iovec part = {"x", 1};
    struct msghdr m = {.msg_name = &a, .msg_iov = &part, .msg_iovlen = 1};
    m.msg_namelen = at(&a, port);
    if (unreadable) {
        m.msg_control = (void *)8;
        m.msg_controllen = 24;
    }
    return result(syscall(SYS_sendmsg, s, &m, 0));
}

// A UDP server on a port of the kernel's choice, and that port.
static uint16_t udp_server(void) {
    struct sockaddr_storage a;
    socklen_t size = sizeof a;
    int s = udp();
    need(bind_to(s, 0), "bind");
    need(getsockname(s, (void *)&a, &size), "getsockname");
    return family == AF_INET ? ((struct sockaddr_in *)&a)->sin_port : ((struct sockaddr_in6 *)&a)->sin6_port;
}

static void udp_sends(void) {
    int bound = udp(), without = udp();
    need(bind_to(bound, 0), "bind");
    int r = ruleset((struct attributes){.net = BIND_UDP | CONNECT_SEND_UDP});
    show("rule", port(r, CONNECT_SEND_UDP, ntohs(first), 0));
    enforce(r);
    show("allowed: sendto", sendto_to(bound, first));
    show("connect", connect_to(bound, first));
    show("send", result(send(bound, "x", 1, 0)));
    show("not allowed: sendto", sendto_to(bound, second));
    show("connect", connect_to(bound, second));
    show("send", result(send(bound, "x", 1, 0)));
    show("sendmsg", message_to(bound, second, 0));
    show("with nothing to read", message_to(bound, second, 1));
    // It would take a port, which no rule allows.
    show("without a port: sendto", sendto_to(without, first));
    show("connect", connect_to(without, first));
}

static void udp_binds(void) {
    int r = ruleset((struct attributes){.net = BIND_UDP | CONNECT_SEND_UDP});
    show("rules", port(r, BIND_UDP, 0, 0));
    show("and", port(r, CONNECT_SEND_UDP, ntohs(first), 0));
    enforce(r);
    int s = udp(), without = udp();
    show("port 0", bind_to(s, 0));
    show("a port", bind_to(udp(), second));
    show("without a port: sendto", sendto_to(without, first));
}

static void udp_alone(void) {
    enforce(ruleset((struct attributes){.net = CONNECT_SEND_UDP}));
    int s = udp();
    show("bind", bind_to(s, 0));
    show("connect", connect_to(s, first));
    show("sendto", sendto_to(s, first));
    int t = socket(family, SOCK_STREAM, 0);
    show("TCP bind", bind_to(t, 0));
}

static void quiet_masks(void) {
    static const struct attributes masks[] = {
        {.fs = READ_FILE, .quiet_fs = READ_FILE},
        {.fs = READ_FILE, .quiet_fs = READ_FILE << 1},
        {.net = BIND_TCP, .quiet_net = BIND_TCP},
        {.net = BIND_TCP, .quiet_net = BIND_TCP << 1},
        {.scoped = 1, .quiet_scoped = 1},
        {.scoped = 1, .quiet_scoped = 2},
    };
    for (int i = 0; i < 6; i++) {
        int fd = create(masks[i], sizeof masks[i]);
        printf(" %d", fd < 0 ? -errno : 0);
        if (fd >= 0)
            close(fd);
    }
}

static void quiet_rules(void) {
    int r = ruleset((struct attributes){.fs = READ_FILE, .net = BIND_TCP, .quiet_fs = READ_FILE, .quiet_net = BIND_TCP});
    show("file", beneath(r, "/", READ_FILE, QUIET));
    show("no access", beneath(r, "/", 0, QUIET));
    show("unhandled", beneath(r, "/", READ_FILE << 1, QUIET));
    show("flag 2", beneath(r, "/", READ_FILE, 2));
    show("port", port(r, BIND_TCP, 80, QUIET));
    show("no access", port(r, 0, 80, QUIET));
    show("unhandled", port(r, BIND_TCP << 1, 80, QUIET));
    show("flag 2", port(r, BIND_TCP, 80, 2));
}

// A network of its own, its loopback up.
static void own_network(void) {
    struct ifreq lo = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(unshare(CLONE_NEWNET), "unshare");
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    need(s, "socket");
    need(ioctl(s, SIOCSIFFLAGS, &lo), "SIOCSIFFLAGS");
    close(s);
}

static void udp_rows(void) {
    static const int families[] = {AF_INET, AF_INET6};
    own_network();
    for (int i = 0; i < 2; i++) {
        family = families[i];
        first = udp_server();
        second = udp_server();
        row(i ? "IPv6, sends by port" : "IPv4, sends by port", udp_sends);
        row(i ? "IPv6, binds to port 0 alone" : "IPv4, binds to port 0 alone", udp_binds);
        row(i ? "IPv6, sends alone handled" : "IPv4, sends alone handled", udp_alone);
    }
    row("quiet masks", quiet_masks);
    row("quiet rules", quiet_rules);
}

// ABI version 11: LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS.

static pthread_barrier_t restricted, seen;
static int other_has;
static long other_opens;

static int has(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); }

static long opens(void) {
    int fd = open("file", O_RDONLY);
    long r = result(fd);
    if (fd >= 0)
        close(fd);
    return r < 0 ? r : 0;
}

static void *other(void *argument) {
    pthread_barrier_wait(&restricted);
    other_has = has();
    other_opens = opens();
    pthread_barrier_wait(&seen);
    return argument;
}

// The row of a thread without privileges that takes `fd` with `flags`.
static void takes(const char *name, int fd, unsigned flags) {
    printf("%s, flags %#x:", name, flags);
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (!child) {
        pthread_t thread;
        alarm(20);
        pthread_barrier_init(&restricted, 0, 2);
        pthread_barrier_init(&seen, 0, 2);
        errno = pthread_create(&thread, 0, other, 0);
        need(-errno, "pthread_create");
        long r = restrict_self(fd, flags);
        printf(" %ld", r);
        show("no_new_privs", has());
        show("opens", opens());
        pthread_barrier_wait(&restricted);
        pthread_barrier_wait(&seen);
        printf(", the other thread's %d opens %ld\n", other_has, other_opens);
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    if (status)
        printf(" ended with %x\n", status);
}

static void layers(void) {
    int r = ruleset((struct attributes){.fs = READ_FILE});
    long last = 0;
    int taken = 0;
    while (taken < 20 && (last = restrict_self(r, NO_NEW_PRIVS)) == 0)
        taken++;
    printf(" %d taken, then %ld", taken, last);
}

static void new_privs_rows(void) {
    need(creat("file", 0644), "file");
    int r = ruleset((struct attributes){.fs = READ_FILE});
    int null = open("/dev/null", O_RDWR);
    need(null, "/dev/null");
    if (getuid() == 0) {
        need(setresgid(65534, 65534, 65534), "setresgid");
        need(setresuid(65534, 65534, 65534), "setresuid");
    }
    for (unsigned others = 0; others <= TSYNC; others += TSYNC) {
        takes("a ruleset", r, NO_NEW_PRIVS | others);
        takes("a ruleset", r, NO_NEW_PRIVS | LOG_SUBDOMAINS_OFF | others);
        takes("a ruleset", r, NO_NEW_PRIVS | 1u << 31 | others);
        takes("another file", null, NO_NEW_PRIVS | others);
        takes("a closed descriptor", 99, NO_NEW_PRIVS | others);
        takes("no ruleset", -1, NO_NEW_PRIVS | others);
        takes("no ruleset", -1, NO_NEW_PRIVS | LOG_SUBDOMAINS_OFF | others);
    }
    row("layers", layers);
}

int main(int argc, char **argv) {
    char directory[] = "/tmp/landlock-XXXXXX";
    const char *mode = argc > 1 ? argv[1] : "";
    need(mkdtemp(directory) ? 0 : -1, "mkdtemp");
    need(chmod(directory, 0755), "chmod");
    need(chdir(directory), "chdir");
    if (!strcmp(mode, "landlock-unix"))
        unix_rows();
    else if (!strcmp(mode, "landlock-udp"))
        udp_rows();
    else if (!strcmp(mode, "landlock-new-privs"))
        new_privs_rows();
    else
        return 2;
}
