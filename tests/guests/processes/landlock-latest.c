// What Landlock has in Linux master and not in 7.0 (ABI versions 9 to 12): a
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
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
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
#define NAMESPACE_USE (1ull << 0)
#define CAPABILITY_USE (1ull << 1)
#define QUIET 1u
#define LOG_SUBDOMAINS_OFF (1u << 2)
#define TSYNC (1u << 3)
#define NO_NEW_PRIVS (1u << 4)

struct attributes {
    uint64_t fs, net, scoped, quiet_fs, quiet_net, quiet_scoped, permissions;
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

// ABI version 12: LANDLOCK_PERMISSION_CAPABILITY_USE.

#define EVERY_CAPABILITY ((1ull << 41) - 1)

// A rule of type `type` that leaves what `allowed` has usable.
static long usable(int ruleset, int type, uint64_t permission, uint64_t allowed, uint64_t quiet, unsigned flags) {
    uint64_t rule[3] = {permission, allowed, quiet};
    return result(syscall(SYS_landlock_add_rule, ruleset, type, rule, flags));
}

// A layer that leaves `kept` of what `permission` is for usable.
static void leave(int type, uint64_t permission, uint64_t kept) {
    int r = ruleset((struct attributes){.permissions = permission});
    if (kept && usable(r, type, permission, kept, 0, 0))
        need(-1, "rule");
    enforce(r);
}

// What `call` gives in a child of its own, with the layers of `layer`, each
// of which leaves what it says usable, until a zero.
static void in_child(const char *what, int type, uint64_t permission, const uint64_t *layer, long (*call)(void)) {
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (!child) {
        alarm(20);
        for (; *layer; layer++)
            leave(type, permission, *layer);
        show(what, result(call()));
        fflush(stdout);
        _exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    if (status)
        printf(" %s ended with %x", what, status);
}

static pid_t another;

static long opening(const char *path, int flags) {
    int fd = open(path, flags);
    if (fd < 0)
        return fd;
    close(fd);
    return 0;
}

static long chowns(void) { return chown("file", 1234, 1234); }
static long writes(void) { return opening("private", O_WRONLY); }
static long reads(void) { return opening("private", O_RDONLY); }
static long chmods(void) { return chmod("foreign", 0604); }
static long sets_group_id(void) {
    struct stat s;
    long r = chmod("group", 02755);
    need(stat("group", &s), "stat");
    return r ? r : s.st_mode & 07777;
}
static long kills(void) { return kill(another, 0); }
static long sets_gid(void) { return setresgid(5, 5, 5); }
static long sets_groups(void) {
    gid_t group = 5;
    return syscall(SYS_setgroups, 1, &group);
}
static long sets_uid(void) { return setresuid(5, 5, 5); }
static long drops_bounding(void) { return prctl(PR_CAPBSET_DROP, 30, 0, 0, 0); }
static long sets_inheritable(void) {
    uint32_t header[2] = {0x20080522, 0}, sets[6];
    need(syscall(SYS_capget, header, sets), "capget");
    sets[2] |= 1;
    return syscall(SYS_capset, header, sets);
}
static long sets_securebits(void) { return prctl(PR_SET_SECUREBITS, 1, 0, 0, 0); }
static long locks(void) {
    static char page[8192];
    struct rlimit none = {0, 0};
    need(setrlimit(RLIMIT_MEMLOCK, &none), "setrlimit");
    return mlock(page, 4096);
}
static long maps_low(void) {
    void *at = mmap((void *)4096, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    return at == MAP_FAILED ? -1 : (long)at;
}
static long changes_root(void) { return chroot("."); }
static long names_host(void) {
    char name[70];
    need(gethostname(name, sizeof name), "gethostname");
    return sethostname(name, strlen(name));
}
static long makes_uts(void) { return unshare(CLONE_NEWUTS); }
static long makes_user(void) { return unshare(CLONE_NEWUSER); }
static long raises_priority(void) { return setpriority(PRIO_PROCESS, 0, -1); }
static long real_time(void) {
    struct sched_param p = {1};
    return syscall(SYS_sched_setscheduler, 0, SCHED_FIFO, &p);
}
static long raises_limit(void) {
    struct rlimit limit = {0, 0};
    need(setrlimit(RLIMIT_CORE, &limit), "setrlimit");
    limit.rlim_cur = limit.rlim_max = 4096;
    return setrlimit(RLIMIT_CORE, &limit);
}

static void capability_uses(void) {
    static const struct {
        const char *name;
        int capability;
        long (*call)(void);
    } uses[] = {
        {"chown", 0, chowns},
        {"open for writing", 1, writes},
        {"open for reading", 2, reads},
        {"chmod", 3, chmods},
        {"chmod, set-group-ID", 4, sets_group_id},
        {"kill", 5, kills},
        {"setresgid", 6, sets_gid},
        {"setgroups", 6, sets_groups},
        {"setresuid", 7, sets_uid},
        {"PR_CAPBSET_DROP", 8, drops_bounding},
        {"capset", 8, sets_inheritable},
        {"PR_SET_SECUREBITS", 8, sets_securebits},
        {"mlock", 14, locks},
        {"mmap at 4096", 17, maps_low},
        {"chroot", 18, changes_root},
        {"sethostname", 21, names_host},
        {"unshare UTS", 21, makes_uts},
        {"unshare user", 21, makes_user},
        {"setpriority", 23, raises_priority},
        {"SCHED_FIFO", 23, real_time},
        {"setrlimit", 24, raises_limit},
    };
    close(ruleset((struct attributes){.permissions = CAPABILITY_USE}));
    for (unsigned i = 0; i < sizeof uses / sizeof *uses; i++) {
        uint64_t one = 1ull << uses[i].capability, others = EVERY_CAPABILITY & ~one;
        uint64_t layers[][4] = {{one}, {others}, {EVERY_CAPABILITY, others}, {others, EVERY_CAPABILITY}};
        static const char *const what[] = {"it alone", "the others", "not the second layer", "not the first"};
        printf("\n  %s:", uses[i].name);
        for (int k = 0; k < 4; k++)
            in_child(what[k], 4, CAPABILITY_USE, layers[k], uses[i].call);
    }
}

// The sets stay as they are.
static void capability_sets(void) {
    char line[200];
    uint32_t header[2] = {0x20080522, 0}, sets[6];
    leave(4, CAPABILITY_USE, 0);
    need(syscall(SYS_capget, header, sets), "capget");
    printf(" capget %x %x %x", sets[0], sets[1], sets[2]);
    FILE *status = fopen("/proc/self/status", "r");
    need(status ? 0 : -1, "status");
    while (fgets(line, sizeof line, status))
        if (!strncmp(line, "CapPrm", 6) || !strncmp(line, "CapEff", 6))
            printf(" %.6s %.16s", line, line + 8);
    fclose(status);
}

static void capability_rules(void) {
    static const uint64_t values[] = {0, 1, 1ull << 40, 1ull << 41, 1ull << 63};
    int r = ruleset((struct attributes){.permissions = CAPABILITY_USE});
    int files = ruleset((struct attributes){.fs = READ_FILE});
    for (int i = 0; i < 5; i++) {
        show("allowed", usable(r, 4, CAPABILITY_USE, values[i], 0, 0));
        show("quiet", usable(r, 4, CAPABILITY_USE, 0, values[i], 0));
    }
    show("no permission", usable(r, 4, 0, 1, 0, 0));
    show("another", usable(r, 4, 1ull << 2, 1, 0, 0));
    show("with another", usable(r, 4, CAPABILITY_USE | 1ull << 2, 1, 0, 0));
    show("flag quiet", usable(r, 4, CAPABILITY_USE, 1, 0, QUIET));
    show("flag 2", usable(r, 4, CAPABILITY_USE, 1, 0, 2));
    show("no attribute", result(syscall(SYS_landlock_add_rule, r, 4, 0, 0)));
    show("a ruleset of files", usable(files, 4, CAPABILITY_USE, 1, 0, 0));
}

static int made(const char *path, mode_t mode, uid_t user, gid_t group) {
    int fd = creat(path, mode);
    need(fd, path);
    need(fchown(fd, user, group), path);
    return close(fd);
}

static void capability_rows(void) {
    made("file", 0644, 0, 0);
    made("private", 0600, 1000, 1000);
    made("foreign", 0644, 1000, 1000);
    made("group", 0755, 0, 1234);
    another = fork();
    need(another, "fork");
    if (!another) {
        need(setresuid(1000, 1000, 1000), "setresuid");
        // Stopped, it is another user's by now.
        raise(SIGSTOP);
        _exit(0);
    }
    need(waitpid(another, 0, WUNTRACED), "waitpid");
    row("capabilities, with each left", capability_uses);
    row("what shows with none left", capability_sets);
    row("rules", capability_rules);
    need(kill(another, SIGKILL), "kill");
    need(waitpid(another, 0, 0), "waitpid");
}

// ABI version 12: LANDLOCK_PERMISSION_NAMESPACE_USE.

static const struct {
    const char *name;
    uint64_t flag;
} kinds[] = {
    {"mnt", 0x20000}, {"cgroup", 0x2000000}, {"uts", 0x4000000}, {"ipc", 0x8000000},
    {"user", 0x10000000}, {"pid", 0x20000000}, {"net", 0x40000000}, {"time", 0x80},
};
#define EVERY_KIND 0x7e020080ull

static int kind;

// Whether the child the call made ended well, or its error.
static long ended(long child) {
    int status;
    if (!child)
        _exit(0);
    if (child > 0)
        need(waitpid(child, &status, 0), "waitpid");
    return child < 0 ? child : status;
}
static long clones_with(uint64_t flags) { return ended(syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0)); }
static long clones3_with(uint64_t flags) {
    uint64_t arguments[11] = {flags, 0, 0, 0, SIGCHLD};
    return ended(syscall(SYS_clone3, arguments, sizeof arguments));
}
static int own_file(const char *name) {
    char path[40];
    snprintf(path, sizeof path, "/proc/self/ns/%s", name);
    int fd = open(path, O_RDONLY);
    need(fd, path);
    return fd;
}
static int own_pidfd(void) {
    int fd = syscall(SYS_pidfd_open, getpid(), 0);
    need(fd, "pidfd_open");
    return fd;
}

static long unshares(void) { return syscall(SYS_unshare, kinds[kind].flag); }
static long clones(void) { return clones_with(kinds[kind].flag); }
static long clones3(void) { return clones3_with(kinds[kind].flag); }
static long enters(void) { return setns(own_file(kinds[kind].name), 0); }
static long enters_by_pidfd(void) { return setns(own_pidfd(), kinds[kind].flag); }

static void namespace_uses(void) {
    static const struct {
        const char *name;
        long (*call)(void);
    } uses[] = {
        {"unshare", unshares}, {"clone3", clones3}, {"setns", enters}, {"setns of a pidfd", enters_by_pidfd},
        {"clone", clones}, // Its flags have no place for the time namespace's.
    };
    close(ruleset((struct attributes){.permissions = NAMESPACE_USE}));
    for (kind = 0; kind < 8; kind++)
        for (int i = 0; i < (kind == 7 ? 4 : 5); i++) {
            uint64_t one = kinds[kind].flag, others = EVERY_KIND & ~one;
            uint64_t layers[][4] = {{one}, {others}, {EVERY_KIND, others}, {others, EVERY_KIND}};
            static const char *const what[] = {"it alone", "the others", "not the second layer", "not the first"};
            printf("\n  %s %s:", uses[i].name, kinds[kind].name);
            for (int k = 0; k < 4; k++)
                in_child(what[k], 3, NAMESPACE_USE, layers[k], uses[i].call);
        }
}

static void namespace_calls(void) {
    leave(3, NAMESPACE_USE, CLONE_NEWUTS);
    show("unshare uts and ipc", result(unshare(CLONE_NEWUTS | CLONE_NEWIPC)));
    show("user and uts", result(unshare(CLONE_NEWUSER | CLONE_NEWUTS)));
    show("pid and cgroup", result(unshare(CLONE_NEWPID | CLONE_NEWCGROUP)));
    show("files", result(unshare(CLONE_FILES)));
    show("a bad flag", result(unshare(1)));
    show("clone3 uts and net", result(clones3_with(CLONE_NEWUTS | CLONE_NEWNET)));
    show("clone mnt and fs", result(clones_with(CLONE_NEWNS | CLONE_FS)));
    show("setns of a bad descriptor", result(setns(-1, CLONE_NEWIPC)));
    show("of another kind", result(setns(own_file("uts"), CLONE_NEWIPC)));
    show("of a pidfd, uts and ipc", result(setns(own_pidfd(), CLONE_NEWUTS | CLONE_NEWIPC)));
    show("nothing", result(setns(own_pidfd(), 0)));
}

static long tree(const char *path, unsigned flags) {
    long fd = syscall(SYS_open_tree, AT_FDCWD, path, flags);
    if (fd < 0)
        return -errno;
    close(fd);
    return 0;
}

static int fresh_context(void) {
    int context = syscall(SYS_fsopen, "tmpfs", 1);
    need(context, "fsopen");
    need(syscall(SYS_fsconfig, context, 6, 0, 0, 0), "fsconfig");
    return context;
}

static void namespace_trees(void) {
    leave(3, NAMESPACE_USE, EVERY_KIND & ~CLONE_NEWNS);
    show("open_tree", tree(".", 0));
    show("a clone", tree(".", 1));
    show("of none", tree("none", 1));
    show("a namespace", tree(".", 2));
    show("of none", tree("none", 2));
    show("of a file", tree("file", 2));
    int context = fresh_context();
    show("fsmount", result(syscall(SYS_fsmount, context, 0, 0)));
    show("again", result(syscall(SYS_fsmount, context, 0, 0)));
    // FSMOUNT_NAMESPACE asks for the namespace after the mount is made, so the
    // context is used up all the same.
    context = fresh_context();
    show("fsmount a namespace", result(syscall(SYS_fsmount, context, 2, 0)));
    show("again", result(syscall(SYS_fsmount, context, 2, 0)));
}

static void limit(const char *name, const char *most) {
    char path[60];
    snprintf(path, sizeof path, "/proc/sys/user/max_%s_namespaces", name);
    int fd = open(path, O_WRONLY);
    need(fd, path);
    need(write(fd, most, strlen(most)), path);
    close(fd);
}

// The limit of a user namespace is asked first, and a refusal does not count.
static void namespace_limits(void) {
    int none = ruleset((struct attributes){.permissions = NAMESPACE_USE});
    need(unshare(CLONE_NEWUSER), "unshare");
    limit("uts", "1");
    enforce(none);
    for (int i = 0; i < 3; i++)
        show("one left", result(unshare(CLONE_NEWUTS)));
    limit("uts", "0");
    show("none left", result(unshare(CLONE_NEWUTS)));
}

// fsmount's namespace too: the limit before the domain.
static void namespace_fsmount_limit(void) {
    int none = ruleset((struct attributes){.permissions = NAMESPACE_USE});
    int context = fresh_context();
    need(unshare(CLONE_NEWUSER), "unshare");
    limit("mnt", "0");
    enforce(none);
    show("fsmount, none left", result(syscall(SYS_fsmount, context, 2, 0)));
    show("again", result(syscall(SYS_fsmount, context, 2, 0)));
}

// It is asked of the capability a kind needs too.
static void namespace_capability(void) {
    leave(3, NAMESPACE_USE, EVERY_KIND);
    leave(4, CAPABILITY_USE, 1);
    show("uts", result(unshare(CLONE_NEWUTS)));
    show("user", result(unshare(CLONE_NEWUSER)));
}

static void namespace_rules(void) {
    static const uint64_t values[] = {0, 1, CLONE_NEWUTS, 1ull << 41, 1ull << 63};
    int r = ruleset((struct attributes){.permissions = NAMESPACE_USE});
    int capabilities = ruleset((struct attributes){.permissions = CAPABILITY_USE});
    for (int i = 0; i < 5; i++) {
        show("allowed", usable(r, 3, NAMESPACE_USE, values[i], 0, 0));
        show("quiet", usable(r, 3, NAMESPACE_USE, 0, values[i], 0));
    }
    show("no permission", usable(r, 3, 0, 1, 0, 0));
    show("another", usable(r, 3, CAPABILITY_USE, 1, 0, 0));
    show("both", usable(r, 3, NAMESPACE_USE | CAPABILITY_USE, 1, 0, 0));
    show("flag quiet", usable(r, 3, NAMESPACE_USE, 1, 0, QUIET));
    show("flag 2", usable(r, 3, NAMESPACE_USE, 1, 0, 2));
    show("no attribute", result(syscall(SYS_landlock_add_rule, r, 3, 0, 0)));
    show("a ruleset of capabilities", usable(capabilities, 3, NAMESPACE_USE, 1, 0, 0));
}

static void namespace_rows(void) {
    made("file", 0644, 0, 0);
    row("namespaces, with each left", namespace_uses);
    row("calls with several, uts left", namespace_calls);
    row("mounts with no mnt left", namespace_trees);
    row("limits", namespace_limits);
    row("fsmount's limit", namespace_fsmount_limit);
    row("without CAP_SYS_ADMIN", namespace_capability);
    row("rules", namespace_rules);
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
    else if (!strcmp(mode, "landlock-capabilities"))
        capability_rows();
    else if (!strcmp(mode, "landlock-namespaces"))
        namespace_rows();
    else
        return 2;
}
