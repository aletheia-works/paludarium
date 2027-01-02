/* IP_FREEBIND, IP_TRANSPARENT, their IPv6 forms and ip_nonlocal_bind of IPv4
   and IPv6: the values they take and who may set them; which addresses that
   are not the machine's a socket may then bind; what one so bound sends and
   connects as; and that it hears once the address is there. In a network
   namespace of its own (so as root), whose lo it brings up; its last rows
   run as nobody. */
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
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif
#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif
#define FILE4 "/proc/sys/net/ipv4/ip_nonlocal_bind"
#define FILE6 "/proc/sys/net/ipv6/ip_nonlocal_bind"

static long result(long r) { return r < 0 ? -errno : r; }
static long set(int fd, int level, int name, int value) {
    return result(setsockopt(fd, level, name, &value, sizeof value));
}
static int get(int fd, int level, int name) {
    int value = -99;
    socklen_t size = sizeof value;
    return getsockopt(fd, level, name, &value, &size) < 0 ? -errno : value;
}
static socklen_t address(struct sockaddr_storage *to, const char *text, int port) {
    struct sockaddr_in *v4 = (void *)to;
    struct sockaddr_in6 *v6 = (void *)to;
    memset(to, 0, sizeof *to);
    if (inet_pton(AF_INET, text, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((unsigned short)port);
        return sizeof *v4;
    }
    inet_pton(AF_INET6, text, &v6->sin6_addr);
    v6->sin6_family = AF_INET6;
    v6->sin6_port = htons((unsigned short)port);
    return sizeof *v6;
}
static void name(const char *label, const struct sockaddr_storage *of) {
    char text[INET6_ADDRSTRLEN] = "";
    const struct sockaddr_in *v4 = (const void *)of;
    const struct sockaddr_in6 *v6 = (const void *)of;
    if (of->ss_family == AF_INET) inet_ntop(AF_INET, &v4->sin_addr, text, sizeof text);
    if (of->ss_family == AF_INET6) inet_ntop(AF_INET6, &v6->sin6_addr, text, sizeof text);
    printf("%s %s", label, text);
}
static long bind_to(int fd, const char *text, int port) {
    struct sockaddr_storage to;
    socklen_t size = address(&to, text, port);
    return result(bind(fd, (void *)&to, size));
}
static int bound_port(int fd) {
    struct sockaddr_storage own;
    socklen_t size = sizeof own;
    getsockname(fd, (void *)&own, &size);
    return ntohs(((struct sockaddr_in *)&own)->sin_port);
}
static void file(const char *path, const char *value) {
    char text[16] = "";
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        printf("%s: %d\n", path, -errno);
        return;
    }
    if (value) printf("%s: \"%s\" %ld", path, value, result(write(fd, value, strlen(value))));
    else printf("%s:", path);
    long n = result(pread(fd, text, sizeof text - 1, 0));
    printf(" reads %ld %s", n, n > 0 ? text : "\n");
    close(fd);
}
static void put(const char *path, const char *value) {
    int fd = open(path, O_WRONLY);
    if (fd >= 0) write(fd, value, 1), close(fd);
}

/* An option's values, through each level and length. */
static void values(int family, int type) {
    int fd = socket(family, type, 0);
    printf("values, family %d type %d:", family, type);
    printf(" freebind %d", get(fd, IPPROTO_IP, IP_FREEBIND));
    printf(" transparent %d\n", get(fd, IPPROTO_IP, IP_TRANSPARENT));
    static const int options[][2] = {{IPPROTO_IP, IP_FREEBIND},
                                     {IPPROTO_IP, IP_TRANSPARENT},
                                     {IPPROTO_IPV6, IPV6_FREEBIND},
                                     {IPPROTO_IPV6, IPV6_TRANSPARENT}};
    static const int tried[] = {1, 0, 2, -1};
    for (int o = 0; o < 4; o++) {
        int level = options[o][0], option = options[o][1];
        printf("  %d,%d:", level, option);
        for (int i = 0; i < 4; i++) {
            printf(" %d", tried[i]);
            printf("=%ld", set(fd, level, option, tried[i]));
            printf(",%d", get(fd, level, option));
        }
        printf(" shared %d", get(fd, IPPROTO_IP, option == IPV6_TRANSPARENT ? IP_TRANSPARENT : IP_FREEBIND));
        int zero = 0;
        printf(" one byte %ld", result(setsockopt(fd, level, option, &zero, 1)));
        printf(",%d", get(fd, level, option));
        printf(" none %ld\n", result(setsockopt(fd, level, option, &zero, 0)));
        set(fd, level, option, 0);
    }
    close(fd);
}

/* Which addresses each way lets a socket bind. */
static const char *ways[] = {"no way", "freebind", "transparent", "the file"};
static void open_way(int fd, int way, int on) {
    if (way == 1) set(fd, IPPROTO_IP, IP_FREEBIND, on);
    if (way == 2) set(fd, IPPROTO_IP, IP_TRANSPARENT, on);
    if (way == 3) put(FILE4, on ? "1" : "0"), put(FILE6, on ? "1" : "0");
}
static void binds(int type) {
    static const char *v4[] = {"192.0.2.1", "255.255.255.255", "127.255.255.255", "224.0.0.9", "0.1.2.3", "240.0.0.1"};
    static const char *v6[] = {"2001:db8::1", "fe80::1", "ff02::9", "::ffff:192.0.2.1", "::ffff:224.0.0.9", "::2"};
    for (int way = 0; way < 4; way++) {
        printf("binds, type %d, %s:", type, ways[way]);
        for (int i = 0; i < 12; i++) {
            int fd = socket(i < 6 ? AF_INET : AF_INET6, type, 0);
            open_way(fd, way, 1);
            printf(" %ld", bind_to(fd, i < 6 ? v4[i] : v6[i - 6], 0));
            open_way(fd, way, 0);
            close(fd);
        }
        printf("\n");
    }
    /* One file is its own version's alone, but for a mapped address. */
    for (int which = 0; which < 2; which++) {
        put(which ? FILE6 : FILE4, "1");
        printf("binds, type %d, %s alone:", type, which ? "IPv6's" : "IPv4's");
        static const char *each[] = {"192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"};
        for (int i = 0; i < 3; i++) {
            int fd = socket(i ? AF_INET6 : AF_INET, type, 0);
            printf(" %ld", bind_to(fd, each[i], 0));
            close(fd);
        }
        printf("\n");
        put(which ? FILE6 : FILE4, "0");
    }
    /* A device named in the address, and a link-local one. */
    for (int way = 0; way < 3; way++) {
        struct sockaddr_storage to;
        socklen_t size = address(&to, "fe80::1", 0);
        ((struct sockaddr_in6 *)&to)->sin6_scope_id = if_nametoindex("lo");
        int fd = socket(AF_INET6, type, 0);
        open_way(fd, way, 1);
        printf("fe80::1%%lo, type %d, %s: %ld", type, ways[way], result(bind(fd, (void *)&to, size)));
        ((struct sockaddr_in6 *)&to)->sin6_scope_id = 99;
        close(fd);
        fd = socket(AF_INET6, type, 0);
        open_way(fd, way, 1);
        printf(" %%99 %ld\n", result(bind(fd, (void *)&to, size)));
        close(fd);
    }
}

/* What one bound to an address not the machine's sends as. */
static void sends(const char *from, const char *to) {
    struct sockaddr_storage there, whose;
    int v6 = strchr(to, ':') != NULL, family = v6 ? AF_INET6 : AF_INET;
    socklen_t size = address(&there, to, 0);
    int r = socket(family, SOCK_DGRAM, 0);
    bind(r, (void *)&there, size);
    size = address(&there, to, bound_port(r));
    for (int way = 1; way < 4; way++) {
        int s = socket(family, SOCK_DGRAM, 0);
        open_way(s, way, 1);
        long b = bind_to(s, from, 0);
        printf("sends from %s, %s: bind %ld", from, ways[way], b);
        printf(" send %ld", result(sendto(s, "x", 1, 0, (void *)&there, size)));
        printf(" connect %ld", result(connect(s, (void *)&there, size)));
        printf(" send %ld", result(send(s, "y", 1, 0)));
        for (;;) {
            char byte = 0;
            struct pollfd p = {r, POLLIN, 0};
            socklen_t n = sizeof whose;
            if (poll(&p, 1, 50) != 1) break;
            recvfrom(r, &byte, 1, 0, (void *)&whose, &n);
            printf(" came %c", byte);
            name(" from", &whose);
        }
        /* Turned off once bound. */
        open_way(s, way, 0);
        printf(" then %ld\n", result(send(s, "z", 1, 0)));
        poll(NULL, 0, 20);
        while (recv(r, &whose, 1, MSG_DONTWAIT) > 0) printf("  and came\n");
        close(s);
    }
    close(r);
    /* A connection. */
    int l = socket(family, SOCK_STREAM, 0);
    address(&there, to, 0);
    bind(l, (void *)&there, size);
    listen(l, 4);
    size = address(&there, to, bound_port(l));
    for (int way = 1; way < 4; way++) {
        int c = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
        open_way(c, way, 1);
        long b = bind_to(c, from, 0);
        printf("connects from %s, %s: bind %ld", from, ways[way], b);
        printf(" connect %ld", result(connect(c, (void *)&there, size)));
        struct pollfd p = {l, POLLIN, 0};
        printf(" accepts %d\n", poll(&p, 1, 50));
        open_way(c, way, 0);
        close(c);
    }
    close(l);
}
/* Gives lo an IPv4 address by netlink, RTM_NEWADDR (20) asked with
   NLM_F_REQUEST, NLM_F_ACK and NLM_F_CREATE: the answer's error. Laid out
   here, as the guests' headers have no <linux/netlink.h>. */
static int add_address(const char *text) {
    struct {
        unsigned length;
        unsigned short type, flags;
        unsigned sequence, port;
        /* struct ifaddrmsg */
        unsigned char family, prefix, address_flags, scope;
        unsigned index;
        /* IFA_LOCAL */
        unsigned short size, kind;
        struct in_addr address;
    } ask = {.length = sizeof ask,
             .type = 20,
             .flags = 0x405,
             .sequence = 1,
             .family = AF_INET,
             .prefix = 32,
             .index = if_nametoindex("lo"),
             .size = 8,
             .kind = 2};
    /* A header of 16 bytes, and then the error. */
    int answer[80] = {0};
    answer[4] = -99;
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    inet_pton(AF_INET, text, &ask.address);
    send(fd, &ask, sizeof ask, 0);
    recv(fd, answer, sizeof answer, 0);
    close(fd);
    return answer[4];
}
/* A listener and a datagram socket on an address that comes later. */
static void later(void) {
    int l = socket(AF_INET, SOCK_STREAM, 0), u = socket(AF_INET, SOCK_DGRAM, 0);
    set(l, IPPROTO_IP, IP_FREEBIND, 1), set(u, IPPROTO_IP, IP_FREEBIND, 1);
    printf("later: bind %ld", bind_to(l, "198.51.100.7", 0));
    printf(" listen %ld", result(listen(l, 4)));
    printf(" bind %ld", bind_to(u, "198.51.100.7", 0));
    struct sockaddr_storage at, own;
    socklen_t size = address(&at, "198.51.100.7", bound_port(l));
    int c = socket(AF_INET, SOCK_STREAM, 0);
    printf(" connect %ld", result(connect(c, (void *)&at, size)));
    close(c);
    /* What does not come is shown, rather than waited for. */
    struct timeval most = {5, 0};
    setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
    setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    printf(" address %d", add_address("198.51.100.7"));
    address(&at, "198.51.100.7", bound_port(l));
    c = socket(AF_INET, SOCK_STREAM, 0);
    printf(" connect %ld", result(connect(c, (void *)&at, size)));
    int a = accept(l, NULL, NULL);
    size = sizeof own;
    getsockname(a, (void *)&own, &size);
    name(" accepted at", &own);
    printf(" freebind %d", get(a, IPPROTO_IP, IP_FREEBIND));
    size = address(&at, "198.51.100.7", bound_port(u));
    printf(" send %ld", result(sendto(s, "u", 1, 0, (void *)&at, size)));
    char byte = '-';
    recv(u, &byte, 1, 0);
    printf(" came %c\n", byte);
    /* A transparent listener's connections are transparent. */
    int t = socket(AF_INET, SOCK_STREAM, 0);
    set(t, IPPROTO_IP, IP_TRANSPARENT, 1);
    size = address(&at, "127.0.0.1", 0);
    bind(t, (void *)&at, size);
    listen(t, 1);
    size = address(&at, "127.0.0.1", bound_port(t));
    int d = socket(AF_INET, SOCK_STREAM, 0);
    connect(d, (void *)&at, size);
    int e = accept(t, NULL, NULL);
    printf("accepted: transparent %d", get(e, IPPROTO_IP, IP_TRANSPARENT));
    printf(" freebind %d\n", get(e, IPPROTO_IP, IP_FREEBIND));
    close(e), close(d), close(t), close(a), close(c), close(s), close(u), close(l);
}

/* Gives lo a local route to 2001:db8:5::/64, which no device has an address
   of, by netlink: RTM_NEWROUTE (24) in the local table (255), of the host's
   scope (254) and the type RTN_LOCAL (2). The answer's error. */
static int add_local_route(void) {
    struct {
        unsigned length;
        unsigned short type, flags;
        unsigned sequence, port;
        /* struct rtmsg */
        unsigned char family, dst_len, src_len, tos, table, protocol, scope, kind;
        unsigned route_flags;
        /* RTA_DST, RTA_OIF */
        unsigned short dst_size, dst_kind;
        struct in6_addr dst;
        unsigned short oif_size, oif_kind;
        unsigned oif;
    } ask = {.length = sizeof ask,
             .type = 24,
             .flags = 0x405,
             .sequence = 1,
             .family = AF_INET6,
             .dst_len = 64,
             .table = 255,
             .protocol = 3,
             .scope = 254,
             .kind = 2,
             .dst_size = 20,
             .dst_kind = 1,
             .oif_size = 8,
             .oif_kind = 4,
             .oif = if_nametoindex("lo")};
    int answer[80] = {0};
    answer[4] = -99;
    int fd = socket(AF_NETLINK, SOCK_RAW, 0);
    /* An answer that does not come is shown, rather than waited for. */
    struct timeval most = {5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most);
    inet_pton(AF_INET6, "2001:db8:5::", &ask.dst);
    send(fd, &ask, sizeof ask, 0);
    recv(fd, answer, sizeof answer, 0);
    close(fd);
    return answer[4];
}
/* An address only a local route covers: who may bind it, and whether a
   datagram and a connection from it come and are answered, and one to it. */
static void routed(void) {
    struct sockaddr_storage there;
    printf("routed: route %d\n", add_local_route());
    int l = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0), r = socket(AF_INET6, SOCK_DGRAM, 0);
    socklen_t size = address(&there, "::1", 0);
    bind(l, (void *)&there, size), bind(r, (void *)&there, size);
    listen(l, 4);
    for (int way = 0; way < 2; way++) {
        int c = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
        int u = socket(AF_INET6, SOCK_DGRAM, 0);
        set(c, IPPROTO_IPV6, IPV6_FREEBIND, way), set(u, IPPROTO_IPV6, IPV6_FREEBIND, way);
        printf("routed, %s: bind %ld", ways[way], bind_to(c, "2001:db8:5::1", 0));
        printf(" %ld", bind_to(u, "2001:db8:5::1", 0));
        size = address(&there, "::1", bound_port(l));
        printf(" connect %ld", result(connect(c, (void *)&there, size)));
        size = address(&there, "::1", bound_port(r));
        printf(" send %ld", result(sendto(u, "r", 1, 0, (void *)&there, size)));
        struct pollfd q = {r, POLLIN, 0};
        printf(" comes %d\n", poll(&q, 1, 50));
        size = sizeof there;
        char byte = 0;
        if (recvfrom(r, &byte, 1, MSG_DONTWAIT, (void *)&there, &size) == 1) {
            printf("  back to a datagram's");
            name("", &there);
            printf(" %ld", result(sendto(r, "s", 1, 0, (void *)&there, size)));
            q.fd = u;
            printf(" comes %d\n", poll(&q, 1, 50));
        }
        size = sizeof there;
        int a = accept(l, (void *)&there, &size);
        printf("  a connection: %ld", a < 0 ? result(a) : 0);
        if (a >= 0) name(" from", &there);
        struct pollfd p = {c, POLLOUT, 0};
        printf(" goes %d", poll(&p, 1, 50));
        printf(" %x", p.revents & (POLLOUT | POLLERR | POLLHUP));
        printf(" sends %ld", result(send(c, "t", 1, MSG_NOSIGNAL)));
        q.fd = a;
        printf(" comes %d\n", a < 0 ? -1 : poll(&q, 1, 50));
        if (a >= 0) close(a);
        close(u), close(c);
        /* One to such an address. */
        int there_too = socket(AF_INET6, SOCK_STREAM, 0);
        set(there_too, IPPROTO_IPV6, IPV6_FREEBIND, way);
        printf("  a listener there: %ld", bind_to(there_too, "2001:db8:5::2", 0));
        printf(" %ld", result(listen(there_too, 4)));
        c = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
        size = address(&there, "2001:db8:5::2", bound_port(there_too));
        printf(" connects %ld", result(connect(c, (void *)&there, size)));
        size = sizeof there;
        getsockname(c, (void *)&there, &size);
        name(" from", &there);
        p.fd = there_too, p.events = POLLIN;
        printf(" accepts %d\n", poll(&p, 1, 50));
        close(c), close(there_too);
    }
    close(r), close(l);
}
/* An IPv6 socket bound to an IPv6 address that is not here takes no IPv4
   peer: what its connection to an IPv4-mapped address is, on the loopback
   and where no route leads. */
static void mapped(void) {
    static const char *const to[] = {"::ffff:127.0.0.1", "::ffff:192.0.2.9"};
    struct sockaddr_storage there;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t size = address(&there, "127.0.0.1", 0);
    bind(l, (void *)&there, size);
    listen(l, 4);
    for (int i = 0; i < 2; i++) {
        int c = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
        set(c, IPPROTO_IPV6, IPV6_FREEBIND, 1);
        printf("mapped, to %s: bind %ld", to[i], bind_to(c, "2001:db8::1", 0));
        printf(" only %d", get(c, IPPROTO_IPV6, IPV6_V6ONLY));
        size = address(&there, to[i], bound_port(l));
        printf(" connect %ld", result(connect(c, (void *)&there, size)));
        printf(" error %d\n", get(c, SOL_SOCKET, SO_ERROR));
        close(c);
    }
    close(l);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "freebind")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("unshare %ld", result(unshare(CLONE_NEWNET)));
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    printf(" lo %ld\n", result(ioctl(s, SIOCSIFFLAGS, &ifr)));
    close(s);
    static const char *const written[] = {NULL, "1", "2", "255", "256", "-1", "x", "0"};
    for (int i = 0; i < 8; i++) file(FILE4, written[i]);
    for (int i = 0; i < 8; i++) file(FILE6, written[i]);
    struct stat st = {0};
    printf("stat %ld", result(stat(FILE4, &st)));
    printf(" mode %o\n", (unsigned)st.st_mode);
    for (int family = 0; family < 2; family++) {
        values(family ? AF_INET6 : AF_INET, SOCK_STREAM);
        values(family ? AF_INET6 : AF_INET, SOCK_DGRAM);
    }
    binds(SOCK_STREAM), binds(SOCK_DGRAM);
    sends("192.0.2.1", "127.0.0.1");
    sends("2001:db8::1", "::1");
    later();
    routed();
    mapped();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        setgid(65534), setuid(65534);
        printf("as nobody:\n");
        values(AF_INET, SOCK_DGRAM), values(AF_INET6, SOCK_DGRAM);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        printf("wrong length %ld", result(setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, "\1", 0)));
        printf(" %ld", result(setsockopt(fd, IPPROTO_IP, IP_TRANSPARENT, "\1", 1)));
        set(fd, IPPROTO_IP, IP_FREEBIND, 1);
        printf(" bind %ld\n", bind_to(fd, "192.0.2.1", 0));
        _exit(0);
    }
    waitpid(child, NULL, 0);
    return 0;
}
