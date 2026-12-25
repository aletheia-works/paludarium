/* What connect and listen give a stream socket that has listened, connected
   or failed to before (so as root): in a network namespace of its own with
   lo up, for TCP over IPv4 and IPv6 and for AF_UNIX. Each row makes a socket
   for `connect` (twice, whether the first carries a byte, then a disconnect
   and connect once more) and one for `listen` (and whether a client reaches
   it). "st" is TCP's state. The mode says which: `listen-connect-tcp` or
   `listen-connect-unix`. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { FRESH, BOUND, LISTENS, LISTENS_WAITING, LISTENED_RD, LISTENED_WR, LISTENED_RDWR, LISTENED_UNSPEC,
       LISTENED_RDWR_UNSPEC, CONNECTED, CONNECTED_UNSPEC, CONNECTED_CLOSED, CONNECTED_CLOSED_UNSPEC,
       REFUSED, REFUSED_UNSPEC, UNREACHED, CONNECTING, CONNECTING_UNSPEC, ACCEPTED, ACCEPTED_UNSPEC, ROWS };
static const char *const rows[ROWS] = {
    "fresh", "bound", "listens", "listens, one waits", "listened, shut RD", "listened, shut WR",
    "listened, shut RDWR", "listened, AF_UNSPEC", "listened, shut RDWR, AF_UNSPEC", "connected",
    "connected, AF_UNSPEC", "connected, both closed", "connected, both closed, AF_UNSPEC", "refused",
    "refused, AF_UNSPEC", "unreached", "connecting", "connecting, AF_UNSPEC", "accepted", "accepted, AF_UNSPEC"};

typedef struct {
    struct sockaddr_storage a;
    socklen_t len;
} Address;
static int family;
static int names;
static long result(long r) { return r < 0 ? -errno : r; }
static Address at(const char *ip, int port) {
    Address x;
    memset(&x, 0, sizeof x);
    if (family == AF_INET) {
        struct sockaddr_in *a = (void *)&x.a;
        a->sin_family = AF_INET, a->sin_port = htons((unsigned short)port);
        inet_pton(AF_INET, ip, &a->sin_addr);
        x.len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (void *)&x.a;
        a->sin6_family = AF_INET6, a->sin6_port = htons((unsigned short)port);
        inet_pton(AF_INET6, ip, &a->sin6_addr);
        x.len = sizeof *a;
    }
    return x;
}
/* Port 0, or for AF_UNIX a new abstract name. */
static Address any(void) {
    if (family != AF_UNIX) return at(family == AF_INET ? "127.0.0.1" : "::1", 0);
    Address x;
    memset(&x, 0, sizeof x);
    struct sockaddr_un *a = (void *)&x.a;
    a->sun_family = AF_UNIX;
    int n = snprintf(a->sun_path + 1, 40, "listen-connect-%d-%d", (int)getpid(), names++);
    x.len = (socklen_t)(sizeof a->sun_family + 1 + (size_t)n);
    return x;
}
static Address name(int s) {
    Address x = {.len = sizeof x.a};
    getsockname(s, (void *)&x.a, &x.len);
    return x;
}
/* Nothing on `s` waits for good. */
static void limit(int s) {
    struct timeval wait = {.tv_sec = 1};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &wait, sizeof wait);
}
static int made(void) {
    int s = socket(family, SOCK_STREAM, 0);
    limit(s);
    return s;
}
static long to(int s, Address x) { return result(connect(s, (void *)&x.a, x.len)); }
static long unspec(int s) {
    struct sockaddr_storage none;
    memset(&none, 0, sizeof none);
    return result(connect(s, (void *)&none, family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)));
}
static int listener(int backlog) {
    int s = made();
    Address x = any();
    if (bind(s, (void *)&x.a, x.len) || listen(s, backlog)) printf("listener: %d\n", -errno);
    return s;
}
static int extra[4];
static int extras;
static int keep(int s) { return extra[extras++] = s; }
/* A socket as `row` says; what making it gave goes to `step`. */
static int as(int row, int server, char *step, size_t size) {
    int s = made();
    long r = 0;
    Address x = any();
    switch (row) {
    case FRESH: break;
    case BOUND: r = result(bind(s, (void *)&x.a, x.len)); break;
    case LISTENS: case LISTENS_WAITING: case LISTENED_RD: case LISTENED_WR: case LISTENED_RDWR:
    case LISTENED_UNSPEC: case LISTENED_RDWR_UNSPEC:
        close(s);
        s = listener(8);
        if (row == LISTENS_WAITING) r = to(keep(made()), name(s));
        if (row == LISTENED_RD) r = result(shutdown(s, SHUT_RD));
        if (row == LISTENED_WR) r = result(shutdown(s, SHUT_WR));
        if (row == LISTENED_RDWR || row == LISTENED_RDWR_UNSPEC) r = result(shutdown(s, SHUT_RDWR));
        break;
    case CONNECTED: case CONNECTED_UNSPEC: case CONNECTED_CLOSED: case CONNECTED_CLOSED_UNSPEC:
        r = to(s, name(server));
        int peer = accept(server, 0, 0);
        if (row == CONNECTED || row == CONNECTED_UNSPEC) {
            keep(peer);
        } else {
            /* The peer ends first, so that this side does not wait. */
            char byte;
            close(peer);
            r = r ? r : result(recv(s, &byte, 1, 0));
            r = r ? r : result(shutdown(s, SHUT_RDWR));
        }
        break;
    case REFUSED: case REFUSED_UNSPEC: {
        int gone = listener(1);
        x = name(gone);
        close(gone);
        r = to(s, x);
        break;
    }
    case UNREACHED:
        if (family != AF_UNIX) x = at(family == AF_INET ? "192.0.2.1" : "2001:db8::1", 9);
        r = to(s, x);
        break;
    case CONNECTING: case CONNECTING_UNSPEC: {
        /* A listener whose queue is full answers no SYN. */
        int full = keep(listener(0));
        r = to(keep(made()), name(full));
        if (r) printf("filler: %ld\n", r);
        fcntl(s, F_SETFL, O_NONBLOCK);
        r = to(s, name(full));
        fcntl(s, F_SETFL, 0);
        break;
    }
    case ACCEPTED: case ACCEPTED_UNSPEC:
        close(s);
        keep(made());
        r = to(extra[extras - 1], name(server));
        s = accept(server, 0, 0);
        break;
    }
    int cut = row == LISTENED_UNSPEC || row == LISTENED_RDWR_UNSPEC || row == CONNECTED_UNSPEC ||
              row == CONNECTED_CLOSED_UNSPEC || row == REFUSED_UNSPEC || row == CONNECTING_UNSPEC || row == ACCEPTED_UNSPEC;
    int n = snprintf(step, size, "%ld", r);
    if (cut) snprintf(step + n, size - (size_t)n, ",%ld", unspec(s));
    return s;
}
static int state(int s) {
    unsigned char info[256];
    socklen_t len = sizeof info;
    if (family == AF_UNIX) return -1;
    return getsockopt(s, IPPROTO_TCP, TCP_INFO, info, &len) ? -errno : info[0];
}
static int listens(int s) {
    int on = -1;
    socklen_t len = sizeof on;
    getsockopt(s, SOL_SOCKET, SO_ACCEPTCONN, &on, &len);
    return on;
}
static int error(int s) {
    int e = -1;
    socklen_t len = sizeof e;
    getsockopt(s, SOL_SOCKET, SO_ERROR, &e, &len);
    return e;
}
/* Whether a byte `s` sends comes to what `server` accepts. */
static int carries(int s, int server) {
    char byte = 0;
    fcntl(server, F_SETFL, O_NONBLOCK);
    int peer = accept(server, 0, 0);
    fcntl(server, F_SETFL, 0);
    if (peer >= 0) limit(peer);
    int ok = peer >= 0 && send(s, "x", 1, MSG_NOSIGNAL) == 1 && recv(peer, &byte, 1, 0) == 1 && byte == 'x';
    if (peer >= 0) close(peer);
    return ok;
}
static void done(int s) {
    close(s);
    while (extras) close(extra[--extras]);
}
static void try(int row) {
    char step[64];
    int server = listener(8);
    int s = as(row, server, step, sizeof step);
    printf("%s: made=%s st=%d;", rows[row], step, state(s));
    long r = to(s, name(server));
    printf(" connect=%ld", r);
    printf(" carries=%d", r ? 0 : carries(s, server));
    printf(" again=%ld", to(s, name(server)));
    printf(" st=%d", state(s));
    printf(" error=%d", error(s));
    r = unspec(s);
    printf(" unspec=%ld st=%d", r, state(s));
    r = to(s, name(server));
    printf(" connect=%ld carries=%d\n", r, r ? 0 : carries(s, server));
    done(s);
    close(server);

    server = listener(8);
    s = as(row, server, step, sizeof step);
    if (family == AF_UNIX && row != LISTENS && row != BOUND) {
        Address x = any();
        printf("  bind=%ld", result(bind(s, (void *)&x.a, x.len)));
    }
    r = result(listen(s, 8));
    printf("  listen=%ld st=%d", r, state(s));
    printf(" on=%d", listens(s));
    if (!r) {
        int client = made();
        long reached = to(client, name(s));
        printf(" reached=%ld carries=%d", reached, reached ? 0 : carries(client, s));
        close(client);
    }
    printf(" connect=%ld", to(s, name(server)));
    printf(" again=%ld\n", result(listen(s, 8)));
    done(s);
    close(server);
}
/* A socket bound to `x`, whose port others may have too. */
static int shares(Address x) {
    const int one = 1;
    int s = made();
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(s, (void *)&x.a, x.len)) printf("shares: %d\n", -errno);
    return s;
}
/* Which error comes first, and whether a listen or connect that fails before
   it begins counts as one. */
static void orders(void) {
    int server = listener(8), s = listener(8);
    shutdown(s, SHUT_RDWR);
    Address wrong = name(server), group = at(family == AF_INET ? "224.0.0.1" : "ff02::1", 9);
    wrong.a.ss_family = AF_UNIX;
    printf("listened, then connect: no route=%ld", to(s, at(family == AF_INET ? "192.0.2.1" : "2001:db8::1", 9)));
    printf(" any address=%ld", to(s, at(family == AF_INET ? "0.0.0.0" : "::", 9)));
    printf(" a group=%ld", to(s, group));
    printf(" wrong family=%ld", to(s, wrong));
    wrong = name(server), wrong.len = 8;
    printf(" short=%ld", to(s, wrong));
    fcntl(s, F_SETFL, O_NONBLOCK);
    printf(" nonblocking=%ld\n", to(s, name(server)));
    close(s);

    Address own = name(s = shares(any()));
    int other = shares(own);
    printf("a listener has the port: listen=%ld", result(listen(other, 1)));
    printf(" listen=%ld", result(listen(s, 1)));
    printf(" connect=%ld", to(s, name(server)));
    printf(" listen=%ld\n", result(listen(s, 1)));
    close(s), close(other);

    own = name(s = shares(any()));
    other = shares(own);
    printf("connected, and a listener has the port: connect=%ld", to(s, name(server)));
    printf(" unspec=%ld", unspec(s));
    printf(" listen=%ld", result(listen(other, 1)));
    printf(" listen=%ld\n", result(listen(s, 1)));
    close(s), close(other);

    /* What the refused connect leaves of a port the socket had of itself. */
    s = made();
    printf("listened with no name: listen=%ld", result(listen(s, 1)));
    printf(" shut=%ld", result(shutdown(s, SHUT_RDWR)));
    printf(" connect=%ld", to(s, name(server)));
    own = name(s);
    const void *port = family == AF_INET ? (void *)&((struct sockaddr_in *)&own.a)->sin_port
                                         : (void *)&((struct sockaddr_in6 *)&own.a)->sin6_port;
    unsigned short number;
    memcpy(&number, port, sizeof number);
    printf(" port=%s", number ? "one" : "none");
    /* Its address, with that port left out. */
    static const Address zero;
    const void *address = family == AF_INET ? (void *)&((struct sockaddr_in *)&own.a)->sin_addr
                                            : (void *)&((struct sockaddr_in6 *)&own.a)->sin6_addr;
    printf(" address=%s", memcmp(address, &zero, family == AF_INET ? 4 : 16) ? "one" : "any");
    printf(" connect=%ld", to(s, name(server)));
    Address after = name(s);
    printf(" same=%d", after.len == own.len && !memcmp(&after.a, &own.a, own.len));
    printf(" listen=%ld\n", result(listen(s, 1)));
    close(s), close(server);
}
/* What a listener of AF_UNIX does once it is shut `how`. */
static void shut(int how) {
    static const char *const hows[] = {"RD", "WR", "RDWR"};
    int s = listener(0), first = made(), second = made(), third = made();
    printf("shut %s: connect=%ld", hows[how], to(first, name(s)));
    fcntl(second, F_SETFL, O_NONBLOCK), fcntl(third, F_SETFL, O_NONBLOCK), fcntl(s, F_SETFL, O_NONBLOCK);
    printf(" full=%ld", to(second, name(s)));
    printf(" shut=%ld", result(shutdown(s, how)));
    printf(" full=%ld", to(second, name(s)));
    printf(" itself=%ld", to(s, name(s)));
    printf(" on=%d", listens(s));
    int got = accept(s, 0, 0);
    printf(" accept=%ld", got < 0 ? (long)-errno : 0L);
    if (got >= 0) close(got);
    printf(" room=%ld", to(third, name(s)));
    printf(" itself=%ld", to(s, name(s)));
    got = accept(s, 0, 0);
    printf(" accept=%ld", got < 0 ? (long)-errno : 0L);
    if (got >= 0) close(got);
    got = accept(s, 0, 0);
    printf(" none=%ld", got < 0 ? (long)-errno : 0L);
    if (got >= 0) close(got);
    printf(" listen=%ld", result(listen(s, 4)));
    got = accept(s, 0, 0);
    printf(" accept=%ld\n", got < 0 ? (long)-errno : 0L);
    if (got >= 0) close(got);
    close(s), close(first), close(second), close(third);
}

/* What a connect that waits for room in a listener gives once that is shut
   `how`, and one of a socket that is connected to another. */
static void shut_beside(int how) {
    int s = listener(0), other = listener(1), first = made(), connected = made();
    to(first, name(s));
    printf("shut %d beside: connected=%ld", how, to(connected, name(other)));
    pid_t child = fork();
    if (child == 0) {
        int waits = made();
        struct timeval most = {.tv_sec = 1};
        setsockopt(waits, SOL_SOCKET, SO_SNDTIMEO, &most, sizeof most);
        _exit((int)-to(waits, name(s)));
    }
    usleep(200000);
    printf(" shut=%ld", result(shutdown(s, how)));
    printf(" connected=%ld", to(connected, name(s)));
    int status = -1;
    waitpid(child, &status, 0);
    printf(" waited=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    close(s), close(other), close(first), close(connected);
}

int main(int argc, char **argv) {
    if (argc < 2) return 99;
    int own = !strcmp(argv[1], "listen-connect-unix");
    if (!own && strcmp(argv[1], "listen-connect-tcp")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(60);
    printf("unshare=%ld\n", result(unshare(CLONE_NEWNET)));
    int lo = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    printf("up lo=%ld\n", result(ioctl(lo, SIOCSIFFLAGS, &up)));
    close(lo);
    const int families[] = {AF_INET, AF_INET6, AF_UNIX};
    for (int i = own ? 2 : 0; i < (own ? 3 : 2); i++) {
        family = families[i];
        printf("== %s\n", i == 0 ? "TCP" : i == 1 ? "TCP6" : "AF_UNIX");
        for (int row = 0; row < ROWS; row++) {
            /* AF_UNIX's connect to a full listener waits, and starts none. */
            if (family == AF_UNIX && (row == CONNECTING || row == CONNECTING_UNSPEC)) continue;
            try(row);
        }
        if (family != AF_UNIX) orders();
        else
            for (int how = SHUT_RD; how <= SHUT_RDWR; how++) shut(how), shut_beside(how);
    }
    return 0;
}
