/* The interface requests that ask of a device of a network namespace: of the
   loopback and of a veth pair with IPv4 addresses, some with a label, a
   broadcast address or a peer: SIOCGIFMTU, SIOCGIFHWADDR, SIOCGIFTXQLEN,
   SIOCGIFMETRIC, SIOCGIFMAP, SIOCGIFADDR, SIOCGIFNETMASK, SIOCGIFBRDADDR,
   SIOCGIFDSTADDR, and SIOCGIFCONF, which lists the addresses; by a device's name,
   a label, and names of none, and on sockets of several families. Runs as root,
   in a network namespace of its own, and asks as a user too. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { NEWLINK = 16, NEWADDR = 20, REQUEST_ACK_CREATE_EXCL = 0x605 };

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}

/* A netlink request: its header, a fixed part, and attributes. */
static struct {
    uint32_t len;
    uint16_t type, flags;
    uint32_t seq, pid;
    unsigned char rest[496];
} message;
static void begin(uint16_t type, const void *fixed, size_t len) {
    memset(&message, 0, sizeof message);
    message.type = type;
    message.flags = REQUEST_ACK_CREATE_EXCL;
    message.len = (uint32_t)(16 + len);
    memcpy(message.rest, fixed, len);
}
static uint32_t put(uint16_t type, const void *value, size_t len) {
    uint32_t at = message.len;
    uint16_t head[2] = {(uint16_t)(4 + len), type};
    memcpy((char *)&message + at, head, 4);
    if (len) memcpy((char *)&message + at + 4, value, len);
    message.len = at + (uint32_t)((4 + len + 3) & ~(size_t)3);
    return at;
}
static void close_nest(uint32_t at) {
    uint16_t len = (uint16_t)(message.len - at);
    memcpy((char *)&message + at, &len, 2);
}
static void ask_netlink(int s, const char *what) {
    int32_t answer[256];
    need(send(s, &message, message.len, 0), what);
    need(recv(s, answer, sizeof answer, 0), what);
    errno = -answer[4];
    need(answer[4] ? -1 : 0, what);
}
static void address(int s, int index, int bits, const char *local, const char *peer, const char *broadcast,
                    const char *label) {
    unsigned char fixed[8] = {AF_INET, (unsigned char)bits};
    struct in_addr a;
    memcpy(fixed + 4, &index, 4);
    begin(NEWADDR, fixed, sizeof fixed);
    need(inet_pton(AF_INET, peer ? peer : local, &a) - 1, local);
    put(1 /* IFA_ADDRESS */, &a, 4);
    need(inet_pton(AF_INET, local, &a) - 1, local);
    put(2 /* IFA_LOCAL */, &a, 4);
    if (broadcast) {
        need(inet_pton(AF_INET, broadcast, &a) - 1, broadcast);
        put(4 /* IFA_BROADCAST */, &a, 4);
    }
    if (label) put(3 /* IFA_LABEL */, label, strlen(label) + 1);
    ask_netlink(s, local);
}
static void pair(int s) {
    static const unsigned char one[6] = {2, 0, 0, 0, 0, 1}, two[6] = {2, 0, 0, 0, 0, 2};
    int32_t fixed[4] = {0, 1001, 0, 0};
    uint32_t mtu = 1400;
    begin(NEWLINK, fixed, sizeof fixed);
    put(1 /* IFLA_ADDRESS */, one, 6);
    put(3 /* IFLA_IFNAME */, "one", 4);
    put(4 /* IFLA_MTU */, &mtu, 4);
    uint32_t info = put(18 /* IFLA_LINKINFO */, NULL, 0);
    put(1 /* IFLA_INFO_KIND */, "veth", 4);
    uint32_t data = put(2 /* IFLA_INFO_DATA */, NULL, 0);
    uint32_t peer = put(1 /* VETH_INFO_PEER */, NULL, 0);
    fixed[1] = 1000;
    memcpy((char *)&message + message.len, fixed, sizeof fixed);
    message.len += sizeof fixed;
    put(1, two, 6);
    put(3, "two", 4);
    close_nest(peer);
    close_nest(data);
    close_nest(info);
    ask_netlink(s, "a pair");
}

static const struct {
    const char *name;
    unsigned long number;
} requests[] = {{"flags", SIOCGIFFLAGS},     {"index", SIOCGIFINDEX},     {"mtu", SIOCGIFMTU},
                {"hwaddr", SIOCGIFHWADDR},   {"txqlen", SIOCGIFTXQLEN},   {"metric", SIOCGIFMETRIC},
                {"map", SIOCGIFMAP},         {"mem", SIOCGIFMEM},         {"slave", SIOCGIFSLAVE},
                {"addr", SIOCGIFADDR},       {"netmask", SIOCGIFNETMASK}, {"brdaddr", SIOCGIFBRDADDR},
                {"dstaddr", SIOCGIFDSTADDR}};

/* A request on `s` of `name`, with `in` as its address, and what it gave: the
   bytes after the name, which were 0xee. */
static void ask(int s, const char *name, const char *in, unsigned r) {
    struct ifreq of;
    unsigned char *bytes = (unsigned char *)&of;
    memset(&of, 0xee, sizeof of);
    strncpy(of.ifr_name, name, IFNAMSIZ);
    if (in) {
        struct sockaddr_in a = {.sin_family = AF_INET};
        need(inet_pton(AF_INET, in, &a.sin_addr) - 1, in);
        memcpy(&of.ifr_addr, &a, sizeof a);
    }
    int error = ioctl(s, requests[r].number, &of) ? errno : 0;
    printf(" %s=%d", requests[r].name, error);
    unsigned last = sizeof of;
    while (last > IFNAMSIZ && bytes[last - 1] == 0xee) last--;
    if (!error) {
        putchar(':');
        for (unsigned i = IFNAMSIZ; i < last; i++) printf("%02x", bytes[i]);
        if (strncmp(of.ifr_name, name, IFNAMSIZ)) printf(" named %.16s", of.ifr_name);
    }
}
static void all(const char *what, int s, const char *name) {
    printf("%s, \"%s\":", what, name);
    for (unsigned r = 0; r < COUNT(requests); r++) ask(s, name, NULL, r);
    printf("\n");
}

static void list(const char *what, int s, int room, int nowhere) {
    unsigned char buffer[400];
    struct ifconf c = {.ifc_len = room, .ifc_buf = nowhere ? NULL : (char *)buffer};
    memset(buffer, 0xee, sizeof buffer);
    int error = ioctl(s, SIOCGIFCONF, &c) ? errno : 0;
    printf("%s, room %d%s: %d, %d", what, room, nowhere ? " nowhere" : "", error, c.ifc_len);
    for (int i = 0; !error && !nowhere && (i + 1) * (int)sizeof(struct ifreq) <= c.ifc_len; i++) {
        struct ifreq of;
        char text[INET_ADDRSTRLEN];
        struct sockaddr_in a;
        memcpy(&of, buffer + (size_t)i * sizeof of, sizeof of);
        memcpy(&a, &of.ifr_addr, sizeof a);
        printf(" %.16s %d %d %s", of.ifr_name, a.sin_family, a.sin_port,
               inet_ntop(AF_INET, &a.sin_addr, text, sizeof text));
        int zeros = 1;
        for (unsigned b = IFNAMSIZ + 8; b < sizeof of; b++) zeros &= ((unsigned char *)&of)[b] == 0;
        printf(" %s", zeros ? "zeros" : "more");
    }
    int past = c.ifc_len >= 0 && c.ifc_len < (int)sizeof buffer ? c.ifc_len : 0;
    printf(", then %02x\n", buffer[past]);
}

static void loopback_up(int s) {
    struct ifreq of = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(ioctl(s, SIOCSIFFLAGS, &of), "lo");
}

int main(void) {
    static const char *const names[] = {
        "lo", "one", "two", "one:1", "one:2", "one:", "lo:1", "other", "mine", "none", "", ":1", "one/x",
        "fifteen-chars-x", "sixteen-chars-xx", "ONE"};
    static const char *const addresses[] = {"10.0.0.1", "10.0.0.2", "10.0.1.1", "10.9.9.9", "10.0.3.2", "11.0.0.2"};
    static const struct {
        const char *name;
        int family, type, protocol;
    } sockets[] = {{"datagram", AF_INET, SOCK_DGRAM, 0},  {"stream", AF_INET, SOCK_STREAM, 0},
                   {"unix", AF_UNIX, SOCK_STREAM, 0},
                   {"netlink", AF_NETLINK, SOCK_RAW, 0}};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNET), "unshare");
    int netlink = (int)need(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0), "netlink");
    int s = (int)need(socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), "socket");
    all("down", s, "lo");
    list("down", s, 400, 0);
    loopback_up(s);
    pair(netlink);
    all("no address", s, "one");
    address(netlink, 1001, 24, "10.0.0.1", NULL, "10.0.0.255", NULL);
    address(netlink, 1001, 24, "10.0.0.2", NULL, NULL, "one:1");
    address(netlink, 1001, 16, "10.0.1.1", NULL, "10.0.9.9", "one:2");
    address(netlink, 1001, 32, "10.0.3.1", "10.0.3.2", NULL, "mine");
    address(netlink, 1000, 8, "11.0.0.1", NULL, NULL, NULL);
    address(netlink, 1000, 8, "11.0.0.2", NULL, NULL, NULL);
    address(netlink, 1, 32, "127.0.0.9", NULL, NULL, "lo:1");
    for (unsigned i = 0; i < COUNT(names); i++) all("up", s, names[i]);
    /* The address asked with picks one of a label. */
    for (unsigned i = 0; i < COUNT(addresses); i++) {
        printf("with %s:", addresses[i]);
        for (unsigned r = 9; r < COUNT(requests); r++) ask(s, "one", addresses[i], r);
        ask(s, "one:1", addresses[i], 9);
        ask(s, "one:2", addresses[i], 12);
        ask(s, "two", addresses[i], 9);
        printf("\n");
    }
    static const int rooms[] = {400, 280, 240, 239, 81, 80, 79, 40, 39, 1, 0, -1, -40};
    for (unsigned i = 0; i < COUNT(rooms); i++) list("a list", s, rooms[i], 0);
    list("a list", s, 400, 1);
    list("a list", s, 0, 1);
    list("a list", s, -1, 1);
    need(setresuid(1000, 1000, 1000), "uid");
    for (unsigned i = 0; i < COUNT(sockets); i++) {
        int of = (int)need(socket(sockets[i].family, sockets[i].type, sockets[i].protocol), sockets[i].name);
        all(sockets[i].name, of, "one");
        list(sockets[i].name, of, 400, 0);
        close(of);
    }
    for (unsigned r = 0; r < COUNT(requests); r++)
        printf("%s%s %d", r ? ", " : "bad address: ", requests[r].name, ioctl(s, requests[r].number, 8) ? errno : 0);
    printf(", list %d\n", ioctl(s, SIOCGIFCONF, 8) ? errno : 0);
    struct ifconf bad = {.ifc_len = 400, .ifc_buf = (char *)8};
    printf("a list to a bad address: %d", ioctl(s, SIOCGIFCONF, &bad) ? errno : 0);
    printf(", %d\n", bad.ifc_len);
    char *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(page == MAP_FAILED ? -1 : munmap(page + 4096, 4096), "a page");
    bad.ifc_len = 400;
    bad.ifc_buf = page + 4096 - 100;
    printf("a list over the end of a page: %d", ioctl(s, SIOCGIFCONF, &bad) ? errno : 0);
    printf(", %d %.3s\n", bad.ifc_len, bad.ifc_buf);
    puts("end");
    return 0;
}
