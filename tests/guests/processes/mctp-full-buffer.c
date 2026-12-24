/* AF_MCTP sends to a socket whose receive buffer is full, each asking for a
   tag of its own (MCTP_TAG_OWNER): one that fails with ENOMEM keeps its tag
   all the same, so that the ninth finds none (EBUSY), and none is given
   back as the buffer empties; in a network namespace of its own, so as
   root. What prepares the rows is told of only as it fails. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define AF_MCTP_ 45
#define TAG_OWNER 8

struct name {
    unsigned short family, pad0;
    unsigned net;
    unsigned char eid, type, tag, pad1;
};
/* RTM_NEWADDR of endpoint ID 8 for lo, and its answer. */
struct request {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, port;
    unsigned char family, prefix, addr_flags, scope;
    unsigned index;
    unsigned short attr_len, attr_type;
    unsigned char value[4];
};
struct answer {
    unsigned len;
    unsigned short type, flags;
    unsigned seq, port;
    int error;
    char rest[256];
};

static void need(int right, const char *what) {
    if (!right) perror(what);
}
static long result(long r) {
    return r < 0 ? -errno : r;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    const int ctl = socket(AF_NETLINK, SOCK_RAW, 0);
    const struct request add = {.len = sizeof add,
                                .type = 20,
                                .flags = 5,
                                .family = AF_MCTP_,
                                .index = 1,
                                .attr_len = 5,
                                .attr_type = 2,
                                .value = {8}};
    struct answer answer = {.error = -1};
    need(send(ctl, &add, sizeof add, 0) == sizeof add, "RTM_NEWADDR");
    need(recv(ctl, &answer, sizeof answer, 0) > 0, "its answer");
    printf("address: %d\n", answer.error);

    const int to = socket(AF_MCTP_, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    const int from = socket(AF_MCTP_, SOCK_DGRAM, 0);
    /* The least there is. */
    const int least = 1;
    need(!setsockopt(to, SOL_SOCKET, SO_RCVBUF, &least, sizeof least), "SO_RCVBUF");
    struct name name = {.family = AF_MCTP_, .eid = 8, .type = 1};
    need(!bind(to, (const void *)&name, sizeof name), "bind");
    name.tag = TAG_OWNER;
    static char bytes[4000];
    for (int i = 1; i <= 10; i++) {
        const long r = result(sendto(from, bytes, sizeof bytes, 0, (const void *)&name, sizeof name));
        printf("send %d: %ld\n", i, r);
    }
    long n;
    int read = 0;
    while ((n = result(recv(to, bytes, sizeof bytes, 0))) >= 0) read++;
    printf("read: %d, then %ld\n", read, n);
    const long r = result(sendto(from, bytes, sizeof bytes, 0, (const void *)&name, sizeof name));
    printf("send once it is empty: %ld\n", r);
    /* An answer, with a tag that is not the sender's, asks for none. */
    name.tag = 1;
    const long own = result(sendto(from, bytes, sizeof bytes, 0, (const void *)&name, sizeof name));
    printf("with the peer's tag: %ld\n", own);
    return 0;
}
