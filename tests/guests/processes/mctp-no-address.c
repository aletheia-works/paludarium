/* MCTP messages out of lo by its hardware address (MCTP_OPT_ADDR_EXT) while
   it has no endpoint ID, which go from the null one, where Linux 7.0 gives
   EHOSTUNREACH: each with a tag of its own, eight of them, and then no tag
   is left (EBUSY); in a network namespace of its own, so as root. What
   prepares the rows is told of only as it fails. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

#define AF_MCTP_ 45
#define SOL_MCTP 285
#define MCTP_OPT_ADDR_EXT 1
#define TAG_OWNER 8

struct name {
    unsigned short family, pad0;
    unsigned net;
    unsigned char eid, type, tag, pad1;
    int ifindex;
    unsigned char halen, pad[3], haddr[32];
};

static void need(int right, const char *what) {
    if (!right) perror(what);
}
static void message(int fd, int eid, int tag, const char *label) {
    const struct name to = {.family = AF_MCTP_,
                            .eid = (unsigned char)eid,
                            .type = 1,
                            .tag = (unsigned char)tag,
                            .ifindex = 1,
                            .halen = 6};
    long r = sendto(fd, "hello", 5, 0, (const void *)&to, sizeof to);
    printf("%s: %ld\n", label, r < 0 ? -errno : r);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(!unshare(CLONE_NEWNET), "unshare");
    int fd = socket(AF_MCTP_, SOCK_DGRAM, 0);
    const int on = 1;
    need(!setsockopt(fd, SOL_MCTP, MCTP_OPT_ADDR_EXT, &on, sizeof on), "MCTP_OPT_ADDR_EXT");
    for (int i = 0; i < 9; i++) message(fd, 0, TAG_OWNER, "to the null ID");
    message(fd, 0, 1, "an answer to the null ID");
    message(fd, 9, 1, "an answer to ID 9");
    return 0;
}
