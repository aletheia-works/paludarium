/* The longest a TCP side comes to hold an acknowledgement back, as data
   comes now and then: TCP_INFO's tcpi_ato shows 199 ms at most, a tick less
   than the least retransmission timeout (tcp_delack_max); in a network
   namespace of its own, so as root. What prepares the row is told of only as
   it fails. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static void need(int right, const char *what) {
    if (!right) perror(what);
}

int main(void) {
    need(!unshare(CLONE_NEWNET), "unshare");
    int any = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq up = {.ifr_name = "lo", .ifr_flags = IFF_UP};
    need(!ioctl(any, SIOCSIFFLAGS, &up), "lo up");
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
    socklen_t len = sizeof server;
    int listener = socket(AF_INET, SOCK_STREAM, 0), sender = socket(AF_INET, SOCK_STREAM, 0);
    need(!bind(listener, (void *)&server, sizeof server), "bind");
    need(!listen(listener, 1), "listen");
    need(!getsockname(listener, (void *)&server, &len), "getsockname");
    need(!connect(sender, (void *)&server, sizeof server), "connect");
    int receiver = accept(listener, NULL, NULL);
    const int off = 0, on = 1;
    need(!setsockopt(sender, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on), "TCP_NODELAY");
    need(!setsockopt(receiver, IPPROTO_TCP, TCP_QUICKACK, &off, sizeof off), "TCP_QUICKACK");
    unsigned longest = 0;
    for (int i = 0; i < 40; i++) {
        need(send(sender, "x", 1, 0) == 1, "send");
        poll(NULL, 0, 50);
        struct tcp_info info;
        len = sizeof info;
        need(!getsockopt(receiver, IPPROTO_TCP, TCP_INFO, &info, &len), "TCP_INFO");
        if (info.tcpi_ato > longest) longest = info.tcpi_ato;
    }
    printf("the longest time: %u\n", longest);
    return 0;
}
