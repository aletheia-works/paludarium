// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2027 aletheia-works

/* `poll`, `select` and `epoll_ctl` of the standard streams the program was started with: `/dev/null` and a regular
   file have no poll, so they are ready at once for both ways (`DEFAULT_POLLMASK`) and no epoll takes them. */
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    int epoll = epoll_create1(0);
    for (int fd = 0; fd < 3; fd++) {
        struct stat st;
        fstat(fd, &st);
        printf("%d, %s\n", fd, S_ISCHR(st.st_mode) ? "a device" : S_ISREG(st.st_mode) ? "a file" : "another");
        struct pollfd all = {fd, -1, 0};
        int ready = poll(&all, 1, 0);
        printf("  poll %d, %#x\n", ready, all.revents);
        for (int set = 0; set < 3; set++) {
            fd_set one;
            FD_ZERO(&one);
            FD_SET(fd, &one);
            struct timeval now = {0, 0};
            ready = select(fd + 1, set == 0 ? &one : NULL, set == 1 ? &one : NULL, set == 2 ? &one : NULL, &now);
            printf("  select %d, %d\n", set, ready);
        }
        struct epoll_event event = {.events = EPOLLIN | EPOLLOUT};
        int added = epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event);
        printf("  epoll_ctl %s\n", added == 0 ? "0" : strerror(errno));
        if (added == 0) {
            ready = epoll_wait(epoll, &event, 1, 0);
            printf("  epoll_wait %d, %#x\n", ready, event.events);
            epoll_ctl(epoll, EPOLL_CTL_DEL, fd, NULL);
        }
    }
    return 0;
}
