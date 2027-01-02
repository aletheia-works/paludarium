// What epoll_ctl refuses first: the event it cannot read, then the two descriptors, a target that cannot be polled, and
// only then an epoll that is none, and the operation (do_epoll_ctl_file).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { BAD = 99 };

static const char *error(long result) { return result < 0 ? strerror(errno) : "done"; }

static void orders(void) {
    static const char *const of[] = {"an epoll", "no descriptor", "a pipe"};
    static const char *const to[] = {"itself", "no descriptor", "a pipe",       "a regular file",
                                     "null",   "a directory",   "an O_PATH one"};
    int both[2], epoll = epoll_create1(0);
    if (pipe(both) != 0) return;
    int regular = open("/proc/self/exe", O_RDONLY), null = open("/dev/null", O_RDWR), directory = open("/", O_RDONLY);
    int path = open("/", O_PATH);
    int from[] = {epoll, BAD, both[1]}, target[] = {epoll, BAD, both[0], regular, null, directory, path};
    for (int i = 0; i < 3; i++) {
        for (int j = 0; j < 7; j++) {
            printf("%s, of %s:", of[i], to[j]);
            for (int op = 0; op < 5; op++) {
                struct epoll_event event = {.events = EPOLLIN};
                long got = syscall(SYS_epoll_ctl, from[i], op, target[j], &event);
                printf(" %d %s,", op, error(got));
                got = syscall(SYS_epoll_ctl, from[i], op, target[j], NULL);
                printf(" %s;", error(got));
            }
            printf("\n");
        }
    }
}

int main(void) {
    orders();
    return 0;
}
