// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2027 aletheia-works

/* The size of the descriptor table: the `FDSize` of `status`, and how far `select` looks (`core_sys_select` cuts its
   count to it), so that bits past it are not read and a descriptor past 1024 is found. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int size(void) {
    char text[4096] = {0};
    int status = open("/proc/self/status", O_RDONLY);
    read(status, text, sizeof text - 1);
    close(status);
    return atoi(strstr(text, "FDSize:") + 7);
}
/* `select` of the one descriptor for writing, with a count of its own. */
static void look(int count, int fd) {
    static unsigned long set[1024];
    memset(set, 0, sizeof set);
    set[fd / 64] = 1ul << fd % 64;
    struct timeval now = {0, 0};
    long found = syscall(SYS_select, count, NULL, set, NULL, &now);
    printf("  %d of %d: %s, %ld, %s\n", fd, count, found < 0 ? strerror(errno) : "found", found,
           set[fd / 64] != 0 ? "set" : "clear");
}
static void looks(const char *when) {
    int room = size();
    printf("%s: %d\n", when, room);
    look(room, room - 1);
    look(room + 1, room);
    look(65536, room - 1);
    look(65536, room);
    look(65536, 65535);
}
static void in_child(const char *when) {
    if (fork() == 0) {
        looks(when);
        _exit(0);
    }
    wait(NULL);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct rlimit most;
    getrlimit(RLIMIT_NOFILE, &most);
    most.rlim_cur = 4096;
    printf("setrlimit %d\n", setrlimit(RLIMIT_NOFILE, &most));
    syscall(SYS_close_range, 3, ~0u, 0);
    int ends[2];
    pipe(ends);
    /* What the program was started with may have grown: a copy goes by what is open. */
    if (fork() == 0) {
        looks("a copy");
        static const int numbers[] = {62, 63, 64, 127, 128, 200, 1023, 1024, 2000, 4095, 4096};
        for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
            int n = numbers[i];
            printf("dup2 to %d: %s\n", n, dup2(ends[1], n) == n ? "done" : strerror(errno));
            looks("then");
            look(n + 1, n);
            look(n, n);
            in_child("a copy");
        }
        for (size_t i = sizeof numbers / sizeof *numbers; i-- > 0;) {
            close(numbers[i]);
            printf("without %d, %d\n", numbers[i], size());
            in_child("a copy");
        }
        dup2(ends[1], 700), dup2(ends[1], 300);
        if (fork() == 0) {
            int cut = syscall(SYS_close_range, 400, ~0u, 2 /* CLOSE_RANGE_UNSHARE */);
            printf("cut from 400: %d, %d\n", cut, size());
            _exit(0);
        }
        wait(NULL);
        if (fork() == 0) {
            int done = unshare(CLONE_FILES);
            printf("unshare: %d, %d\n", done, size());
            _exit(0);
        }
        wait(NULL);
        _exit(0);
    }
    wait(NULL);
    return 0;
}
