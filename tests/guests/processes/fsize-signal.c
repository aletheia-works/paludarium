/* The SIGXFSZ of a file taken past RLIMIT_FSIZE is the writing thread's own,
   beside one the process waits to take. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static sigset_t only;

/* The thread's pending signals as /proc shows them, then each SIGXFSZ taken:
   the thread's own, then the process's. */
static void pending(void) {
    FILE *status = fopen("/proc/thread-self/status", "re");
    char line[256];
    while (status && fgets(line, sizeof line, status))
        if (!strncmp(line, "SigPnd:", 7)) {
            line[strcspn(line, "\n")] = 0;
            printf(" %s", line);
        }
    if (status) fclose(status);
    struct timespec none = {0, 0};
    siginfo_t info;
    while (sigtimedwait(&only, &info, &none) == SIGXFSZ)
        printf(" taken code %d own %d", info.si_code, info.si_pid == getpid() && info.si_uid == getuid());
    printf("\n");
}
static int past(int way, int fd, const char *path) {
    char bytes[4] = "abc";
    struct iovec vector = {bytes, sizeof bytes};
    long result = 0;
    errno = 0;
    if (way == 0) result = pwrite(fd, bytes, sizeof bytes, 10);
    if (way == 1) result = pwritev(fd, &vector, 1, 10);
    if (way == 2) result = ftruncate(fd, 11);
    if (way == 3) result = truncate(path, 11);
    if (way == 4) result = fallocate(fd, 0, 0, 11);
    return result < 0 ? errno : 0;
}
int main(void) {
    sigemptyset(&only);
    sigaddset(&only, SIGXFSZ);
    sigprocmask(SIG_BLOCK, &only, NULL);
    struct rlimit limit;
    getrlimit(RLIMIT_FSIZE, &limit);
    int fd = memfd_create("limited", MFD_CLOEXEC);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    for (int way = 0; way < 5; way++) {
        for (int sent = 0; sent < 2; sent++) {
            /* The output may go to a file longer than the limit. */
            struct rlimit low = {10, limit.rlim_max};
            setrlimit(RLIMIT_FSIZE, &low);
            if (sent) kill(getpid(), SIGXFSZ);
            int first = past(way, fd, path), second = past(way, fd, path);
            setrlimit(RLIMIT_FSIZE, &limit);
            printf("way %d, one sent %d: error %d then %d", way, sent, first, second);
            pending();
        }
    }
    return 0;
}
