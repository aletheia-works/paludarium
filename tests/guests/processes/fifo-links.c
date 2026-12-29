/* How many names the descriptors of a FIFO tell of, by each way it is open, as
   its names come and go. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
static int failed(long result) { return result < 0 ? errno : 0; }

/* The links of a FIFO by each way it is open, once its names come and go. */
static void links(const char *when, const int *fds, unsigned count) {
    printf("%s:", when);
    for (unsigned i = 0; i < count; i++) {
        struct stat stat = {0};
        int got = failed(fstat(fds[i], &stat));
        printf(" %d/%u", got, (unsigned)stat.st_nlink);
    }
    printf("\n");
}

static void fifo(const char *where) {
    char base[64], again[32];
    snprintf(base, sizeof base, "%s/fifo-links-XXXXXX", where);
    if (!mkdtemp(base) || chdir(base) || mkdir("d", 0755) || mkfifo("p", 0600)) {
        printf("%s: no fifo: %d\n", where, errno);
        return;
    }
    printf("in %s\n", where);
    static const int modes[] = {O_PATH, O_RDONLY | O_NONBLOCK, O_WRONLY, O_RDWR};
    int fds[5];
    for (unsigned i = 0; i < COUNT(modes); i++) fds[i] = open("p", modes[i]);
    snprintf(again, sizeof again, "/proc/self/fd/%d", fds[0]);
    fds[4] = open(again, O_RDWR);
    links("a FIFO", fds, COUNT(fds));
    printf("link %d\n", failed(link("p", "q")));
    links("two names", fds, COUNT(fds));
    printf("link in d %d\n", failed(link("q", "d/r")));
    links("three names", fds, COUNT(fds));
    printf("unlink %d\n", failed(unlink("p")));
    links("the first gone", fds, COUNT(fds));
    printf("rename %d\n", failed(rename("q", "s")));
    links("renamed", fds, COUNT(fds));
    printf("rename over %d\n", failed(rename("d/r", "s")));
    links("over its own name", fds, COUNT(fds));
    close(open("f", O_CREAT | O_WRONLY, 0600));
    printf("a file over %d\n", failed(rename("f", "s")));
    links("under a file", fds, COUNT(fds));
    unlink("d/r");
    links("no name", fds, COUNT(fds));
    printf("link of the open %d\n", failed(linkat(AT_FDCWD, again, AT_FDCWD, "t", AT_SYMLINK_FOLLOW)));
    links("after that", fds, COUNT(fds));
    for (unsigned i = 0; i < COUNT(fds); i++) close(fds[i]);
    unlink("p"), unlink("q"), unlink("s"), unlink("t"), unlink("f"), rmdir("d");
    if (chdir("/") || rmdir(base)) printf("left something: %d\n", errno);
}

static void a_pipe(void) {
    int ends[2];
    if (pipe(ends)) return;
    links("a pipe", ends, COUNT(ends));
    close(ends[0]);
    close(ends[1]);
}

int main(void) {
    alarm(30);
    fifo("/tmp");
    fifo("/dev/shm");
    a_pipe();
    puts("the end");
    return 0;
}
