/* What a read of a message queue's file gives, compared with Linux: its state
   line, by read, pread and readv, once the file was made shorter or longer,
   and into an address that is not mapped, with where the reads leave the
   file's position. The queue is the machine's and is removed at the end. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#define NAME "/queue-reads"
static char *const bad = (char *)-4096;
static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    mq_unlink(NAME);
    exit(1);
}
/* The result of a call, its error when it failed, and where it left `fd`. */
static void told(const char *what, int fd, long result) {
    int error = errno;
    printf("%s: %ld", what, result < 0 ? -(long)error : result);
    printf(" at %ld\n", (long)lseek(fd, 0, SEEK_CUR));
}
static void reads(const char *scene, int fd) {
    char line[200] = "";
    struct stat status;
    printf("%s\n", scene);
    if (fstat(fd, &status)) fail("fstat");
    printf(" size %ld, the end at %ld\n", (long)status.st_size, (long)lseek(fd, 0, SEEK_END));
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    long got = read(fd, line, sizeof line - 1);
    told(" read", fd, got);
    printf(" [%.*s]\n", got > 1 ? (int)got - 1 : 0, line);
    told(" read at the end", fd, read(fd, line, sizeof line));
    told(" read at the end into a bad address", fd, read(fd, bad, 100));
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    told(" read of 7", fd, read(fd, line, 7));
    told(" read into a bad address", fd, read(fd, bad, 100));
    told(" read of none into a bad address", fd, read(fd, bad, 0));
    told(" read of the rest", fd, read(fd, line, sizeof line));
    told(" pread at 10", fd, pread(fd, line, sizeof line, 10));
    told(" pread at 3 into a bad address", fd, pread(fd, bad, 100, 3));
    told(" pread past the end into a bad address", fd, pread(fd, bad, 100, 4000));
    told(" pread past the end", fd, pread(fd, line, sizeof line, 4000));
    if (lseek(fd, 5, SEEK_SET) != 5) fail("lseek");
    struct iovec parts[2] = {{line, 4}, {bad, 100}};
    told(" readv whose second part is bad", fd, readv(fd, parts, 2));
    struct iovec first[2] = {{bad, 4}, {line, 100}};
    told(" readv whose first part is bad", fd, readv(fd, first, 2));
    fflush(stdout);
}
int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    alarm(20);
    mq_unlink(NAME);
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    int fd = mq_open(NAME, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (fd < 0) fail("mq_open");
    reads("as made", fd);
    if (mq_send(fd, "abc", 3, 0)) fail("mq_send");
    reads("with a message", fd);
    printf("ftruncate to 5: %d\n", ftruncate(fd, 5) ? -errno : 0);
    reads("made shorter", fd);
    printf("ftruncate to 0: %d\n", ftruncate(fd, 0) ? -errno : 0);
    reads("made empty", fd);
    printf("ftruncate to 1000: %d\n", ftruncate(fd, 1000) ? -errno : 0);
    reads("made longer", fd);
    int writes = mq_open(NAME, O_WRONLY);
    if (writes < 0) fail("mq_open to write");
    char byte;
    told("read of one opened to write", writes, read(writes, &byte, 1));
    told("read of it into a bad address", writes, read(writes, bad, 1));
    if (mq_unlink(NAME)) fail("mq_unlink");
    puts("end");
    return 0;
}
