/* What the reads of a message queue's file that are not read, pread or readv
   give, compared with Linux: sendfile, splice, copy_file_range, an io_submit
   read and a ring's read, of the file as made, with a message, and once a
   truncate made it shorter or longer, with where each leaves the file's
   position. The queue is the machine's and is removed at the end. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define NAME "/queue-copies"
/* A page that cannot be read or written, after one that can: it stays mapped,
   so that a ring's own mappings do not take its place. */
static char *bad;
static int pipes[2], plain;
static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    mq_unlink(NAME);
    exit(1);
}
/* The result of a call, its error when it failed, where it left `fd`, and
   how much the pipe and the plain file took, which are then emptied. */
static void told(const char *what, int fd, long result) {
    int error = errno;
    char taken[512];
    printf("%s: %ld", what, result < 0 ? -(long)error : result);
    printf(" at %ld", (long)lseek(fd, 0, SEEK_CUR));
    long piped = read(pipes[0], taken, sizeof taken);
    struct stat status;
    if (fstat(plain, &status)) fail("fstat");
    printf(" pipe %ld file %ld\n", piped < 0 ? 0 : piped, (long)status.st_size);
    /* Each row is out before the next call, so a call that never returns shows. */
    fflush(stdout);
    if (ftruncate(plain, 0) || lseek(plain, 0, SEEK_SET)) fail("emptying");
}
/* <linux/aio_abi.h>'s. */
struct aio_request {
    uint64_t data;
    uint32_t key, rw_flags;
    uint16_t opcode, priority;
    uint32_t fd;
    uint64_t buf, bytes;
    int64_t offset;
    uint64_t reserved;
    uint32_t flags, eventfd;
};
struct aio_event {
    uint64_t data, obj;
    int64_t res, res2;
};
/* An io_submit read: what the submit gave when it refused, or the result. */
static long aio_of(int opcode, int fd, char *to, unsigned long bytes, long long offset) {
    unsigned long context = 0;
    struct aio_request request = {
        .opcode = (uint16_t)opcode, .fd = (unsigned)fd, .buf = (uintptr_t)to, .bytes = bytes, .offset = offset};
    struct aio_request *requests[] = {&request};
    struct aio_event event = {0};
    if (syscall(SYS_io_setup, 1L, &context)) fail("io_setup");
    long submitted = syscall(SYS_io_submit, context, 1L, requests);
    int error = errno;
    long result = -1000 - error;
    if (submitted == 1) {
        if (syscall(SYS_io_getevents, context, 1L, 1L, &event, NULL) != 1) fail("io_getevents");
        result = (long)event.res;
    }
    syscall(SYS_io_destroy, context);
    /* A result is its own error; a refused submit is told apart by 1000. */
    errno = result < 0 ? (int)-result : 0;
    return result < 0 ? -1 : result;
}
static long aio(int fd, char *to, unsigned long bytes, long long offset) {
    return aio_of(0, fd, to, bytes, offset);
}
/* A ring's read (IORING_OP_READ), by the offsets of <linux/io_uring.h>. */
static long ring(int fd, char *to, unsigned bytes, long long offset) {
    uint32_t p[30] = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 1L, p);
    if (ring < 0) fail("io_uring_setup");
    char *shared = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    unsigned char *entry = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    if (shared == MAP_FAILED || entry == MAP_FAILED) fail("mmap of a ring");
    uint64_t at = (uintptr_t)to;
    entry[0] = 22;
    memcpy(entry + 4, &fd, 4);
    memcpy(entry + 8, &offset, 8);
    memcpy(entry + 16, &at, 8);
    memcpy(entry + 24, &bytes, 4);
    /* The first entry is entry 0: sq_off's tail, then cq_off's cqes. */
    *(uint32_t *)(shared + p[11]) = 1;
    if (syscall(SYS_io_uring_enter, ring, 1L, 0L, 0L, NULL, 0L) != 1) fail("io_uring_enter");
    /* A read that waits for the queue to have a message is given 0.3 s, and
       told as -2000; closing the ring ends it. cq_off's tail is p[21]. */
    int32_t result = -2000;
    for (int tries = 0; tries < 30; tries++) {
        if (*(volatile uint32_t *)(shared + p[21])) {
            memcpy(&result, shared + p[25] + 8, 4);
            break;
        }
        usleep(10000);
    }
    munmap(shared, 8192);
    munmap(entry, 4096);
    close(ring);
    errno = result < 0 ? -result : 0;
    return result < 0 ? -1 : result;
}
/* `rings`: whether a ring reads too. One of a queue with no message waits for
   one on Linux, which the emulator does not do yet (`limitations.md`). */
static void copies(const char *scene, int fd, int rings) {
    char line[200];
    struct stat status;
    off_t from;
    loff_t start;
    printf("%s\n", scene);
    if (fstat(fd, &status)) fail("fstat");
    printf(" size %ld\n", (long)status.st_size);
    static const long places[] = {0, 30, 59, 60, 70, 2000};
    for (unsigned i = 0; i < sizeof places / sizeof *places; i++) {
        char what[80];
        long place = places[i];
        if (lseek(fd, 3, SEEK_SET) != 3) fail("lseek");
        from = place;
        snprintf(what, sizeof what, " sendfile to a pipe from %ld", place);
        told(what, fd, sendfile(pipes[1], fd, &from, 200));
        from = place;
        snprintf(what, sizeof what, " sendfile to a file from %ld", place);
        told(what, fd, sendfile(plain, fd, &from, 200));
        start = place;
        snprintf(what, sizeof what, " splice from %ld", place);
        told(what, fd, splice(fd, &start, pipes[1], NULL, 200, 0));
        start = place;
        snprintf(what, sizeof what, " copy_file_range from %ld", place);
        told(what, fd, copy_file_range(fd, &start, plain, NULL, 200, 0));
        snprintf(what, sizeof what, " io_submit read at %ld", place);
        told(what, fd, aio(fd, line, 100, place));
        snprintf(what, sizeof what, " io_submit read at %ld into a bad address", place);
        told(what, fd, aio(fd, bad, 100, place));
        if (!rings) continue;
        snprintf(what, sizeof what, " ring read at %ld", place);
        memset(line, 0, sizeof line);
        long got = ring(fd, line, 100, place);
        told(what, fd, got);
        printf(" [%.*s]\n", got > 1 ? (int)got - 1 : 0, line);
        snprintf(what, sizeof what, " ring read at %ld into a bad address", place);
        told(what, fd, ring(fd, bad, 100, place));
        snprintf(what, sizeof what, " ring read at %ld of 100 into 5 bytes before a bad address", place);
        told(what, fd, ring(fd, bad - 5, 100, place));
    }
    /* From the file's own position. */
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    told(" sendfile from the position", fd, sendfile(pipes[1], fd, NULL, 200));
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    told(" sendfile of 7 from the position", fd, sendfile(pipes[1], fd, NULL, 7));
    told(" sendfile of the rest", fd, sendfile(pipes[1], fd, NULL, 200));
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    told(" splice from the position", fd, splice(fd, NULL, pipes[1], NULL, 200, 0));
    if (lseek(fd, 0, SEEK_SET)) fail("lseek");
    told(" copy_file_range from the position", fd, copy_file_range(fd, NULL, plain, NULL, 200, 0));
    if (rings) {
        if (lseek(fd, 0, SEEK_SET)) fail("lseek");
        told(" ring read from the position", fd, ring(fd, line, 100, -1));
        told(" ring read of the rest", fd, ring(fd, line, 100, -1));
        if (lseek(fd, 0, SEEK_SET)) fail("lseek");
        told(" ring read of 7 from the position", fd, ring(fd, line, 7, -1));
        told(" ring read of none", fd, ring(fd, line, 0, -1));
    }
    told(" sendfile of none", fd, sendfile(pipes[1], fd, NULL, 0));
    told(" splice of none", fd, splice(fd, NULL, pipes[1], NULL, 0, 0));
    told(" copy_file_range of none", fd, copy_file_range(fd, NULL, plain, NULL, 0, 0));
    told(" io_submit read of none", fd, aio(fd, line, 0, 0));
    /* IOCB_CMD_PWRITE, PREADV and PWRITEV, which a queue's file has no more than the read. */
    told(" io_submit write", fd, aio_of(1, fd, line, 1, 0));
    struct { char *to; unsigned long bytes; } part = {line, 100};
    told(" io_submit read of parts", fd, aio_of(7, fd, (char *)&part, 1, 0));
    told(" io_submit write of parts", fd, aio_of(8, fd, (char *)&part, 1, 0));
    fflush(stdout);
}
/* The result of a call, or its error. */
static void said(const char *what, long result) {
    printf("%s: %ld\n", what, result < 0 ? -(long)errno : result);
    fflush(stdout);
}
/* The copies whose other end would answer first: a pipe that is full, one
   with no reader, and another queue or the queue itself to copy to. */
static void corners(int fd) {
    int full[2], closed[2];
    char bytes[4096] = "";
    off_t from;
    loff_t start, to;
    puts("to other ends");
    if (pipe2(full, O_NONBLOCK)) fail("pipe2");
    while (write(full[1], bytes, sizeof bytes) > 0) {
    }
    from = 0;
    said(" sendfile to a full pipe", sendfile(full[1], fd, &from, 100));
    /* Not asked: a sendfile of no bytes to a full pipe, which Linux has wait
       for room (EAGAIN) and the emulator answers with 0 (`limitations.md`). */
    start = 0;
    said(" splice to a full pipe", splice(fd, &start, full[1], NULL, 100, 0));
    said(" splice to a full pipe that would not wait", splice(fd, &start, full[1], NULL, 100, SPLICE_F_NONBLOCK));
    if (pipe2(closed, O_NONBLOCK) || close(closed[0])) fail("pipe2");
    from = 0;
    said(" sendfile to a pipe with no reader", sendfile(closed[1], fd, &from, 100));
    start = 0;
    said(" splice to a pipe with no reader", splice(fd, &start, closed[1], NULL, 100, 0));
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    mq_unlink(NAME "-other");
    int other = mq_open(NAME "-other", O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (other < 0) fail("mq_open of another");
    start = 0;
    said(" copy_file_range to another queue", copy_file_range(fd, &start, other, NULL, 10, 0));
    start = 0;
    said(" copy_file_range of none to another queue", copy_file_range(fd, &start, other, NULL, 0, 0));
    start = 0, to = 30;
    said(" copy_file_range within the queue", copy_file_range(fd, &start, fd, &to, 10, 0));
    start = 0, to = 30;
    said(" copy_file_range of none within the queue", copy_file_range(fd, &start, fd, &to, 0, 0));
    start = 0, to = 0;
    said(" copy_file_range onto the same place", copy_file_range(fd, &start, fd, &to, 10, 0));
    from = 0;
    said(" sendfile to another queue", sendfile(other, fd, &from, 10));
    from = 0;
    said(" sendfile of none to another queue", sendfile(other, fd, &from, 0));
    if (mq_unlink(NAME "-other")) fail("mq_unlink of another");
    close(other);
    close(full[0]);
    close(full[1]);
    close(closed[1]);
}
/* /proc/self/io's four counts of reads and writes. */
struct counts {
    long rchar, wchar, syscr, syscw;
};
static int io_file;
/* The counts, less what reading them added to the ones read before. */
static struct counts counts(void) {
    static long own_bytes, own_reads;
    char text[512] = "";
    struct counts now = {0};
    long got = pread(io_file, text, sizeof text - 1, 0);
    if (got <= 0) fail("pread of /proc/self/io");
    if (sscanf(text, "rchar: %ld wchar: %ld syscr: %ld syscw: %ld", &now.rchar, &now.wchar, &now.syscr,
               &now.syscw) != 4)
        fail("/proc/self/io's lines");
    now.rchar -= own_bytes;
    now.syscr -= own_reads;
    own_bytes += got;
    own_reads++;
    return now;
}
static struct counts before;
static void counted(const char *what, long result) {
    int error = errno;
    struct counts now = counts();
    printf("%s: %ld, reads %ld of %ld bytes, writes %ld of %ld bytes\n", what, result < 0 ? -(long)error : result,
           now.syscr - before.syscr, now.rchar - before.rchar, now.syscw - before.syscw, now.wchar - before.wchar);
    fflush(stdout);
    before = counts();
}
/* What /proc/self/io counts of the calls above, refused or not. */
static void counting(int fd) {
    char line[200];
    off_t from;
    loff_t start, to;
    int full[2], closed[2];
    char bytes[4096] = "";
    puts("counted");
    io_file = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (io_file < 0) fail("open of /proc/self/io");
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    mq_unlink(NAME "-other");
    int other = mq_open(NAME "-other", O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (other < 0) fail("mq_open of another");
    if (pipe2(full, O_NONBLOCK)) fail("pipe2");
    while (write(full[1], bytes, sizeof bytes) > 0) {
    }
    if (pipe2(closed, O_NONBLOCK) || close(closed[0])) fail("pipe2");
    before = counts();
    counted(" nothing", 0);
    counted(" pread", pread(fd, line, 100, 0));
    from = 0;
    counted(" sendfile to a file", sendfile(plain, fd, &from, 100));
    from = 0;
    counted(" sendfile to a pipe", sendfile(pipes[1], fd, &from, 100));
    from = 0;
    counted(" sendfile of none to a pipe", sendfile(pipes[1], fd, &from, 0));
    from = 0;
    counted(" sendfile to a full pipe", sendfile(full[1], fd, &from, 100));
    from = 0;
    counted(" sendfile to a pipe with no reader", sendfile(closed[1], fd, &from, 100));
    from = 0;
    counted(" sendfile to another queue", sendfile(other, fd, &from, 10));
    from = 0;
    counted(" sendfile of none to another queue", sendfile(other, fd, &from, 0));
    start = 0;
    counted(" splice", splice(fd, &start, pipes[1], NULL, 100, 0));
    start = 0;
    counted(" splice of none", splice(fd, &start, pipes[1], NULL, 0, 0));
    start = 0;
    counted(" splice to a full pipe", splice(fd, &start, full[1], NULL, 100, 0));
    start = 0;
    counted(" copy_file_range to a file", copy_file_range(fd, &start, plain, NULL, 100, 0));
    start = 0;
    counted(" copy_file_range of none to a file", copy_file_range(fd, &start, plain, NULL, 0, 0));
    start = 0;
    counted(" copy_file_range to another queue", copy_file_range(fd, &start, other, NULL, 10, 0));
    start = 0;
    counted(" copy_file_range of none to another queue", copy_file_range(fd, &start, other, NULL, 0, 0));
    start = 0, to = 30;
    counted(" copy_file_range within the queue", copy_file_range(fd, &start, fd, &to, 10, 0));
    counted(" io_submit read", aio(fd, line, 100, 0));
    counted(" io_submit write", aio_of(1, fd, line, 1, 0));
    counted(" ring read", ring(fd, line, 100, 0));
    counted(" ring read past the line", ring(fd, line, 100, 70));
    counted(" ring read into a bad address", ring(fd, bad, 100, 0));
    if (mq_unlink(NAME "-other")) fail("mq_unlink of another");
    close(other);
    close(full[0]);
    close(full[1]);
    close(closed[1]);
    close(io_file);
}
int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    alarm(40);
    signal(SIGPIPE, SIG_IGN);
    bad = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad == MAP_FAILED) fail("mmap");
    bad += 4096;
    if (mprotect(bad, 4096, PROT_NONE)) fail("mprotect");
    if (pipe2(pipes, O_NONBLOCK)) fail("pipe2");
    char path[] = "/tmp/queue-copies-XXXXXX";
    plain = mkstemp(path);
    if (plain < 0) fail("mkstemp");
    unlink(path);
    mq_unlink(NAME);
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    int fd = mq_open(NAME, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    if (fd < 0) fail("mq_open");
    copies("as made", fd, 0);
    if (mq_send(fd, "abc", 3, 0)) fail("mq_send");
    copies("with a message", fd, 1);
    corners(fd);
    counting(fd);
    printf("ftruncate to 5: %d\n", ftruncate(fd, 5) ? -errno : 0);
    copies("made shorter", fd, 1);
    printf("ftruncate to 0: %d\n", ftruncate(fd, 0) ? -errno : 0);
    copies("made empty", fd, 1);
    printf("ftruncate to 1000: %d\n", ftruncate(fd, 1000) ? -errno : 0);
    copies("made longer", fd, 1);
    if (mq_unlink(NAME)) fail("mq_unlink");
    puts("end");
    return 0;
}
