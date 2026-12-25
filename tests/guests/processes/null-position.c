/* The position of /dev/null after each call that could move it, by its fdinfo
   and by lseek. With "stdin", also of standard input, which must be it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

static int held;
static long result(long r) { return r < 0 ? -errno : r; }
static long shown(int fd) {
    char text[512];
    ssize_t got = pread(fd, text, sizeof text - 1, 0);
    long pos = -1;
    if (got < 0) return -errno;
    text[got] = 0;
    sscanf(text, "pos: %ld", &pos);
    return pos;
}
/* By an fdinfo held open, one opened now, then lseek, which may move it. */
static void after(const char *what, long r, int fd) {
    char path[64];
    sprintf(path, "/proc/self/fdinfo/%d", fd);
    int now = open(path, O_RDONLY);
    long by_held = shown(held), by_now = shown(now);
    close(now);
    long sought = result(lseek(fd, 0, SEEK_CUR));
    printf("  %s %ld: held %ld, now %ld, lseek %ld\n", what, r, by_held, by_now, sought);
}
static int look(const char *name, int fd) {
    static const int wheres[] = {SEEK_SET, SEEK_CUR, SEEK_END, SEEK_DATA, SEEK_HOLE, 5};
    static const long offsets[] = {0, 7, -1};
    char bytes[16] = "0123456789", path[64];
    struct iovec parts[2] = {{bytes, 4}, {bytes, 6}};
    struct stat s;
    int file = memfd_create("from", 0), ends[2];
    if (file < 0 || write(file, bytes, 10) != 10 || pipe(ends) || fstat(fd, &s)) return 1;
    sprintf(path, "/proc/self/fdinfo/%d", fd);
    held = open(path, O_RDONLY);
    if (held < 0) return 1;
    printf("%s, a character device %d\n", name, S_ISCHR(s.st_mode));
    after("opened", 0, fd);
    for (unsigned i = 0; i < 6; i++)
        for (unsigned j = 0; j < 3; j++) {
            char what[64];
            sprintf(what, "lseek %ld by %d", offsets[j], wheres[i]);
            after(what, result(lseek(fd, offsets[j], wheres[i])), fd);
        }
    after("read", result(read(fd, bytes, 10)), fd);
    after("readv", result(readv(fd, parts, 2)), fd);
    after("pread", result(pread(fd, bytes, 10, 100)), fd);
    after("write", result(write(fd, bytes, 10)), fd);
    after("writev", result(writev(fd, parts, 2)), fd);
    after("pwrite", result(pwrite(fd, bytes, 10, 100)), fd);
    lseek(file, 0, SEEK_SET);
    after("sendfile", result(sendfile(fd, file, NULL, 10)), fd);
    if (write(ends[1], bytes, 10) != 10) return 1;
    after("splice", result(splice(ends[0], NULL, fd, NULL, 10, 0)), fd);
    lseek(file, 0, SEEK_SET);
    after("copy_file_range", result(copy_file_range(file, NULL, fd, NULL, 10, 0)), fd);
    int other = dup(fd);
    after("lseek of a dup", result(lseek(other, 9, SEEK_SET)), fd);
    after("ftruncate", result(ftruncate(fd, 5)), fd);
    fcntl(fd, F_SETFL, O_APPEND);
    after("write to the end", result(write(fd, bytes, 10)), fd);
    close(other);
    close(held);
    close(file);
    close(ends[0]);
    close(ends[1]);
    return 0;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (look("read and written", open("/dev/null", O_RDWR))) return 1;
    if (look("only read", open("/dev/null", O_RDONLY))) return 2;
    if (look("only written", open("/dev/null", O_WRONLY))) return 3;
    if (argc > 1 && !strcmp(argv[1], "stdin") && look("standard input", 0)) return 4;
    puts("end");
    return 0;
}
