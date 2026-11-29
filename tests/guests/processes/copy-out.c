/* Copy-outs that run into an unmapped page: what each call writes before
 * the fault and what it returns, as Linux's copy_to_user and
 * unsafe_put_user give them. Each buffer ends where a page was unmapped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }

/* A writable page followed by an unmapped one: returns the end of the
 * writable one, with the page filled with 0xaa. */
static char *edge(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, page)) exit(80);
    memset(two, 0xaa, page);
    return two + page;
}

/* Whether the n bytes at p are all still 0xaa. */
static int untouched(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] != 0xaa) return 0;
    return 1;
}

static int case_getrandom(void) {
    char *end = edge();
    long gone = result(syscall(SYS_getrandom, end, 8L, 0L));
    long empty = result(syscall(SYS_getrandom, end, 0L, 0L));
    long kernel = result(syscall(SYS_getrandom, (void *)-4096L, 8L, 0L));
    long both = result(syscall(SYS_getrandom, end - 8, 8L, 6L));
    long small = result(syscall(SYS_getrandom, end - 10, 20L, 0L));
    long large = result(syscall(SYS_getrandom, end - 100, 200L, 0L));
    long pages = result(syscall(SYS_getrandom, end - 4096, 8192L, 0L));
    printf("getrandom gone=%ld empty=%ld kernel=%ld insecure-random=%ld small=%ld large=%ld "
           "page=%ld\n",
           gone, empty, kernel, both, small, large, pages);
    return 0;
}

static int case_readlink(void) {
    char dir[] = "/tmp/copy-out-XXXXXX", link[64];
    if (!mkdtemp(dir)) return 81;
    snprintf(link, sizeof link, "%s/l", dir);
    if (symlink("abcdefghij", link)) return 82;
    char *end = edge();
    long part = result(syscall(SYS_readlink, link, end - 4, 10L));
    printf("readlink part=%ld wrote=%d\n", part, !memcmp(end - 4, "abcd", 4));
    memset(end - 4, 0xaa, 4);
    long at = result(syscall(SYS_readlinkat, AT_FDCWD, link, end - 4, 10L));
    printf("readlinkat part=%ld wrote=%d\n", at, !memcmp(end - 4, "abcd", 4));
    memset(end - 4, 0xaa, 4);
    int fd = open(link, O_PATH | O_NOFOLLOW);
    if (fd < 0) return 83;
    long held = result(syscall(SYS_readlinkat, fd, "", end - 4, 10L));
    printf("readlinkat-empty part=%ld wrote=%d\n", held, !memcmp(end - 4, "abcd", 4));
    long fits = result(syscall(SYS_readlink, link, end - 10, 10L));
    long gone = result(syscall(SYS_readlink, link, end, 10L));
    long negative = result(syscall(SYS_readlink, link, end - 10, 0x80000000L));
    printf("readlink fits=%ld gone=%ld negative=%ld\n", fits, gone, negative);
    close(fd);
    unlink(link);
    rmdir(dir);
    return 0;
}

/* How many entries are left to read from fd. */
static int left(int fd, long nr, int old) {
    char buf[4096];
    int count = 0;
    long n;
    while ((n = syscall(nr, fd, buf, sizeof buf)) > 0)
        for (long at = 0; at < n; count++) {
            unsigned short reclen;
            memcpy(&reclen, buf + at + 16, 2);
            at += reclen;
        }
    (void)old;
    return count;
}

/* A directory of three names, so that each entry of either kind takes 24
 * bytes: ".", "..", "abc", "abd", "abe". Which come first is the file
 * system's order, so only how many come is shown. */
static int case_getdents(void) {
    char dir[] = "/tmp/copy-out-XXXXXX", path[64];
    if (!mkdtemp(dir)) return 84;
    const char *made[] = {"abc", "abd", "abe"};
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, made[i]);
        int fd = open(path, O_CREAT | O_WRONLY, 0600);
        if (fd < 0) return 85;
        close(fd);
    }
    for (int old = 0; old < 2; old++) {
        long nr = old ? SYS_getdents : SYS_getdents64;
        const char *call = old ? "getdents" : "getdents64";
        char *end = edge();
        /* Room for two entries: they come, and the third stays. */
        int fd = open(dir, O_RDONLY | O_DIRECTORY);
        if (fd < 0) return 86;
        long two = result(syscall(nr, fd, end - 48, 4096L));
        /* An entry's padding is left as it was. */
        int padding = two > 0 && untouched(end - 48 + (old ? 22 : 23), 1);
        printf("%s two=%ld padding=%d left=%d\n", call, two, padding,
               left(fd, nr, old));
        close(fd);
        /* The first faults at its d_off, before its d_ino. */
        memset(end - 8, 0xaa, 8);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long first = result(syscall(nr, fd, end - 8, 4096L));
        printf("%s first-off=%ld kept=%d left=%d\n", call, first, untouched(end - 8, 8),
               left(fd, nr, old));
        close(fd);
        /* The first faults at its d_reclen, after its d_off and d_ino. */
        memset(end - 16, 0xaa, 16);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long reclen = result(syscall(nr, fd, end - 16, 4096L));
        printf("%s first-reclen=%ld ino-written=%d off-written=%d left=%d\n", call, reclen,
               !untouched(end - 16, 8), !untouched(end - 8, 8), left(fd, nr, old));
        close(fd);
        /* An entry whose name runs into the page: its fields before the
         * name are written, and its name's NUL faults first. */
        memset(end - 48, 0xaa, 48);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long name = result(syscall(nr, fd, end - 24 - 19, 4096L));
        printf("%s name=%ld reclen-written=%d left=%d\n", call, name,
               !untouched(end - 24 - 19 + 24 + 16, 2), left(fd, nr, old));
        close(fd);
    }
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, made[i]);
        unlink(path);
    }
    rmdir(dir);
    return 0;
}

/* read, readv, pread and preadv of a regular file and of /proc's: the part
 * before the fault, with the position moved by that part alone. */
static int case_read(void) {
    char path[] = "/tmp/copy-out-read-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 87;
    char data[200], buf[16];
    for (int i = 0; i < 200; i++) data[i] = 'a' + i % 26;
    if (write(fd, data, 200) != 200 || lseek(fd, 0, SEEK_SET)) return 88;
    char *end = edge();
    long part = result(read(fd, end - 10, 50));
    long pos = lseek(fd, 0, SEEK_CUR);
    long next = read(fd, buf, 5);
    printf("read part=%ld wrote=%d pos=%ld next=%d\n", part, !memcmp(end - 10, data, 10), pos,
           next == 5 && !memcmp(buf, data + 10, 5));
    long gone = result(read(fd, end, 10));
    pos = lseek(fd, 0, SEEK_CUR);
    lseek(fd, 0, SEEK_END);
    long eof = result(read(fd, end, 10));
    printf("read gone=%ld pos=%ld eof=%ld\n", gone, pos, eof);
    /* The first buffer whole, the second up to the fault. */
    lseek(fd, 0, SEEK_SET);
    struct iovec two[2] = {{buf, 4}, {end - 3, 10}};
    long vector = result(readv(fd, two, 2));
    pos = lseek(fd, 0, SEEK_CUR);
    printf("readv part=%ld wrote=%d pos=%ld\n", vector,
           !memcmp(buf, data, 4) && !memcmp(end - 3, data + 4, 3), pos);
    struct iovec first[2] = {{end, 4}, {buf, 4}};
    long none = result(readv(fd, first, 2));
    pos = lseek(fd, 0, SEEK_CUR);
    printf("readv gone=%ld pos=%ld\n", none, pos);
    long at = result(pread(fd, end - 6, 20, 50));
    int at_wrote = !memcmp(end - 6, data + 50, 6);
    struct iovec one[1] = {{end - 2, 10}};
    long vat = result(preadv(fd, one, 1, 100));
    pos = lseek(fd, 0, SEEK_CUR);
    printf("pread part=%ld wrote=%d preadv part=%ld wrote=%d pos=%ld\n", at, at_wrote, vat,
           !memcmp(end - 2, data + 100, 2), pos);
    close(fd);
    unlink(path);
    /* A seq file keeps the rest for the next read. */
    char full[512], rest[512];
    int proc = open("/proc/version", O_RDONLY);
    long whole = read(proc, full, sizeof full);
    close(proc);
    proc = open("/proc/version", O_RDONLY);
    long seq = result(read(proc, end - 5, 100));
    pos = lseek(proc, 0, SEEK_CUR);
    long more = read(proc, rest, sizeof rest);
    printf("seq part=%ld wrote=%d pos=%ld rest=%d\n", seq, !memcmp(end - 5, full, 5), pos,
           whole > 5 && more == whole - 5 && !memcmp(rest, full + 5, more));
    close(proc);
    /* cmdline, of a read operation of its own, copies out in part too. */
    proc = open("/proc/self/cmdline", O_RDONLY);
    long line = result(read(proc, end - 5, 100));
    pos = lseek(proc, 0, SEEK_CUR);
    printf("cmdline part=%ld pos=%ld\n", line, pos);
    close(proc);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "copy-out-getdents")) return case_getdents();
    if (!strcmp(mode, "copy-out-getrandom")) return case_getrandom();
    if (!strcmp(mode, "copy-out-read")) return case_read();
    if (!strcmp(mode, "copy-out-readlink")) return case_readlink();
    return 99;
}
