/* Copy-outs that run into an unmapped page: what each call writes before
 * the fault and what it returns, as Linux's copy_to_user and
 * unsafe_put_user give them. Each buffer ends where a page was unmapped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef SO_PEERPIDFD
#define SO_PEERPIDFD 77
#endif
/* A classic filter, as <linux/filter.h> has it (musl has no kernel
 * headers). SO_GET_FILTER is SO_ATTACH_FILTER's number. */
struct sock_filter {
    unsigned short code;
    unsigned char jt, jf;
    unsigned int k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
#define SO_ATTACH_FILTER 26
#define SO_GET_FILTER SO_ATTACH_FILTER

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


/* A writable page after an unmapped one: returns its start, with the page
 * filled with 0xaa. */
static char *after_hole(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two, page)) exit(87);
    memset(two + page, 0xaa, page);
    return two + page;
}

/* How many of the first n bytes at p are those of want, counted until the
 * first that differs. */
static int same(const char *p, const void *want, int n) {
    int i = 0;
    while (i < n && p[i] == ((const char *)want)[i]) i++;
    return i;
}

/* The lowest free descriptor number. */
static int lowest(void) {
    int fd = dup(0);
    close(fd);
    return fd;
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

/* A signal file, an eventfd and a timerfd take what they read before they
 * copy it out: the bytes before the fault are written, and what was taken
 * is gone. A signal file gives the whole records before the one that
 * faults, a timerfd the bytes it copied, an eventfd EFAULT. An address past
 * the user half fails access_ok before anything is taken. */
static int case_taken(void) {
    char *end = edge(), buf[256];
    char *kernel = (char *)-4096L;
    sigset_t set, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    if (sigprocmask(SIG_BLOCK, &set, NULL)) return 87;
    int sfd = signalfd(-1, &set, SFD_NONBLOCK);
    if (sfd < 0) return 88;
#define LEFT() (sigpending(&pending), sigismember(&pending, SIGUSR1) + sigismember(&pending, SIGUSR2))
    raise(SIGUSR1);
    raise(SIGUSR2);
    long r = result(read(sfd, end - 192, 256));
    int first = *(int *)(end - 192), second = *(int *)(end - 64);
    printf("signalfd split=%ld first=%d second=%d left=%d\n", r, first == SIGUSR1,
           second == SIGUSR2, LEFT());
    memset(end - 192, 0xaa, 192);
    raise(SIGUSR1);
    r = result(read(sfd, end - 64, 128));
    printf("signalfd part=%ld wrote=%d left=%d\n", r, *(int *)(end - 64) == SIGUSR1, LEFT());
    raise(SIGUSR1);
    r = result(read(sfd, end, 128));
    printf("signalfd none=%ld left=%d\n", r, LEFT());
    printf("signalfd empty=%ld\n", result(read(sfd, end, 128)));
    raise(SIGUSR1);
    r = result(read(sfd, kernel, 128));
    printf("signalfd kernel=%ld left=%d\n", r, LEFT());
    printf("signalfd after=%ld\n", result(read(sfd, buf, 128)));
    close(sfd);

    uint64_t value = 0;
    int efd = eventfd(5, EFD_NONBLOCK);
    if (efd < 0) return 89;
    r = result(read(efd, end - 4, 8));
    printf("eventfd part=%ld wrote=%d next=%ld\n", r, *(uint32_t *)(end - 4) == 5,
           result(read(efd, &value, 8)));
    value = 2;
    if (write(efd, &value, 8) != 8) return 90;
    r = result(read(efd, kernel, 8));
    long next = result(read(efd, &value, 8));
    printf("eventfd kernel=%ld next=%ld value=%llu\n", r, next, (unsigned long long)value);
    close(efd);
    efd = eventfd(3, EFD_NONBLOCK | EFD_SEMAPHORE);
    if (efd < 0) return 91;
    r = result(read(efd, end, 8));
    next = result(read(efd, &value, 8));
    printf("semaphore none=%ld next=%ld value=%llu", r, next, (unsigned long long)value);
    next = result(read(efd, &value, 8));
    printf(" then=%ld\n", next);
    close(efd);

    int tfd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    if (tfd < 0) return 92;
    /* Once, at 1 ns of the real-time clock, long past: wait until the
     * expiry is counted. */
    struct itimerspec past = {{0, 0}, {0, 1}};
    struct pollfd p = {tfd, POLLIN, 0};
#define EXPIRE() (timerfd_settime(tfd, TFD_TIMER_ABSTIME, &past, NULL) || poll(&p, 1, -1) != 1)
    if (EXPIRE()) return 93;
    r = result(read(tfd, end - 4, 8));
    printf("timerfd part=%ld wrote=%d next=%ld\n", r, *(uint32_t *)(end - 4) == 1,
           result(read(tfd, &value, 8)));
    if (EXPIRE()) return 94;
    r = result(read(tfd, end, 8));
    printf("timerfd none=%ld next=%ld\n", r, result(read(tfd, &value, 8)));
    if (EXPIRE()) return 95;
    r = result(read(tfd, kernel, 8));
    printf("timerfd kernel=%ld next=%ld\n", r, result(read(tfd, &value, 8)));
    close(tfd);
    return 0;
}

/* readv of a signal file, an eventfd and a timerfd: the buffers in turn as
 * one, what is taken copied out up to the page that faults, a record or a
 * count across two buffers too. */
static int case_taken_vector(void) {
    char *end = edge(), buf[256];
    char *kernel = (char *)-4096L;
    sigset_t set, pending;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    if (sigprocmask(SIG_BLOCK, &set, NULL)) return 87;
    int sfd = signalfd(-1, &set, SFD_NONBLOCK);
    if (sfd < 0) return 88;
    raise(SIGUSR1);
    raise(SIGUSR2);
    struct iovec split[2] = {{buf, 100}, {end - 92, 156}};
    long r = result(readv(sfd, split, 2));
    printf("signalfd split=%ld first=%d second=%d left=%d\n", r, *(int *)buf == SIGUSR1,
           *(int *)(end - 64) == SIGUSR2, LEFT());
    raise(SIGUSR1);
    struct iovec none[1] = {{end, 128}};
    r = result(readv(sfd, none, 1));
    printf("signalfd none=%ld left=%d\n", r, LEFT());
    printf("signalfd empty=%ld\n", result(readv(sfd, none, 1)));
    raise(SIGUSR1);
    struct iovec kernel_part[2] = {{buf, 128}, {kernel, 128}};
    r = result(readv(sfd, kernel_part, 2));
    printf("signalfd kernel=%ld left=%d\n", r, LEFT());
    printf("signalfd after=%ld\n", result(read(sfd, buf, 128)));
    close(sfd);

    uint64_t value = 0;
    int efd = eventfd(5, EFD_NONBLOCK);
    if (efd < 0) return 89;
    memset(buf, 0xaa, 8);
    struct iovec count[2] = {{buf, 4}, {end - 2, 4}};
    r = result(readv(efd, count, 2));
    printf("eventfd part=%ld wrote=%d next=%ld\n", r, *(uint32_t *)buf == 5,
           result(read(efd, &value, 8)));
    value = 7;
    if (write(efd, &value, 8) != 8) return 90;
    struct iovec whole[2] = {{buf, 3}, {buf + 64, 5}};
    r = result(readv(efd, whole, 2));
    memcpy(&value, buf, 3);
    memcpy((char *)&value + 3, buf + 64, 5);
    printf("eventfd whole=%ld value=%llu\n", r, (unsigned long long)value);
    close(efd);

    int tfd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
    if (tfd < 0) return 92;
    struct itimerspec past = {{0, 0}, {0, 1}};
    struct pollfd p = {tfd, POLLIN, 0};
    if (EXPIRE()) return 93;
    struct iovec ticks[2] = {{buf, 2}, {end - 2, 6}};
    r = result(readv(tfd, ticks, 2));
    printf("timerfd part=%ld wrote=%d next=%ld\n", r, buf[0] == 1 && buf[1] == 0,
           result(read(tfd, &value, 8)));
    close(tfd);
    return 0;
}

/* Reads of files that copy out what they read, a piece at a time or
 * whole: /dev/null nothing, the memory devices and a terminal up to the
 * page, /proc's sysctls, pagemap and mem all or EFAULT, and only where
 * what they read reaches the page. */
static int case_file_read(void) {
    char *end = edge(), buf[256];
    struct iovec part[2] = {{end - 16, 4}, {end - 4, 16}};
    int fd = open("/dev/null", O_RDONLY);
    if (fd < 0) return 87;
    printf("null read=%ld", result(read(fd, end, 16)));
    printf(" pread=%ld", result(pread(fd, end, 16, 0)));
    printf(" readv=%ld\n", result(readv(fd, part, 2)));
    close(fd);
    static const char *const names[] = {"/dev/zero", "/dev/full", "/dev/urandom"};
    for (int i = 0; i < 3; i++) {
        fd = open(names[i], O_RDONLY);
        if (fd < 0) return 88;
        memset(end - 16, 0xaa, 16);
        printf("%s read=%ld", names[i], result(read(fd, end - 8, 16)));
        printf(" before=%d", untouched(end - 16, 8));
        printf(" long=%ld", result(read(fd, end - 8, 100)));
        printf(" pread=%ld", result(pread(fd, end - 8, 16, 5)));
        printf(" readv=%ld", result(readv(fd, part, 2)));
        printf(" none=%ld", result(read(fd, end, 16)));
        printf(" kernel=%ld\n", result(read(fd, (char *)-4096L, 16)));
        close(fd);
    }

    /* "Linux\n": past the page, then within it, the position kept. */
    fd = open("/proc/sys/kernel/ostype", O_RDONLY);
    if (fd < 0) return 89;
    memset(end - 16, 0xaa, 16);
    long r = result(read(fd, end - 4, 16));
    long at = (long)lseek(fd, 0, SEEK_CUR);
    printf("sysctl past=%ld wrote=%d at=%ld", r, same(end - 4, "Linux", 4), at);
    r = result(read(fd, end - 8, 16));
    at = (long)lseek(fd, 0, SEEK_CUR);
    printf(" within=%ld at=%ld\n", r, at);
    close(fd);
    long page = sysconf(_SC_PAGESIZE);
    fd = open("/proc/self/pagemap", O_RDONLY);
    if (fd < 0) return 90;
    /* The entries of the edge's two pages: a stack may be user space's
     * last page, with no entry after it. */
    printf("pagemap past=%ld\n", result(pread(fd, end - 8, 16, (uintptr_t)(end - 8) / page * 8)));
    close(fd);
    /* mem's vector is read a buffer at a time, its position left after the
     * whole pages of the buffer that faults. */
    fd = open("/proc/self/mem", O_RDONLY);
    char *text = mmap(NULL, 4 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *two = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fd < 0 || text == MAP_FAILED || two == MAP_FAILED || munmap(two + 2 * page, page)) return 91;
    for (int i = 0; i < 4 * page; i++) text[i] = (char)(i % 251);
    if (lseek(fd, (off_t)(uintptr_t)text, SEEK_SET) < 0) return 92;
    r = result(read(fd, end - 8, 16));
    at = (long)(lseek(fd, 0, SEEK_CUR) - (off_t)(uintptr_t)text);
    printf("mem past=%ld wrote=%d at=%ld", r, same(end - 8, text, 8), at);
    struct iovec pages[2] = {{buf, 4}, {two + page / 2, 2 * page}};
    r = result(readv(fd, pages, 2));
    at = (long)(lseek(fd, 0, SEEK_CUR) - (off_t)(uintptr_t)text);
    printf(" readv=%ld at=%ld\n", r, at);
    close(fd);
    fd = open("/", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 93;
    printf("directory=%ld\n", result(read(fd, end, 16)));
    close(fd);

    /* A raw terminal, whose input comes 64 bytes at a time: what is left
     * of the piece that faults is lost, and the rest stays. */
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) || unlockpt(m)) return 94;
    int s = open(ptsname(m), O_RDWR | O_NOCTTY);
    struct termios raw;
    if (s < 0 || tcgetattr(s, &raw)) return 95;
    raw.c_iflag = raw.c_oflag = raw.c_lflag = 0;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(s, TCSANOW, &raw)) return 96;
    for (int i = 0; i < 2; i++) {
        int from = i ? m : s, to = i ? s : m;
        static const struct {
            int sent, room;
        } rows[] = {{8, 8}, {100, 8}, {100, 0}, {100, 70}};
        for (int row = 0; row < 4; row++) {
            int came = 0;
            if (write(to, text, rows[row].sent) != rows[row].sent) return 97;
            for (int tries = 0; tries < 2000 && came < rows[row].sent; tries++) {
                if (ioctl(from, FIONREAD, &came)) return 98;
                usleep(1000);
            }
            r = result(read(from, end - rows[row].room, 200));
            printf("%s sent=%d room=%d read=%ld", i ? "master" : "slave", rows[row].sent,
                   rows[row].room, r);
            if (r > 0) printf(" wrote=%d", same(end - rows[row].room, text, (int)r));
            fcntl(from, F_SETFL, O_NONBLOCK);
            long rest = result(read(from, buf, sizeof buf));
            fcntl(from, F_SETFL, 0);
            printf(" rest=%ld first=%d\n", rest, rest > 0 ? (unsigned char)buf[0] : -1);
        }
    }
    close(s);
    close(m);
    return 0;
}

/* getsockopt as sk_getsockopt: the value up to the page that faults, then
 * EFAULT with *len as it was. */
static int case_getsockopt(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 88;
    char *end = edge(), full[16];
    socklen_t len = 12;
    if (getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, full, &len)) return 89;
    len = 12;
    long cred = result(getsockopt(sv[0], SOL_SOCKET, SO_PEERCRED, end - 8, &len));
    printf("getsockopt peercred=%ld wrote=%d len=%u\n", cred, same(end - 8, full, 8), len);
    struct timeval tv = {1, 500000};
    if (setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv)) return 90;
    memset(end - 8, 0xaa, 8);
    len = sizeof tv;
    long timeo = result(getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, end - 8, &len));
    printf("getsockopt rcvtimeo=%ld wrote=%d len=%u\n", timeo, same(end - 8, &tv, 8), len);
    /* An int that straddles the page: its first two bytes. */
    int type = SOCK_STREAM;
    memset(end - 2, 0xaa, 2);
    len = 4;
    long straddle = result(getsockopt(sv[0], SOL_SOCKET, SO_TYPE, end - 2, &len));
    printf("getsockopt type=%ld wrote=%d len=%u\n", straddle, same(end - 2, &type, 2), len);
    /* A pidfd whose number cannot be written whole is not installed. */
    int next = lowest();
    memset(end - 2, 0xaa, 2);
    len = 4;
    long pidfd = result(getsockopt(sv[0], SOL_SOCKET, SO_PEERPIDFD, end - 2, &len));
    printf("getsockopt pidfd=%ld wrote=%d len=%u next-free=%d\n", pidfd,
           same(end - 2, &next, 2), len, lowest() == next);
    /* Nor one whose *len cannot be written back. */
    long page = sysconf(_SC_PAGESIZE);
    socklen_t *held = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (held == MAP_FAILED) return 91;
    *held = 4;
    if (mprotect(held, page, PROT_READ)) return 92;
    int value = -1;
    long readonly = result(getsockopt(sv[0], SOL_SOCKET, SO_PEERPIDFD, &value, held));
    printf("getsockopt pidfd-len-readonly=%ld value=%d len=%u next-free=%d\n", readonly,
           value == next, *held, lowest() == next);
    /* A classic filter's instructions, up to the page. */
    struct sock_filter code[] = {
        {0x80, 0, 0, 0}, /* BPF_LD | BPF_W | BPF_LEN */
        {0x16, 0, 0, 0}, /* BPF_RET | BPF_A */
    };
    struct sock_fprog prog = {2, code};
    if (setsockopt(sv[1], SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog)) return 93;
    memset(end - 8, 0xaa, 8);
    len = 2;
    long filter = result(getsockopt(sv[1], SOL_SOCKET, SO_GET_FILTER, end - 8, &len));
    printf("getsockopt filter=%ld wrote=%d len=%u\n", filter, same(end - 8, code, 8), len);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

/* recvmsg's SCM_CREDENTIALS message at control, 32 bytes of room, from a
 * datagram sv[0] sends to sv[1]: what it returns, msg_controllen and how
 * many bytes of want it wrote, of the first n. Each is received twice,
 * over 0xaa and over 0x55, so that a byte that only happens to match is
 * not counted. */
static void credentials(int sv[2], char *control, const char *want, int n, const char *name) {
    char data[8];
    long r = 0;
    int wrote = n;
    size_t controllen = 0;
    int flags = 0;
    for (int fill = 0; fill < 2; fill++) {
        struct iovec iov = {data, sizeof data};
        struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control,
                           .msg_controllen = 32};
        memset(control, fill ? 0x55 : 0xaa, n);
        if (send(sv[0], "abc", 3, 0) != 3) exit(94);
        r = result(recvmsg(sv[1], &m, 0));
        int here = same(control, want, n);
        wrote = here < wrote ? here : wrote;
        controllen = m.msg_controllen;
        flags = m.msg_flags;
    }
    printf("recvmsg %s=%ld controllen=%zu flags=%#x wrote=%d\n", name, r, controllen, flags,
           wrote);
}

/* recvfrom's and recvmsg's address and control messages, as
 * move_addr_to_user, put_cmsg and scm_detach_fds write them. */
static int case_recvmsg(void) {
    /* The sender's autobound name, 8 bytes, runs into the page: its first
     * 6 come, EFAULT, *addrlen stays, and the datagram is gone. */
    int to = socket(AF_UNIX, SOCK_DGRAM, 0), from = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un named = {AF_UNIX}, mine;
    if (bind(to, (struct sockaddr *)&named, sizeof(sa_family_t))) return 95;
    if (bind(from, (struct sockaddr *)&named, sizeof(sa_family_t))) return 96;
    socklen_t alen = sizeof named;
    if (getsockname(to, (struct sockaddr *)&named, &alen)) return 97;
    alen = sizeof mine;
    if (getsockname(from, (struct sockaddr *)&mine, &alen)) return 98;
    if (sendto(from, "one", 3, 0, (struct sockaddr *)&named, sizeof(sa_family_t) + 6) != 3 ||
        sendto(from, "two", 3, 0, (struct sockaddr *)&named, sizeof(sa_family_t) + 6) != 3)
        return 100;
    char *end = edge(), data[8];
    alen = sizeof(struct sockaddr_un);
    long address = result(recvfrom(to, data, sizeof data, 0, (struct sockaddr *)(end - 6), &alen));
    long next = recv(to, data, sizeof data, MSG_DONTWAIT);
    printf("recvfrom address=%ld wrote=%d len=%u next=%.*s\n", address, same(end - 6, &mine, 6),
           alen, next > 0 ? (int)next : 0, data);
    close(to);
    close(from);

    /* SCM_CREDENTIALS: its header's fields one by one, then its data a
     * word at a time, up to the store that faults. */
    int sv[2], on = 1;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv)) return 101;
    if (setsockopt(sv[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof on)) return 102;
    char want[32];
    memset(want, 0xaa, sizeof want);
    credentials(sv, want, want, 0, "whole");
    for (int room = 4; room <= 24; room += 4) {
        char name[16];
        snprintf(name, sizeof name, "room-%d", room);
        credentials(sv, end - room, want, room, name);
    }

    /* SCM_RIGHTS: the descriptor goes in, then the level, the type and the
     * length; a length that faults leaves msg_controllen 0. */
    char *start = after_hole();
    int fd = -1;
    struct iovec iov = {data, sizeof data};
    char rights[CMSG_SPACE(sizeof(int))];
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = rights,
                       .msg_controllen = sizeof rights};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &sv[0], sizeof(int));
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 103;
    if (sendmsg(pair[0], &m, 0) != sizeof data) return 104;
    int free_fd = lowest();
    m.msg_control = start - 8;
    m.msg_controllen = sizeof rights;
    long r = result(recvmsg(pair[1], &m, 0));
    memcpy(&fd, start + 8, sizeof fd);
    int level, kind;
    memcpy(&level, start, 4);
    memcpy(&kind, start + 4, 4);
    printf("recvmsg rights=%ld controllen=%zu flags=%#x level=%d type=%d fd-lowest=%d "
           "fd-open=%d\n",
           r, (size_t)m.msg_controllen, m.msg_flags, level == SOL_SOCKET, kind == SCM_RIGHTS,
           fd == free_fd, fcntl(fd, F_GETFD) >= 0);
    close(fd);
    close(pair[0]);
    close(pair[1]);
    close(sv[0]);
    close(sv[1]);
    return 0;
}

/* What is left to read on fd, and what the call before gave. */
static void rest(int fd, const char *name, long r, const char *at, const char *want, int n) {
    char next[32];
    long more = recv(fd, next, sizeof next, MSG_DONTWAIT);
    printf("%s=%ld wrote=%d next=%.*s\n", name, r, same(at, want, n), more > 0 ? (int)more : 0,
           next);
}

/* read(2) and readv(2) of each AF_UNIX kind into buffers that run into the
 * page: they are its recv (sock_read_iter), so a stream gives the sends
 * before the one the fault lands in, which stays, and a datagram or packet
 * is taken. */
static int case_socket_read(void) {
    char *end = edge(), head[2];
    int s[2], d[2], q[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) || socketpair(AF_UNIX, SOCK_DGRAM, 0, d) ||
        socketpair(AF_UNIX, SOCK_SEQPACKET, 0, q))
        return 110;
    struct iovec two[2] = {{head, sizeof head}, {end - 4, 8}};
    const char *names[3] = {"stream", "datagram", "packet"};
    int ends[3] = {s[0], d[0], q[0]}, readers[3] = {s[1], d[1], q[1]};
    char label[32];
    for (int i = 0; i < 3; i++) {
        send(ends[i], "abcdefgh", 8, 0);
        snprintf(label, sizeof label, "%s read", names[i]);
        rest(readers[i], label, result(read(readers[i], end - 4, 8)), end - 4, "abcdefgh", 4);
        memset(end - 16, 0xaa, 16);
        send(ends[i], "abcdefgh", 8, 0);
        snprintf(label, sizeof label, "%s readv", names[i]);
        long r = result(readv(readers[i], two, 2));
        rest(readers[i], label, r, end - 4, "cdef", 4);
        memset(end - 16, 0xaa, 16);
        send(ends[i], "x", 1, 0);
        send(ends[i], "abcdefgh", 8, 0);
        snprintf(label, sizeof label, "%s readv-second", names[i]);
        r = result(readv(readers[i], two, 2));
        rest(readers[i], label, r, head, "x", 1);
        memset(end - 16, 0xaa, 16);
        send(ends[i], "abc", 3, 0);
        snprintf(label, sizeof label, "%s readv-short", names[i]);
        r = result(readv(readers[i], two, 2));
        rest(readers[i], label, r, end - 4, "c", 1);
        memset(end - 16, 0xaa, 16);
    }
    return 0;
}

/* What the reader of a stream finds, all of it, without waiting. */
static long drained(int fd) {
    static char sink[16384];
    long total = 0, r;
    while ((r = recv(fd, sink, sizeof sink, MSG_DONTWAIT)) > 0) total += r;
    return total;
}

/* write, send, writev and sendmsg on an AF_UNIX stream from a buffer that
 * runs into an unmapped page. Linux's unix_stream_sendmsg copies each part
 * in as it sends it, so the parts before the one the fault lands in go and
 * the call gives their bytes, or EFAULT for none; with MSG_OOB a fault on
 * the last byte, which queue_oob copies once the data has gone, gives the
 * data's bytes. A peer that closed has shut this end's sending down,
 * EPIPE before any copy. SO_SNDBUF 4096 makes the parts 4032 bytes. A
 * datagram is whole or not at all. A read that faults in the second part
 * takes the first. */
/* An AF_UNIX stream's send of a buffer with a page that cannot be read:
 * the whole parts before the one the page is in go (36544 bytes each),
 * none when the first part has it (EFAULT). By send, sendmsg and write,
 * with a send buffer as large as the system lets. */
static int case_stream_parts(void) {
    size_t total = 1 << 20;
    char *m = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 110;
    memset(m, 'x', total);
    static const size_t holes[] = {12288, 40960, 98304, 139264, 299008};
    for (int h = 0; h < 5; h++) {
        size_t hole = holes[h], len = hole + 8192;
        if (mprotect(m, total, PROT_READ | PROT_WRITE)) return 111;
        if (mprotect(m + hole, 4096, PROT_NONE)) return 112;
        printf("hole=%zu", hole);
        for (int how = 0; how < 3; how++) {
            int u[2], big = 4 << 20;
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, u)) return 113;
            setsockopt(u[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
            setsockopt(u[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
            fcntl(u[0], F_SETFL, O_NONBLOCK);
            struct iovec v = {m, len};
            struct msghdr msg = {.msg_iov = &v, .msg_iovlen = 1};
            long sent = how == 0   ? result(send(u[0], m, len, MSG_DONTWAIT))
                        : how == 1 ? result(sendmsg(u[0], &msg, MSG_DONTWAIT))
                                   : result(write(u[0], m, len));
            printf(" %s=%ld", how == 0 ? "send" : how == 1 ? "sendmsg" : "write", sent);
            close(u[0]);
            close(u[1]);
        }
        printf("\n");
    }
    munmap(m, total);
    return 0;
}

static int case_socket_send(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *map = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || munmap(map + 2 * page, page)) return 110;
    memset(map, 'x', 2 * page);
    char *end = map + 2 * page, *second = end - 6000, *first = end - 100;
    static char whole[8064];
    memset(whole, 'y', sizeof whole);
    int s[2], d[2], size = 4096;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, s) ||
        socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, d) ||
        setsockopt(s[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof size))
        return 111;
    long r = result(write(s[0], whole, sizeof whole));
    long got = result(read(s[1], second, sizeof whole));
    printf("read: sent=%ld got=%ld rest=%ld\n", r, got, drained(s[1]));
    printf("write: second=%ld", result(write(s[0], second, sizeof whole)));
    printf(" got=%ld", drained(s[1]));
    printf(" first=%ld", result(write(s[0], first, sizeof whole)));
    printf(" got=%ld\n", drained(s[1]));
    printf("send: second=%ld", result(send(s[0], second, sizeof whole, 0)));
    printf(" got=%ld\n", drained(s[1]));
    struct iovec two[2] = {{whole, 100}, {end - 5000, 8000}};
    printf("writev: second=%ld", result(writev(s[0], two, 2)));
    printf(" got=%ld\n", drained(s[1]));
    struct msghdr message = {.msg_iov = two, .msg_iovlen = 2};
    printf("sendmsg: second=%ld", result(sendmsg(s[0], &message, 0)));
    printf(" got=%ld\n", drained(s[1]));
    // MSG_OOB sends all but the last byte as data, then the last out of
    // band: a fault on that byte alone leaves the data sent.
    printf("oob: last=%ld", result(send(s[0], end - 100, 101, MSG_OOB)));
    printf(" got=%ld", drained(s[1]));
    printf(" only=%ld", result(send(s[0], end, 1, MSG_OOB)));
    printf(" inside=%ld", result(send(s[0], end - 100, 200, MSG_OOB)));
    printf(" got=%ld\n", drained(s[1]));
    close(s[1]);
    printf("closed: first=%ld\n", result(send(s[0], first, sizeof whole, MSG_NOSIGNAL)));
    printf("datagram: first=%ld", result(write(d[0], first, 200)));
    printf(" got=%ld\n", drained(d[1]));
    close(s[0]);
    close(d[0]);
    close(d[1]);
    munmap(map, 2 * page);
    return 0;
}

/* A datagram longer than its socket ever sends, from a buffer whose bytes
 * past the first 64 KiB cannot be read: UDP (udp_sendmsg, and IPv6's
 * __ip6_append_data), netlink (netlink_sendmsg) and AF_UNIX datagram and
 * packet sockets (unix_dgram_sendmsg) check the length before they copy a
 * byte, so each is EMSGSIZE, never EFAULT. */
static int case_datagram_size(void) {
    size_t mapped = 0x50000, readable = 0x10000, udp = 70000, big = 300000;
    char *map = mmap(NULL, mapped, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) return 110;
    memset(map, 'x', readable);
    if (mprotect(map + readable, mapped - readable, PROT_NONE)) return 111;
    struct iovec v = {map, udp};
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(9)};
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0) return 112;
    /* In a network namespace of its own: the loopback up. */
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    if (ioctl(u, SIOCGIFFLAGS, &ifr)) return 118;
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(u, SIOCSIFFLAGS, &ifr)) return 119;
    printf("udp: sendto=%ld", result(sendto(u, map, udp, 0, (struct sockaddr *)&to, sizeof to)));
    if (connect(u, (struct sockaddr *)&to, sizeof to)) return 113;
    printf(" send=%ld", result(send(u, map, udp, 0)));
    printf(" write=%ld", result(write(u, map, udp)));
    printf(" writev=%ld\n", result(writev(u, &v, 1)));
    /* Shut down for sending, EPIPE comes before the unreadable byte's
     * EFAULT. */
    if (shutdown(u, SHUT_WR)) return 117;
    printf("udp shut: send=%ld\n", result(send(u, map + readable, 8, MSG_NOSIGNAL)));
    close(u);
    struct sockaddr_in6 to6 = {.sin6_family = AF_INET6, .sin6_port = htons(9)};
    to6.sin6_addr = in6addr_loopback;
    int u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u6 < 0) return 114;
    printf("udp6: sendto=%ld\n",
           result(sendto(u6, map, udp, 0, (struct sockaddr *)&to6, sizeof to6)));
    close(u6);
    /* Past the send buffer (212992 bytes by default) less 32. */
    int n = socket(AF_NETLINK, SOCK_RAW, 0);
    if (n < 0) return 115;
    printf("netlink: send=%ld", result(send(n, map, big, 0)));
    printf(" write=%ld\n", result(write(n, map, big)));
    close(n);
    static const int kinds[] = {SOCK_DGRAM, SOCK_SEQPACKET};
    for (int i = 0; i < 2; i++) {
        int p[2];
        if (socketpair(AF_UNIX, kinds[i], 0, p)) return 116;
        printf("unix %s: send=%ld", i ? "packet" : "datagram", result(send(p[0], map, big, 0)));
        printf(" write=%ld\n", result(write(p[0], map, big)));
        close(p[0]);
        close(p[1]);
    }
    munmap(map, mapped);
    return 0;
}

/* recv(2) of each AF_UNIX kind into a buffer that runs into the page. A
 * stream copies send by send: the one the fault lands in writes its bytes
 * up to it but stays, and the call gives what came before (EFAULT for
 * none). A datagram or packet is taken: its bytes up to the fault are
 * written, and it is lost, with its descriptors. A buffer whose hole lies
 * past the data copies it all. */
static int case_recv(void) {
    char *end = edge();
    int s[2], d[2], q[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s) || socketpair(AF_UNIX, SOCK_DGRAM, 0, d) ||
        socketpair(AF_UNIX, SOCK_SEQPACKET, 0, q))
        return 110;

    send(s[0], "abcdefgh", 8, 0);
    rest(s[1], "stream one", result(recv(s[1], end - 4, 8, 0)), end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    send(s[0], "abcd", 4, 0);
    send(s[0], "efgh", 4, 0);
    rest(s[1], "stream second", result(recv(s[1], end - 6, 8, 0)), end - 6, "abcdefgh", 6);
    memset(end - 16, 0xaa, 16);
    send(s[0], "abcd", 4, 0);
    send(s[0], "efgh", 4, 0);
    rest(s[1], "stream boundary", result(recv(s[1], end - 4, 8, 0)), end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    send(s[0], "ab", 2, 0);
    rest(s[1], "stream short", result(recv(s[1], end - 4, 8, 0)), end - 4, "ab", 2);
    memset(end - 16, 0xaa, 16);
    send(s[0], "abcdefgh", 8, 0);
    rest(s[1], "stream peek", result(recv(s[1], end - 4, 8, MSG_PEEK)), end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);

    /* Two iovecs, the second in the hole; on EFAULT neither msg_namelen
     * nor msg_flags is written. */
    char head[3], name[16];
    struct iovec two[2] = {{head, sizeof head}, {end - 2, 5}};
    struct msghdr m = {.msg_name = name, .msg_namelen = 77, .msg_iov = two, .msg_iovlen = 2};
    m.msg_flags = 0x5555;
    send(s[0], "abcdefgh", 8, 0);
    long r = result(recvmsg(s[1], &m, 0));
    printf("stream iovecs=%ld head=%d tail=%d namelen=%u flags=%#x\n", r, same(head, "abc", 3),
           same(end - 2, "de", 2), m.msg_namelen, m.msg_flags);
    rest(s[1], "stream iovecs-after", 0, end, "", 0);
    memset(end - 16, 0xaa, 16);

    /* A send that passed a descriptor stays whole: nothing is installed. */
    int free_fd = lowest();
    char rights[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {"abcd", 4};
    struct msghdr out = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = rights,
                         .msg_controllen = sizeof rights};
    struct cmsghdr *c = CMSG_FIRSTHDR(&out);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &q[0], sizeof(int));
    if (sendmsg(s[0], &out, 0) != 4) return 111;
    r = result(recv(s[1], end - 2, 8, 0));
    printf("stream rights=%ld wrote=%d installed=%d\n", r, same(end - 2, "ab", 2),
           lowest() != free_fd);
    char back[CMSG_SPACE(sizeof(int))], data[8];
    struct iovec in = {data, sizeof data};
    struct msghdr again = {.msg_iov = &in, .msg_iovlen = 1, .msg_control = back,
                           .msg_controllen = sizeof back};
    r = result(recvmsg(s[1], &again, MSG_DONTWAIT));
    printf("stream rights-after=%ld data=%d controllen=%zu\n", r, same(data, "abcd", 4),
           (size_t)again.msg_controllen);
    if (again.msg_controllen) {
        int fd;
        memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&again)), sizeof fd);
        close(fd);
    }
    memset(end - 16, 0xaa, 16);

    send(d[0], "abcdefgh", 8, 0);
    send(d[0], "two", 3, 0);
    socklen_t alen = 99;
    char from[16];
    r = result(recvfrom(d[1], end - 4, 8, 0, (struct sockaddr *)from, &alen));
    printf("datagram addrlen=%u\n", alen);
    rest(d[1], "datagram one", r, end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    send(d[0], "ab", 2, 0);
    rest(d[1], "datagram short", result(recv(d[1], end - 4, 8, 0)), end - 4, "ab", 2);
    memset(end - 16, 0xaa, 16);
    send(d[0], "abcdefgh", 8, 0);
    rest(d[1], "datagram peek", result(recv(d[1], end - 4, 8, MSG_PEEK)), end - 4, "abcdefgh",
         4);
    memset(end - 16, 0xaa, 16);

    /* A datagram that passed a descriptor is lost with it. */
    free_fd = lowest();
    out.msg_controllen = sizeof rights;
    if (sendmsg(d[0], &out, 0) != 4) return 112;
    send(d[0], "two", 3, 0);
    char control[CMSG_SPACE(sizeof(int))];
    struct iovec hole = {end - 2, 8};
    struct msghdr lost = {.msg_iov = &hole, .msg_iovlen = 1, .msg_control = control,
                          .msg_controllen = sizeof control};
    r = result(recvmsg(d[1], &lost, 0));
    printf("datagram rights=%ld controllen=%zu installed=%d\n", r, (size_t)lost.msg_controllen,
           lowest() != free_fd);
    rest(d[1], "datagram rights-after", 0, end, "", 0);
    memset(end - 16, 0xaa, 16);

    send(q[0], "abcdefgh", 8, 0);
    send(q[0], "two", 3, 0);
    rest(q[1], "packet one", result(recv(q[1], end - 4, 8, 0)), end - 4, "abcdefgh", 4);
    for (int i = 0; i < 2; i++) {
        close(s[i]);
        close(d[i]);
        close(q[i]);
    }
    return 0;
}

/* recvmmsg's msg_len, put after each message is taken: one that faults
 * loses that message; after a message it becomes the pending error
 * (sk_err) and the count so far is returned, for the first it is the
 * call's EFAULT. struct mmsghdr is 64 bytes, msg_len at 56. */
static int case_recvmmsg(void) {
    char *end = edge();
    int d[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, d)) return 113;
    char bufs[2][8];
    struct iovec iov[2] = {{bufs[0], 8}, {bufs[1], 8}};
    struct mmsghdr *vec = (struct mmsghdr *)(end - 56 - sizeof(struct mmsghdr));
    for (int i = 0; i < 2; i++) {
        memset(&vec[i].msg_hdr, 0, sizeof vec[i].msg_hdr);
        vec[i].msg_hdr.msg_iov = &iov[i];
        vec[i].msg_hdr.msg_iovlen = 1;
    }
    send(d[0], "one", 3, 0);
    send(d[0], "two", 3, 0);
    send(d[0], "three", 5, 0);
    long r = result(syscall(SYS_recvmmsg, d[1], vec, 2, MSG_DONTWAIT, NULL));
    char next[8];
    long pending = result(recv(d[1], next, sizeof next, MSG_DONTWAIT));
    long after = result(recv(d[1], next, sizeof next, MSG_DONTWAIT));
    printf("recvmmsg second=%ld len=%u first=%.3s pending=%ld after=%ld next=%.*s\n", r,
           vec[0].msg_len, bufs[0], pending, after, after > 0 ? (int)after : 0, next);

    struct mmsghdr *first = (struct mmsghdr *)(end - 56);
    memset(&first->msg_hdr, 0, sizeof first->msg_hdr);
    first->msg_hdr.msg_iov = &iov[0];
    first->msg_hdr.msg_iovlen = 1;
    send(d[0], "one", 3, 0);
    send(d[0], "two", 3, 0);
    r = result(syscall(SYS_recvmmsg, d[1], first, 2, MSG_DONTWAIT, NULL));
    after = result(recv(d[1], next, sizeof next, MSG_DONTWAIT));
    printf("recvmmsg first=%ld after=%ld next=%.*s\n", r, after, after > 0 ? (int)after : 0,
           next);
    close(d[0]);
    close(d[1]);
    return 0;
}

/* socketpair as __sys_socketpair: flags (EINVAL), both descriptors
 * (EMFILE), then the sockets and each number stored (EFAULT). What a failure
 * of the sockets leaves in sv, and which comes first with one that cannot be
 * written, is left out: Linux 7.0 stores the numbers before it makes the
 * sockets, and master (65734bbe4a9f), which the emulator follows, after. */
static int case_socketpair(void) {
    char *end = edge();
    int first = lowest();
    long half = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, end - 4));
    printf("socketpair half=%ld wrote=%d next-free=%d\n", half, same(end - 4, &first, 4),
           lowest() == first);
    memset(end - 4, 0xaa, 4);
    long straddle = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, end - 2));
    printf("socketpair straddle=%ld untouched=%d\n", straddle, untouched(end - 2, 2));
    long flags_gone = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM | 0x100, 0, end));
    printf("socketpair to-unmapped flags=%ld\n", flags_gone);
    /* A family whose sockets have no pairs. In a
     * network namespace of its own, where AF_INET sockets can be made. */
    int sv[2] = {-1, -1};
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWNET)) _exit(108);
        long inet = result(syscall(SYS_socketpair, AF_INET, SOCK_STREAM, 0, sv));
        printf("socketpair inet=%ld next-free=%d\n", inet, lowest() == first);
        fflush(stdout);
        _exit(0);
    }
    int status;
    if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 109;
    long family = result(syscall(SYS_socketpair, 200, SOCK_STREAM, 0, sv));
    long no_protocol = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 7, sv));
    long type = result(syscall(SYS_socketpair, AF_UNIX, 9, 0, sv));
    printf("socketpair family=%ld protocol=%ld type=%ld next-free=%d\n", family, no_protocol, type,
           lowest() == first);
    long protocol = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 1, sv));
    if (protocol == 0) close(sv[0]), close(sv[1]);
    long raw = result(syscall(SYS_socketpair, AF_UNIX, SOCK_RAW, 0, sv));
    int kind = -1;
    socklen_t len = sizeof kind;
    if (raw == 0) {
        getsockopt(sv[0], SOL_SOCKET, SO_TYPE, &kind, &len);
        close(sv[0]);
        close(sv[1]);
    }
    printf("socketpair pf-unix=%ld raw=%ld raw-type=%d\n", protocol, raw, kind);
    /* One descriptor free: EMFILE before the numbers' EFAULT. */
    struct rlimit was;
    if (getrlimit(RLIMIT_NOFILE, &was)) return 105;
    struct rlimit one = {first + 1, was.rlim_max};
    if (setrlimit(RLIMIT_NOFILE, &one)) return 106;
    long limited = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, end));
    long limited_flags = result(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM | 0x100, 0, end));
    if (setrlimit(RLIMIT_NOFILE, &was)) return 107;
    printf("socketpair one-free=%ld one-free-flags=%ld next-free=%d\n", limited, limited_flags,
           lowest() == first);
    return 0;
}

/* A writable page followed by a read-only one, both filled with 0xaa, and
 * the read-only one starting with `head`: returns the end of the writable
 * one. A call that reads its argument there before writing it back faults
 * only on the write. */
static char *read_only_edge(const void *head, size_t n) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) exit(80);
    memset(two, 0xaa, 2 * page);
    memcpy(two + page, head, n);
    if (mprotect(two + page, page, PROT_READ)) exit(80);
    return two + page;
}

/* Whether the n bytes at p are all 0. */
static int zeros(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i]) return 0;
    return 1;
}

/* Structs that run into an unmapped page: one copy_to_user writes the
 * part before it (put_timespec64, put_itimerval, rt_sigaction's,
 * sigaltstack's, timerfd's, recvmmsg's and select's timeouts), while
 * put_user writes each field whole or not at all (gettimeofday's timeval,
 * time, getcpu). */
static int case_structs(void) {
    char *end = edge();
    long monotonic = result(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, end - 8));
    int seconds = !untouched(end - 8, 8);
    long resolution = result(syscall(SYS_clock_getres, CLOCK_MONOTONIC, end - 8));
    printf("clock_gettime part=%ld wrote=%d clock_getres part=%ld zero=%d\n", monotonic,
           seconds, resolution, zeros(end - 8, 8));
    memset(end - 16, 0xaa, 16);
    long get = result(syscall(SYS_getitimer, ITIMER_VIRTUAL, end - 16));
    int interval = zeros(end - 16, 16);
    struct itimerval set = {{0, 0}, {100, 0}}, now;
    memset(end - 16, 0xaa, 16);
    long swapped = result(syscall(SYS_setitimer, ITIMER_VIRTUAL, &set, end - 16));
    getitimer(ITIMER_VIRTUAL, &now);
    printf("getitimer part=%ld interval=%d setitimer part=%ld wrote=%d armed=%d\n", get,
           interval, swapped, zeros(end - 16, 16), now.it_value.tv_sec > 0);
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_VIRTUAL, &off, NULL);
    timer_t timer;
    struct sigevent none = {.sigev_notify = SIGEV_NONE};
    if (timer_create(CLOCK_MONOTONIC, &none, &timer)) return 110;
    memset(end - 16, 0xaa, 16);
    long timer_get = result(syscall(SYS_timer_gettime, timer, end - 16));
    int timer_interval = zeros(end - 16, 16);
    struct itimerspec spec = {{0, 0}, {100, 0}}, held;
    memset(end - 16, 0xaa, 16);
    long timer_set = result(syscall(SYS_timer_settime, timer, 0, &spec, end - 16));
    timer_gettime(timer, &held);
    printf("timer_gettime part=%ld interval=%d timer_settime part=%ld wrote=%d armed=%d\n",
           timer_get, timer_interval, timer_set, zeros(end - 16, 16), held.it_value.tv_sec > 0);
    timer_delete(timer);
    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (tfd < 0) return 111;
    memset(end - 16, 0xaa, 16);
    long fd_get = result(syscall(SYS_timerfd_gettime, tfd, end - 16));
    printf("timerfd_gettime part=%ld interval=%d\n", fd_get, zeros(end - 16, 16));
    close(tfd);
    /* The old action's handler and flags (SIG_DFL, none), then the fault. */
    memset(end - 16, 0xaa, 16);
    long action = result(syscall(SYS_rt_sigaction, SIGUSR1, NULL, end - 16, 8L));
    memset(end - 8, 0xaa, 8);
    long stack = result(syscall(SYS_sigaltstack, NULL, end - 8));
    printf("rt_sigaction part=%ld wrote=%d sigaltstack part=%ld wrote=%d\n", action,
           zeros(end - 16, 16), stack, zeros(end - 8, 8));
    /* tv_sec fits, tv_usec does not: only tv_sec is written. */
    memset(end - 12, 0xaa, 12);
    long tod = result(syscall(SYS_gettimeofday, end - 12, NULL));
    int tod_sec = !untouched(end - 12, 8), tod_usec = untouched(end - 4, 4);
    memset(end - 4, 0xaa, 4);
    long zone = result(syscall(SYS_gettimeofday, NULL, end - 4));
    printf("gettimeofday part=%ld sec=%d usec-untouched=%d tz part=%ld wrote=%d\n", tod, tod_sec,
           tod_usec, zone, zeros(end - 4, 4));
    memset(end - 4, 0xaa, 4);
    long seconds_t = result(syscall(SYS_time, end - 4));
    memset(end - 8, 0xaa, 8);
    long where = result(syscall(SYS_getcpu, end - 2, end - 8, NULL));
    printf("time part=%d untouched=%d getcpu part=%ld cpu-untouched=%d node=%d\n",
           seconds_t == -EFAULT, untouched(end - 4, 4), where, untouched(end - 2, 2),
           zeros(end - 8, 4));
    /* Timeouts read in full, written back up to the read-only page. */
    long usec = 0;
    char *ro = read_only_edge(&usec, sizeof usec);
    long one = 1;
    memcpy(ro - 8, &one, 8);
    /* A select that waits its whole second out writes back 0 seconds,
     * whatever the clock: tv_sec in the writable page, then the fault. */
    int sv[2];
    if (pipe(sv)) return 112;
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(sv[0], &readable);
    long ready = result(syscall(SYS_select, sv[0] + 1, &readable, NULL, NULL, ro - 8));
    long left;
    memcpy(&left, ro - 8, 8);
    printf("select ready=%ld sec=%ld\n", ready, left);
    close(sv[0]);
    close(sv[1]);
    /* recvmmsg's remaining time depends on the clock, so only the fault
     * of its write is shown. */
    memcpy(ro - 8, &one, 8);
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) || send(sv[0], "y", 1, 0) != 1) return 113;
    char data[4];
    struct iovec iov = {data, sizeof data};
    struct mmsghdr message = {.msg_hdr = {.msg_iov = &iov, .msg_iovlen = 1}};
    long got = result(syscall(SYS_recvmmsg, sv[1], &message, 1L, 0L, ro - 8));
    printf("recvmmsg part=%ld\n", got);
    close(sv[0]);
    close(sv[1]);
    return 0;
}
/* getsockopt of an inet socket into room that ends `at` bytes in: what it
 * gives, how many bytes of the whole value it wrote and *optlen after. The
 * socket level (sk_getsockopt) writes the value and then the length; IP,
 * IPv6, TCP and UDP write the length first. */
static void inet_option(int fd, int level, int name, socklen_t given, int at,
                        const char *label) {
    char full[64];
    socklen_t whole = given;
    if (getsockopt(fd, level, name, full, &whole)) printf("inet %s full=%d\n", label, -errno);
    char *end = edge();
    socklen_t len = given;
    long r = result(getsockopt(fd, level, name, end - at, &len));
    printf("inet %s=%ld wrote=%d len=%u\n", label, r, same(end - at, full, at), len);
}

/* The drops /proc/net/udp shows for the IPv4 socket on `port`. */
static long udp_drops(int port) {
    FILE *f = fopen("/proc/net/udp", "r");
    if (!f) return -2;
    char line[512];
    long drops = -1;
    if (!fgets(line, sizeof line, f)) line[0] = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned local;
        if (sscanf(line, "%*d: %*x:%x", &local) != 1 || (int)local != port) continue;
        /* The last field; the line is padded with spaces. */
        char *field = NULL;
        for (char *t = strtok(line, " \n"); t; t = strtok(NULL, " \n")) field = t;
        if (field) drops = strtol(field, NULL, 10);
    }
    fclose(f);
    return drops;
}

/* Waits until fd has something to read. */
static void readable(int fd) {
    struct pollfd p = {fd, POLLIN, 0};
    poll(&p, 1, 2000);
}

static int inet_rows(void) {
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    int u = socket(AF_INET, SOCK_DGRAM, 0), t = socket(AF_INET, SOCK_STREAM, 0),
        six = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u < 0 || t < 0 || six < 0) return 120;
    if (ioctl(u, SIOCGIFFLAGS, &ifr)) return 121;
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(u, SIOCSIFFLAGS, &ifr)) return 122;

    int on = 1;
    struct timeval tv = {1, 500000};
    if (setsockopt(u, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) ||
        setsockopt(t, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on) ||
        setsockopt(six, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on))
        return 123;
    inet_option(u, SOL_SOCKET, SO_TYPE, 4, 2, "socket-type");
    inet_option(u, SOL_SOCKET, SO_RCVTIMEO, sizeof tv, 8, "socket-rcvtimeo");
    inet_option(u, IPPROTO_IP, IP_MULTICAST_TTL, 8, 2, "ip-multicast-ttl");
    inet_option(t, IPPROTO_TCP, TCP_NODELAY, 8, 2, "tcp-nodelay");
    inet_option(t, IPPROTO_TCP, TCP_INFO, 16, 8, "tcp-info");
    inet_option(six, IPPROTO_IPV6, IPV6_V6ONLY, 8, 2, "ipv6-v6only");
    /* A length that cannot be written back: IP's is written first, so no
     * value comes; the socket level's last, after the value. */
    long page = sysconf(_SC_PAGESIZE);
    socklen_t *held = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (held == MAP_FAILED) return 124;
    *held = 4;
    if (mprotect(held, page, PROT_READ)) return 125;
    int value = -1;
    long r = result(getsockopt(u, IPPROTO_IP, IP_MULTICAST_TTL, &value, held));
    printf("inet ip-multicast-ttl-len-readonly=%ld value=%d\n", r, value);
    value = -1;
    r = result(getsockopt(u, SOL_SOCKET, SO_TYPE, &value, held));
    printf("inet socket-type-len-readonly=%ld value=%d\n", r, value);

    /* UDP: a datagram that runs into the page is taken and counted as a
     * drop, with its bytes up to the fault written; a peek leaves it. */
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t alen = sizeof at;
    int from = socket(AF_INET, SOCK_DGRAM, 0);
    if (bind(u, (struct sockaddr *)&at, sizeof at) ||
        getsockname(u, (struct sockaddr *)&at, &alen))
        return 126;
    int port = ntohs(at.sin_port);
    /* An address that runs into the page: as move_addr_to_user, the whole
     * length goes back first, then its bytes up to the fault. */
    char *end = edge();
    socklen_t given = 32;
    r = result(getsockname(u, (struct sockaddr *)(end - 6), &given));
    printf("inet getsockname=%ld wrote=%d len=%u\n", r, same(end - 6, &at, 6), given);
    memset(end - 16, 0xaa, 16);
    char data[8];
    sendto(from, "addr", 4, 0, (struct sockaddr *)&at, sizeof at);
    readable(u);
    given = 32;
    /* The sender's name: its port, at the loopback address it sent from. */
    struct sockaddr_in sender;
    socklen_t slen = sizeof sender;
    getsockname(from, (struct sockaddr *)&sender, &slen);
    sender.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    r = result(recvfrom(u, data, sizeof data, 0, (struct sockaddr *)(end - 6), &given));
    printf("udp address=%ld wrote=%d len=%u\n", r, same(end - 6, &sender, 6), given);
    memset(end - 16, 0xaa, 16);
    sendto(from, "abcdefgh", 8, 0, (struct sockaddr *)&at, sizeof at);
    sendto(from, "two", 3, 0, (struct sockaddr *)&at, sizeof at);
    readable(u);
    r = result(recv(u, end - 4, 8, 0));
    printf("udp drops=%ld\n", udp_drops(port));
    rest(u, "udp one", r, end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    sendto(from, "abcdefgh", 8, 0, (struct sockaddr *)&at, sizeof at);
    readable(u);
    r = result(recv(u, end - 4, 8, MSG_PEEK));
    printf("udp peek-drops=%ld\n", udp_drops(port));
    rest(u, "udp peek", r, end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    sendto(from, "ab", 2, 0, (struct sockaddr *)&at, sizeof at);
    readable(u);
    rest(u, "udp short", result(recv(u, end - 4, 8, 0)), end - 4, "ab", 2);
    memset(end - 16, 0xaa, 16);
    /* recvmsg: on EFAULT neither msg_namelen nor msg_flags is written. */
    char head[3], name[32];
    struct iovec two[2] = {{head, sizeof head}, {end - 2, 5}};
    struct msghdr m = {.msg_name = name, .msg_namelen = 77, .msg_iov = two, .msg_iovlen = 2};
    m.msg_flags = 0x5555;
    sendto(from, "abcdefgh", 8, 0, (struct sockaddr *)&at, sizeof at);
    readable(u);
    r = result(recvmsg(u, &m, 0));
    printf("udp iovecs=%ld head=%d tail=%d namelen=%u flags=%#x\n", r, same(head, "abc", 3),
           same(end - 2, "de", 2), m.msg_namelen, m.msg_flags);
    memset(end - 16, 0xaa, 16);

    /* TCP: data the copy faults in stays, with its bytes up to the fault
     * written; a buffer whose hole lies past the data copies it all. */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    at.sin_port = 0;
    alen = sizeof at;
    if (bind(listener, (struct sockaddr *)&at, sizeof at) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&at, &alen) ||
        connect(t, (struct sockaddr *)&at, sizeof at))
        return 127;
    int peer = accept(listener, NULL, NULL);
    if (peer < 0) return 128;
    send(t, "abcdefgh", 8, 0);
    readable(peer);
    rest(peer, "tcp one", result(recv(peer, end - 4, 8, 0)), end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    send(t, "abcdefgh", 8, 0);
    readable(peer);
    rest(peer, "tcp peek", result(recv(peer, end - 4, 8, MSG_PEEK)), end - 4, "abcdefgh", 4);
    memset(end - 16, 0xaa, 16);
    send(t, "ab", 2, 0);
    readable(peer);
    rest(peer, "tcp short", result(recv(peer, end - 4, 8, 0)), end - 4, "ab", 2);
    return 0;
}

/* This namespace's UDP counters, by the datagram's IP version: those read
 * (InDatagrams) and those dropped (InErrors). */
static void udp_counts(const char *label) {
    long in[2] = {-1, -1}, errors[2] = {-1, -1};
    char line[512];
    FILE *f = fopen("/proc/net/snmp", "r");
    while (f && fgets(line, sizeof line, f)) sscanf(line, "Udp: %ld %*d %ld", &in[0], &errors[0]);
    if (f) fclose(f);
    f = fopen("/proc/net/snmp6", "r");
    while (f && fgets(line, sizeof line, f)) {
        sscanf(line, "Udp6InDatagrams %ld", &in[1]);
        sscanf(line, "Udp6InErrors %ld", &errors[1]);
    }
    if (f) fclose(f);
    printf("%s counts v4=%ld errors=%ld v6=%ld errors=%ld\n", label, in[0], errors[0], in[1],
           errors[1]);
}

/* read and readv of UDP and TCP sockets into buffers that run into the
 * page: their recvmsg, which fails only where the data reaches it. */
static int inet_read_rows(void) {
    struct ifreq ifr = {0};
    strcpy(ifr.ifr_name, "lo");
    char *end = edge(), head[3];
    struct iovec two[2] = {{head, sizeof head}, {end - 2, 5}};
    int from4 = socket(AF_INET, SOCK_DGRAM, 0), from6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (from4 < 0 || from6 < 0 || ioctl(from4, SIOCGIFFLAGS, &ifr)) return 120;
    ifr.ifr_flags |= IFF_UP;
    if (ioctl(from4, SIOCSIFFLAGS, &ifr)) return 121;
    struct sockaddr_in at4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 at6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    /* An IPv4 socket, and an IPv6 one that takes IPv4's datagrams too. */
    int u = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int dual = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK, 0), off = 0;
    struct sockaddr_in6 any = {.sin6_family = AF_INET6};
    socklen_t len4 = sizeof at4, len6 = sizeof any;
    if (bind(u, (struct sockaddr *)&at4, sizeof at4) ||
        getsockname(u, (struct sockaddr *)&at4, &len4) ||
        setsockopt(dual, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off) ||
        bind(dual, (struct sockaddr *)&any, sizeof any) ||
        getsockname(dual, (struct sockaddr *)&any, &len6))
        return 122;
    at6.sin6_port = any.sin6_port;
    struct sockaddr_in mapped = at4;
    mapped.sin_port = any.sin6_port;
    const struct {
        const char *label;
        int to, from;
        struct sockaddr *at;
        socklen_t len;
    } rows[] = {
        {"udp4", u, from4, (struct sockaddr *)&at4, sizeof at4},
        {"udp6", dual, from6, (struct sockaddr *)&at6, sizeof at6},
        {"mapped", dual, from4, (struct sockaddr *)&mapped, sizeof mapped},
    };
    for (int i = 0; i < 3; i++) {
        int to = rows[i].to;
        /* Nothing has come: no fault. */
        printf("%s empty=%ld\n", rows[i].label, result(read(to, end, 8)));
        static const char *const sent[] = {"abcdefgh", "ab", ""};
        for (int j = 0; j < 3; j++) {
            size_t n = strlen(sent[j]);
            memset(end - 16, 0xaa, 16);
            if (sendto(rows[i].from, sent[j], n, 0, rows[i].at, rows[i].len) != (ssize_t)n) return 123;
            readable(to);
            long r = result(read(to, end - 4, 8));
            printf("%s read sent=%zu got=%ld wrote=%d", rows[i].label, n, r,
                   same(end - 4, sent[j], (int)(n < 4 ? n : 4)));
            printf(" next=%ld\n", result(read(to, head, sizeof head)));
        }
        udp_counts(rows[i].label);
        for (int j = 0; j < 2; j++) {
            size_t n = strlen(sent[j]);
            memset(end - 16, 0xaa, 16);
            if (sendto(rows[i].from, sent[j], n, 0, rows[i].at, rows[i].len) != (ssize_t)n) return 124;
            readable(to);
            long r = result(readv(to, two, 2));
            printf("%s readv sent=%zu got=%ld tail=%d", rows[i].label, n, r, same(end - 2, "de", 2));
            printf(" next=%ld\n", result(read(to, head, sizeof head)));
        }
        /* A peek counts nothing, and recv and recvmsg count as read does. */
        if (sendto(rows[i].from, "abcdefgh", 8, 0, rows[i].at, rows[i].len) != 8) return 125;
        readable(to);
        printf("%s peek=%ld\n", rows[i].label, result(recv(to, end - 4, 8, MSG_PEEK)));
        udp_counts(rows[i].label);
        printf("%s recv=%ld\n", rows[i].label, result(recv(to, end - 4, 8, 0)));
        udp_counts(rows[i].label);
    }

    /* TCP keeps the data a read faults in. */
    int listener = socket(AF_INET, SOCK_STREAM, 0), t = socket(AF_INET, SOCK_STREAM, 0);
    at4.sin_port = 0;
    if (bind(listener, (struct sockaddr *)&at4, sizeof at4) || listen(listener, 1) ||
        getsockname(listener, (struct sockaddr *)&at4, &len4) ||
        connect(t, (struct sockaddr *)&at4, sizeof at4))
        return 126;
    int peer = accept4(listener, NULL, NULL, SOCK_NONBLOCK);
    if (peer < 0) return 127;
    printf("tcp empty=%ld\n", result(read(peer, end, 8)));
    memset(end - 16, 0xaa, 16);
    send(t, "abcdefgh", 8, 0);
    readable(peer);
    long r = result(read(peer, end - 4, 8));
    printf("tcp read=%ld wrote=%d\n", r, same(end - 4, "abcd", 4));
    memset(end - 16, 0xaa, 16);
    r = result(readv(peer, two, 2));
    printf("tcp readv=%ld tail=%d", r, same(end - 2, "de", 2));
    char all[16];
    printf(" kept=%ld\n", result(read(peer, all, sizeof all)));
    send(t, "abcd", 4, 0);
    readable(peer);
    printf("tcp short=%ld\n", result(readv(peer, two, 2)));
    shutdown(t, SHUT_WR);
    readable(peer);
    printf("tcp end=%ld\n", result(read(peer, end, 8)));
    return 0;
}

/* The rows of `rows`, in a network namespace of a child's own. */
static int in_own_network(int (*rows)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWNET)) _exit(119);
        int code = rows();
        fflush(stdout);
        _exit(code);
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return 118;
    return WEXITSTATUS(status);
}

/* A child that exits with code at once. */
static pid_t exiting(int code) {
    pid_t pid = fork();
    if (pid == 0) _exit(code);
    if (pid < 0) exit(114);
    return pid;
}

/* Process and credential structs that run into an unmapped page:
 * prlimit's old limits, the rusage of wait4 and waitid and capget's sets
 * are one copy_to_user each, written up to the page; wait4's status,
 * waitid's siginfo fields, get_robust_list, getresuid and getgroups put
 * each field whole or not at all, in order. */
static int case_ids(void) {
    char *end = edge();
    long limits = result(syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, NULL, end - 8));
    int soft = !untouched(end - 8, 8);
    memset(end - 4, 0xaa, 4);
    long old_limits = result(syscall(SYS_getrlimit, RLIMIT_NOFILE, end - 4));
    printf("prlimit part=%ld wrote=%d getrlimit part=%ld wrote=%d\n", limits, soft, old_limits,
           !untouched(end - 4, 4));
    /* The status straddles the page: the child is reaped all the same. */
    pid_t child = exiting(3);
    memset(end - 2, 0xaa, 2);
    long status_gone = result(syscall(SYS_wait4, child, end - 2, 0, NULL));
    int status_untouched = untouched(end - 2, 2);
    long again = result(syscall(SYS_wait4, child, NULL, 0, NULL));
    printf("wait4 status=%ld untouched=%d again=%ld\n", status_gone, status_untouched, again);
    /* The rusage runs into it: ru_utime comes, after the status. */
    child = exiting(4);
    int status = 0;
    memset(end - 16, 0xaa, 16);
    long usage = result(syscall(SYS_wait4, child, &status, 0, end - 16));
    printf("wait4 rusage=%ld utime=%d status=%d\n", usage, !untouched(end - 16, 16),
           WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    /* waitid's fields, each in turn up to si_uid at the page; the four
     * bytes after si_code are left as they were. */
    child = exiting(5);
    memset(end - 20, 0xaa, 20);
    long fields = result(syscall(SYS_waitid, P_PID, child, end - 20, WEXITED, NULL));
    int signo, error, code, pid_seen;
    memcpy(&signo, end - 20, 4);
    memcpy(&error, end - 16, 4);
    memcpy(&code, end - 12, 4);
    memcpy(&pid_seen, end - 4, 4);
    printf("waitid fields=%ld signo=%d errno=%d code=%d gap-untouched=%d pid=%d reaped=%d\n",
           fields, signo, error, code, untouched(end - 8, 4), pid_seen == child,
           result(syscall(SYS_waitid, P_PID, child, NULL, WEXITED | WNOHANG, NULL)) == -ECHILD);
    /* Its rusage comes first: when it faults, the siginfo is not written. */
    child = exiting(6);
    char info[128];
    memset(info, 0xaa, sizeof info);
    long info_usage = result(syscall(SYS_waitid, P_PID, child, info, WEXITED, end - 16));
    printf("waitid rusage=%ld info-untouched=%d\n", info_usage, untouched(info, sizeof info));
    /* get_robust_list: the length, then the head, which straddles. */
    long length = 0;
    memset(end - 4, 0xaa, 4);
    long robust = result(syscall(SYS_get_robust_list, 0, end - 4, &length));
    printf("get_robust_list part=%ld len=%ld head-untouched=%d\n", robust, length,
           untouched(end - 4, 4));
    /* getresuid: the real ID, then the effective one straddles, and the
     * saved one is not written. */
    unsigned real = 0xaaaaaaaa, saved = 0xaaaaaaaa;
    memset(end - 2, 0xaa, 2);
    long ids = result(syscall(SYS_getresuid, &real, end - 2, &saved));
    printf("getresuid part=%ld real=%d effective-untouched=%d saved-untouched=%d\n", ids,
           real != 0xaaaaaaaa, untouched(end - 2, 2), saved == 0xaaaaaaaa);
    /* capget's two sets, cut inside the first: its effective and
     * permitted words come, the rest does not. */
    struct {
        unsigned version;
        int pid;
    } header = {0x20080522, 0};
    memset(end - 8, 0xaa, 8);
    long caps = result(syscall(SYS_capget, &header, end - 8));
    printf("capget part=%ld wrote=%d\n", caps, !untouched(end - 8, 8));
    /* getgroups: a put_user for each group, the first in the page and the
     * second straddling it. */
    fflush(stdout);
    child = fork();
    if (child == 0) {
        gid_t two[2] = {1, 2};
        if (setgroups(2, two)) _exit(115);
        memset(end - 6, 0xaa, 6);
        long groups = result(syscall(SYS_getgroups, 2, end - 6));
        gid_t first;
        memcpy(&first, end - 6, 4);
        printf("getgroups part=%ld first=%u second-untouched=%d\n", groups, first,
               untouched(end - 2, 2));
        fflush(stdout);
        _exit(0);
    }
    if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 116;
    return 0;
}

/* A pseudo-terminal's and a file's structs that run into an unmapped
 * page: the termios, termio, winsize and f_owner_ex are one copy_to_user
 * each, written up to the page; an int is one put_user, whole or not at
 * all. */
static int case_tty(void) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) return 117;
    char *end = edge();
    long termios = result(ioctl(master, 0x5401, end - 8)); /* TCGETS */
    int termios_flags = !untouched(end - 8, 8);
    memset(end - 8, 0xaa, 8);
    long termios2 = result(ioctl(master, 0x802c542a, end - 8)); /* TCGETS2 */
    int termios2_flags = !untouched(end - 8, 8);
    memset(end - 8, 0xaa, 8);
    long termio = result(ioctl(master, 0x5405, end - 8)); /* TCGETA */
    printf("tcgets part=%ld wrote=%d tcgets2 part=%ld wrote=%d tcgeta part=%ld wrote=%d\n",
           termios, termios_flags, termios2, termios2_flags, termio, !untouched(end - 8, 8));
    /* Rows and columns in the page, the pixel sizes past it. */
    unsigned short size[4] = {24, 80, 1, 2};
    if (ioctl(master, 0x5414, size)) return 118; /* TIOCSWINSZ */
    memset(end - 4, 0xaa, 4);
    long window = result(ioctl(master, 0x5413, end - 4)); /* TIOCGWINSZ */
    printf("tiocgwinsz part=%ld wrote=%d\n", window, !memcmp(end - 4, size, 4));
    /* The locked termios, all clear, from its flags. */
    memset(end - 8, 0xaa, 8);
    long locked = result(ioctl(master, 0x5456, end - 8)); /* TIOCGLCKTRMIOS */
    printf("tiocglcktrmios part=%ld zero=%d\n", locked, zeros(end - 8, 8));
    /* The pty's number straddles the page: it is not written. */
    memset(end - 2, 0xaa, 2);
    long number = result(ioctl(master, 0x80045430, end - 2)); /* TIOCGPTN */
    printf("tiocgptn part=%ld untouched=%d\n", number, untouched(end - 2, 2));
    close(master);
    /* F_GETOWN_EX of a file with no owner: its type, 0, then the fault. */
    int fds[2];
    if (pipe(fds)) return 119;
    memset(end - 4, 0xaa, 4);
    long owner = result(fcntl(fds[0], 16, end - 4)); /* F_GETOWN_EX */
    printf("f_getown_ex part=%ld zero=%d\n", owner, zeros(end - 4, 4));
    close(fds[0]);
    close(fds[1]);
    return 0;
}

/* The rest of the system calls' structs that run into an unmapped page:
 * one copy_to_user each, written up to the page (getrusage, times,
 * sysinfo, uname, the sched_* getters, the old signal mask, the pending
 * set, sigtimedwait's siginfo, adjtimex, timer_create's ID, mincore's
 * vector, modify_ldt's read), and arch_prctl's base, a put_user, whole or
 * not at all. */
static int case_sys(void) {
    char *end = edge();
    long usage = result(syscall(SYS_getrusage, RUSAGE_SELF, end - 16));
    int utime = !untouched(end - 16, 16);
    memset(end - 8, 0xaa, 8);
    long ticks = result(syscall(SYS_times, end - 8));
    int tms = !untouched(end - 8, 8);
    memset(end - 8, 0xaa, 8);
    long info = result(syscall(SYS_sysinfo, end - 8));
    int uptime = !untouched(end - 8, 8);
    long name = result(syscall(SYS_uname, end - 8));
    printf("getrusage part=%ld wrote=%d times part=%ld wrote=%d sysinfo part=%ld wrote=%d "
           "uname part=%ld sysname=%d\n",
           usage, utime, ticks, tms, info, uptime, name, !memcmp(end - 8, "Linux\0\0\0", 8));
    memset(end - 2, 0xaa, 2);
    long param = result(syscall(SYS_sched_getparam, 0, end - 2));
    int priority = zeros(end - 2, 2);
    memset(end - 8, 0xaa, 8);
    long attr = result(syscall(SYS_sched_getattr, 0, end - 8, 56, 0));
    unsigned size;
    memcpy(&size, end - 8, 4);
    printf("sched_getparam part=%ld zero=%d sched_getattr part=%ld size=%u policy=%d\n", param,
           priority, attr, size, zeros(end - 4, 4));
    /* A larger buffer's tail is cleared first: when it faults, the
     * structure is not written. */
    memset(end - 60, 0xaa, 60);
    long tail = result(syscall(SYS_sched_getattr, 0, end - 60, 64, 0));
    printf("sched_getattr tail=%ld struct-untouched=%d tail-zero=%d\n", tail,
           untouched(end - 60, 56), zeros(end - 4, 4));
    memset(end - 8, 0xaa, 8);
    long interval = result(syscall(SYS_sched_rr_get_interval, 0, end - 8));
    int interval_sec = zeros(end - 8, 8);
    memset(end - 4, 0xaa, 4);
    long affinity = result(syscall(SYS_sched_getaffinity, 0, 8, end - 4));
    printf("sched_rr_get_interval part=%ld zero=%d sched_getaffinity part=%ld wrote=%d\n",
           interval, interval_sec, affinity, !untouched(end - 4, 4));
    /* The old mask and the pending set: nothing blocked or pending. */
    memset(end - 4, 0xaa, 4);
    long mask = result(syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, end - 4, 8));
    int mask_zero = zeros(end - 4, 4);
    memset(end - 4, 0xaa, 4);
    long pending = result(syscall(SYS_rt_sigpending, end - 4, 8));
    printf("rt_sigprocmask part=%ld zero=%d rt_sigpending part=%ld zero=%d\n", mask, mask_zero,
           pending, zeros(end - 4, 4));
    /* sigtimedwait takes the signal, then its siginfo faults. */
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, NULL);
    raise(SIGUSR1);
    memset(end - 16, 0xaa, 16);
    long waited = result(syscall(SYS_rt_sigtimedwait, &usr1, end - 16, NULL, 8));
    int signo;
    memcpy(&signo, end - 16, 4);
    sigset_t left;
    sigpending(&left);
    printf("rt_sigtimedwait part=%ld signo=%d taken=%d\n", waited, signo,
           !sigismember(&left, SIGUSR1));
    sigprocmask(SIG_UNBLOCK, &usr1, NULL);
    /* adjtimex reads its timex whole, then writes it back up to the
     * read-only page: modes and offset in the writable one. */
    static const char none[256];
    char *ro = read_only_edge(none, sizeof none);
    memset(ro - 16, 0, 8);
    memset(ro - 8, 0x11, 8);
    long adjust = result(syscall(SYS_adjtimex, ro - 16));
    static const char filled[8] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11};
    int offset_written = memcmp(ro - 8, filled, 8) != 0;
    memset(ro - 16, 0, 8);
    memset(ro - 8, 0x11, 8);
    long clock_adjust = result(syscall(SYS_clock_adjtime, CLOCK_REALTIME, ro - 16));
    int clock_offset = memcmp(ro - 8, filled, 8) != 0;
    printf("adjtimex part=%ld offset=%d clock_adjtime part=%ld offset=%d\n", adjust,
           offset_written, clock_adjust, clock_offset);
    /* timer_create's ID straddles the page: its first half comes. */
    struct sigevent quiet = {.sigev_notify = SIGEV_NONE};
    memset(end - 2, 0xaa, 2);
    long created = result(syscall(SYS_timer_create, CLOCK_MONOTONIC, &quiet, end - 2));
    printf("timer_create part=%ld wrote=%d\n", created, !untouched(end - 2, 2));
    /* mincore's vector of two pages: the first byte in the page. */
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) return 120;
    two[0] = two[page] = 1;
    end[-1] = (char)0xaa;
    long core = result(syscall(SYS_mincore, two, 2 * page, end - 1));
    printf("mincore part=%ld first=%d\n", core, end[-1] == 1);
    /* modify_ldt's read: an entry set, then read into the page's end. */
    struct {
        unsigned entry, base, limit, flags;
    } desc = {0, 0, 0xfff, 0x51}; /* seg_32bit, limit_in_pages, useable */
    if (syscall(SYS_modify_ldt, 1, &desc, sizeof desc)) return 121;
    memset(end - 8, 0xaa, 8);
    long ldt = result(syscall(SYS_modify_ldt, 0, end - 8, 16));
    printf("modify_ldt read=%ld wrote=%d\n", ldt, !untouched(end - 8, 8));
    /* arch_prctl's base is one put_user: straddling, it is not written. */
    memset(end - 4, 0xaa, 4);
    long base = result(syscall(SYS_arch_prctl, 0x1003, end - 4)); /* ARCH_GET_FS */
    printf("arch_prctl part=%ld untouched=%d\n", base, untouched(end - 4, 4));
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "copy-out-getdents")) return case_getdents();
    if (!strcmp(mode, "copy-out-getrandom")) return case_getrandom();
    if (!strcmp(mode, "copy-out-getsockopt")) return case_getsockopt();
    if (!strcmp(mode, "copy-out-ids")) return case_ids();
    if (!strcmp(mode, "copy-out-read")) return case_read();
    if (!strcmp(mode, "copy-out-readlink")) return case_readlink();
    if (!strcmp(mode, "copy-out-recv")) return case_recv();
    if (!strcmp(mode, "copy-out-recvmmsg")) return case_recvmmsg();
    if (!strcmp(mode, "copy-out-recvmsg")) return case_recvmsg();
    if (!strcmp(mode, "copy-out-socket-read")) return case_socket_read();
    if (!strcmp(mode, "copy-out-datagram-size")) return in_own_network(case_datagram_size);
    if (!strcmp(mode, "copy-out-socket-send")) return case_socket_send();
    if (!strcmp(mode, "copy-out-stream-parts")) return case_stream_parts();
    if (!strcmp(mode, "copy-out-socketpair")) return case_socketpair();
    if (!strcmp(mode, "copy-out-structs")) return case_structs();
    if (!strcmp(mode, "copy-out-file-read")) return case_file_read();
    if (!strcmp(mode, "copy-out-taken")) return case_taken();
    if (!strcmp(mode, "copy-out-taken-vector")) return case_taken_vector();
    if (!strcmp(mode, "copy-out-sys")) return case_sys();
    if (!strcmp(mode, "copy-out-tty")) return case_tty();
    if (!strcmp(mode, "copy-out-inet")) return in_own_network(inet_rows);
    if (!strcmp(mode, "copy-out-inet-read")) return in_own_network(inet_read_rows);
    return 99;
}
