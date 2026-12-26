/* What copy_file_range counts in /proc/<pid>/io and in its thread's: from
   where it copies on, failing or not. And into files of /proc, whose
   greatest size is 2 GiB. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
static long called(int in, int64_t from, int out, int64_t to, size_t len, unsigned flags) {
    long r = syscall(SYS_copy_file_range, in, &from, out, &to, len, flags);
    return r < 0 ? -errno : r;
}
static int file(const char *name, int flags, unsigned size) {
    int fd = open(name, flags | O_CREAT | O_CLOEXEC, 0600);
    char text[64];
    memset(text, 'a', sizeof text);
    if (size) {
        int put = open(name, O_WRONLY);
        for (unsigned i = 0; i < size; i++) text[i] = (char)('a' + i % 26);
        if (write(put, text, size) != size) _exit(3);
        close(put);
    }
    return fd;
}
struct io { long long v[4]; long bytes; };
static int whole, own;
static struct io counts(int fd) {
    char text[512];
    struct io io = {{0}, 0};
    io.bytes = pread(fd, text, sizeof text - 1, 0);
    if (io.bytes < 0) _exit(4);
    text[io.bytes] = 0;
    if (sscanf(text, "rchar: %lld\nwchar: %lld\nsyscr: %lld\nsyscw: %lld\n", &io.v[0], &io.v[1], &io.v[2], &io.v[3]) != 4) _exit(5);
    return io;
}
static struct io all, mine;
static void before(void) { all = counts(whole); mine = counts(own); }
/* What was counted since, for the process and for the thread, without the
   reads of the counts themselves. */
static void after(long r) {
    struct io m = counts(own), a = counts(whole);
    printf(" %ld %lld/%lld/%lld/%lld", r, a.v[0] - all.v[0] - all.bytes - mine.bytes - m.bytes, a.v[1] - all.v[1], a.v[2] - all.v[2] - 3, a.v[3] - all.v[3]);
    printf(" %lld/%lld/%lld/%lld", m.v[0] - mine.v[0] - mine.bytes, m.v[1] - mine.v[1], m.v[2] - mine.v[2] - 1, m.v[3] - mine.v[3]);
}
static void row(const char *name, int in, int64_t from, int out, int64_t to, uint32_t len, uint32_t size) {
    printf("%s:", name);
    before();
    after(called(in, from, out, to, len, 0));
    if (ftruncate(out, size)) errno = 0;
    printf("\n");
}

int main(void) {
    alarm(25);
    signal(SIGXFSZ, SIG_IGN);
    char dir[] = "/tmp/copy-XXXXXX";
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    whole = open("/proc/self/io", O_RDONLY), own = open("/proc/thread-self/io", O_RDONLY);
    int in = file("in", O_RDWR, 20), out = file("out", O_RDWR, 0), pipes[2], sealed = memfd_create("s", MFD_ALLOW_SEALING), other = memfd_create("o", 0);
    int grown = memfd_create("g", MFD_ALLOW_SEALING);
    if (pipe(pipes) || write(pipes[1], "0123456789", 10) != 10 || write(sealed, "0123456789", 10) != 10 || write(grown, "0123456789", 10) != 10 || write(other, "0123456789", 10) != 10) return 2;
    if (fcntl(sealed, F_ADD_SEALS, F_SEAL_WRITE) || fcntl(grown, F_ADD_SEALS, F_SEAL_GROW)) return 2;
    row("nothing done", -1, 0, -1, 0, 0, 0);
    row("5", in, 0, out, 0, 5, 0);
    row("all", in, 0, out, 0, 20, 0);
    row("past the end", in, 15, out, 0, 20, 0);
    row("at the end", in, 20, out, 0, 20, 0);
    row("after the end", in, 30, out, 0, 20, 0);
    row("none", in, 0, out, 0, 0, 0);
    row("no input", -1, 0, out, 0, 5, 0);
    row("no output", in, 0, -1, 0, 5, 0);
    row("a directory", open(".", O_RDONLY), 0, out, 0, 5, 0);
    row("a pipe", pipes[0], 0, out, 0, 5, 0);
    row("to read only", in, 0, open("out", O_RDONLY), 0, 5, 0);
    row("to append", in, 0, open("out", O_WRONLY | O_APPEND), 0, 5, 0);
    row("negative input", in, -1, out, 0, 5, 0);
    row("negative output", in, 0, out, -1, 5, 0);
    row("another file system", in, 0, other, 0, 5, 10);
    row("over itself", in, 0, in, 2, 5, 20);
    row("greatest", other, 0, grown, INT64_MAX, 5, 10);
    row("sealed", other, 0, sealed, 0, 5, 10);
    row("sealed to grow", other, 0, grown, 8, 5, 10);
    row("sealed to grow past", other, 0, grown, 10, 5, 10);
    /* Within one file whose ranges meet at the most a copy moves, 2 GiB
       less a page: they are looked at before it is cut to that. The file is
       sealed, so that one past the checks is EPERM. */
    uint32_t most = 0x7ffff000, large = 0xfffff000;
    int one = memfd_create("one", MFD_ALLOW_SEALING);
    if (ftruncate(one, large) || fcntl(one, F_ADD_SEALS, F_SEAL_WRITE)) return 2;
    static const uint32_t more[] = {0, 1, 4096, 0x7fffffff};
    for (unsigned i = 0; i < COUNT(more); i++)
        for (int back = 0; back < 2; back++)
            for (unsigned less = 0; less < 2; less++) {
                char label[64];
                int64_t far = (int64_t)most - less;
                snprintf(label, sizeof label, "%s %lld, %u more", back ? "back" : "on", (long long)far, more[i]);
                row(label, one, back ? far : 0, one, back ? 0 : far, most + more[i], large);
            }
    /* Copied, with an offset that cannot be written back. */
    int64_t *kept = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (kept == MAP_FAILED || mprotect(kept, 4096, PROT_READ)) return 2;
    for (int side = 0; side < 3; side++)
        for (unsigned len = 0; len < 6; len += 5) {
            int64_t from = 0, to = 0;
            printf("kept %d len %u:", side, len);
            before();
            long r = syscall(SYS_copy_file_range, in, side == 1 ? &from : kept, out, side == 0 ? &to : kept, (size_t)len, 0u);
            after(r < 0 ? -errno : r);
            printf("\n");
            if (ftruncate(out, 0)) return 2;
        }
    struct rlimit limit;
    getrlimit(RLIMIT_FSIZE, &limit);
    limit.rlim_cur = 8;
    setrlimit(RLIMIT_FSIZE, &limit);
    row("cut by the limit", in, 0, out, 4, 20, 0);
    row("past the limit", in, 0, out, 8, 20, 0);
    row("nothing past the limit", in, 20, out, 8, 20, 0);
    limit.rlim_cur = RLIM_INFINITY;
    setrlimit(RLIMIT_FSIZE, &limit);
    int cmdline = open("/proc/cmdline", O_RDONLY), comm = open("/proc/self/comm", O_RDWR), name = -1;
    if (unshare(CLONE_NEWUTS) == 0) name = open("/proc/sys/kernel/domainname", O_RDWR);
    printf("domainname %d\n", name >= 0);
    static const int64_t tos[] = {0, 5, INT32_MAX - 1, INT32_MAX, 1LL + INT32_MAX, INT64_MAX - 1, INT64_MAX};
    for (unsigned t = 0; t < COUNT(tos); t++)
        for (unsigned len = 0; len < 2; len++) {
            char label[64];
            snprintf(label, sizeof label, "comm at %lld len %u", (long long)tos[t], len);
            row(label, cmdline, 0, comm, tos[t], len, 0);
            snprintf(label, sizeof label, "domainname at %lld len %u", (long long)tos[t], len);
            row(label, cmdline, 0, name, tos[t], len, 0);
        }
    printf("the end\n");
    unlink("in");
    unlink("out");
    chdir("/");
    rmdir(dir);
    return 0;
}
