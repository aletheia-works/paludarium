/* What opening the files the kernel makes in /proc and /sys to write gives
   root, those with no write bit too, what sendfile, splice, aio and io_uring
   write to them, and what truncate by their path does. Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const files[] = {
    "/proc/cgroups",      "/proc/cmdline",      "/proc/consoles",       "/proc/cpuinfo",
    "/proc/devices",      "/proc/diskstats",    "/proc/execdomains",    "/proc/filesystems",
    "/proc/loadavg",      "/proc/locks",        "/proc/meminfo",        "/proc/misc",
    "/proc/partitions",   "/proc/stat",         "/proc/swaps",          "/proc/uptime",
    "/proc/version",      "/proc/self/auxv",    "/proc/self/cmdline",   "/proc/self/environ",
    "/proc/self/limits",  "/proc/self/pagemap", "/proc/self/status",    "/proc/self/net/netstat",
    "/proc/self/net/snmp", "/proc/self/net/snmp6", "/proc/self/net/sockstat", "/proc/self/net/sockstat6",
    "/proc/self/net/tcp", "/proc/self/net/dev", "/proc/self/fdinfo/1",  "/proc/sys/kernel/ostype",
    "/sys/devices/system/cpu/possible",
};
/* The ones truncate is asked of; the last three are directories. Not /proc/cmdline, whose
   size is the machine's own command line's. */
static const char *const sized[] = {
    "/proc/uptime",           "/proc/self/comm",
    "/proc/self/status",      "/proc/self/environ",      "/proc/self/net/tcp",
    "/proc/sys/kernel/shmmax", "/proc/sys/kernel/ostype", "/sys/devices/system/cpu/possible",
    "/proc/self",             "/sys",                    "/sys/devices",
};
static volatile sig_atomic_t exceeded;
static void on_exceeded(int number) {
    (void)number;
    exceeded = 1;
}
static int said(long result) { return result < 0 ? errno : 0; }

static void opened(const char *path) {
    static const char *const ways[] = {"read", "write", "both"};
    for (int way = O_RDONLY; way <= O_RDWR; way++) {
        int fd = open(path, way | O_CLOEXEC);
        printf("%s to %s: open %d", path, ways[way], said(fd));
        if (fd >= 0) {
            /* A multiple of 8 bytes, as pagemap's reads are. */
            char bytes[8];
            printf(" mode %d", fcntl(fd, F_GETFL) & O_ACCMODE);
            printf(" write %d", said(write(fd, "x", 1)));
            printf(" nothing %d", said(write(fd, "x", 0)));
            printf(" pwrite %d", said(pwrite(fd, "x", 1, 0)));
            printf(" ftruncate %d", said(ftruncate(fd, 1)));
            printf(" fallocate %d", said(fallocate(fd, 0, 0, 1)));
            printf(" read %d", said(read(fd, bytes, sizeof bytes)));
            printf(" pread %d", said(pread(fd, bytes, sizeof bytes, 0)));
            close(fd);
        }
        printf("\n");
    }
}
/* <linux/aio_abi.h>'s, which musl has not. */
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
/* An aio write of a byte: refused as it is submitted, or its result. */
static void aio_written(int fd) {
    unsigned long context = 0;
    char byte = 'x';
    struct aio_request request = {.opcode = 1, .fd = (unsigned)fd, .buf = (uintptr_t)&byte, .bytes = 1};
    struct aio_request *requests[] = {&request};
    struct aio_event event = {0};
    if (syscall(SYS_io_setup, 1L, &context)) return;
    long submitted = syscall(SYS_io_submit, context, 1L, requests);
    if (submitted == 1) {
        syscall(SYS_io_getevents, context, 1L, 1L, &event, NULL);
        printf(" aio result %ld", (long)event.res);
    } else {
        printf(" aio %d", said(submitted));
    }
    syscall(SYS_io_destroy, context);
}
/* <linux/io_uring.h>'s, by the offsets of what is used of them. */
static void ring_asked(int fd, long long offset, int operation, const void *address, uint32_t length) {
    uint32_t p[30] = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 1L, p);
    if (ring < 0) return;
    char *shared = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    unsigned char *entry = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    if (shared == MAP_FAILED || entry == MAP_FAILED) return;
    uint64_t at = (uintptr_t)address;
    entry[0] = (unsigned char)operation;
    memcpy(entry + 4, &fd, 4);
    memcpy(entry + 8, &offset, 8);
    memcpy(entry + 16, &at, 8);
    memcpy(entry + 24, &length, 4);
    /* The first entry is entry 0: sq_off's tail, then cq_off's cqes. */
    *(uint32_t *)(shared + p[11]) = 1;
    long submitted = syscall(SYS_io_uring_enter, ring, 1L, 1L, 1L, NULL, 0L);
    int32_t result;
    memcpy(&result, shared + p[25] + 8, 4);
    printf(" ring %ld result %d", submitted, result);
    munmap(shared, 8192);
    munmap(entry, 4096);
    close(ring);
}
static void ring_written(int fd, long long offset) {
    ring_asked(fd, offset, 23, "x", 1); /* IORING_OP_WRITE */
}
static void named(void) {
    char name[16];
    prctl(PR_GET_NAME, name);
    printf(" name %s", name);
}
/* Two buffers written as one vector, which each go as a write of their own. */
static void vectors_written(int fd) {
    struct iovec first[] = {{"first", 5}, {"second", 6}}, then[] = {{"third", 5}, {"last", 4}};
    long count = writev(fd, first, 2);
    printf(" writev %ld error %d", count, said(count));
    named();
    ring_asked(fd, 0, 2, then, 2); /* IORING_OP_WRITEV */
    named();
    ring_asked(fd, -1, 2, first, 2);
    named();
}
/* What copy_file_range of a byte gives, from a file of /proc with a size. */
static void copied(int fd) {
    int from = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    printf(" copy %d", said(syscall(SYS_copy_file_range, from, NULL, fd, NULL, 1L, 0L)));
    close(from);
    named();
}
/* What else than write moves a byte into `path`. */
static void moved(const char *path, int from) {
    for (int way = O_WRONLY; way <= O_RDWR; way++) {
        int fd = open(path, way | O_CLOEXEC), ends[2];
        printf("%s, open for %d: open %d", path, way, said(fd));
        if (fd >= 0 && pipe(ends) == 0) {
            off_t start = 0;
            loff_t zero = 0;
            printf(" sendfile %d", said(sendfile(fd, from, &start, 1)));
            printf(" of nothing %d", said(sendfile(fd, from, &start, 0)));
            if (write(ends[1], "x", 1) != 1) _exit(4);
            printf(" splice %d", said(splice(ends[0], NULL, fd, NULL, 1, 0)));
            printf(" at an offset %d", said(splice(ends[0], NULL, fd, &zero, 1, 0)));
            aio_written(fd);
            ring_written(fd, 0);
            ring_written(fd, -1);
            copied(fd);
            vectors_written(fd);
            close(ends[0]);
            close(ends[1]);
        }
        if (fd >= 0) close(fd);
        printf("\n");
    }
}
static void directory(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    printf("%s: open %d", path, said(fd));
    printf(" write %d", said(write(fd, "x", 1)));
    printf(" pwrite %d", said(pwrite(fd, "x", 1, 0)));
    printf(" ftruncate %d\n", said(ftruncate(fd, 1)));
    close(fd);
}
static void truncated(const char *who, const char *path) {
    static const long long lengths[] = {-1, 0, 4, 5, 4096, 4097, 0x7fffffff, 0x80000000LL};
    printf("%s truncates %s:", who, path);
    for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        exceeded = 0;
        int error = said(truncate(path, lengths[i]));
        printf(" %d%s", error, exceeded ? " and SIGXFSZ" : "");
    }
    printf("\n");
}
static void all(const char *who) {
    for (unsigned i = 0; i < sizeof sized / sizeof *sized; i++) truncated(who, sized[i]);
}
int main(void) {
    signal(SIGXFSZ, on_exceeded);
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) opened(files[i]);
    static const char *const written[] = {
        "/proc/uptime",          "/proc/cmdline",   "/proc/self/auxv",    "/proc/self/status",
        "/proc/self/pagemap",    "/proc/self/net/snmp", "/proc/self/comm", "/proc/self/clear_refs",
        "/proc/self/setgroups",
    };
    int from = memfd_create("from", MFD_CLOEXEC);
    if (from < 0 || write(from, "xy", 2) != 2) return 1;
    for (unsigned i = 0; i < sizeof written / sizeof *written; i++) moved(written[i], from);
    static const char *const directories[] = {"/proc", "/proc/self", "/proc/sys", "/sys", "/sys/devices", "/dev"};
    for (unsigned i = 0; i < sizeof directories / sizeof *directories; i++) directory(directories[i]);
    all("root");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct rlimit limit = {4, 4};
        if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(2);
        all("root at a limit of 4");
        if (setgid(65534) || setuid(65534)) _exit(3);
        all("nobody");
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child %d\n", status);
    return 0;
}
