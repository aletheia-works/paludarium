/* What vectors of buffers write to files of /proc that have a write of their
   own, by writev, pwritev2 and io_uring: each buffer is a write by itself.
   Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define BUFFER(text) {(char *)text, sizeof text - 1}
#define COUNT(vector) (int)(sizeof vector / sizeof *vector)
enum { HIPRI = 1, SYNC = 4 };

/* An IORING_OP_WRITEV, by the offsets of what is used of <linux/io_uring.h>. */
static int ring_written(int fd, const struct iovec *vector, int count, long long offset, uint32_t flags) {
    uint32_t p[30] = {0};
    int ring = (int)syscall(SYS_io_uring_setup, 1L, p);
    if (ring < 0) return -1000;
    char *shared = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    unsigned char *entry = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    if (shared == MAP_FAILED || entry == MAP_FAILED) return -1001;
    uint64_t at = (uintptr_t)vector;
    entry[0] = 2;
    memcpy(entry + 4, &fd, 4);
    memcpy(entry + 8, &offset, 8);
    memcpy(entry + 16, &at, 8);
    memcpy(entry + 24, &count, 4);
    memcpy(entry + 28, &flags, 4);
    *(uint32_t *)(shared + p[11]) = 1;
    if (syscall(SYS_io_uring_enter, ring, 1L, 1L, 1L, NULL, 0L) != 1) return -1002;
    int32_t result;
    memcpy(&result, shared + p[25] + 8, 4);
    munmap(shared, 8192);
    munmap(entry, 4096);
    close(ring);
    return result;
}
/* The count, or minus the error. */
static int given(long result) {
    return result < 0 ? -errno : (int)result;
}
/* What the file reads as, its first line, and where its descriptor is. */
static void left(const char *path, int fd) {
    char text[128] = "";
    int from = open(path, O_RDONLY | O_CLOEXEC);
    long count = from < 0 ? 0 : read(from, text, sizeof text - 1);
    if (from >= 0) close(from);
    text[count > 0 ? count : 0] = 0;
    text[strcspn(text, "\n")] = 0;
    long position = lseek(fd, 0, SEEK_CUR);
    printf(" leaves '%s' at %ld\n", text, position);
}
static void start(void) {
    prctl(PR_SET_NAME, "before");
}
/* Every way to write `vector`, each to a descriptor of its own. */
static void written(const char *path, const char *what, const struct iovec *vector, int count) {
    static const long long offsets[] = {0, -1, 5};
    static const int flags[] = {0, HIPRI, SYNC};
    for (int i = 0; i < 3; i++) {
        start();
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s %s: writev flags %d", path, what, flags[i]);
        printf(" gives %d", given(pwritev2(fd, vector, count, -1, flags[i])));
        left(path, fd);
        close(fd);
    }
    for (int i = 0; i < 3; i++) {
        if (offsets[i] < 0) continue;
        start();
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s %s: pwritev at %lld", path, what, offsets[i]);
        printf(" gives %d", given(pwritev(fd, vector, count, offsets[i])));
        left(path, fd);
        close(fd);
    }
    for (int i = 0; i < 3; i++) {
        start();
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s %s: ring at %lld", path, what, offsets[i]);
        printf(" gives %d", ring_written(fd, vector, count, offsets[i], 0));
        left(path, fd);
        close(fd);
    }
    start();
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    printf("%s %s: ring with RWF_SYNC", path, what);
    printf(" gives %d", ring_written(fd, vector, count, 0, SYNC));
    left(path, fd);
    close(fd);
}
/* A mapping's or setgroups' first write moves the position, which refuses the
   second; each way in a user namespace of its own. */
static void mapped(const char *path, const struct iovec *vector, int count) {
    for (int way = 0; way < 3; way++) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            if (unshare(CLONE_NEWUSER)) _exit(1);
            int fd = open(path, O_WRONLY | O_CLOEXEC);
            printf("%s way %d", path, way);
            if (way == 0) printf(" gives %d", given(writev(fd, vector, count)));
            if (way == 1) printf(" gives %d", ring_written(fd, vector, count, 0, 0));
            if (way == 2) printf(" gives %d", ring_written(fd, vector, count, -1, 0));
            left(path, fd);
            fflush(stdout);
            _exit(0);
        }
        int status;
        waitpid(child, &status, 0);
        if (status) printf("%s way %d: child %d\n", path, way, status);
    }
}
/* The memory's writes move the position, and one that faults ends them. */
static void remembered(void) {
    static char to[8];
    char *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct iovec whole[] = {BUFFER("ab"), BUFFER("cde")}, faults[] = {BUFFER("xy"), {none, 2}, BUFFER("z")};
    long long at = (long long)(uintptr_t)to;
    for (int way = 0; way < 6; way++) {
        const struct iovec *vector = way < 3 ? whole : faults;
        int count = way < 3 ? COUNT(whole) : COUNT(faults), result;
        memset(to, '.', 7);
        int fd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
        lseek(fd, at, SEEK_SET);
        if (way % 3 == 0) result = given(writev(fd, vector, count));
        else if (way % 3 == 1) result = given(pwritev(fd, vector, count, at + 1));
        else result = ring_written(fd, vector, count, at + 1, 0);
        printf("mem way %d gives %d", way, result);
        printf(" leaves '%s' at %lld\n", to, (long long)lseek(fd, 0, SEEK_CUR) - at);
        close(fd);
    }
}
/* A ring's write at the position that ends short, at a page that faults, leaves
   the position of a regular file. */
static void cut_short(void) {
    char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(pages + 4096, 4096);
    struct iovec whole = {pages, 4}, part = {pages + 4094, 4};
    int fd = memfd_create("short", MFD_CLOEXEC);
    for (int i = 0; i < 4; i++) {
        int result = ring_written(fd, i & 1 ? &whole : &part, 1, -1, 0);
        printf("memfd write %d gives %d", i, result);
        printf(" position %ld", (long)lseek(fd, 0, SEEK_CUR));
        printf(" size %ld\n", (long)lseek(fd, 0, SEEK_END));
        lseek(fd, i < 2 ? 0 : 1, SEEK_SET);
    }
    close(fd);
}
/* A worker of the ring is not the thread the slack is of. */
static void slackened(void) {
    static const struct iovec slack[] = {BUFFER("60000"), BUFFER("70000")};
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        int fd = open("/proc/self/timerslack_ns", O_WRONLY | O_CLOEXEC);
        printf("nobody's slack: writev gives %d", given(writev(fd, slack, 2)));
        printf(" slack %d", prctl(PR_GET_TIMERSLACK));
        printf(" ring gives %d\n", ring_written(fd, slack, 1, 0, 0));
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child %d\n", status);
}
int main(void) {
    static const struct iovec names[] = {BUFFER("first"), BUFFER("second")};
    static const struct iovec from_none[] = {BUFFER(""), BUFFER(""), BUFFER("third")};
    static const struct iovec to_none[] = {BUFFER("fourth"), BUFFER("")};
    static const struct iovec none[] = {BUFFER(""), BUFFER("")};
    written("/proc/self/comm", "two", names, COUNT(names));
    written("/proc/self/comm", "from none", from_none, COUNT(from_none));
    written("/proc/self/comm", "to none", to_none, COUNT(to_none));
    written("/proc/self/comm", "none", none, COUNT(none));
    static const struct iovec filters[] = {BUFFER("0x21"), BUFFER("0x33")};
    static const struct iovec then_bad[] = {BUFFER("0x23"), BUFFER("x"), BUFFER("0x33")};
    written("/proc/self/coredump_filter", "two", filters, COUNT(filters));
    written("/proc/self/coredump_filter", "then bad", then_bad, COUNT(then_bad));
    static const struct iovec clears[] = {BUFFER("1"), BUFFER(""), BUFFER("2")};
    static const struct iovec from_empty[] = {BUFFER(""), BUFFER("1")};
    static const struct iovec too_long[] = {BUFFER("1            "), BUFFER("x")};
    written("/proc/self/clear_refs", "two", clears, COUNT(clears));
    written("/proc/self/clear_refs", "from none", from_empty, COUNT(from_empty));
    written("/proc/self/clear_refs", "too long", too_long, COUNT(too_long));
    static const struct iovec users[] = {BUFFER("0"), BUFFER("0")};
    written("/proc/self/loginuid", "two", users, COUNT(users));
    static const struct iovec map[] = {BUFFER("0 0 1\n"), BUFFER("1 1 1\n")};
    static const struct iovec deny[] = {BUFFER("deny"), BUFFER("deny")};
    mapped("/proc/self/uid_map", map, COUNT(map));
    mapped("/proc/self/setgroups", deny, COUNT(deny));
    remembered();
    cut_short();
    slackened();
    return 0;
}
