/* What vectors of buffers write to files of /proc that have a write of their
   own, by writev, pwritev and pwritev2: each buffer is a write by itself.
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
    static const long long offsets[] = {0, 5};
    static const int flags[] = {0, HIPRI, SYNC};
    for (int i = 0; i < 3; i++) {
        start();
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s %s: writev flags %d", path, what, flags[i]);
        printf(" gives %d", given(pwritev2(fd, vector, count, -1, flags[i])));
        left(path, fd);
        close(fd);
    }
    for (int i = 0; i < 2; i++) {
        start();
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s %s: pwritev at %lld", path, what, offsets[i]);
        printf(" gives %d", given(pwritev(fd, vector, count, offsets[i])));
        left(path, fd);
        close(fd);
    }
}
/* A mapping's or setgroups' first write moves the position, which refuses the
   second; in a user namespace of its own. */
static void mapped(const char *path, const struct iovec *vector, int count) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (unshare(CLONE_NEWUSER)) _exit(1);
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        printf("%s gives %d", path, given(writev(fd, vector, count)));
        left(path, fd);
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status) printf("%s: child %d\n", path, status);
}
/* The memory's writes move the position, and one that faults ends them. */
static void remembered(void) {
    static char to[8];
    char *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct iovec whole[] = {BUFFER("ab"), BUFFER("cde")}, faults[] = {BUFFER("xy"), {none, 2}, BUFFER("z")};
    long long at = (long long)(uintptr_t)to;
    for (int way = 0; way < 4; way++) {
        const struct iovec *vector = way < 2 ? whole : faults;
        int count = way < 2 ? COUNT(whole) : COUNT(faults), result;
        memset(to, '.', 7);
        int fd = open("/proc/self/mem", O_RDWR | O_CLOEXEC);
        lseek(fd, at, SEEK_SET);
        if (way % 2 == 0) result = given(writev(fd, vector, count));
        else result = given(pwritev(fd, vector, count, at + 1));
        printf("mem way %d gives %d", way, result);
        printf(" leaves '%s' at %lld\n", to, (long long)lseek(fd, 0, SEEK_CUR) - at);
        close(fd);
    }
}
/* A file that has no write at all refuses vectors before it looks at them, and
   one whose write refuses everything only those with a byte. */
static void refused(const char *path, int flags) {
    static const struct iovec none[] = {BUFFER(""), BUFFER("")}, some[] = {BUFFER(""), BUFFER("1")};
    int fd = open(path, flags | O_CLOEXEC);
    printf("%s open for %d: none %d", path, flags, given(writev(fd, none, 2)));
    printf(" at 0 %d", given(pwritev(fd, none, 2, 0)));
    printf(" with a flag %d", given(pwritev2(fd, none, 2, -1, SYNC)));
    printf(" at 0 with one %d", given(pwritev2(fd, none, 2, 0, SYNC)));
    printf(" no vector %d", given(writev(fd, none, 0)));
    printf(" bad vector %d", given(syscall(SYS_writev, fd, 8L, 1L)));
    printf(" some %d", given(writev(fd, some, 2)));
    printf(" some with a flag %d\n", given(pwritev2(fd, some, 2, -1, SYNC)));
    close(fd);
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
    static const char *files[] = {"/proc/self/pagemap", "/proc/self/status", "/proc/self/cmdline", "/proc/self/auxv",
                                  "/proc/self/maps",    "/proc/self/comm",   "/proc/uptime",       "/proc/self/mem"};
    for (int i = 0; i < COUNT(files); i++) {
        refused(files[i], O_RDONLY);
        refused(files[i], O_WRONLY);
        refused(files[i], O_RDWR);
    }
    return 0;
}
