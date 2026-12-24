/* The order in which read, write, pread64 and pwrite64 look at the access
   mode, whether the file has the operation, the range, the count and the
   position, for each kind of file. Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static char *page;
static const long calls[] = {SYS_read, SYS_write, SYS_pread64, SYS_pwrite64};
static const char *const names[] = {"read", "write", "pread", "pwrite"};
struct kind { const char *name; int (*open)(int mode); };

static int path(const char *at, int mode) { return open(at, mode | O_NONBLOCK | O_CLOEXEC); }
static int memory(int mode) {
    int fd = (int)syscall(SYS_memfd_create, "m", 0L);
    char name[64];
    if (write(fd, "abcdef", 6) != 6) return -1;
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    int again = open(name, mode | O_CLOEXEC);
    close(fd);
    return again;
}
static int null(int mode) { return path("/dev/null", mode); }
static int zero(int mode) { return path("/dev/zero", mode); }
static int full(int mode) { return path("/dev/full", mode); }
static int randomness(int mode) { return path("/dev/urandom", mode); }
static int directory(int mode) { return mode ? -1 : path("/", mode); }
static int comm(int mode) { return path("/proc/self/comm", mode); }
static int clear(int mode) { return path("/proc/self/clear_refs", mode); }
static int uptime(int mode) { return path("/proc/uptime", mode); }
static int cmdline(int mode) { return path("/proc/self/cmdline", mode); }
static int pagemap(int mode) { return path("/proc/self/pagemap", mode); }
static int mem(int mode) { return path("/proc/self/mem", mode); }
static int sysctl(int mode) { return path("/proc/sys/kernel/hostname", mode); }
static int loginuid(int mode) { return path("/proc/self/loginuid", mode); }
static int sysfs(int mode) { return path("/sys/devices/system/cpu/online", mode); }
static int pipes(int mode) {
    int ends[2];
    if (mode == O_RDWR || syscall(SYS_pipe2, ends, (long)O_NONBLOCK)) return -1;
    return ends[mode == O_WRONLY];
}
static int stream(int mode) {
    int ends[2];
    return mode != O_RDWR || syscall(SYS_socketpair, 1L, 2049L, 0L, ends) ? -1 : ends[0];
}
static int datagram(int mode) {
    int ends[2];
    return mode != O_RDWR || syscall(SYS_socketpair, 1L, 2050L, 0L, ends) ? -1 : ends[0];
}
static int counter(int mode) { return mode != O_RDWR ? -1 : (int)syscall(SYS_eventfd2, 0L, 2048L); }
static int timer(int mode) { return mode != O_RDWR ? -1 : (int)syscall(SYS_timerfd_create, 1L, 2048L); }
static int signals(int mode) {
    uint64_t none = 0;
    return mode != O_RDWR ? -1 : (int)syscall(SYS_signalfd4, -1L, &none, 8L, 2048L);
}
static int watches(int mode) { return mode != O_RDWR ? -1 : (int)syscall(SYS_inotify_init1, 2048L); }
static int polls(int mode) { return mode != O_RDWR ? -1 : (int)syscall(SYS_epoll_create1, 0L); }
static int child(int mode) { return mode != O_RDWR ? -1 : (int)syscall(SYS_pidfd_open, (long)getpid(), 0L); }
static int terminal(int mode) { return mode != O_RDWR ? -1 : path("/dev/ptmx", mode); }
static int held(int mode) { return path("/", O_PATH | mode); }
static int once(int mode, long fd) { return mode != O_RDWR ? -1 : (int)fd; }
static int secret(int mode) { return once(mode, syscall(447L, 0L)); }
static int huge(int mode) { return once(mode, syscall(SYS_memfd_create, "h", 4L)); }
static int queue(int mode) { return once(mode, syscall(240L, "order", 0100L | O_RDWR | O_NONBLOCK, 0600L, 0L)); }
static int performance(int mode) {
    uint32_t attr[32] = {1, 128};
    return once(mode, syscall(298L, attr, 0L, -1L, -1L, 0L));
}
static int group(int mode) { return once(mode, syscall(300L, 2L, 0L)); }
static int uring(int mode) {
    uint32_t parameters[30] = {0};
    return once(mode, syscall(425L, 1L, parameters));
}
static int map(int mode) {
    uint32_t attr[32] = {2, 4, 4, 1};
    return once(mode, syscall(321L, 0L, attr, 128L));
}
static int program(int mode) {
    static const uint64_t code[] = {0xb7, 0x95};
    uint64_t attr[16] = {1 | 2ull << 32, (uintptr_t)code, (uintptr_t)"GPL"};
    return once(mode, syscall(321L, 5L, attr, 128L));
}
static int namespace(int mode) { return mode ? -1 : path("/proc/self/ns/net", mode); }
static int landlock(int mode) {
    uint64_t handled = 1;
    return once(mode, syscall(444L, &handled, 8L, 0L));
}
static int fault(int mode) { return once(mode, syscall(323L, 2048L)); }
static int faults(int mode) { return once(mode, open("/dev/userfaultfd", O_RDWR)); }
static int context(int mode) { return once(mode, syscall(430L, "tmpfs", 0L)); }
static int slave(int mode) {
    if (mode != O_RDWR) return -1;
    int unlocked = 0, master = open("/dev/ptmx", O_RDWR | O_NONBLOCK);
    syscall(SYS_ioctl, (long)master, 0x40045431L, &unlocked);
    return (int)syscall(SYS_ioctl, (long)master, 0x5441L, (long)(O_RDWR | O_NONBLOCK | 0400));
}
/* Last, as the filter stays. */
static int listener(int mode) {
    static int fd = -1;
    static const uint64_t allow[] = {0x7fff000000000006};
    struct { uint64_t count; const uint64_t *code; } filter = {1, allow};
    if (mode != O_RDWR) return -1;
    if (fd < 0) fd = (int)syscall(317L, 1L, 8L, &filter);
    return fd < 0 ? -1 : dup(fd);
}

static const struct kind kinds[] = {
    {"memfd", memory}, {"null", null}, {"zero", zero}, {"full", full}, {"urandom", randomness},
    {"directory", directory}, {"comm", comm}, {"clear_refs", clear}, {"uptime", uptime},
    {"cmdline", cmdline}, {"pagemap", pagemap}, {"mem", mem}, {"sysctl", sysctl},
    {"loginuid", loginuid}, {"sysfs", sysfs}, {"pipe", pipes}, {"stream", stream},
    {"datagram", datagram}, {"eventfd", counter}, {"timerfd", timer},
    {"signalfd", signals}, {"inotify", watches}, {"epoll", polls}, {"pidfd", child},
    {"ptmx", terminal}, {"path", held},
    {"secret", secret}, {"huge", huge}, {"mqueue", queue}, {"perf", performance}, {"fanotify", group},
    {"io_uring", uring}, {"map", map}, {"program", program},
    {"namespace", namespace}, {"landlock", landlock}, {"userfaultfd", fault},
    {"dev_userfaultfd", faults}, {"fscontext", context}, {"pty", slave}, {"listener", listener},
};
/* Ranges: outside by the count, outside from 0, a negative count, outside
   with no count, none there with no count, and none there. */
static const struct { uint64_t at, count; } ranges[] = {
    {0, 1ull << 62}, {1, 1ull << 62}, {0, 1ull << 63}, {2, 0}, {1, 0}, {2, 8}, {1, 8},
};

int main(void) {
    static const char *const modes[] = {"r", "w", "rw"};
    page = mmap((void *)0x10000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    for (unsigned kind = 0; kind < sizeof kinds / sizeof *kinds; kind++) {
        int missing = 0;
        for (int mode = 0; mode < 3; mode++)
            for (int call = 0; call < 4; call++) {
                int fd = kinds[kind].open(mode);
                if (fd < 0) {
                    missing++;
                    continue;
                }
                printf("%s %s %s:", kinds[kind].name, modes[mode], names[call]);
                for (unsigned i = 0; i < sizeof ranges / sizeof *ranges; i++) {
                    uint64_t from = ranges[i].at == 0 ? (uintptr_t)page : ranges[i].at == 1 ? 0 : ~0ull << 47;
                    memset(page, '1', 8);
                    long result = syscall(calls[call], fd, from, ranges[i].count, 0L);
                    printf(" %ld", result < 0 ? -(long)errno : result);
                }
                if (call > 1) {
                    long result = syscall(calls[call], fd, page, 1ull << 62, -1L);
                    printf(" at -1 %ld", result < 0 ? -(long)errno : result);
                }
                printf("\n");
                close(fd);
            }
        if (missing == 12) printf("%s missing %d\n", kinds[kind].name, errno);
    }
    printf("closed");
    for (int call = 0; call < 4; call++) {
        long result = syscall(calls[call], 999L, page, 1ull << 62, -1L);
        printf(" %ld", result < 0 ? -(long)errno : result);
    }
    printf("\nend\n");
    return 0;
}
