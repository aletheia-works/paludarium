/* The order in which read, write, pread64 and pwrite64 look at the access
   mode, whether the file has the operation, the range, the count and the
   position, for each kind of file, which calls /proc/self/io counts,
   whether a file that refuses a call looks at its memory, what each call gives
   at the last positions, and whether a file without the operation refuses an
   empty vector. Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static char *page;
static const long calls[] = {SYS_read, SYS_write, SYS_pread64, SYS_pwrite64};
static const char *const names[] = {"read", "write", "pread", "pwrite"};
struct kind { const char *name; int (*open)(int mode); };
/* The other end of what a kind opened, closed after it. */
static int peer = -1;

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
    peer = ends[mode != O_WRONLY];
    return ends[mode == O_WRONLY];
}
static int pair(int mode, long type) {
    int ends[2];
    if (mode != O_RDWR || syscall(SYS_socketpair, 1L, type, 0L, ends)) return -1;
    peer = ends[1];
    return ends[0];
}
static int stream(int mode) { return pair(mode, 2049); }
static int datagram(int mode) { return pair(mode, 2050); }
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
/* Opens only for O_RDWR. */
#define ONCE(mode, opened) ((mode) != O_RDWR ? -1 : (int)(opened))
static int secret(int mode) { return ONCE(mode, syscall(447L, 0L)); }
static int huge(int mode) { return ONCE(mode, syscall(SYS_memfd_create, "h", 4L)); }
static int queue(int mode) {
    char name[32];
    snprintf(name, sizeof name, "order-%d", (int)getpid());
    int fd = ONCE(mode, syscall(240L, name, (long)(O_CREAT | O_EXCL | O_RDWR | O_NONBLOCK), 0600L, 0L));
    if (fd >= 0) syscall(241L, name);
    return fd;
}
static int performance(int mode) {
    uint32_t attr[32] = {1, 128};
    return ONCE(mode, syscall(298L, attr, 0L, -1L, -1L, 0L));
}
static int group(int mode) { return ONCE(mode, syscall(300L, 2L, 0L)); }
static int uring(int mode) {
    uint32_t parameters[30] = {0};
    return ONCE(mode, syscall(425L, 1L, parameters));
}
static int map(int mode) {
    uint32_t attr[32] = {2, 4, 4, 1};
    return ONCE(mode, syscall(321L, 0L, attr, 128L));
}
static int program(int mode) {
    static const uint64_t code[] = {0xb7, 0x95};
    uint64_t attr[16] = {1 | 2ull << 32, (uintptr_t)code, (uintptr_t)"GPL"};
    if (mode != O_RDWR) return -1;
    /* A ring closed before tells this task of its end a little later, and
       Linux gives up a load that it interrupts. */
    int fd, tries = 0;
    do fd = (int)syscall(321L, 5L, attr, 128L);
    while (fd < 0 && errno == EAGAIN && ++tries < 100);
    if (fd < 0) printf("program: errno %d after %d more tries\n", errno, tries);
    return fd;
}
static int namespace(int mode) { return mode ? -1 : path("/proc/self/ns/net", mode); }
static int landlock(int mode) {
    uint64_t handled = 1;
    return ONCE(mode, syscall(444L, &handled, 8L, 0L));
}
static int fault(int mode) { return ONCE(mode, syscall(323L, 2048L)); }
static int faults(int mode) { return ONCE(mode, open("/dev/userfaultfd", O_RDWR)); }
static int context(int mode) { return ONCE(mode, syscall(430L, "tmpfs", 0L)); }
static int slave(int mode) {
    if (mode != O_RDWR) return -1;
    int unlocked = 0, master = open("/dev/ptmx", O_RDWR | O_NONBLOCK);
    peer = master;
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

/* The calls counted so far, this one's read not among them. */
static void counted(long counts[2]) {
    char text[512] = "";
    int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    syscall(SYS_read, fd, text, sizeof text - 1);
    close(fd);
    const char *reads = strstr(text, "syscr: "), *writes = strstr(text, "syscw: ");
    counts[0] = reads ? atol(reads + 7) : -1;
    counts[1] = writes ? atol(writes + 7) : -1;
}
static long made(int call, int fd, uint64_t from, uint64_t count, long at) {
    long result = syscall(calls[call], fd, from, count, at);
    return result < 0 ? -(long)errno : result;
}
/* The call on each range, and how many of them were counted. */
static void ranged(const char *name, const char *mode, int call, int fd) {
    enum { COUNT = sizeof ranges / sizeof *ranges };
    long results[COUNT], negative = 0, before[2], after[2];
    counted(before);
    for (int i = 0; i < COUNT; i++) {
        uint64_t from = ranges[i].at == 0 ? (uintptr_t)page : ranges[i].at == 1 ? 0 : ~0ull << 47;
        memset(page, '1', 8);
        results[i] = made(call, fd, from, ranges[i].count, 0);
    }
    if (call > 1) negative = made(call, fd, (uintptr_t)page, 1ull << 62, -1);
    counted(after);
    printf("%s %s %s:", name, mode, names[call]);
    for (int i = 0; i < COUNT; i++) printf(" %ld", results[i]);
    if (call > 1) printf(" at -1 %ld", negative);
    printf(" counted %ld %ld\n", after[0] - before[0] - 1, after[1] - before[1]);
}
/* The first page of two that a userfaultfd hears of. */
struct watch { int fd; uint64_t at; long first; };
static void *watcher(void *argument) {
    struct watch *watch = argument;
    uint64_t message[4] = {0}, zero[4] = {watch->at, 8192, 0, 0};
    if (syscall(SYS_read, watch->fd, message, sizeof message) == sizeof message)
        watch->first = (long)((message[2] - watch->at) / 4096);
    syscall(SYS_ioctl, watch->fd, 0xc020aa04L, zero); /* UFFDIO_ZEROPAGE */
    return NULL;
}
/* A call with the first page, then a look at the second: page 1 comes first
   where the call left its memory alone. */
static void watched(const char *name, int call, int fd) {
    char *at = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint64_t api[3] = {0xaa}, area[4] = {(uintptr_t)at, 8192, 1, 0};
    struct watch watch = {(int)syscall(323L, 0L), (uintptr_t)at, -1};
    pthread_t thread;
    if (syscall(SYS_ioctl, watch.fd, 0xc018aa3fL, api) || syscall(SYS_ioctl, watch.fd, 0xc020aa00L, area)) {
        printf("no userfaultfd %d\n", errno);
        return;
    }
    pthread_create(&thread, NULL, watcher, &watch);
    long result;
    if (call < 4) {
        result = made(call, fd, (uintptr_t)at, 8, 0);
    } else {
        /* More than what is left of the largest size, only the end of it here. */
        struct iovec vector[2] = {{page, 2}, {at, 1}};
        result = syscall(SYS_writev, fd, vector, 2L);
        if (result < 0) result = -errno;
    }
    (void)*(volatile char *)(at + 4096);
    pthread_join(thread, NULL);
    close(watch.fd);
    munmap(at, 8192);
    printf("%s %s: %ld, page %ld first\n", name, call < 4 ? names[call] : "writev", result, watch.first);
}
/* The vectored calls with an empty buffer, with none, and with a vector that is
   not there. */
static void vectors(const char *name, int fd) {
    static const long all[] = {SYS_readv, SYS_writev, SYS_preadv, SYS_pwritev};
    struct iovec empty = {page, 0};
    printf("%s vectors:", name);
    for (int call = 0; call < 4; call++)
        for (int n = 0; n < 3; n++) {
            long result = syscall(all[call], fd, n < 2 ? (long)&empty : 8L, (long)(n != 1), 0L, 0L);
            printf(" %ld", result < 0 ? -(long)errno : result);
        }
    printf("\n");
}

/* Two bytes short of the largest size, so that the first append takes a part
   and the others find no room. */
static int appended(int mode) {
    int fd = memory(mode);
    if (ftruncate(fd, INT64_MAX - 2) || fcntl(fd, F_SETFL, O_APPEND)) printf("append: %d\n", errno);
    return fd;
}
static volatile sig_atomic_t passed;
static void limited(int number) { passed += number == SIGXFSZ; }
/* An append to a file at the largest size, of memory that is there and of
   memory that is not: the flags, then the limit, which raises SIGXFSZ, then
   the size. */
static void filled(void) {
    int fd = appended(O_RDWR);
    if (write(fd, page, 2) != 2) printf("append: %d\n", errno);
    lseek(fd, 0, SEEK_SET);
    signal(SIGXFSZ, limited);
    for (int low = 0; low < 2; low++) {
        struct rlimit limit;
        getrlimit(RLIMIT_FSIZE, &limit);
        const rlim_t before = limit.rlim_cur;
        limit.rlim_cur = low ? 1000 : limit.rlim_max;
        setrlimit(RLIMIT_FSIZE, &limit);
        for (int there = 1; there >= 0; there--) {
            struct iovec vector = {there ? page : (char *)8, 1};
            const long made[] = {
                syscall(SYS_write, fd, vector.iov_base, 1L) < 0 ? errno : 0,
                syscall(SYS_writev, fd, &vector, 1L) < 0 ? errno : 0,
                syscall(SYS_pwrite64, fd, vector.iov_base, 1L, 0L) < 0 ? errno : 0,
                syscall(SYS_pwritev2, fd, &vector, 1L, -1L, 0L, 0L) < 0 ? errno : 0,
                /* RWF_APPEND with RWF_NOAPPEND, and a flag there is not. */
                syscall(SYS_pwritev2, fd, &vector, 1L, -1L, 0L, 0x30L) < 0 ? errno : 0,
                syscall(SYS_pwritev2, fd, &vector, 1L, -1L, 0L, 1L << 30) < 0 ? errno : 0,
            };
            printf("full %s %s:", low ? "limited" : "unlimited", there ? "there" : "missing");
            for (int call = 0; call < 6; call++) printf(" %ld", made[call]);
            printf(" signals %d\n", (int)passed);
            passed = 0;
        }
        limit.rlim_cur = before;
        setrlimit(RLIMIT_FSIZE, &limit);
    }
    signal(SIGXFSZ, SIG_DFL);
    close(fd);
}
static int status(int mode) { return mode ? -1 : path("/proc/self/status", mode); }
static int processes(int mode) { return mode ? -1 : path("/proc", mode); }
/* Each call with 0, 3 and 4 bytes three positions before the last one, which
   a 4th byte would pass. */
static void last(const char *name, int fd) {
    static const long all[] = {SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_pread64, SYS_pwrite64, SYS_preadv, SYS_pwritev};
    static const char *const said[] = {"read", "write", "readv", "writev", "pread", "pwrite", "preadv", "pwritev"};
    static const long counts[] = {0, 3, 4};
    const long far = INT64_MAX - 3;
    for (int call = 0; call < 8; call++) {
        printf("%s last %s:", name, said[call]);
        for (int n = 0; n < 3; n++) {
            long before[2], after[2];
            struct iovec vector = {page, (size_t)counts[n]};
            memcpy(page, "last", 5);
            lseek(fd, far, SEEK_SET);
            counted(before);
            long result = call & 2 ? syscall(all[call], fd, &vector, 1L, far, 0L) : syscall(all[call], fd, page, counts[n], far);
            if (result < 0) result = -errno;
            counted(after);
            printf(" %ld counted %ld %ld", result, after[0] - before[0] - 1, after[1] - before[1]);
        }
        printf("\n");
    }
}

int main(void) {
    static const struct kind ended[] = {
        {"memfd", memory}, {"append", appended}, {"comm", comm}, {"status", status}, {"mem", mem},
        {"pagemap", pagemap}, {"sysfs", sysfs}, {"null", null}, {"directory", processes},
    };
    static const struct kind refused[] = {
        {"memfd", memory}, {"epoll", polls}, {"io_uring", uring}, {"pidfd", child},
        {"dev_userfaultfd", faults}, {"map", map}, {"program", program}, {"landlock", landlock},
        {"secret", secret}, {"huge", huge}, {"mqueue", queue}, {"perf", performance}, {"timerfd", timer},
        {"signalfd", signals}, {"fscontext", context}, {"cmdline", cmdline}, {"listener", listener},
    };
    static const char *const modes[] = {"r", "w", "rw"};
    static const struct kind refusing[] = {{"map", map}, {"program", program}, {"landlock", landlock}};
    /* More than a write may take at a time. */
    page = mmap((void *)0x10000000, 1 << 17, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    int lowest = dup(0);
    close(lowest);
    /* The output this began with, which none of these writes to. */
    ranged("stdout", "own", 1, 1);
    ranged("stderr", "own", 1, 2);
    /* Files that refuse what they could reach, too. */
    for (unsigned kind = 0; kind < sizeof refusing / sizeof *refusing; kind++)
        for (int call = 0; call < 2; call++) {
            long before[2], after[2];
            int fd = refusing[kind].open(O_RDWR);
            counted(before);
            long result = made(call, fd, (uintptr_t)page, 8, 0);
            counted(after);
            close(fd);
            printf("%s %s there: %ld", refusing[kind].name, names[call], result);
            printf(" counted %ld %ld\n", after[0] - before[0] - 1, after[1] - before[1]);
        }
    for (unsigned kind = 0; kind < sizeof kinds / sizeof *kinds; kind++) {
        int missing = 0;
        for (int mode = 0; mode < 3; mode++)
            for (int call = 0; call < 4; call++) {
                int fd = kinds[kind].open(mode);
                if (fd < 0) {
                    missing++;
                    continue;
                }
                ranged(kinds[kind].name, modes[mode], call, fd);
                close(fd);
                if (peer >= 0) close(peer);
                peer = -1;
            }
        if (missing == 12) printf("%s missing %d\n", kinds[kind].name, errno);
    }
    /* Writes by all, and reads by those that have none or refuse it. */
    for (unsigned kind = 0; kind < sizeof refused / sizeof *refused; kind++)
        for (int call = 1; call >= 0; call--) {
            if (!call && kind > 8 && kind != sizeof refused / sizeof *refused - 1) continue;
            int fd = refused[kind].open(O_RDWR);
            watched(refused[kind].name, call, fd);
            close(fd);
        }
    for (unsigned kind = 0; kind < sizeof ended / sizeof *ended; kind++) {
        int fd = ended[kind].open(O_RDWR);
        if (fd < 0) fd = ended[kind].open(O_RDONLY);
        last(ended[kind].name, fd);
        close(fd);
    }
    for (int full = 0; full < 2; full++) {
        int fd = appended(O_RDWR);
        if (full && write(fd, page, 2) != 2) printf("append: %d\n", errno);
        watched(full ? "full" : "append", 4, fd);
        close(fd);
    }
    filled();
    static const struct kind plain[] = {
        {"clear", clear}, {"loginuid", loginuid}, {"uptime", uptime}, {"pagemap", pagemap}, {"namespace", namespace},
        {"directory", processes}, {"sysfs", sysfs}, {"inotify", watches}, {"eventfd", counter}, {"fanotify", group},
        {"userfaultfd", fault}, {"null", null},
    };
    const int others = sizeof refused / sizeof *refused;
    for (int kind = 0; kind < others + (int)(sizeof plain / sizeof *plain); kind++) {
        const struct kind *one = kind < others ? &refused[kind] : &plain[kind - others];
        int fd = one->open(O_RDWR);
        if (fd < 0) fd = one->open(O_RDONLY);
        vectors(one->name, fd);
        close(fd);
    }
    /* Nothing above stays open but the listener's one. */
    printf("open %d\n", dup(0) - lowest);
    printf("closed");
    for (int call = 0; call < 4; call++) printf(" %ld", made(call, 999, (uintptr_t)page, 1ull << 62, -1));
    printf("\nend\n");
    return 0;
}
