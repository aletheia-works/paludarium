/* io_uring's writes to files of /proc that have a write of their own: from
   registered buffers, cut short by a fault, the position they leave, with
   another personality, and whose listeners hear of a new name. And writes
   whose range leaves the user half. Run as root. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* By the numbers and offsets of <linux/io_uring.h>, which musl has not. */
enum { WRITEV = 2, WRITE_FIXED = 5, WRITE = 23, WRITEV_FIXED = 61 };
enum { REGISTER_BUFFERS = 0, UNREGISTER_BUFFERS = 1, REGISTER_PERSONALITY = 9, REGISTER_IOWQ_AFF = 17 };
static struct {
    int fd;
    char *shared;
    unsigned char *entries;
    uint32_t p[30];
} ring;
static uint16_t personality;
static int set_up(void) {
    memset(ring.p, 0, sizeof ring.p);
    ring.fd = (int)syscall(SYS_io_uring_setup, 1L, ring.p);
    if (ring.fd < 0) return -errno;
    ring.shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd, 0);
    ring.entries = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, ring.fd, 0x10000000);
    return ring.shared == MAP_FAILED || ring.entries == MAP_FAILED ? -1 : 0;
}
static void tear_down(void) {
    munmap(ring.shared, 4096);
    munmap(ring.entries, 4096);
    close(ring.fd);
}
/* One request, waited for: its result. */
static int asked(int op, int fd, const void *from, uint32_t count, long long offset) {
    uint32_t tail = *(uint32_t *)(ring.shared + ring.p[11]);
    uint64_t address = (uintptr_t)from;
    memset(ring.entries, 0, 64);
    ring.entries[0] = (unsigned char)op;
    memcpy(ring.entries + 4, &fd, 4);
    memcpy(ring.entries + 8, &offset, 8);
    memcpy(ring.entries + 16, &address, 8);
    memcpy(ring.entries + 24, &count, 4);
    memcpy(ring.entries + 42, &personality, 2);
    ((uint32_t *)(ring.shared + ring.p[16]))[0] = 0;
    __atomic_store_n((uint32_t *)(ring.shared + ring.p[11]), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring.fd, 1L, 1L, 1L, NULL, 0L) != 1) return -1000 - errno;
    uint32_t *head = (uint32_t *)(ring.shared + ring.p[20]);
    int32_t result;
    memcpy(&result, ring.shared + ring.p[25] + 16 * (*head & *(uint32_t *)(ring.shared + ring.p[22])) + 8, 4);
    __atomic_store_n(head, *head + 1, __ATOMIC_RELEASE);
    return result;
}
/* The count, or minus the error. */
static int given(long result) {
    return result < 0 ? -errno : (int)result;
}
/* The first line `path` reads as. */
static void shown(const char *path) {
    char text[64] = "";
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    long count = fd < 0 ? 0 : read(fd, text, sizeof text - 1);
    close(fd);
    text[count > 0 ? count : 0] = 0;
    text[strcspn(text, "\n")] = 0;
    printf(" '%s'", text);
}
static int opened(const char *path, int flags) {
    prctl(PR_SET_NAME, "before");
    return open(path, flags | O_CLOEXEC);
}
static char *pages(int count) {
    return mmap(NULL, 4096 * count, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
static void in_child(const char *what, void (*work)(int), int way) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        if (set_up()) _exit(1);
        work(way);
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status) printf("%s %d: child %d\n", what, way, status);
}

/* From a registered buffer; then with other pages, and none, at its address. */
static void registered(int unused) {
    (void)unused;
    static const char *paths[] = {"/proc/self/comm", "/proc/self/coredump_filter"};
    static const char *first[] = {"pinned", "0x21"}, *second[] = {"mapped", "0x33"};
    char *page = pages(1);
    struct iovec buffer = {page, 4096}, part = {page + 0x41, 5};
    printf("register %d\n", given(syscall(SYS_io_uring_register, ring.fd, REGISTER_BUFFERS, &buffer, 1L)));
    for (int i = 0; i < 2; i++) {
        uint32_t length = (uint32_t)strlen(first[i]);
        int fd = opened(paths[i], O_WRONLY);
        strcpy(page, first[i]);
        printf("%s fixed %d", paths[i], asked(WRITE_FIXED, fd, page, length, 0));
        shown(paths[i]);
        printf(" within %d", asked(WRITE_FIXED, fd, page + 1, length - 1, 0));
        shown(paths[i]);
        printf(" none %d", asked(WRITE_FIXED, fd, page, 0, 0));
        printf(" outside %d", asked(WRITE_FIXED, fd, page + 4094, length, 0));
        shown(paths[i]);
        printf(" vector %d", asked(WRITEV_FIXED, fd, &part, 1, 0));
        shown(paths[i]);
        printf("\n");
        mmap(page, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        strcpy(page, second[i]);
        printf("%s other pages %d", paths[i], asked(WRITE_FIXED, fd, page, length, 0));
        shown(paths[i]);
        mprotect(page, 4096, PROT_NONE);
        printf(" no access %d", asked(WRITE_FIXED, fd, page, length, 0));
        shown(paths[i]);
        printf("\n");
        mprotect(page, 4096, PROT_READ | PROT_WRITE);
        syscall(SYS_io_uring_register, ring.fd, UNREGISTER_BUFFERS, NULL, 0L);
        syscall(SYS_io_uring_register, ring.fd, REGISTER_BUFFERS, &buffer, 1L);
        close(fd);
    }
}

/* `count` bytes, of which the first `readable` are. */
static void faulting(const char *path, const char *text, uint32_t count) {
    static char *end;
    if (!end) {
        end = pages(2) + 4096;
        munmap(end, 4096);
    }
    uint32_t readable = (uint32_t)strlen(text);
    struct iovec vector = {memcpy(end - readable, text, readable), count};
    for (int way = 0; way < 4; way++) {
        int fd = opened(path, O_WRONLY), result;
        if (way == 0) result = given(write(fd, vector.iov_base, count));
        else if (way == 1) result = given(writev(fd, &vector, 1));
        else if (way == 2) result = asked(WRITE, fd, vector.iov_base, count, 0);
        else result = asked(WRITEV, fd, &vector, 1, 0);
        printf("%s %u of %u way %d gives %d", path, readable, count, way, result);
        shown(path);
        printf(" at %ld\n", (long)lseek(fd, 0, SEEK_CUR));
        close(fd);
    }
}

/* What a descriptor reads after its write, when another has written since. */
static void read_after(int way) {
    char text[16] = "";
    if (unshare(CLONE_NEWUSER)) _exit(2);
    int fd = open("/proc/self/setgroups", O_RDWR | O_CLOEXEC);
    int other = open("/proc/self/setgroups", O_WRONLY | O_CLOEXEC);
    int result = way == 0   ? given(write(fd, "allow", 5))
                 : way == 1 ? asked(WRITE, fd, "allow", 5, -1)
                            : asked(WRITE, fd, "allow", 5, 0);
    printf("setgroups way %d gives %d at %ld", way, result, (long)lseek(fd, 0, SEEK_CUR));
    if (way < 3) printf(" other %d", given(write(other, "deny", 4)));
    int count = given(read(fd, text, sizeof text - 1));
    text[strcspn(text, "\n")] = '|';
    printf(" reads %d '%s'\n", count, text);
}

static void adjusted(const char *who, int slack, int score) {
    static const char *scores[] = {"-5", "-6"};
    static int round;
    printf("%s slack %d", who, asked(WRITE, slack, "60000", 5, 0));
    printf(" is %d", prctl(PR_GET_TIMERSLACK));
    printf(" score %d", asked(WRITE, score, scores[round++ > 1], 2, 0));
    shown("/proc/self/oom_score_adj");
    printf("\n");
}
/* A request's own credentials: root's for nobody, or nobody's for root. */
static void as_another(int way) {
    int slack = open("/proc/self/timerslack_ns", O_WRONLY | O_CLOEXEC);
    int direct = open("/proc/self/timerslack_ns", O_WRONLY | O_CLOEXEC | O_NONBLOCK);
    int score = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    int login = open("/proc/self/loginuid", O_WRONLY | O_CLOEXEC);
    if (way == 1 && seteuid(65534)) _exit(2);
    uint16_t other = (uint16_t)given(syscall(SYS_io_uring_register, ring.fd, REGISTER_PERSONALITY, NULL, 0L));
    if (way == 0 && setresuid(65534, 65534, 65534)) _exit(3);
    if (way == 1 && seteuid(0)) _exit(4);
    printf("way %d personality %d\n", way, other);
    adjusted("own", slack, score);
    personality = other;
    adjusted("other's", slack, score);
    personality = 0;
    adjusted("own again", slack, score);
    printf("own not blocking %d", asked(WRITE, direct, "70000", 5, 0));
    printf(" is %d", prctl(PR_GET_TIMERSLACK));
    printf(" loginuid %d\n", asked(WRITE, login, "0", 1, 0));
}
/* A map written with the user namespace's own credentials, or its parent's. */
static void mapped(int way) {
    uint16_t other = (uint16_t)given(syscall(SYS_io_uring_register, ring.fd, REGISTER_PERSONALITY, NULL, 0L));
    if (unshare(CLONE_NEWUSER)) _exit(2);
    int fd = open("/proc/self/uid_map", O_WRONLY | O_CLOEXEC);
    if (way) personality = other;
    printf("uid_map way %d gives %d", way, asked(WRITE, fd, "0 0 1\n", 6, 0));
    shown("/proc/self/uid_map");
    printf("\n");
}

/* A counter's records of new names, and no others: a ring's first worker is
   one too. */
struct listener {
    char *shared;
    uint64_t at;
};
static int listen_to(struct listener *listener, pid_t tid) {
    uint32_t event[16] = {1, 64, 9};
    event[10] = 1U << 9; /* comm */
    int fd = (int)syscall(SYS_perf_event_open, event, (long)tid, -1L, -1L, 8L);
    if (fd < 0) return -errno;
    listener->shared = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    listener->at = 0;
    return listener->shared == MAP_FAILED ? -errno : 0;
}
static pid_t thread_id;
static void heard(const char *who, struct listener *listener) {
    uint64_t head = __atomic_load_n((uint64_t *)(listener->shared + 1024), __ATOMIC_ACQUIRE);
    int names = 0;
    printf(" %s hears", who);
    while (listener->at < head) {
        char *record = listener->shared + 4096 + listener->at % 4096;
        uint32_t type, tid;
        uint16_t size;
        memcpy(&type, record, 4);
        memcpy(&size, record + 6, 2);
        memcpy(&tid, record + 12, 4);
        if (type == 3) {
            const char *whose = tid == (uint32_t)getpid() ? "leader" : tid == (uint32_t)thread_id ? "thread" : "other";
            printf(" of the %s '%s'", whose, record + 16);
            names++;
        }
        listener->at += size;
        if (!size) break;
    }
    if (!names) printf(" nothing");
}
static int started[2], ended[2];
static void *waiting(void *unused) {
    char byte = 0;
    thread_id = (pid_t)syscall(SYS_gettid);
    if (write(started[1], &byte, 1) != 1 || read(ended[0], &byte, 1) != 1) _exit(5);
    return unused;
}
static void named(int unused) {
    (void)unused;
    pthread_t thread;
    char byte, path[2][64];
    struct listener leader, other;
    if (pipe(started) || pipe(ended) || pthread_create(&thread, NULL, waiting, NULL)) _exit(2);
    if (read(started[0], &byte, 1) != 1) _exit(3);
    snprintf(path[0], sizeof path[0], "/proc/self/task/%d/comm", getpid());
    snprintf(path[1], sizeof path[1], "/proc/self/task/%d/comm", thread_id);
    printf("listen %d", listen_to(&leader, 0));
    printf(" %d\n", listen_to(&other, thread_id));
    for (int whose = 0; whose < 2; whose++) {
        for (int way = 0; way < 3; way++) {
            static const char *names[] = {"written", "worker", "direct"};
            int fd = open(path[whose], O_WRONLY | O_CLOEXEC | (way == 2 ? O_NONBLOCK : 0));
            uint32_t length = (uint32_t)strlen(names[way]);
            int result = way ? asked(WRITE, fd, names[way], length, 0) : given(write(fd, names[way], length));
            printf("%s's name %s %d", whose ? "thread" : "leader", names[way], result);
            shown(path[whose]);
            heard("leader", &leader);
            heard("thread", &other);
            printf("\n");
            close(fd);
        }
    }
    if (write(ended[1], "", 1) != 1) _exit(4);
    pthread_join(thread, NULL);
}

/* Writes whose range leaves the user half, and one that does not, though
   only its first page is there. */
static void beyond(int unused) {
    (void)unused;
    static const uint64_t counts[] = {1ull << 40, 1ull << 62, 1ull << 63, ~0ull};
    static const char *paths[] = {"/proc/self/comm", "/proc/self/clear_refs", "/proc/self/oom_score_adj"};
    char *page = pages(2);
    munmap(page + 4096, 4096);
    /* Low, so that the first count leads nowhere outside. */
    page = mremap(page, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)0x10000000);
    for (int i = 0; i < 3; i++) {
        int fd = opened(paths[i], O_RDWR);
        printf("%s", paths[i]);
        for (int count = 0; count < 4; count++) {
            strcpy(page, "1");
            long result = given(syscall(SYS_write, fd, page, counts[count]));
            printf(" %ld", result);
            result = given(syscall(SYS_write, fd, NULL, counts[count]));
            printf(" from 0 %ld", result);
        }
        if (i == 0) shown(paths[i]);
        if (i == 1) printf(" read %d", given(syscall(SYS_read, fd, page, 1ull << 62)));
        printf("\n");
        close(fd);
    }
    /* Each kind that has a write, and three without one. */
    static const char *files[] = {
        "/proc/self/autogroup", "/proc/self/clear_refs", "/proc/self/comm", "/proc/self/coredump_filter",
        "/proc/self/gid_map", "/proc/self/loginuid", "/proc/self/mem", "/proc/self/oom_adj",
        "/proc/self/oom_score_adj", "/proc/self/projid_map", "/proc/self/sched", "/proc/self/setgroups",
        "/proc/self/timens_offsets", "/proc/self/timerslack_ns", "/proc/self/uid_map", "/proc/uptime",
        "/proc/self/cmdline", "/proc/self/pagemap", "/proc/self/status",
    };
    uint64_t start = (uintptr_t)page, outside = ~0ull << 47;
    const uint64_t ranges[][2] = {
        {outside, 0}, {outside, 1}, {outside, 1ull << 62}, {start, 1ull << 62}, {start, 1ull << 63},
        {start, ~0ull}, {0, 1ull << 62}, {0, ~0ull},
    };
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
        int fd = open(files[i], O_WRONLY);
        printf("%s %s", files[i], fd < 0 ? "does not open" : "gives");
        for (int range = 0; fd >= 0 && range < 8; range++)
            printf(" %d", given(syscall(SYS_write, fd, ranges[range][0], ranges[range][1])));
        printf("\n");
        if (fd >= 0) close(fd);
    }
    shown("/proc/self/comm");
    printf(" is the name still\n");
}
static int notes(int watch) {
    char events[1024];
    long size = read(watch, events, sizeof events);
    return size < 0 ? 0 : (int)(size / 16);
}
/* A write refused with EAGAIN, as another came just before: what its
   watches hear of. */
static void limited(int way) {
    int watch = inotify_init1(IN_NONBLOCK), result = 0, heard = 0;
    setsid();
    if (setresuid(65534, 65534, 65534)) _exit(2);
    prctl(PR_SET_DUMPABLE, 1);
    int fd = open("/proc/self/autogroup", O_WRONLY | O_CLOEXEC | (way == 2 ? O_NONBLOCK : 0));
    if (inotify_add_watch(watch, "/proc/self/autogroup", IN_MODIFY) < 0) _exit(3);
    /* Until the second write comes soon enough after the first. */
    for (int tries = 0; tries < 100 && result != -EAGAIN; tries++) {
        while (write(fd, "1", 1) != 1) usleep(10000);
        notes(watch);
        result = way == 0 ? given(write(fd, "1", 1)) : asked(WRITE, fd, "1", 1, 0);
        heard = notes(watch);
    }
    printf("autogroup way %d gives %d and tells %d\n", way, result, heard);
}
static void set(const char *path, const char *value) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    printf("%s set to %s: %d\n", path, value, given(write(fd, value, strlen(value))));
    close(fd);
}
/* Who hears of a name that a ring's worker writes, by what the event counts
   and how a new thread inherits it: one of each CPU, as an event that is
   inherited has no buffer otherwise. The worker's own name, and how many
   workers there are, are not shown. A record tells the ID of the event opened
   and, as its stream, that of the one that heard: the worker's own of an
   inherited one. */
enum { HEARD_CPUS = 64 };
static const struct {
    const char *what;
    uint64_t flags;
    int of_thread, every_task, late;
} hearers[] = {
    {"alone", 0, 0, 0, 0},
    {"inherited", 1U << 1, 0, 0, 0},
    {"inherited by threads", 1U << 1 | 1ULL << 35, 0, 0, 0},
    {"inherited, disabled", 1U << 1 | 1, 0, 0, 0},
    {"inherited, the other thread's", 1U << 1, 1, 0, 0},
    {"every task's", 0, 0, 1, 0},
    {"inherited, after a worker's first write", 1U << 1, 0, 0, 1},
    {"inherited, after its ring was closed", 1U << 1, 0, 0, 2},
    {"inherited, after its ring was closed but stays mapped", 1U << 1, 0, 0, 3},
    {"inherited, after its ring was closed with another open", 1U << 1, 0, 0, 4},
};
/* Leaves the leader on one CPU and the ring's workers on the others, if there
   are any. Where the two follow each other on a CPU, Linux may have them swap
   their events rather than stop and start them, and a worker then has the event
   opened, not its own. */
static void apart(void) {
    cpu_set_t all, leader;
    int first = 0;
    if (sched_getaffinity(0, sizeof all, &all)) _exit(11);
    if (CPU_COUNT(&all) < 2) return;
    while (!CPU_ISSET(first, &all)) first++;
    CPU_ZERO(&leader);
    CPU_SET(first, &leader);
    CPU_CLR(first, &all);
    if (syscall(SYS_io_uring_register, ring.fd, (long)REGISTER_IOWQ_AFF, &all, (long)sizeof all)) _exit(12);
    if (sched_setaffinity(0, sizeof leader, &leader)) _exit(13);
}
/* Waits until no ring's worker is left beside the leader and the other thread. */
static void alone(void) {
    for (int tries = 0; tries < 2000; tries++) {
        DIR *tasks = opendir("/proc/self/task");
        int count = 0;
        if (!tasks) _exit(14);
        for (struct dirent *entry; (entry = readdir(tasks));) count += entry->d_name[0] != '.';
        closedir(tasks);
        if (count <= 2) return;
        usleep(5000);
    }
    _exit(15);
}
static void hears(int way) {
    pthread_t thread;
    char byte, path[2][64];
    char *shared[HEARD_CPUS];
    uint64_t own[HEARD_CPUS];
    uint32_t process = (uint32_t)getpid();
    uint64_t event[16] = {1 | 128ULL << 32, 9};
    if (pipe2(started, O_CLOEXEC) || pipe2(ended, O_CLOEXEC)) _exit(3);
    if (pthread_create(&thread, NULL, waiting, NULL) || read(started[0], &byte, 1) != 1) _exit(4);
    /* Before apart(): musl counts the CPUs that the thread may run on. */
    int count = (int)sysconf(_SC_NPROCESSORS_CONF);
    if (count > HEARD_CPUS) count = HEARD_CPUS;
    event[3] = 2 | 1U << 6 | 1U << 9; /* PERF_SAMPLE_TID, ID, STREAM_ID */
    event[5] = hearers[way].flags | 1U << 9 | 1U << 18; /* comm, sample_id_all */
    long of = hearers[way].every_task ? -1 : hearers[way].of_thread ? thread_id : 0;
    snprintf(path[0], sizeof path[0], "/proc/self/task/%d/comm", getpid());
    snprintf(path[1], sizeof path[1], "/proc/self/task/%d/comm", thread_id);
    if (hearers[way].late) {
        int fd = open(path[0], O_WRONLY | O_CLOEXEC);
        if (asked(WRITE, fd, "early", 5, 0) != 5) _exit(8);
        close(fd);
        usleep(20000);
        __typeof__(ring) first = ring;
        if (hearers[way].late == 2) tear_down();
        if (hearers[way].late == 3) close(ring.fd);
        if (hearers[way].late == 4) {
            if (set_up()) _exit(9);
            munmap(first.shared, 4096);
            munmap(first.entries, 4096);
            close(first.fd);
        }
        if (hearers[way].late == 2) alone();
        else usleep(100000);
        if ((hearers[way].late == 2 || hearers[way].late == 3) && set_up()) _exit(10);
    }
    /* Of the last ring, whose workers are new after a closed one. Where the ring
       is the first still, its worker stays where it is. */
    apart();
    for (long cpu = 0; cpu < count; cpu++) {
        int fd = (int)syscall(SYS_perf_event_open, event, of, cpu, -1L, 8L);
        if (fd < 0 || ioctl(fd, 0x80082407, &own[cpu])) _exit(6); /* PERF_EVENT_IOC_ID */
        shared[cpu] = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (shared[cpu] == MAP_FAILED) _exit(7);
    }
    for (int to = 0; to < 2; to++) {
        int fd = open(path[to], O_WRONLY | O_CLOEXEC), names = 0;
        printf("%s, the %s's name %d:", hearers[way].what, to ? "thread" : "leader",
               asked(WRITE, fd, to ? "other" : "first", 5, 0));
        for (int cpu = 0; cpu < count; cpu++) {
            uint64_t head = __atomic_load_n((uint64_t *)(shared[cpu] + 1024), __ATOMIC_ACQUIRE);
            for (uint64_t at = 0; at < head;) {
                char *record = shared[cpu] + 4096 + at;
                uint32_t type, whose[2], by[2];
                uint16_t size;
                uint64_t ids[2];
                memcpy(&type, record, 4);
                memcpy(&size, record + 6, 2);
                memcpy(whose, record + 8, 8);
                memcpy(by, record + size - 24, 8);
                memcpy(ids, record + size - 16, 16);
                if (type == 3 && !strcmp(record + 16, to ? "other" : "first")) {
                    names++;
                    printf(" of the %s in %s by %s of %s, %s and %s",
                           whose[1] == process ? "leader" : whose[1] == (uint32_t)thread_id ? "thread" : "?",
                           whose[0] == process ? "its process" : "?",
                           by[1] == process ? "the leader" : by[1] == (uint32_t)thread_id ? "the thread" : "another",
                           by[0] == process ? "its process" : "?", ids[0] == own[cpu] ? "its ID" : "another ID",
                           ids[1] == own[cpu] ? "its stream" : ids[1] ? "another stream" : "no stream");
                }
                at += size;
                if (!size) break;
            }
        }
        printf(names ? "\n" : " nothing\n");
        close(fd);
    }
}
int main(void) {
    /* What is shown below must not be what whoever ran this left: a CI
       runner's jobs, say, have an oom_score_adj of their own. */
    set("/proc/self/oom_score_adj", "7");
    set("/proc/self/coredump_filter", "0x33");
    prctl(PR_SET_TIMERSLACK, 50000);
    in_child("registered", registered, 0);
    if (set_up()) return 1;
    faulting("/proc/self/comm", "abc", 4);
    faulting("/proc/self/comm", "abcdefghijklmn", 20);
    faulting("/proc/self/comm", "abcdefghijklmno", 16);
    faulting("/proc/self/comm", "abcdefghijklmnop", 20);
    faulting("/proc/self/coredump_filter", "0x33", 8);
    faulting("/proc/self/coredump_filter", "0000000000000000000000000000000051", 40);
    faulting("/proc/self/clear_refs", "1          ", 20);
    faulting("/proc/self/clear_refs", "1           ", 20);
    faulting("/proc/self/oom_score_adj", "1          ", 20);
    faulting("/proc/self/oom_score_adj", "1           ", 20);
    tear_down();
    for (int way = 0; way < 3; way++) in_child("setgroups", read_after, way);
    for (int way = 0; way < 2; way++) in_child("another", as_another, way);
    for (int way = 0; way < 2; way++) in_child("uid_map", mapped, way);
    in_child("named", named, 0);
    for (int way = 0; way < 10; way++) in_child("hears", hears, way);
    in_child("beyond", beyond, 0);
    for (int way = 0; way < 3; way++) in_child("autogroup", limited, way);
    printf("end\n");
    return 0;
}
