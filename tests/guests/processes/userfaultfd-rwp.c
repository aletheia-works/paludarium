/* userfaultfd's read-write protection (UFFDIO_REGISTER_MODE_RWP), which only
   Linux master has, 7.0 not: registration and its errors, UFFDIO_RWPROTECT and
   its errors, the faults of reads, writes, instruction fetches, system calls'
   copies and get_user_pages, /proc/self/mem, which does not wait, what
   mprotect, MADV_DONTNEED, a hole punched into a memfd, its truncation,
   MADV_REMOVE, UFFDIO_COPY, UFFDIO_MOVE, fork and mremap do to the protection
   (the bits of /proc/self/pagemap, the `ur` of smaps), unregistering and
   closing, fork's event, and SIGBUS rather than a message; UFFD_FEATURE_RWP_ASYNC,
   with which an access ends its page's protection rather than waiting, and
   UFFDIO_SET_MODE, which turns it on and off, with their errors, the whole of
   what UFFDIO_API and fdinfo report, and PAGEMAP_SCAN's PAGE_IS_ACCESSED; and
   where PAGEMAP_SCAN of master differs from 7.0 outside the mode: which pages
   are written in memory no userfaultfd registered, an unknown ioctl, and a scan
   once the address space is gone. On a kernel without the mode it prints what
   UFFDIO_API gives and ends. MADV_COLLAPSE is left out, as it needs huge
   pages. It runs as root, for a userfaultfd that the kernel's own faults reach
   (CAP_SYS_PTRACE). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#define PAGE 4096
#define RWP_FEATURE (1ULL << 17)
#define RWP_ASYNC (1ULL << 18)
#define WP_ASYNC (1ULL << 15)
#define EVENT_FORK (1ULL << 1)
#define SIGBUS_FEATURE (1ULL << 7)
#define API 0xc018aa3f
#define REGISTER 0xc020aa00
#define UNREGISTER 0x8010aa01
#define COPY 0xc028aa03
#define MOVE 0xc028aa05
#define WRITEPROTECT 0xc018aa06
#define RWPROTECT 0xc018aa09
#define SET_MODE 0x4010aa0a
#define PAGEMAP_SCAN 0xc0606610
#define IS_WPALLOWED 1
#define IS_WRITTEN 2
#define IS_PRESENT 8
#define IS_ACCESSED (1 << 9)
struct region { uint64_t start, end, categories; };
struct msg { uint8_t event, r1; uint16_t r2; uint32_t r3; uint64_t flags, address; uint32_t ptid, pad; };

static const char *err(long r) {
    static char b[32];
    if (r >= 0) { snprintf(b, sizeof b, "%ld", r); return b; }
    return strerror(errno);
}
static int ready(uint64_t features) {
    int fd = syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
    uint64_t api[3] = {0xaa, features, 0};
    long ret = ioctl(fd, API, api);
    if (ret) {
        /* The one line a kernel without the mode gives. */
        printf("UFFDIO_API: %ld errno %d\n", ret, errno);
        exit(0);
    }
    return fd;
}
static long reg(int fd, void *at, size_t len, uint64_t mode, uint64_t *ioctls) {
    uint64_t r[4] = {(uintptr_t)at, len, mode, 0};
    long ret = ioctl(fd, REGISTER, r);
    if (ioctls) *ioctls = r[3];
    return ret;
}
static long unreg(int fd, void *at, size_t len) {
    uint64_t r[2] = {(uintptr_t)at, len};
    return ioctl(fd, UNREGISTER, r);
}
static long rwp(int fd, void *at, size_t len, uint64_t mode) {
    uint64_t r[3] = {(uintptr_t)at, len, mode};
    return ioctl(fd, RWPROTECT, r);
}
static char *map(size_t pages, int prot, int flags, int file) {
    char *area = mmap(NULL, (pages + 2) * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return mmap(area + PAGE, pages * PAGE, prot, flags | MAP_FIXED, file, 0);
}
#define RW (PROT_READ | PROT_WRITE)
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)
static char *area(size_t pages) {
    char *a = map(pages, RW, ANON, -1);
    for (size_t i = 0; i < pages; i++) a[i * PAGE] = 'a' + i;
    return a;
}
static int bits(void *at) {
    int f = open("/proc/self/pagemap", O_RDONLY);
    uint64_t e = 0;
    pread(f, &e, 8, (uintptr_t)at / PAGE * 8);
    close(f);
    return (int)(e >> 63) * 100 + (int)(e >> 62 & 1) * 10 + (int)(e >> 57 & 1);
}
static sigjmp_buf back;
static void caught(int sig, siginfo_t *i, void *c) { (void)c; siglongjmp(back, sig * 100 + i->si_code); }
/* What a read (0), a write (1) or a call (2) of `at` does, in this thread. */
static void try(const char *what, volatile char *at, int kind) {
    int got = sigsetjmp(back, 1);
    if (got) { printf("%s: signal %d code %d\n", what, got / 100, got % 100); return; }
    if (kind == 0) printf("%s: read %d\n", what, *at);
    else if (kind == 1) { *at = 'w'; printf("%s: written\n", what); }
    else { ((void (*)(void))at)(); printf("%s: called\n", what); }
}
struct toucher { char *at; int kind; char seen; long ret; int other; };
static void *touch(void *arg) {
    struct toucher *t = arg;
    switch (t->kind) {
    case 0: t->seen = *(volatile char *)t->at; break;
    case 1: *(volatile char *)t->at = 'W'; t->seen = *t->at; break;
    case 2: ((void (*)(void))t->at)(); break;
    case 3: t->ret = write(t->other, t->at, 4); break;
    case 4: t->ret = read(t->other, t->at, 4); break;
    case 5: t->ret = madvise(t->at, PAGE, 22); break;
    case 6: t->ret = mlock(t->at, PAGE); break;
    case 7: t->ret = madvise(t->at, PAGE, 23); break;
    case 9: t->ret = sigsetjmp(back, 1); if (!t->ret) ((void (*)(void))t->at)(); break;
    case 8: {
        char b[4];
        struct iovec l = {b, 4}, r = {t->at, 4};
        t->ret = process_vm_readv(getpid(), &l, 1, &r, 1, 0);
        t->seen = b[0];
        break;
    }
    }
    return NULL;
}
static void serve(const char *what, int fd, char *base, struct toucher t) {
    pthread_t thread;
    char *page = (char *)((uintptr_t)t.at & -PAGE);
    pthread_create(&thread, NULL, touch, &t);
    struct pollfd p = {fd, POLLIN, 0};
    struct msg m = {0};
    if (poll(&p, 1, 3000) != 1) printf("%s: no message\n", what);
    else {
        long n = read(fd, &m, sizeof m);
        printf("%s: %ld event %#x flags %#llx at %ld\n", what, n, m.event,
               (unsigned long long)m.flags, (long)(m.address - (uintptr_t)base));
        printf("%s: resolve %s\n", what, err(rwp(fd, page, PAGE, 0)));
    }
    pthread_join(thread, NULL);
    printf("%s: ret %ld seen %d\n", what, t.ret, t.seen);
}
static void flags_of(const char *what, void *at) {
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512];
    int in = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long s, e;
        if (sscanf(line, "%lx-%lx ", &s, &e) == 2) in = s <= (uintptr_t)at && (uintptr_t)at < e;
        else if (in && !strncmp(line, "VmFlags:", 8)) {
            int um = !!strstr(line, " um"), uw = !!strstr(line, " uw"), ur = !!strstr(line, " ur");
            printf("%s: um=%d uw=%d ur=%d\n", what, um, uw, ur);
        }
    }
    fclose(f);
}
struct forked { int fd, child; };
static void *read_fork(void *arg) {
    struct forked *f = arg;
    struct pollfd p = {f->fd, POLLIN, 0};
    struct msg m = {0};
    poll(&p, 1, 3000);
    read(f->fd, &m, sizeof m);
    printf("fork event: %#x\n", m.event);
    f->child = (int)(uint32_t)m.flags;
    return NULL;
}
static long set_mode(int fd, uint64_t enable, uint64_t disable) {
    uint64_t m[2] = {enable, disable};
    return ioctl(fd, SET_MODE, m);
}
/* PAGEMAP_SCAN of the `pages` pages at `at` on `pm`, for the pages with the
   categories `want` once `inverted` are turned over, any of `any`, reporting
   `report`: its result and the regions, as offsets from `at` in pages. */
static void scan(const char *what, int pm, char *at, long pages, uint64_t inverted,
                 uint64_t want, uint64_t any, uint64_t report) {
    struct region vec[8];
    uint64_t a[12] = {96, 0, (uintptr_t)at, (uintptr_t)at + pages * PAGE, 0,
                      (uintptr_t)vec, 8, 0, inverted, want, any, report};
    long r = ioctl(pm, PAGEMAP_SCAN, a);
    printf("%s: %s", what, err(r));
    for (long i = 0; i < r; i++)
        printf(" [%ld,%ld)%#llx", (long)(vec[i].start - (uintptr_t)at) / PAGE,
               (long)(vec[i].end - (uintptr_t)at) / PAGE, (unsigned long long)vec[i].categories);
    printf("\n");
}
/* The API line of the userfaultfd's fdinfo, ioctls and all. */
static void api_line(const char *what, int fd) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, "API:", 4))
            printf("%s: %s", what, line);
    if (f)
        fclose(f);
}
static void *read_one(void *arg) {
    volatile char *at = arg;
    return (void *)(uintptr_t)*at;
}
/* UFFD_FEATURE_RWP_ASYNC and UFFDIO_SET_MODE. */
static void asynchronous(int out) {
    int fd = syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
    uint64_t api[3] = {0xaa, RWP_ASYNC, 0};
    printf("async alone: %s", err(ioctl(fd, API, api)));
    printf(" -> %llx %llx %llx\n", (unsigned long long)api[0], (unsigned long long)api[1],
           (unsigned long long)api[2]);
    close(fd);
    fd = syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
    printf("set mode before API: %s\n", err(set_mode(fd, 0, 0)));
    uint64_t both[3] = {0xaa, RWP_FEATURE | RWP_ASYNC, 0};
    printf("async API: %s", err(ioctl(fd, API, both)));
    printf(" -> %llx %llx %llx\n", (unsigned long long)both[0], (unsigned long long)both[1],
           (unsigned long long)both[2]);
    api_line("async fdinfo", fd);
    int pm = open("/proc/self/pagemap", O_RDONLY);
    char *a = area(4);
    printf("async register: %s\n", err(reg(fd, a, 4 * PAGE, 8, NULL)));
    scan("accessed before", pm, a, 4, 0, 0, IS_PRESENT | IS_ACCESSED, IS_PRESENT | IS_ACCESSED);
    printf("async protect: %s\n", err(rwp(fd, a, 4 * PAGE, 1)));
    scan("accessed protected", pm, a, 4, 0, 0, IS_PRESENT | IS_ACCESSED, IS_PRESENT | IS_ACCESSED);
    try("async read", a, 0);
    try("async write", a + 2 * PAGE, 1);
    printf("async write(2): %s\n", err(write(out, a + 3 * PAGE, 1)));
    int states[4];
    for (int i = 0; i < 4; i++)
        states[i] = bits(a + i * PAGE);
    printf("async pagemap: %d %d %d %d\n", states[0], states[1], states[2], states[3]);
    struct pollfd p = {fd, POLLIN, 0};
    printf("async poll: %d\n", poll(&p, 1, 0));
    /* The pages not accessed since, as a scan for them asks. */
    scan("not accessed", pm, a, 4, IS_ACCESSED, IS_ACCESSED | IS_PRESENT, 0, IS_ACCESSED);
    scan("accessed", pm, a, 4, 0, IS_ACCESSED, 0, IS_ACCESSED | IS_WRITTEN | IS_WPALLOWED);
    /* Its errors. */
    printf("set mode both: %s\n", err(set_mode(fd, RWP_ASYNC, RWP_ASYNC)));
    printf("set mode other: %s\n", err(set_mode(fd, WP_ASYNC, 0)));
    printf("set mode other off: %s\n", err(set_mode(fd, 0, WP_ASYNC)));
    printf("set mode unknown: %s\n", err(set_mode(fd, 1ULL << 40, 0)));
    printf("set mode null: %s\n", err(ioctl(fd, SET_MODE, NULL)));
    int plain = syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
    uint64_t none[3] = {0xaa, 0, 0};
    ioctl(plain, API, none);
    printf("set mode without rwp: %s\n", err(set_mode(plain, RWP_ASYNC, 0)));
    printf("set mode off without rwp: %s\n", err(set_mode(plain, 0, RWP_ASYNC)));
    printf("set mode nothing: %s\n", err(set_mode(plain, 0, 0)));
    close(plain);
    /* Off: an access waits, until turning it on ends the wait. */
    printf("set mode off: %s\n", err(set_mode(fd, 0, RWP_ASYNC)));
    api_line("off fdinfo", fd);
    printf("protect again: %s\n", err(rwp(fd, a + PAGE, PAGE, 1)));
    pthread_t t;
    pthread_create(&t, NULL, read_one, a + PAGE);
    struct msg m = {0};
    p.revents = 0;
    printf("off poll: %d\n", poll(&p, 1, 3000));
    long n = read(fd, &m, sizeof m);
    printf("off message: %ld flags %#llx at %ld\n", n, (unsigned long long)m.flags,
           (long)(m.address - (uintptr_t)a) / PAGE);
    printf("set mode on: %s\n", err(set_mode(fd, RWP_ASYNC, 0)));
    void *seen;
    pthread_join(t, &seen);
    printf("woken read: %c, pagemap %d\n", (char)(uintptr_t)seen, bits(a + PAGE));
    close(pm);
    close(fd);
}
/* Where PAGEMAP_SCAN of master differs from 7.0 with no userfaultfd: no page
   is written outside a VMA registered for write protection, PAGE_IS_ACCESSED
   is a category, an unknown ioctl is ENOTTY, and a scan of an address space
   that is gone is ESRCH. */
static void scan_outside(void) {
    int pm = open("/proc/self/pagemap", O_RDONLY);
    char *a = area(3);
    a[0] = 'a';
    volatile char c = a[PAGE];
    (void)c;
    const uint64_t kinds = IS_WPALLOWED | IS_WRITTEN | IS_PRESENT;
    scan("unregistered", pm, a, 3, 0, 0, kinds, kinds);
    printf("unknown ioctl: %s\n", err(ioctl(pm, _IO('f', 0x20), 0)));
    scan("accessed outside", pm, a, 3, 0, 0, kinds, IS_ACCESSED);
    pid_t child = fork();
    if (child == 0) {
        pause();
        _exit(0);
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/pagemap", child);
    int gone = open(path, O_RDONLY);
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    scan("gone", gone, a, 3, 0, 0, kinds, kinds);
    close(gone);
    close(pm);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa = {0};
    sa.sa_sigaction = caught;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    uint64_t io;
    /* Registration and its errors. */
    int fd = ready(RWP_FEATURE);
    char *a = area(4);
    printf("with wp: %s\n", err(reg(fd, a, PAGE, 10, NULL)));
    printf("unknown mode: %s\n", err(reg(fd, a, PAGE, 16, NULL)));
    char *none = map(1, PROT_NONE, ANON, -1);
    printf("no access: %s\n", err(reg(fd, none, PAGE, 8, NULL)));
    printf("no access, missing: %s\n", err(reg(fd, none, PAGE, 1, NULL)));
    int disk = open("/proc/self/exe", O_RDONLY);
    char *file = map(1, PROT_READ, MAP_PRIVATE, disk);
    printf("file: %s\n", err(reg(fd, file, PAGE, 8, NULL)));
    printf("register: %s\n", err(reg(fd, a, 4 * PAGE, 8, &io)));
    printf("ioctls: %#llx\n", (unsigned long long)io);
    flags_of("smaps", a);
    printf("to missing: %s\n", err(reg(fd, a, PAGE, 1, NULL)));
    printf("to wp: %s\n", err(reg(fd, a, PAGE, 2, NULL)));
    /* UFFDIO_RWPROTECT's errors. */
    printf("bad mode: %s\n", err(rwp(fd, a, PAGE, 4)));
    printf("both modes: %s\n", err(rwp(fd, a, PAGE, 3)));
    printf("unaligned: %s\n", err(rwp(fd, a + 1, PAGE, 1)));
    printf("empty: %s\n", err(rwp(fd, a, 0, 1)));
    printf("not mapped alike: %s\n", err(rwp(fd, a, 5 * PAGE, 1)));
    printf("null: %s\n", err(ioctl(fd, RWPROTECT, NULL)));
    uint64_t wp[3] = {(uintptr_t)a, PAGE, 1};
    printf("writeprotect: %s\n", err(ioctl(fd, WRITEPROTECT, wp)));
    try("still open", a, 0);
    /* Faults. */
    printf("protect: %s\n", err(rwp(fd, a, 4 * PAGE, 1)));
    printf("pagemap: %d\n", bits(a));
    serve("read", fd, a, (struct toucher){a + 5, 0, 0, 0, 0});
    int open_page = bits(a), protected_page = bits(a + PAGE);
    printf("pagemap after: %d %d\n", open_page, protected_page);
    serve("write", fd, a, (struct toucher){a + PAGE, 1, 0, 0, 0});
    int pipes[2];
    pipe(pipes);
    serve("write(2)", fd, a, (struct toucher){a + 2 * PAGE, 3, 0, 0, pipes[1]});
    serve("read(2)", fd, a, (struct toucher){a + 3 * PAGE, 4, 0, 0, pipes[0]});
    printf("read(2) gave: %c\n", a[3 * PAGE]);
    for (int kind = 5; kind <= 8; kind++) {
        rwp(fd, a, PAGE, 1);
        char what[16];
        snprintf(what, sizeof what, "gup %d", kind);
        serve(what, fd, a, (struct toucher){a, kind, 0, 0, 0});
    }
    munlock(a, PAGE);
    /* An instruction fetched from the page. */
    char *code = map(1, RW | PROT_EXEC, ANON, -1);
    code[0] = (char)0xc3;
    try("code", code, 2);
    printf("code register: %s\n", err(reg(fd, code, PAGE, 8, NULL)));
    printf("code protect: %s\n", err(rwp(fd, code, PAGE, 1)));
    serve("fetch", fd, code, (struct toucher){code, 2, 0, 0, 0});
    /* One that may not be run is waited for, then refused. */
    mprotect(code, PAGE, RW);
    printf("code protect: %s\n", err(rwp(fd, code, PAGE, 1)));
    serve("fetch refused", fd, code, (struct toucher){code, 9, 0, 0, 0});
    /* /proc/self/mem does not wait. */
    int mem = open("/proc/self/mem", O_RDWR);
    char b[4] = "mem";
    rwp(fd, a, PAGE, 1);
    printf("mem read: %s\n", err(pread(mem, b, 1, (uintptr_t)a)));
    printf("mem write: %s\n", err(pwrite(mem, b, 1, (uintptr_t)a)));
    /* mprotect. */
    mprotect(a, PAGE, PROT_NONE);
    try("mprotect none", a, 0);
    printf("mem read, no access: %s\n", err(pread(mem, b, 1, (uintptr_t)a)));
    mprotect(a, PAGE, PROT_READ);
    printf("mprotect read: %d\n", bits(a));
    try("mprotect read, write", a, 1);
    serve("mprotect read", fd, a, (struct toucher){a, 0, 0, 0, 0});
    mprotect(a, PAGE, RW);
    /* Pages with no entry, and a discard. */
    char *h = map(3, RW, ANON, -1);
    h[0] = 'h';
    (void)*(volatile char *)(h + 2 * PAGE);
    reg(fd, h, 3 * PAGE, 8, NULL);
    printf("holes: %s\n", err(rwp(fd, h, 3 * PAGE, 1)));
    int written = bits(h), hole = bits(h + PAGE), zero_page = bits(h + 2 * PAGE);
    printf("holes: %d %d %d\n", written, hole, zero_page);
    try("hole", h + PAGE, 0);
    madvise(h, PAGE, MADV_DONTNEED);
    printf("discarded: %d\n", bits(h));
    try("discarded", h, 0);
    serve("zero page", fd, h, (struct toucher){h + 2 * PAGE, 0, 0, 0, 0});
    /* shmem: discard, hole punch, truncation. */
    int m = memfd_create("rwp", 0);
    ftruncate(m, 4 * PAGE);
    char *s = map(4, RW, MAP_SHARED, m);
    for (int i = 0; i < 4; i++) s[i * PAGE] = 's';
    printf("shmem register: %s\n", err(reg(fd, s, 4 * PAGE, 8, NULL)));
    printf("shmem protect: %s\n", err(rwp(fd, s, 4 * PAGE, 1)));
    madvise(s, PAGE, MADV_DONTNEED);
    printf("shmem discarded: %d\n", bits(s));
    try("shmem discarded", s, 0);
    fallocate(m, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, PAGE, PAGE);
    try("shmem punched", s + PAGE, 0);
    ftruncate(m, 3 * PAGE);
    ftruncate(m, 4 * PAGE);
    try("shmem truncated", s + 3 * PAGE, 0);
    serve("shmem", fd, s, (struct toucher){s + 2 * PAGE, 0, 0, 0, 0});
    char *anonymous = map(1, RW, MAP_SHARED | MAP_ANONYMOUS, -1);
    anonymous[0] = 'x';
    reg(fd, anonymous, PAGE, 8, NULL);
    rwp(fd, anonymous, PAGE, 1);
    printf("remove: %s\n", err(madvise(anonymous, PAGE, MADV_REMOVE)));
    try("removed", anonymous, 0);
    /* UFFDIO_COPY and UFFDIO_MOVE into the range. */
    char *d = map(3, RW, ANON, -1), *src = area(2);
    reg(fd, d, 3 * PAGE, 9, NULL);
    uint64_t copy[5] = {(uintptr_t)d, (uintptr_t)src, PAGE, 0, 0};
    printf("copy: %s\n", err(ioctl(fd, COPY, copy)));
    printf("copied: %d\n", bits(d));
    uint64_t move[5] = {(uintptr_t)d + PAGE, (uintptr_t)src + PAGE, PAGE, 0, 0};
    printf("move: %s\n", err(ioctl(fd, MOVE, move)));
    printf("moved: %d\n", bits(d + PAGE));
    serve("moved", fd, d, (struct toucher){d + PAGE, 0, 0, 0, 0});
    char *zero = map(1, RW, ANON, -1);
    (void)*(volatile char *)zero;
    uint64_t zmove[5] = {(uintptr_t)d + 2 * PAGE, (uintptr_t)zero, PAGE, 0, 0};
    printf("move zero: %s\n", err(ioctl(fd, MOVE, zmove)));
    printf("moved zero: %d\n", bits(d + 2 * PAGE));
    /* fork and mremap without their events. */
    rwp(fd, a, 4 * PAGE, 1);
    pid_t child = fork();
    if (!child) {
        flags_of("child smaps", a);
        printf("child: %d\n", bits(a));
        try("child", a, 0);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    printf("parent after fork: %d\n", bits(a));
    char *to = map(1, PROT_NONE, ANON, -1);
    to = mremap(a, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, to);
    flags_of("moved smaps", to);
    printf("mremapped: %d\n", bits(to));
    try("mremapped", to, 0);
    /* DONTWAKE, unregistering and closing. */
    printf("dontwake: %s\n", err(rwp(fd, a + PAGE, PAGE, 2)));
    try("dontwake", a + PAGE, 0);
    printf("unregister: %s\n", err(unreg(fd, a + 2 * PAGE, PAGE)));
    try("unregistered", a + 2 * PAGE, 0);
    printf("last: %d\n", bits(a + 3 * PAGE));
    close(fd);
    printf("closed: %d\n", bits(a + 3 * PAGE));
    try("closed", a + 3 * PAGE, 0);
    /* With fork's and mremap's events. */
    fd = ready(RWP_FEATURE | EVENT_FORK);
    char *e = area(1);
    reg(fd, e, PAGE, 8, NULL);
    rwp(fd, e, PAGE, 1);
    int sync[2], out[2];
    pipe(sync);
    pipe(out);
    /* The fork waits for its event to be read, by a thread. */
    struct forked forked = {fd, -1};
    pthread_t t;
    pthread_create(&t, NULL, read_fork, &forked);
    child = fork();
    if (!child) {
        int state = bits(e);
        write(out[1], &state, sizeof state);
        char c;
        read(sync[0], &c, 1);
        volatile char seen = *e;
        _exit(seen);
    }
    pthread_join(t, NULL);
    int state = -1, status = 0;
    read(out[0], &state, sizeof state);
    printf("event child: %d\n", state);
    write(sync[1], "x", 1);
    struct pollfd p = {forked.child, POLLIN, 0};
    struct msg g = {0};
    printf("event child poll: %d\n", poll(&p, 1, 3000));
    long n = read(forked.child, &g, sizeof g);
    printf("event child fault: %ld flags %#llx\n", n, (unsigned long long)g.flags);
    printf("event child resolve: %s\n", err(rwp(forked.child, e, PAGE, 0)));
    waitpid(child, &status, 0);
    printf("event child exit: %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status));
    printf("event parent: %d\n", bits(e));
    close(fd);
    /* SIGBUS. */
    fd = ready(RWP_FEATURE | SIGBUS_FEATURE);
    char *u = area(1);
    reg(fd, u, PAGE, 8, NULL);
    rwp(fd, u, PAGE, 1);
    try("sigbus read", u, 0);
    try("sigbus write", u, 1);
    printf("sigbus write(2): %s\n", err(write(pipes[1], u, 1)));
    close(fd);
    asynchronous(pipes[1]);
    scan_outside();
    return 0;
}
