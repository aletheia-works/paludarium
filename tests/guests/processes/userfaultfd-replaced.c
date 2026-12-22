/* UFFDIO_COPY whose range is mapped again while its source is waited for. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* musl has no linux/userfaultfd.h. */
#define UFFD_API 0xaaULL
#define UFFDIO_REGISTER_MODE_MISSING 1UL
#define UFFDIO_REGISTER_MODE_WP 2UL
#define UFFDIO_API 0xc018aa3f
#define UFFDIO_REGISTER 0xc020aa00
#define UFFDIO_COPY 0xc028aa03
struct uffdio_api { unsigned long long api, features, ioctls; };
struct uffdio_register { struct { unsigned long long start, len; } range; unsigned long long mode, ioctls; };
struct uffdio_copy { unsigned long long dst, src, len, mode; long long copy; };
/* A page fault's. */
struct uffd_msg { unsigned char event, reserved[7]; struct { struct { unsigned long long flags, address, thread; } pagefault; } arg; };

#define PAGE 4096UL
#define SIZE (4 * PAGE)
#define RW (PROT_READ | PROT_WRITE)

static int target, source, file, again, copied, other;
static char *dst, *src;
static int copy_result, copy_errno;
static long long copy_field;

static int uffd(void) {
    int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK);
    struct uffdio_api api = {.api = UFFD_API};
    if (fd < 0 || ioctl(fd, UFFDIO_API, &api)) printf("userfaultfd: %d\n", errno);
    return fd;
}
static int watch(int fd, void *at, unsigned long len, unsigned long mode) {
    struct uffdio_register r = {.range = {(unsigned long)at, len}, .mode = mode};
    return ioctl(fd, UFFDIO_REGISTER, &r) ? errno : 0;
}
static void *copies(void *len) {
    struct uffdio_copy c = {.dst = (unsigned long)dst, .src = (unsigned long)src, .len = (unsigned long)len};
    copy_result = ioctl(target, UFFDIO_COPY, &c);
    copy_errno = copy_result ? errno : 0;
    copy_field = c.copy;
    return NULL;
}
static void map(int prot, int flags, int fd, off_t at) {
    if (mmap(dst, SIZE, prot, flags | MAP_FIXED, fd, at) != dst) printf("mmap: %d\n", errno);
}
static void nothing(void) {}
static void same_open(void) { map(RW, MAP_SHARED, file, 0); }
static void a_dup(void) { map(RW, MAP_SHARED, copied, 0); }
static void another_open(void) { map(RW, MAP_SHARED, again, 0); }
static void another_offset(void) { map(RW, MAP_SHARED, file, PAGE); }
static void another_file(void) { map(RW, MAP_SHARED, other, 0); }
static void private_same(void) { map(RW, MAP_PRIVATE, file, 0); }
static void private_other_open(void) { map(RW, MAP_PRIVATE, again, 0); }
static void anonymous(void) { map(RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0); }
static void shared_anonymous(void) { map(RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0); }
static void read_only(void) { map(PROT_READ, MAP_SHARED, file, 0); }
static void protected_only(void) { if (mprotect(dst, SIZE, PROT_READ)) printf("mprotect: %d\n", errno); }
static void no_reserve(void) { map(RW, MAP_SHARED | MAP_NORESERVE, file, 0); }
static void locked(void) { if (mlock2(dst, SIZE, MLOCK_ONFAULT)) printf("mlock2: %d\n", errno); }
static void advised(void) { if (madvise(dst, SIZE, MADV_DONTFORK)) printf("madvise: %d\n", errno); }
static void smaller(void) { if (munmap(dst + 2 * PAGE, 2 * PAGE)) printf("munmap: %d\n", errno); }
static void gone(void) { if (munmap(dst, SIZE)) printf("munmap: %d\n", errno); }
static void moved_back(void) {
    char *away = mmap(NULL, SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mremap(dst, SIZE, SIZE, MREMAP_MAYMOVE | MREMAP_FIXED, away) != away ||
        mremap(away, SIZE, SIZE, MREMAP_MAYMOVE | MREMAP_FIXED, dst) != dst) printf("mremap: %d\n", errno);
}

/* How the range is mapped first, what changes, and whether it is then
 * registered again, for which modes. */
static void row(const char *what, void (*first)(void), void (*change)(void), unsigned long mode, unsigned long len) {
    target = uffd();
    source = uffd();
    dst = mmap(NULL, SIZE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    src = mmap(NULL, SIZE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ftruncate(file, 0) || ftruncate(file, 2 * SIZE) || ftruncate(other, 0) || ftruncate(other, 2 * SIZE))
        printf("ftruncate: %d\n", errno);
    first();
    int why = watch(target, dst, SIZE, UFFDIO_REGISTER_MODE_MISSING);
    if (why) printf("register: %d\n", why);
    why = watch(source, src, SIZE, UFFDIO_REGISTER_MODE_MISSING);
    if (why) printf("register the source: %d\n", why);
    pthread_t thread;
    pthread_create(&thread, NULL, copies, (void *)len);
    int registered = -1;
    char text[PAGE];
    memset(text, 'c', sizeof text);
    for (unsigned long page = 0; page < len / PAGE; page++) {
        struct pollfd ready = {.fd = source, .events = POLLIN};
        struct uffd_msg message;
        if (poll(&ready, 1, 3000) != 1 || read(source, &message, sizeof message) != sizeof message) break;
        /* At the last page's wait. */
        if (page == len / PAGE - 1) {
            change();
            if (mode) registered = watch(target, dst, SIZE, mode);
        }
        struct uffdio_copy c = {.dst = message.arg.pagefault.address & ~(PAGE - 1), .src = (unsigned long)text, .len = PAGE};
        if (ioctl(source, UFFDIO_COPY, &c)) printf("fill the source: %d\n", errno);
    }
    pthread_join(thread, NULL);
    printf("%s: registered %d result %d errno %d copied %lld\n", what, registered, copy_result, copy_errno, copy_field);
    munmap(dst, SIZE);
    munmap(src, SIZE);
    close(target);
    close(source);
}

int main(void) {
    const unsigned long missing = UFFDIO_REGISTER_MODE_MISSING;
    const unsigned long both = missing | UFFDIO_REGISTER_MODE_WP;
    char link[64];
    alarm(60);
    setvbuf(stdout, NULL, _IOLBF, 0);
    file = memfd_create("file", 0);
    other = memfd_create("other", 0);
    copied = dup(file);
    snprintf(link, sizeof link, "/proc/self/fd/%d", file);
    again = open(link, O_RDWR);
    const struct { const char *name; void (*change)(void); unsigned long mode; } changes[] = {
        {"nothing", nothing, 0}, {"registered again", nothing, missing}, {"registered for more", nothing, both},
        {"the same open", same_open, missing}, {"the same open, not registered", same_open, 0},
        {"a duplicate", a_dup, missing}, {"another open", another_open, missing},
        {"another offset", another_offset, missing}, {"another file", another_file, missing},
        {"private", private_same, missing}, {"private, another open", private_other_open, missing},
        {"anonymous", anonymous, missing}, {"shared anonymous", shared_anonymous, missing},
        {"read only", read_only, missing}, {"no reserve", no_reserve, missing},
        {"mprotect", protected_only, 0}, {"mlock", locked, 0}, {"madvise", advised, 0},
        {"smaller", smaller, 0}, {"gone", gone, 0}, {"moved and back", moved_back, 0},
        {"moved and back, registered", moved_back, missing},
    };
    const struct { const char *name; void (*map)(void); } firsts[] = {
        {"shared", same_open}, {"private file", private_same}, {"anonymous", anonymous}, {"shared anonymous", shared_anonymous},
    };
    for (size_t f = 0; f < sizeof firsts / sizeof *firsts; f++)
        for (unsigned long len = PAGE; len <= 2 * PAGE; len += PAGE) {
            printf("== %s, %lu pages\n", firsts[f].name, len / PAGE);
            for (size_t i = 0; i < sizeof changes / sizeof *changes; i++)
                row(changes[i].name, firsts[f].map, changes[i].change, changes[i].mode, len);
        }
    return 0;
}
