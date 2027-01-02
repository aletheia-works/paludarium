#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* Which error a call gives for two wrong arguments at once, and values that
 * are wrong at no place but seem so. Each row is a call with a few values of
 * one argument. */

#define COUNT(a) (sizeof(a) / sizeof *(a))
enum { NONE = 1000, HERE = AT_FDCWD };
static int file, path_only;
static char *bytes;

static void show(long r) { printf(" %d", r < 0 ? errno : 0); }
static void mapped(long r) {
    int error = errno;
    if (r != -1) munmap((void *)r, 4096);
    printf(" %d", r == -1 ? error : 0);
}

static void descriptors(void) {
    const int fds[] = {NONE, path_only, file, HERE, -1};
    for (size_t i = 0; i < COUNT(fds); i++) {
        int fd = fds[i];
        printf("descriptor %zu\n", i);
        printf("  copy_file_range with flags, to it, from it, and at no place:");
        show(syscall(SYS_copy_file_range, file, 0, fd, 0, 1, 1));
        show(syscall(SYS_copy_file_range, fd, 0, file, 0, 1, 1));
        show(syscall(SYS_copy_file_range, fd, 8, file, 0, 1, 1));
        show(syscall(SYS_copy_file_range, fd, 0, file, 8, 1, 1));
        printf("\n  fallocate of a wrong range, a wrong mode, and both:");
        show(syscall(SYS_fallocate, fd, 0, -1L, 1L));
        show(syscall(SYS_fallocate, fd, 0x1000, 0L, 1L));
        show(syscall(SYS_fallocate, fd, 0x1000, 0L, 0L));
        printf("\n  timerfd_gettime, timerfd_settime:");
        static const long times[4];
        show(syscall(SYS_timerfd_gettime, fd, bytes));
        show(syscall(SYS_timerfd_settime, fd, 0, times, 0));
        show(syscall(SYS_timerfd_settime, fd, 4, times, 0));
        show(syscall(SYS_timerfd_settime, fd, 0, 8, 0));
        printf("\n  fsetxattr, fgetxattr, flistxattr, fremovexattr:");
        show(syscall(SYS_fsetxattr, fd, "user.a", "b", 1, 0));
        show(syscall(SYS_fgetxattr, fd, "user.a", bytes, 8));
        show(syscall(SYS_fgetxattr, fd, "user.", bytes, 8));
        show(syscall(SYS_flistxattr, fd, bytes, 0));
        show(syscall(SYS_fremovexattr, fd, "user.a"));
        show(syscall(SYS_fremovexattr, fd, "user.a"));
        printf("\n");
    }
}

static void status(void) {
    static const int flags[] = {0, 0x100, 0x800, 0x1000, 0x2000, 0x4000, 0x6000, 0x8000, 0x10000, 0x200};
    const char *const paths[] = {"file", "gone", "", NULL, (char *)8};
    for (size_t p = 0; p < COUNT(paths); p++) {
        for (int call = 0; call < 4; call++) {
            const int from = call & 1 ? NONE : AT_FDCWD;
            printf("%s of path %zu from %s:", call & 2 ? "statx" : "newfstatat", p, call & 1 ? "nowhere" : "here");
            for (size_t f = 0; f < COUNT(flags); f++)
                show(call & 2 ? syscall(SYS_statx, from, paths[p], flags[f], 0x7ff, bytes)
                              : syscall(SYS_newfstatat, from, paths[p], bytes, flags[f]));
            if (call & 2) show(syscall(SYS_statx, from, paths[p], 0, 0x80000000, bytes));
            printf("\n");
        }
    }
}

static void names(void) {
    static const char *const special[] = {"fifo", "socket", "dir", "gone", "file", "fifo/"};
    printf("truncate:");
    for (size_t i = 0; i < COUNT(special); i++) show(truncate(special[i], 1)), show(truncate(special[i], -1));
    printf("\n");
    static const unsigned modes[] = {S_IFDIR,
                                     S_IFLNK,
                                     0x3000,
                                     0x7000,
                                     0x4000 | S_IFDIR,
                                     S_IFREG,
                                     0x10000 | S_IFREG | 0600,
                                     0xffff0000 | S_IFIFO | 0600};
    const char *const at[] = {NULL, "", "file", "no/x", "made"};
    for (size_t p = 0; p < COUNT(at); p++) {
        printf("mknod of path %zu:", p);
        for (size_t m = 0; m < COUNT(modes); m++) {
            show(syscall(SYS_mknodat, AT_FDCWD, at[p], modes[m], 0));
            unlink("made");
        }
        printf("\n");
    }
    const char *const targets[] = {"", NULL, (char *)8, "x"};
    for (size_t t = 0; t < COUNT(targets); t++) {
        printf("symlink to target %zu:", t);
        for (size_t p = 0; p < COUNT(at); p++) {
            show(syscall(SYS_symlink, targets[t], at[p]));
            show(syscall(SYS_symlinkat, targets[t], NONE, at[p]));
            unlink("made");
        }
        printf("\n");
    }
}

static void memory(void) {
    /* Memory ends before 1 << 47 or, with five-level paging, 1 << 56. */
    static const unsigned long starts[] = {0, 1, 1ul << 56, 0xfffffffffffff000};
    static const unsigned long lengths[] = {0, 1, 4096, 4097, 1ul << 56, 0xffffffffffffffff};
    for (size_t s = 0; s < COUNT(starts); s++) {
        printf("munmap from %#lx:", starts[s]);
        for (size_t l = 0; l < COUNT(lengths); l++) show(syscall(SYS_munmap, starts[s], lengths[l]));
        printf("\n");
    }
    const struct {
        const char *name;
        unsigned long length, protection, flags;
        int fd;
        unsigned long offset;
    } maps[] = {
        {"no type", 4096, 1, 0, file, 0},
        {"no type, far", 4096, 1, 0, file, 0x7ffffffffffff000},
        {"no type, no file", 4096, 1, 0, NONE, 0},
        {"no type, long", 1ul << 56, 1, 0, file, 0},
        {"no type, longest", -1UL, 1, 0, file, 0},
        {"no type, of memory", 4096, 1, MAP_ANONYMOUS, -1, 0},
        {"no type, of long memory", 1ul << 56, 1, MAP_ANONYMOUS, -1, 0},
        {"type 12", 4096, 1, 12, file, 0},
        {"far", 4096, 1, MAP_PRIVATE, file, 0x7ffffffffffff000},
        {"empty and far", 0, 1, 0, file, 0x7ffffffffffff000},
        {"other protection", 4096, 0xf0 | PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0},
        {"other protection of a file", 4096, 0x7ffffff0 | PROT_READ, MAP_PRIVATE, file, 0},
        {"PROT_SEM", 4096, 8 | PROT_READ, MAP_PRIVATE, file, 0},
        {"other protection, no file", 4096, 0xf0, MAP_PRIVATE, NONE, 0},
        {"in between", 4096, 1, MAP_PRIVATE, NONE, 1},
    };
    for (size_t m = 0; m < COUNT(maps); m++) {
        printf("mmap, %s:", maps[m].name);
        mapped(syscall(SYS_mmap, 0, maps[m].length, maps[m].protection, maps[m].flags, maps[m].fd, maps[m].offset));
        printf("\n");
    }
}

static void limits(void) {
    static const int resources[] = {RLIMIT_CORE, RLIMIT_NOFILE, 15, 16, 100, -1};
    printf("getrlimit, setrlimit to no place:");
    for (size_t i = 0; i < COUNT(resources); i++) {
        show(syscall(SYS_getrlimit, resources[i], 0));
        show(syscall(SYS_setrlimit, resources[i], 0));
        show(syscall(SYS_prlimit64, 0, resources[i], 0, 0));
    }
    printf("\nsched_getaffinity:");
    static const unsigned long sizes[] = {0, 4, 0x20000000, 0x80000000, 0x1fffffff, 0x100000000};
    for (size_t i = 0; i < COUNT(sizes); i++) show(syscall(SYS_sched_getaffinity, 0, sizes[i], bytes));
    printf("\nsched_setaffinity of another user's:");
    pid_t parent = getpid();
    fflush(stdout);
    if (fork() == 0) {
        static unsigned long every = -1, none = 0;
        setresuid(1000, 1000, 1000);
        show(syscall(SYS_sched_setaffinity, 0, sizeof every, &every));
        show(syscall(SYS_sched_setaffinity, 0, sizeof none, &none));
        show(syscall(SYS_sched_setaffinity, parent, sizeof every, &every));
        show(syscall(SYS_sched_setaffinity, parent, sizeof none, &none));
        show(syscall(SYS_sched_setaffinity, parent, sizeof none, 8));
        show(syscall(SYS_sched_setaffinity, -1, sizeof none, &none));
        _exit(0);
    }
    wait(NULL);
    printf("\n");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char dir[] = "/tmp/argument-order-XXXXXX";
    bytes = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    file = open("file", O_RDWR | O_CREAT, 0600), path_only = open("file", O_PATH);

    mkdir("dir", 0700), mkfifo("fifo", 0600);
    struct sockaddr_un name = {.sun_family = AF_UNIX, .sun_path = "socket"};
    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(listener, (struct sockaddr *)&name, sizeof name);
    write(file, "0123456789", 10);
    descriptors();
    status();
    names();
    memory();
    limits();
    unlink("file"), unlink("fifo"), unlink("socket"), rmdir("dir"), chdir("/"), rmdir(dir);
    return 0;
}
