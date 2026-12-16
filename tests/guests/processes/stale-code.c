/* Code that ran often and then changed under the same address: each row runs a
   function until it is hot, changes what its address holds or whether it may
   run, and runs it again, which must do what is there now. Rows cover each way
   to change it: protections, new mappings in its place, moves, files written
   and cut short through another mapping or descriptor, other threads and
   processes, a debugger, guards and userfaultfd. In the last row, changes to
   data leave the function as it is. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096
#define R PROT_READ
#define RW (PROT_READ | PROT_WRITE)
#define RX (PROT_READ | PROT_EXEC)
#define RWX (PROT_READ | PROT_WRITE | PROT_EXEC)
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)
/* More than the entries after which the JIT compiles a block. */
#define HOT 700

static __thread sigjmp_buf back;
static __thread unsigned char *running;
static __thread int signo, code;
static __thread long offset;
static __thread volatile sig_atomic_t inside;
static __thread unsigned char scratch[16];

static void on_signal(int n, siginfo_t *info, void *context) {
    (void)context;
    if (!inside) {
        static const char text[] = "a signal outside the code under test\n";
        (void)!write(1, text, sizeof text - 1);
        _exit(1);
    }
    signo = n;
    code = info->si_code;
    offset = (unsigned char *)info->si_addr - running;
    siglongjmp(back, 1);
}
static void die(const char *what) {
    printf("%s: errno %d\n", what, errno);
    exit(1);
}
static void *map(void *at, size_t len, int prot, int flags, int fd) {
    void *p = mmap(at, len, prot, flags, fd, 0);
    if (p == MAP_FAILED) die("mmap");
    return p;
}
/* mov $value, %eax; ret */
static void body(unsigned char *at, int value) {
    unsigned char bytes[6] = {0xb8, 0, 0, 0, 0, 0xc3};
    memcpy(bytes + 1, &value, 4);
    memcpy(at, bytes, 6);
}
/* Calls `p` HOT times. rax points to room, so that a page of zeros (add %al,
   (%rax)) runs to its end and faults in the page after it. Gives the last
   result, or -1 after a signal. */
static int run(void *p) {
    long result = 0;
    running = p;
    signo = 0;
    if (sigsetjmp(back, 1)) {
        inside = 0;
        return -1;
    }
    inside = 1;
    for (int i = 0; i < HOT; i++) {
        result = (long)scratch;
        __asm__ volatile("call *%[p]" : "+a"(result)
                         : [p] "r"(p)
                         : "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory");
    }
    inside = 0;
    return (int)result;
}
static void show(const char *label, void *p) {
    int result = run(p);
    if (result < 0)
        printf("%s: signal %d code %d at +%ld\n", label, signo, code, offset);
    else
        printf("%s: %d\n", label, result);
}
/* A page of code that gives `value`, hot, with a page before and after it that
   may not be used. */
static unsigned char *hot(int value, int prot) {
    unsigned char *p = (unsigned char *)map(NULL, 3 * PAGE, PROT_NONE, ANON, -1) + PAGE;
    if (mprotect(p, PAGE, RW)) die("mprotect");
    body(p, value);
    if (mprotect(p, PAGE, prot)) die("mprotect");
    show("  hot", p);
    return p;
}
static int memfd(int value) {
    unsigned char page[PAGE] = {0};
    int fd = memfd_create("code", 0);
    body(page, value);
    if (fd < 0 || pwrite(fd, page, PAGE, 0) != PAGE) die("memfd");
    return fd;
}
static void rewrite(int fd, int value) {
    unsigned char bytes[6];
    body(bytes, value);
    if (pwrite(fd, bytes, 6, 0) != 6) die("pwrite");
}

/* pkey_mprotect with no key (-1), which is mprotect by another name. A key of
   pkey_alloc's depends on the machine's CPU, and would not stop code anyway, as
   PKRU restricts data accesses alone. Where the call itself is missing, mprotect
   stands in, so that the rows are the same everywhere; process.c compares what
   the call returns. */
static void pkey_protect(void *p, int prot) {
    if (syscall(SYS_pkey_mprotect, p, PAGE, prot, -1) && mprotect(p, PAGE, prot)) die("mprotect");
}

static void protections(void) {
    unsigned char *p = hot(1, RX);
    mprotect(p, PAGE, R);
    show("made unexecutable", p);
    mprotect(p, PAGE, RX);
    show("made executable again", p);
    mprotect(p, PAGE, RW);
    body(p, 2);
    show("writable", p);
    mprotect(p, PAGE, RX);
    show("written while not executable", p);
    mprotect(p, PAGE, PROT_NONE);
    show("no access", p);
    mprotect(p, PAGE, RX);
    show("access again", p);
    pkey_protect(p, R);
    show("made unexecutable by pkey_mprotect", p);
    pkey_protect(p, RW);
    body(p, 3);
    pkey_protect(p, RX);
    show("written before pkey_mprotect", p);
    /* One call over data, code and data. */
    mprotect(p - PAGE, 3 * PAGE, RW);
    body(p, 4);
    show("made unexecutable with its neighbours", p);
    mprotect(p - PAGE, 3 * PAGE, RX);
    show("made executable with its neighbours", p);
    unsigned char *w = hot(1, RWX);
    body(w, 2);
    show("written in place", w);
    int three = memfd(3);
    printf("read %zd\n", read(three, w, PAGE));
    show("read into", w);
    close(three);
}

static void replaced(void) {
    int two = memfd(2);
    unsigned char *p = hot(1, RX);
    map(p, PAGE, RX, MAP_PRIVATE | MAP_FIXED, two);
    show("another mapping in its place", p);
    map(p, PAGE, RW, ANON | MAP_FIXED, -1);
    show("data in its place", p);
    p = hot(1, RX);
    munmap(p, PAGE);
    show("unmapped", p);
    map(p, PAGE, RX, MAP_PRIVATE | MAP_FIXED, two);
    show("mapped again", p);
    /* Never run between the two changes. */
    p = hot(1, RX);
    munmap(p - PAGE, 3 * PAGE);
    map(p, PAGE, RX, MAP_SHARED | MAP_FIXED, two);
    show("unmapped with its neighbours and mapped again", p);
    p = hot(1, RX);
    unsigned char *q = map(NULL, PAGE, RW, ANON, -1);
    body(q, 5);
    mprotect(q, PAGE, RX);
    show("  hot", q);
    if (mremap(q, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, p) != p) die("mremap");
    show("moved over it", p);
    show("moved away", q);
    /* Code at the end of two pages, cut off and grown back as zeros. */
    unsigned char *two_pages = (unsigned char *)map(NULL, 4 * PAGE, PROT_NONE, ANON, -1) + PAGE;
    map(two_pages, 2 * PAGE, RWX, ANON | MAP_FIXED, -1);
    body(two_pages + PAGE, 6);
    show("  hot", two_pages + PAGE);
    if (mremap(two_pages, 2 * PAGE, PAGE, 0) != two_pages) die("mremap");
    show("shrunk away", two_pages + PAGE);
    p = hot(1, RX);
    q = mremap(p, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, NULL);
    if (q == MAP_FAILED) die("mremap");
    show("moved, left mapped", p);
    show("where it moved", q);
}

/* remap_file_pages changes which page of the file an address shows. */
static void other_page(void) {
    unsigned char page[PAGE] = {0};
    int fd = memfd(1);
    body(page, 2);
    if (pwrite(fd, page, PAGE, PAGE) != PAGE) die("pwrite");
    unsigned char *p = map(NULL, 2 * PAGE, RX, MAP_SHARED, fd);
    show("  hot", p);
    printf("remap_file_pages %d\n", remap_file_pages(p, PAGE, 0, 1, 0));
    show("another page of the file", p);
}

static void files(const char *kind, int fd) {
    rewrite(fd, 1);
    printf("%s\n", kind);
    unsigned char *p = (unsigned char *)map(NULL, 3 * PAGE, PROT_NONE, ANON, -1) + PAGE;
    map(p, PAGE, RX, MAP_SHARED | MAP_FIXED, fd);
    unsigned char *own = (unsigned char *)map(NULL, 3 * PAGE, PROT_NONE, ANON, -1) + PAGE;
    map(own, PAGE, RX, MAP_PRIVATE | MAP_FIXED, fd);
    unsigned char *w = map(NULL, PAGE, RW, MAP_SHARED, fd);
    show("  hot", p);
    show("  hot, private", own);
    body(w, 2);
    show("written through another mapping", p);
    show("written through another mapping, private", own);
    rewrite(fd, 3);
    show("written to the file", p);
    show("written to the file, private", own);
    munmap(w, PAGE);
    w = map(NULL, PAGE, RW, MAP_SHARED, fd);
    body(w, 4);
    show("written through a later mapping", p);
    if (ftruncate(fd, 0)) die("ftruncate");
    show("cut short", p);
    show("cut short, private", own);
    if (ftruncate(fd, PAGE)) die("ftruncate");
    rewrite(fd, 5);
    show("long again", p);
    show("long again, private", own);
    /* A private page of its own, and back to the file's. */
    mprotect(own, PAGE, RWX);
    body(own, 6);
    show("written, private", own);
    madvise(own, PAGE, MADV_DONTNEED);
    show("dropped, private", own);
    close(fd);
}

struct turn {
    pthread_barrier_t barrier;
    unsigned char *p;
};
static void *runner(void *at) {
    struct turn *t = at;
    for (int i = 0; i < 6; i++) {
        pthread_barrier_wait(&t->barrier);
        show(i ? "after another thread's change" : "  hot in another thread", t->p);
        pthread_barrier_wait(&t->barrier);
    }
    return NULL;
}
static void threads(void) {
    struct turn t = {.p = hot(1, RX)};
    pthread_t thread;
    int two = memfd(2);
    pthread_barrier_init(&t.barrier, NULL, 2);
    pthread_create(&thread, NULL, runner, &t);
    for (int i = 0; i < 6; i++) {
        if (i == 1) mprotect(t.p, PAGE, R);
        if (i == 2) map(t.p, PAGE, RX, MAP_SHARED | MAP_FIXED, two);
        if (i == 3) rewrite(two, 3);
        if (i == 4) munmap(t.p, PAGE);
        if (i == 5) {
            map(t.p, PAGE, RWX, ANON | MAP_FIXED, -1);
            body(t.p, 4);
        }
        pthread_barrier_wait(&t.barrier);
        pthread_barrier_wait(&t.barrier);
    }
    pthread_join(thread, NULL);
    show("in the thread that changed it", t.p);
}

/* Parent and child by turns, through pipes. */
static void forked(void) {
    unsigned char *own = hot(1, RWX);
    int fd = memfd(1);
    unsigned char *shared = map(NULL, PAGE, RX, MAP_SHARED, fd);
    show("  hot, shared", shared);
    int to_child[2], to_parent[2];
    char c;
    if (pipe(to_child) || pipe(to_parent)) die("pipe");
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        show("child, as forked", own);
        body(own, 2);
        show("child, its own write", own);
        rewrite(fd, 2);
        fflush(stdout);
        if (write(to_parent[1], "x", 1) != 1 || read(to_child[0], &c, 1) != 1) _exit(1);
        show("child, after the parent's write", own);
        show("child, shared", shared);
        mprotect(own, PAGE, R);
        show("child, made unexecutable", own);
        fflush(stdout);
        _exit(0);
    }
    if (read(to_parent[0], &c, 1) != 1) die("read");
    show("parent, after the child's write", own);
    show("parent, shared", shared);
    body(own, 3);
    show("parent, its own write", own);
    rewrite(fd, 4);
    fflush(stdout);
    if (write(to_child[1], "x", 1) != 1) die("write");
    waitpid(pid, NULL, 0);
    show("parent, after the child's mprotect", own);
}

/* A debugger's writes, which need no write permission, and another process's. */
static void poked(void) {
    unsigned char *p = hot(1, RX), *w = hot(1, RWX);
    unsigned char bytes[8] = {0};
    long word;
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        show("  hot in the child", p);
        for (int i = 0; i < 3; i++) {
            fflush(stdout);
            raise(SIGSTOP);
            show(i == 0 ? "poked" : i == 1 ? "written through /proc/pid/mem" : "process_vm_writev",
                 i == 2 ? w : p);
        }
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);
    body(bytes, 2);
    memcpy(&word, bytes, 8);
    printf("pokes %ld\n", ptrace(PTRACE_POKETEXT, pid, p, word));
    fflush(stdout);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &status, 0);
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", pid);
    int mem = open(path, O_RDWR);
    body(bytes, 3);
    printf("mem %zd\n", pwrite(mem, bytes, 6, (off_t)(uintptr_t)p));
    fflush(stdout);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &status, 0);
    body(bytes, 4);
    struct iovec from = {bytes, 6}, to = {w, 6};
    printf("process_vm_writev %zd\n", process_vm_writev(pid, &from, 1, &to, 1, 0));
    fflush(stdout);
    ptrace(PTRACE_CONT, pid, 0, 0);
    waitpid(pid, &status, 0);
    printf("child exits %d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    show("parent, its own", p);
    int own = open("/proc/self/mem", O_RDWR);
    body(bytes, 5);
    printf("own mem %zd\n", pwrite(own, bytes, 6, (off_t)(uintptr_t)p));
    show("written through its own /proc/self/mem", p);
}

static void advised(void) {
    unsigned char *p = hot(1, RX);
    madvise(p, PAGE, MADV_DONTNEED);
    show("dropped, zeros", p);
    p = hot(1, RX);
    printf("guard %d\n", madvise(p, PAGE, 102 /* MADV_GUARD_INSTALL */));
    show("guarded", p);
    printf("guard removed %d\n", madvise(p, PAGE, 103 /* MADV_GUARD_REMOVE */));
    show("guard removed, zeros", p);
    int fd = memfd(1);
    p = (unsigned char *)map(NULL, 3 * PAGE, PROT_NONE, ANON, -1) + PAGE;
    map(p, PAGE, RX, MAP_SHARED | MAP_FIXED, fd);
    show("  hot, shared", p);
    if (fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, PAGE)) die("fallocate");
    show("hole punched, zeros", p);
}

struct uffdio_api_arg { uint64_t api, features, ioctls; };
struct uffdio_register_arg { uint64_t start, len, mode, ioctls; };
struct uffdio_copy_arg { uint64_t dst, src, len, mode; int64_t copy; };
struct uffdio_move_arg { uint64_t dst, src, len, mode; int64_t move; };
static void faulted(void) {
    int fd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | 1 /* UFFD_USER_MODE_ONLY */);
    struct uffdio_api_arg api = {.api = 0xaa, .features = 1 << 16 /* UFFD_FEATURE_MOVE */};
    if (fd < 0 || ioctl(fd, 0xc018aa3f /* UFFDIO_API */, &api)) die("userfaultfd");
    unsigned char *p = hot(1, RWX);
    /* UFFDIO_MOVE asks for the same protection on both sides. */
    unsigned char *from = map(NULL, PAGE, RWX, ANON, -1);
    struct uffdio_register_arg reg = {.start = (uintptr_t)p, .len = PAGE, .mode = 1 /* MISSING */};
    printf("register %d\n", ioctl(fd, 0xc020aa00 /* UFFDIO_REGISTER */, &reg));
    show("registered", p);
    madvise(p, PAGE, MADV_DONTNEED);
    body(from, 2);
    struct uffdio_copy_arg copy = {.dst = (uintptr_t)p, .src = (uintptr_t)from, .len = PAGE};
    printf("copy %d\n", ioctl(fd, 0xc028aa03 /* UFFDIO_COPY */, &copy));
    show("dropped and filled", p);
    madvise(p, PAGE, MADV_DONTNEED);
    body(from, 3);
    struct uffdio_move_arg move = {.dst = (uintptr_t)p, .src = (uintptr_t)from, .len = PAGE};
    printf("move %d\n", ioctl(fd, 0xc028aa05 /* UFFDIO_MOVE */, &move));
    show("dropped and moved in", p);
    /* Code moved out, from where nothing registers. */
    unsigned char *source = hot(4, RWX);
    madvise(p, PAGE, MADV_DONTNEED);
    show("  hot", source);
    move = (struct uffdio_move_arg){.dst = (uintptr_t)p, .src = (uintptr_t)source, .len = PAGE};
    printf("move %d\n", ioctl(fd, 0xc028aa05, &move));
    show("where the code moved", p);
    show("what it left, zeros", source);
}

/* Changes to data, next to the code and elsewhere, change no code. */
static void data(void) {
    unsigned char *p = hot(1, RX);
    int right = 0;
    for (int i = 0; i < 20; i++) {
        unsigned char *d = map(NULL, 4 * PAGE, RW, ANON, -1);
        memset(d, i, 4 * PAGE);
        mprotect(d + PAGE, PAGE, R);
        mprotect(p - PAGE, PAGE, i % 2 ? PROT_NONE : RW);
        d = mremap(d, PAGE, 2 * PAGE, MREMAP_MAYMOVE);
        madvise(d, PAGE, MADV_DONTNEED);
        munmap(d, 2 * PAGE);
        sbrk(PAGE);
        right += run(p) == 1;
    }
    printf("right after changes to data: %d\n", right);
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "stale-code")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct sigaction a = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &a, NULL);
    sigaction(SIGBUS, &a, NULL);
    protections();
    replaced();
    other_page();
    files("memfd", memfd(1));
    char path[] = "/tmp/stale-code-XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0 || ftruncate(fd, PAGE)) die("mkstemp");
    unlink(path);
    files("file", fd);
    threads();
    forked();
    poked();
    advised();
    faulted();
    data();
    return 0;
}
