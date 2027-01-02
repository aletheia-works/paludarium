/* A fetch from a page that a userfaultfd has and that may not be run, in each
   state of the page: it waits for the page as a read does, if the page may be
   read, and is refused once the page is there. It runs as root, for the
   userfaultfd. */
#define _GNU_SOURCE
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
#include <ucontext.h>
#include <unistd.h>
#define PAGE 4096ul
#define API 0xc018aa3f
#define REGISTER 0xc020aa00
#define UNREGISTER 0x8010aa01
#define WAKE 0x8010aa02
#define COPY 0xc028aa03
#define ZEROPAGE 0xc020aa04
#define WRITEPROTECT 0xc018aa06
#define POISON 0xc020aa08
enum { MISSING = 1, WP = 2 };
enum { EXACT = 1 << 11, SIGBUS_FEATURE = 1 << 7, POISONS = 1 << 14 };
struct msg {
    uint8_t event, r1;
    uint16_t r2;
    uint32_t r3;
    uint64_t flags, address;
    uint32_t ptid, pad;
};

static int fd;
static char bytes[PAGE] __attribute__((aligned(4096)));
static sigjmp_buf back;
static siginfo_t info;
static long long code;
static void caught(int sig, siginfo_t *i, void *c) {
    info = *i, code = ((ucontext_t *)c)->uc_mcontext.gregs[REG_ERR];
    siglongjmp(back, sig);
}
static void need(int failed, const char *what) {
    if (failed) perror(what), exit(1);
}
static void opened(uint64_t features) {
    uint64_t api[3] = {0xaa, features, 0};
    fd = (int)syscall(SYS_userfaultfd, O_NONBLOCK | O_CLOEXEC);
    need(ioctl(fd, API, api), "UFFDIO_API");
}
static char *area(int prot, uint64_t mode) {
    char *room = mmap(NULL, 3 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *page = mmap(room + PAGE, PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint64_t r[4] = {(uintptr_t)page, PAGE, mode, 0};
    need(ioctl(fd, REGISTER, r), "UFFDIO_REGISTER");
    return page;
}
static void *jump(void *at) {
    int sig = sigsetjmp(back, 1);
    if (sig == 0) ((void (*)(void))at)();
    return (void *)(intptr_t)sig;
}
/* A jump into `page`, which what it asks for is done to: 'c'opied, 'z'eroed,
   'p'oisoned, 'u'nregistered, 'd'one nothing to but made to run, or ' '. */
static void row(const char *name, char *page, char does) {
    pthread_t thread;
    void *sig;
    need(pthread_create(&thread, NULL, jump, page + 8), "a thread");
    struct pollfd p = {fd, POLLIN, 0};
    struct msg m = {0};
    printf("%s:", name);
    if (does != ' ') {
        if (poll(&p, 1, 3000) != 1 || read(fd, &m, sizeof m) != sizeof m) printf(" asks nothing,");
        else printf(" event %#x flags %#llx at +%ld,", m.event, (unsigned long long)m.flags, (long)(m.address - (uintptr_t)page));
        uint64_t a[5] = {(uintptr_t)page, PAGE, 0, 0, 0};
        uint64_t c[5] = {(uintptr_t)page, (uintptr_t)bytes, PAGE, 0, 0};
        if (does == 'c') need(ioctl(fd, COPY, c), "UFFDIO_COPY");
        if (does == 'z') need(ioctl(fd, ZEROPAGE, a), "UFFDIO_ZEROPAGE");
        if (does == 'p') need(ioctl(fd, POISON, a), "UFFDIO_POISON");
        if (does == 'u') need(ioctl(fd, UNREGISTER, a), "UFFDIO_UNREGISTER");
        if (does == 'd') need(mprotect(page, PAGE, PROT_READ | PROT_EXEC), "mprotect"), need(ioctl(fd, COPY, c), "UFFDIO_COPY");
    }
    pthread_join(thread, &sig);
    if (sig) printf(" signal %d, code %d, err %#llx, address +%ld,", (int)(intptr_t)sig, info.si_code, code, (long)((char *)info.si_addr - page));
    else printf(" runs,");
    printf(" %s\n", poll(&p, 1, 0) == 1 ? "and asks" : "asks no more");
}

int main(void) {
    struct sigaction a = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO};
    sigaction(SIGSEGV, &a, NULL);
    sigaction(SIGBUS, &a, NULL);
    memset(bytes, 0xc3, PAGE);
    opened(EXACT | POISONS);
    char *page = area(PROT_READ, MISSING);
    row("may be read, copied", page, 'c');
    row("  again", page, ' ');
    row("may be read and written, zeroed", area(PROT_READ | PROT_WRITE, MISSING), 'z');
    row("may be written, copied", area(PROT_WRITE, MISSING), 'c');
    row("may be nothing", area(PROT_NONE, MISSING), ' ');
    row("may be read, poisoned", page = area(PROT_READ, MISSING), 'p');
    row("  again", page, ' ');
    row("may be read, unregistered", area(PROT_READ, MISSING), 'u');
    row("may be read, then run", area(PROT_READ, MISSING), 'd');
    row("may be run", area(PROT_READ | PROT_EXEC, MISSING), 'c');
    row("write-protected, not there", area(PROT_READ | PROT_WRITE, WP), ' ');
    page = area(PROT_READ | PROT_WRITE, WP);
    *(volatile char *)page = 1;
    uint64_t protect[3] = {(uintptr_t)page, PAGE, 1};
    need(ioctl(fd, WRITEPROTECT, protect), "UFFDIO_WRITEPROTECT");
    row("write-protected, there", page, ' ');
    close(fd);
    opened(SIGBUS_FEATURE);
    row("SIGBUS, may be read", area(PROT_READ, MISSING), ' ');
    row("SIGBUS, may be nothing", area(PROT_NONE, MISSING), ' ');
    row("SIGBUS, may be run", area(PROT_READ | PROT_EXEC, MISSING), ' ');
    return 0;
}
