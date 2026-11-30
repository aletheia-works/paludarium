/* Copy-outs of seccomp, userfaultfd and the LSM calls that run into a page
 * they cannot write: copy_to_user writes what fits and gives EFAULT, while
 * put_user writes all of a value or none of it. Where a call reads its
 * struct in first, the page past the edge is read-only instead of unmapped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }

/* A writable page followed by an unmapped one, or by a read-only one:
 * returns the end of the writable one. Both pages are filled with 0xaa
 * first, then the n bytes at end - before are set to `with`. */
static char *edge(int read_only, size_t before, const void *with, size_t n) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED) exit(80);
    memset(two, 0xaa, 2 * page);
    if (with) memcpy(two + page - before, with, n);
    if (read_only ? mprotect(two + page, page, PROT_READ) : munmap(two + page, page)) exit(81);
    return two + page;
}

static int untouched(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] != 0xaa) return 0;
    return 1;
}

/* <linux/filter.h> and <linux/seccomp.h>, which musl has not. */
struct sock_filter {
    unsigned short code;
    unsigned char jt, jf;
    unsigned int k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_GET_NOTIF_SIZES 3
#define SECCOMP_FILTER_FLAG_NEW_LISTENER 8
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define SECCOMP_IOCTL_NOTIF_RECV 0xc0502100UL
#define SECCOMP_IOCTL_NOTIF_SEND 0xc0182101UL

static int case_seccomp(void) {
    /* The sizes: 4 of their 6 bytes fit. */
    char *end = edge(0, 0, NULL, 0);
    long r = result(syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0L, end - 4));
    uint16_t sizes[2];
    memcpy(sizes, end - 4, 4);
    printf("notif-sizes straddling=%ld notif=%u resp=%u\n", r, sizes[0], sizes[1]);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        /* getppid goes to the listener; everything else is allowed. */
        struct sock_filter insns[] = {
            {0x20, 0, 0, 0},                      /* ld [nr] */
            {0x15, 0, 1, SYS_getppid},            /* jeq getppid */
            {0x06, 0, 0, SECCOMP_RET_USER_NOTIF}, /* ret notify */
            {0x06, 0, 0, SECCOMP_RET_ALLOW},      /* ret allow */
        };
        struct sock_fprog prog = {4, insns};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) _exit(82);
        int listener = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                                    SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (listener < 0) _exit(83);
        pid_t caller = fork();
        if (caller == 0) _exit(getppid() == 42 ? 0 : 1);
        /* The notification is read in (it must be zero), then copied out:
         * 8 bytes of its id fit, and it waits to be received again. */
        char zero[80] = {0};
        char *at = edge(1, 8, zero, sizeof zero);
        long got = result(ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, at - 8));
        uint64_t id;
        memcpy(&id, at - 8, 8);
        uint64_t notif[10] = {0};
        long again = result(ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, notif));
        struct {
            uint64_t id;
            int64_t val;
            int32_t error;
            uint32_t flags;
        } resp = {notif[0], 42, 0, 0};
        long sent = result(ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp));
        int status = 0;
        waitpid(caller, &status, 0);
        printf("notif-recv straddling=%ld id-written=%d again=%ld same-id=%d sent=%ld caller=%d\n",
               got, id != 0xaaaaaaaaaaaaaaaaULL, again, notif[0] == id, sent,
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 90;
}

/* <linux/userfaultfd.h>, which musl has not. */
#define UFFD_API 0xaaULL
#define UFFD_USER_MODE_ONLY 1
#define UFFDIO_API 0xc018aa3fUL
#define UFFDIO_REGISTER 0xc020aa00UL
#define UFFDIO_REGISTER_MODE_MISSING 1ULL

static int case_userfaultfd(void) {
    int uffd = (int)syscall(SYS_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
    if (uffd < 0) return 82;
    /* UFFDIO_API reads its struct, then copies it out: the version and
     * the features fit, and the features are not taken. */
    uint64_t api[3] = {UFFD_API, 0, 0};
    char *end = edge(1, 16, api, sizeof api);
    long r = result(ioctl(uffd, UFFDIO_API, end - 16));
    uint64_t features;
    memcpy(&features, end - 8, 8);
    /* A bad version is answered with zeros, likewise up to the edge. */
    uint64_t bad[3] = {1, 0, 0};
    char *end2 = edge(1, 16, bad, sizeof bad);
    long r2 = result(ioctl(uffd, UFFDIO_API, end2 - 16));
    uint64_t version;
    memcpy(&version, end2 - 16, 8);
    uint64_t good[3] = {UFFD_API, 0, 0};
    long then = result(ioctl(uffd, UFFDIO_API, good));
    printf("uffdio-api straddling=%ld features-written=%d bad=%ld version-zeroed=%d then=%ld\n", r,
           features != 0, r2, version == 0, then);
    /* UFFDIO_REGISTER put_user's the ioctls: none of them. */
    long page = sysconf(_SC_PAGESIZE);
    char *area = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return 83;
    uint64_t reg[4] = {(uintptr_t)area, (uint64_t)page, UFFDIO_REGISTER_MODE_MISSING,
                      0xaaaaaaaaaaaaaaaaULL};
    end = edge(1, 28, reg, sizeof reg);
    r = result(ioctl(uffd, UFFDIO_REGISTER, end - 28));
    printf("uffdio-register straddling=%ld ioctls-untouched=%d\n", r, untouched(end - 4, 4));
    close(uffd);
    return 0;
}

static int case_lsm(void) {
    /* Each ID is put_user'd: the first fits, the second not at all. */
    uint32_t size = 4096;
    char *end = edge(0, 0, NULL, 0);
    long r = result(syscall(461 /* lsm_list_modules */, end - 12, &size, 0L));
    uint64_t first;
    memcpy(&first, end - 12, 8);
    printf("lsm-list-modules straddling=%ld first-written=%d second-untouched=%d\n", r,
           first != 0xaaaaaaaaaaaaaaaaULL, untouched(end - 4, 4));
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "copy-out-lsm")) return case_lsm();
    if (!strcmp(mode, "copy-out-seccomp")) return case_seccomp();
    if (!strcmp(mode, "copy-out-userfaultfd")) return case_userfaultfd();
    return 99;
}
