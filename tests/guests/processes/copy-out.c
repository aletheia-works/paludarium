/* Copy-outs that run into an unmapped page: what each call writes before
 * the fault and what it returns, as Linux's copy_to_user and
 * unsafe_put_user give them. Each buffer ends where a page was unmapped. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static long result(long r) { return r < 0 ? -errno : r; }

/* A writable page followed by an unmapped one: returns the end of the
 * writable one, with the page filled with 0xaa. */
static char *edge(void) {
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, page)) exit(80);
    memset(two, 0xaa, page);
    return two + page;
}

/* Whether the n bytes at p are all still 0xaa. */
static int untouched(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] != 0xaa) return 0;
    return 1;
}

static int case_getrandom(void) {
    char *end = edge();
    long gone = result(syscall(SYS_getrandom, end, 8L, 0L));
    long empty = result(syscall(SYS_getrandom, end, 0L, 0L));
    long kernel = result(syscall(SYS_getrandom, (void *)-4096L, 8L, 0L));
    long both = result(syscall(SYS_getrandom, end - 8, 8L, 6L));
    long small = result(syscall(SYS_getrandom, end - 10, 20L, 0L));
    long large = result(syscall(SYS_getrandom, end - 100, 200L, 0L));
    long pages = result(syscall(SYS_getrandom, end - 4096, 8192L, 0L));
    printf("getrandom gone=%ld empty=%ld kernel=%ld insecure-random=%ld small=%ld large=%ld "
           "page=%ld\n",
           gone, empty, kernel, both, small, large, pages);
    return 0;
}

static int case_readlink(void) {
    char dir[] = "/tmp/copy-out-XXXXXX", link[64];
    if (!mkdtemp(dir)) return 81;
    snprintf(link, sizeof link, "%s/l", dir);
    if (symlink("abcdefghij", link)) return 82;
    char *end = edge();
    long part = result(syscall(SYS_readlink, link, end - 4, 10L));
    printf("readlink part=%ld wrote=%d\n", part, !memcmp(end - 4, "abcd", 4));
    memset(end - 4, 0xaa, 4);
    long at = result(syscall(SYS_readlinkat, AT_FDCWD, link, end - 4, 10L));
    printf("readlinkat part=%ld wrote=%d\n", at, !memcmp(end - 4, "abcd", 4));
    memset(end - 4, 0xaa, 4);
    int fd = open(link, O_PATH | O_NOFOLLOW);
    if (fd < 0) return 83;
    long held = result(syscall(SYS_readlinkat, fd, "", end - 4, 10L));
    printf("readlinkat-empty part=%ld wrote=%d\n", held, !memcmp(end - 4, "abcd", 4));
    long fits = result(syscall(SYS_readlink, link, end - 10, 10L));
    long gone = result(syscall(SYS_readlink, link, end, 10L));
    long negative = result(syscall(SYS_readlink, link, end - 10, 0x80000000L));
    printf("readlink fits=%ld gone=%ld negative=%ld\n", fits, gone, negative);
    close(fd);
    unlink(link);
    rmdir(dir);
    return 0;
}

/* The entries of a directory of three names, so that each entry of either
 * kind takes 24 bytes: ".", "..", "abc", "abd", "abe". Names are shown
 * sorted, as the order is the file system's. */
static void names(const char *p, long n, int old, char *out) {
    char found[8][8];
    int count = 0;
    for (long at = 0; at < n && count < 8;) {
        unsigned short reclen;
        memcpy(&reclen, p + at + 16, 2);
        snprintf(found[count++], sizeof found[0], "%s", p + at + (old ? 18 : 19));
        at += reclen;
    }
    for (int i = 0; i < count; i++)
        for (int j = i + 1; j < count; j++)
            if (strcmp(found[j], found[i]) < 0) {
                char swap[8];
                memcpy(swap, found[i], 8);
                memcpy(found[i], found[j], 8);
                memcpy(found[j], swap, 8);
            }
    out[0] = 0;
    for (int i = 0; i < count; i++) {
        strcat(out, i ? "," : "");
        strcat(out, found[i]);
    }
}

/* How many entries are left to read from fd. */
static int left(int fd, long nr, int old) {
    char buf[4096];
    int count = 0;
    long n;
    while ((n = syscall(nr, fd, buf, sizeof buf)) > 0)
        for (long at = 0; at < n; count++) {
            unsigned short reclen;
            memcpy(&reclen, buf + at + 16, 2);
            at += reclen;
        }
    (void)old;
    return count;
}

static int case_getdents(void) {
    char dir[] = "/tmp/copy-out-XXXXXX", path[64];
    if (!mkdtemp(dir)) return 84;
    const char *made[] = {"abc", "abd", "abe"};
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, made[i]);
        int fd = open(path, O_CREAT | O_WRONLY, 0600);
        if (fd < 0) return 85;
        close(fd);
    }
    for (int old = 0; old < 2; old++) {
        long nr = old ? SYS_getdents : SYS_getdents64;
        const char *call = old ? "getdents" : "getdents64";
        char *end = edge(), shown[64];
        /* Room for two entries: they come, and the third stays. */
        int fd = open(dir, O_RDONLY | O_DIRECTORY);
        if (fd < 0) return 86;
        long two = result(syscall(nr, fd, end - 48, 4096L));
        names(end - 48, two > 0 ? two : 0, old, shown);
        /* An entry's padding is left as it was. */
        int padding = two > 0 && untouched(end - 48 + (old ? 22 : 23), 1);
        printf("%s two=%ld names=%s padding=%d left=%d\n", call, two, shown, padding,
               left(fd, nr, old));
        close(fd);
        /* The first faults at its d_off, before its d_ino. */
        memset(end - 8, 0xaa, 8);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long first = result(syscall(nr, fd, end - 8, 4096L));
        printf("%s first-off=%ld kept=%d left=%d\n", call, first, untouched(end - 8, 8),
               left(fd, nr, old));
        close(fd);
        /* The first faults at its d_reclen, after its d_off and d_ino. */
        memset(end - 16, 0xaa, 16);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long reclen = result(syscall(nr, fd, end - 16, 4096L));
        printf("%s first-reclen=%ld ino-written=%d off-written=%d left=%d\n", call, reclen,
               !untouched(end - 16, 8), !untouched(end - 8, 8), left(fd, nr, old));
        close(fd);
        /* An entry whose name runs into the page: its fields before the
         * name are written, and its name's NUL faults first. */
        memset(end - 48, 0xaa, 48);
        fd = open(dir, O_RDONLY | O_DIRECTORY);
        long name = result(syscall(nr, fd, end - 24 - 19, 4096L));
        printf("%s name=%ld reclen-written=%d left=%d\n", call, name,
               !untouched(end - 24 - 19 + 24 + 16, 2), left(fd, nr, old));
        close(fd);
    }
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, made[i]);
        unlink(path);
    }
    rmdir(dir);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "copy-out-getdents")) return case_getdents();
    if (!strcmp(mode, "copy-out-getrandom")) return case_getrandom();
    if (!strcmp(mode, "copy-out-readlink")) return case_readlink();
    return 99;
}
