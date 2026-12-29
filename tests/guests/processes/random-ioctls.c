/* The ioctls of /dev/random and /dev/urandom (random(4)), beside those of the
   other memory devices, for root and for a user. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

static int failed(long result) { return result < 0 ? errno : 0; }

/* By number, as musl has no header of random(4)'s. */
enum { COUNT_OF = 0x80045200, ADD_COUNT = 0x40045201, ADD = 0x40085203 };
static const struct {
    const char *name;
    unsigned command;
} commands[] = {
    {"none", 0},           {"unknown", 0x1234},      {"TCGETS", 0x5401},          {"TIOCGWINSZ", 0x5413},
    {"FIONREAD", 0x541b},  {"FIOQSIZE", 0x5460},     {"FIGETBSZ", 2},             {"FIBMAP", 1},
    {"BLKGETSIZE", 0x1260}, {"FS_IOC_GETFLAGS", 0x80086601}, {"RNDGETENTCNT", COUNT_OF}, {"RNDADDTOENTCNT", ADD_COUNT},
    {"RNDGETPOOL", 0x80085202}, {"RNDADDENTROPY", ADD}, {"RNDZAPENTCNT", 0x5204}, {"command 0x5205", 0x5205},
    {"RNDCLEARPOOL", 0x5206}, {"RNDRESEEDCRNG", 0x5207}, {"command 0x5208", 0x5208},
};

/* RNDADDENTROPY with a count of bits, the size given, and `there` bytes of it
   before a page that is not. */
static void add(int fd) {
    static const struct {
        int bits, size, there;
    } asked[] = {
        {0, 0, 0}, {0, 4, 4}, {0, 4, 3}, {0, 4, 0}, {8, 4, 4}, {8, 0, 0}, {8, 4, 1}, {-1, 4, 4}, {-1, 4, 0}, {0, -1, 0}, {0, -1, 64}, {0, 300, 300}, {0, 300, 100},
    };
    long page = sysconf(_SC_PAGESIZE);
    char *two = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two == MAP_FAILED || munmap(two + page, page)) return;
    printf(" ");
    for (unsigned i = 0; i < COUNT(asked); i++) {
        char *at = two + page - asked[i].there - 8;
        memcpy(at, &asked[i].bits, 4);
        memcpy(at + 4, &asked[i].size, 4);
        printf(" %d/%d/%d %d,", asked[i].bits, asked[i].size, asked[i].there, failed(ioctl(fd, ADD, at)));
    }
    /* The size itself is not there, after a count that is taken. */
    memset(two + page - 4, 0, 4);
    printf(" half %d,", failed(ioctl(fd, ADD, two + page - 4)));
    memset(two + page - 4, 0xff, 4);
    printf(" half, negative %d,", failed(ioctl(fd, ADD, two + page - 4)));
    printf(" nowhere %d\n", failed(ioctl(fd, ADD, NULL)));
    munmap(two, page);
}

static void all(const char *who) {
    static const char *const names[] = {"null", "zero", "full", "random", "urandom"};
    static const int modes[] = {O_RDONLY, O_WRONLY, O_PATH};
    for (unsigned d = 0; d < COUNT(names); d++) {
        char path[32];
        snprintf(path, sizeof path, "/dev/%s", names[d]);
        for (unsigned m = 0; m < COUNT(modes); m++) {
            int fd = open(path, modes[m]);
            printf("%s %s, %s:\n", who, names[d], m == 0 ? "read" : m == 1 ? "written" : "as a place");
            for (unsigned i = 0; i < COUNT(commands); i++) {
                long long value[8] = {0};
                int got = failed(ioctl(fd, commands[i].command, value));
                printf("  %s: %d, nowhere %d\n", commands[i].name, got, failed(ioctl(fd, commands[i].command, NULL)));
            }
            int count = 0;
            int before = failed(ioctl(fd, COUNT_OF, &count));
            printf("  count %d %d", before, count);
            for (int i = -1; i < 3; i++) {
                int more = i == 2 ? 1 << 30 : i;
                printf(", add %d %d", more, failed(ioctl(fd, ADD_COUNT, &more)));
            }
            count = 0;
            before = failed(ioctl(fd, COUNT_OF, &count));
            printf(", count %d %d\n", before, count);
            if (d >= 3) add(fd);
            close(fd);
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    all("root");
    pid_t child = fork();
    if (child == 0) {
        if (setegid(65534) || seteuid(65534)) _exit(1);
        all("nobody");
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("nobody ended %d\nthe end\n", status);
    return 0;
}
