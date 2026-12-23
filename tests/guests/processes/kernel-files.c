/* What opening the files the kernel makes in /proc and /sys to write gives
   root, those with no write bit too, and what truncate by their path does.
   Run as root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const files[] = {
    "/proc/cgroups",      "/proc/cmdline",      "/proc/consoles",       "/proc/cpuinfo",
    "/proc/devices",      "/proc/diskstats",    "/proc/execdomains",    "/proc/filesystems",
    "/proc/loadavg",      "/proc/locks",        "/proc/meminfo",        "/proc/misc",
    "/proc/partitions",   "/proc/stat",         "/proc/swaps",          "/proc/uptime",
    "/proc/version",      "/proc/self/auxv",    "/proc/self/cmdline",   "/proc/self/environ",
    "/proc/self/limits",  "/proc/self/pagemap", "/proc/self/status",    "/proc/self/net/netstat",
    "/proc/self/net/snmp", "/proc/self/net/snmp6", "/proc/self/net/sockstat", "/proc/self/net/sockstat6",
    "/proc/self/net/tcp", "/proc/self/net/dev", "/proc/self/fdinfo/1",  "/proc/sys/kernel/ostype",
    "/sys/devices/system/cpu/possible",
};
/* The ones truncate is asked of; the last is no file. Not /proc/cmdline, whose
   size is the machine's own command line's. */
static const char *const sized[] = {
    "/proc/uptime",           "/proc/self/comm",
    "/proc/self/status",      "/proc/self/environ",      "/proc/self/net/tcp",
    "/proc/sys/kernel/shmmax", "/proc/sys/kernel/ostype", "/sys/devices/system/cpu/possible",
    "/proc/self",
};
static volatile sig_atomic_t exceeded;
static void on_exceeded(int number) {
    (void)number;
    exceeded = 1;
}
static int said(long result) { return result < 0 ? errno : 0; }

static void opened(const char *path) {
    static const char *const ways[] = {"read", "write", "both"};
    for (int way = O_RDONLY; way <= O_RDWR; way++) {
        int fd = open(path, way | O_CLOEXEC);
        printf("%s to %s: open %d", path, ways[way], said(fd));
        if (fd >= 0) {
            /* A multiple of 8 bytes, as pagemap's reads are. */
            char bytes[8];
            printf(" mode %d", fcntl(fd, F_GETFL) & O_ACCMODE);
            printf(" write %d", said(write(fd, "x", 1)));
            printf(" nothing %d", said(write(fd, "x", 0)));
            printf(" pwrite %d", said(pwrite(fd, "x", 1, 0)));
            printf(" ftruncate %d", said(ftruncate(fd, 1)));
            printf(" fallocate %d", said(fallocate(fd, 0, 0, 1)));
            printf(" read %d", said(read(fd, bytes, sizeof bytes)));
            printf(" pread %d", said(pread(fd, bytes, sizeof bytes, 0)));
            close(fd);
        }
        printf("\n");
    }
}
static void truncated(const char *who, const char *path) {
    static const long long lengths[] = {-1, 0, 4, 5, 4096, 4097, 0x7fffffff, 0x80000000LL};
    printf("%s truncates %s:", who, path);
    for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        exceeded = 0;
        int error = said(truncate(path, lengths[i]));
        printf(" %d%s", error, exceeded ? " and SIGXFSZ" : "");
    }
    printf("\n");
}
static void all(const char *who) {
    for (unsigned i = 0; i < sizeof sized / sizeof *sized; i++) truncated(who, sized[i]);
}
int main(void) {
    signal(SIGXFSZ, on_exceeded);
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) opened(files[i]);
    all("root");
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        struct rlimit limit = {4, 4};
        if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(2);
        all("root at a limit of 4");
        if (setgid(65534) || setuid(65534)) _exit(3);
        all("nobody");
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child %d\n", status);
    return 0;
}
