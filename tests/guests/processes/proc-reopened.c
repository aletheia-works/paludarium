/* The files of a process's /proc directory opened again by the links to the
   descriptors of them, once the process has ended and been reaped: how each
   opens by the flags, and what reads, writes and seeks of it give, by what is
   written and from where. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const names[] = {
    "status", "stat", "cmdline", "environ", "auxv", "limits", "statm", "comm", "maps", "smaps",
    "smaps_rollup", "numa_maps", "pagemap", "mem", "clear_refs", "io", "oom_score", "oom_adj",
    "oom_score_adj", "coredump_filter", "cgroup", "loginuid", "sessionid", "timerslack_ns",
    "timers", "arch_status", "autogroup", "ksm_merging_pages", "ksm_stat", "personality", "wchan",
    "schedstat", "sched", "syscall", "mounts", "mountinfo", "mountstats", "uid_map", "gid_map",
    "projid_map", "setgroups", "timens_offsets", "fdinfo/0", "task/self/children",
    "task/self/comm", "task/self/status",
};
enum { NAMES = sizeof names / sizeof *names };

static const struct {
    const char *name;
    int flags;
} opens[] = {
    {"read", O_RDONLY},
    {"write", O_WRONLY},
    {"both", O_RDWR},
    {"directory", O_RDONLY | O_DIRECTORY},
    {"directory to write", O_WRONLY | O_DIRECTORY},
    {"place of a directory", O_PATH | O_DIRECTORY},
    {"create", O_RDONLY | O_CREAT},
    {"create to write", O_WRONLY | O_CREAT},
    {"create anew", O_RDONLY | O_CREAT | O_EXCL},
    {"create a directory", O_RDONLY | O_CREAT | O_DIRECTORY},
    {"truncate", O_WRONLY | O_TRUNC},
    {"append", O_WRONLY | O_APPEND},
    {"no link", O_RDONLY | O_NOFOLLOW},
    {"direct", O_RDONLY | O_DIRECT},
};

static char text[8192];
static char *const nowhere = (char *)1;

static void result(const char *what, long got) {
    printf(" %s %ld", what, got < 0 ? -(long)errno : got);
}
static void reads(int fd) {
    result("none", read(fd, text, 0));
    result("one", read(fd, text, 1));
    result("many", read(fd, text, sizeof text));
    result("nowhere", read(fd, nowhere, 1));
    result("at 5", pread(fd, text, 1, 5));
    result("at -1", pread(fd, text, 1, -1));
}
/* `length` bytes that start with `start` and go on with `rest`. */
static size_t filled(const char *start, char rest, size_t length) {
    memset(text, rest, length);
    memcpy(text, start, strlen(start));
    return length;
}
static void writes(int fd) {
    result("none", write(fd, text, 0));
    result("nowhere", write(fd, nowhere, 1));
    static const char *const starts[] = {
        "1", "15", "5\n", " 7 ", "-1", "0x3", "1x", "x", "2000", "99999999999999999999",
        "boottime 1 0", "0 0 1\n", "allow",
    };
    for (unsigned i = 0; i < sizeof starts / sizeof *starts; i++)
        result(starts[i][strlen(starts[i]) - 1] == '\n' ? "line" : starts[i],
               write(fd, starts[i], strlen(starts[i])));
    static const size_t lengths[] = {11, 12, 13, 14, 32, 33, 34, 35, 64, 65, 66, 67, 128, 4095, 4096, 8000};
    for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        char what[32];
        sprintf(what, "1+%zu", lengths[i]);
        result(what, write(fd, text, filled("1", ' ', lengths[i])));
        /* As many digits as are read, then another byte. */
        filled("", '0', lengths[i]);
        text[lengths[i] - 1] = 'x';
        result("x", write(fd, text, lengths[i]));
    }
    result("at 0", pwrite(fd, "1", 1, 0));
    result("at 1", pwrite(fd, "1", 1, 1));
    result("at -1", pwrite(fd, "1", 1, -1));
    result("none at 1", pwrite(fd, "1", 0, 1));
}
static void seeks(int fd) {
    result("end", lseek(fd, 0, SEEK_END));
    result("data", lseek(fd, 0, SEEK_DATA));
    result("before", lseek(fd, -1, SEEK_SET));
    result("far", lseek(fd, 1L << 40, SEEK_SET));
    result("to 5", lseek(fd, 5, SEEK_SET));
}
int main(void) {
    char path[64];
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    int first = dup(0);
    close(first);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) return 1;
    if (pid == 0) {
        for (int i = 0; i < NAMES; i++) {
            sprintf(path, "/proc/self/%s", names[i]);
            if (!strncmp(names[i], "task/self/", 10))
                sprintf(path, "/proc/thread-self/%s", names[i] + 10);
            int fd = open(path, strcmp(names[i], "clear_refs") ? O_RDONLY : O_WRONLY);
            if (fd != first + i) _exit(1 + i);
        }
        _exit(0);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid) return 2;
    printf("opened: %d\n", status);
    for (int i = 0; i < NAMES; i++) {
        sprintf(path, "/proc/self/fd/%d", first + i);
        printf("%s\n", names[i]);
        for (unsigned j = 0; j < sizeof opens / sizeof *opens; j++) {
            int fd = open(path, opens[j].flags, 0600);
            printf("  %s: %d\n", opens[j].name, fd < 0 ? -errno : 0);
            if (fd < 0) continue;
            if (j < 3) {
                printf("    reads:");
                reads(fd);
                printf("\n    writes:");
                writes(fd);
                printf("\n    seeks:");
                seeks(fd);
                printf("\n    reads there:");
                reads(fd);
                printf("\n    writes there:");
                writes(fd);
                printf("\n");
            }
            close(fd);
        }
    }
    return 0;
}
