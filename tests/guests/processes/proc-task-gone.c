/* What the files of a task give as it goes. Its maps, by the file, when it was
   opened, what the task is at the read and how far the file was read; and how
   many links (`st_nlink`) its directories have, which count what is in them. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void need(int right, const char *what) {
    if (right) return;
    printf("%s: errno %d\n", what, errno);
    fflush(stdout);
    _exit(1);
}
/* What a child tells: how many of its threads are there, their IDs, and
   whether one may end. */
static volatile struct {
    int threads, tid, end;
} *shared;
static pid_t first;
static void *thread(void *last) {
    if (last) shared->tid = gettid();
    __atomic_add_fetch(&shared->threads, 1, __ATOMIC_SEQ_CST);
    while (!last || !shared->end) usleep(1000);
    return NULL;
}
/* A child with `more` threads beside its first, which ends with this one. */
static int child(int more) {
    shared->threads = shared->tid = shared->end = 0;
    int pid = fork();
    need(pid >= 0, "fork");
    if (pid == 0) {
        need(!prctl(PR_SET_PDEATHSIG, SIGKILL), "PDEATHSIG");
        if (getppid() != first) _exit(1);
        for (int i = 0; i < more; i++) {
            pthread_t t;
            need(!pthread_create(&t, NULL, thread, i == more - 1 ? "last" : NULL), "a thread");
        }
        while (shared->end != 2) usleep(1000);
        /* Of the first thread alone. */
        syscall(SYS_exit, 0);
    }
    while (shared->threads != more) usleep(1000);
    return pid;
}
static void zombie(int pid) {
    siginfo_t info;
    need(!kill(pid, SIGKILL) && !waitid(P_PID, pid, &info, WEXITED | WNOWAIT), "a zombie");
}
static void reaped(int pid) { need(waitpid(pid, NULL, 0) == pid, "reaping"); }
/* Waits until the directory or the state of `path` says the thread is gone. */
static void gone(const char *path) {
    while (!access(path, F_OK)) usleep(1000);
}

enum { WHOLE, AFTER_ONE, AT_END, PREAD, REWOUND, HOWS };
static const char *const hows[HOWS] = {"whole", "after a byte", "at its end", "pread", "from 0 again"};
static char bytes[1 << 20];
/* Reads until the end or an error: whether there was something, and what
   came last. */
static void all(int fd) {
    ssize_t got, sum = 0;
    int reads = 0;
    /* `pagemap` goes on for the whole of the addresses. */
    while (reads++ < 8 && (got = read(fd, bytes, sizeof bytes)) > 0) sum += got;
    printf(" %s%d", sum ? "some " : "", got < 0 ? -errno : got > 0);
}
static void prepared(int fd, int how) {
    if (how == AFTER_ONE) read(fd, bytes, 1);
    if (how == AT_END || how == REWOUND)
        while (read(fd, bytes, sizeof bytes) > 0) continue;
}
static void then(int fd, int how) {
    if (how == PREAD) {
        ssize_t got = pread(fd, bytes, sizeof bytes, 0);
        printf(" %s", got > 0 ? "some" : got ? "" : "0");
        if (got < 0) printf("%d", -errno);
        return;
    }
    if (how == REWOUND) printf(" to %d", lseek(fd, 0, SEEK_SET) ? -errno : 0);
    all(fd);
}
/* A process's: opened of it living or a zombie, read of it as a zombie and
   reaped. */
static void maps(const char *file) {
    for (int late = 0; late < 2; late++)
        for (int how = 0; how < HOWS; how++) {
            char path[64];
            int pid = child(0), fds[2];
            sprintf(path, "/proc/%d/%s", pid, file);
            if (late) zombie(pid);
            printf("%s, opened of %s, %s:", file, late ? "a zombie" : "one living", hows[how]);
            for (int i = 0; i < 2; i++) {
                fds[i] = open(path, O_RDONLY);
                if (fds[i] < 0)
                    printf(" open %d", -errno);
                else
                    prepared(fds[i], how);
            }
            if (!late) zombie(pid);
            for (int i = 0; i < 2; i++) {
                if (i) reaped(pid);
                printf(i ? "; reaped" : "; a zombie");
                if (fds[i] >= 0) then(fds[i], how);
            }
            puts("");
            for (int i = 0; i < 2; i++)
                if (fds[i] >= 0) close(fds[i]);
        }
}
/* A thread's, which has ended while its process lives. */
static void maps_of_a_thread(const char *file) {
    for (int how = 0; how < HOWS; how++) {
        char path[64];
        int pid = child(1);
        sprintf(path, "/proc/%d/task/%d/%s", pid, shared->tid, file);
        int fd = open(path, O_RDONLY);
        need(fd >= 0, path);
        prepared(fd, how);
        shared->end = 1;
        gone(path);
        printf("%s of a thread that ended, %s:", file, hows[how]);
        then(fd, how);
        puts("");
        close(fd);
        need(!kill(pid, SIGKILL), "kill");
        reaped(pid);
    }
}

/* Every other file of a process, opened of one living, but for `arch_status`,
   which has lines on a processor with AVX-512 alone, and `wchan`, which names
   the function a zombie still slept in at times. */
static void others(void) {
    static const char *const files[] = {
        "auxv", "cgroup", "cmdline", "comm", "coredump_filter", "cpuset", "environ", "gid_map", "io",
        "ksm_merging_pages", "ksm_stat", "limits", "loginuid", "mem", "mountinfo", "mounts", "mountstats", "oom_adj",
        "oom_score", "oom_score_adj", "pagemap", "personality", "projid_map", "sched", "schedstat", "sessionid",
        "setgroups", "stat", "statm", "status", "syscall", "timens_offsets", "timers", "timerslack_ns", "uid_map",
        "task/T/children", "task/T/comm", "task/T/stat",
    };
    static const int ways[] = {WHOLE, AFTER_ONE, PREAD};
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++)
        for (unsigned way = 0; way < 3; way++) {
            char path[64];
            int pid = child(0), fds[2];
            if (!strncmp(files[i], "task/T", 6))
                sprintf(path, "/proc/%d/task/%d%s", pid, pid, files[i] + 6);
            else
                sprintf(path, "/proc/%d/%s", pid, files[i]);
            printf("%s, %s:", files[i], hows[ways[way]]);
            for (int at = 0; at < 2; at++) {
                fds[at] = open(path, O_RDONLY);
                if (fds[at] < 0)
                    printf(" open %d", -errno);
                else
                    prepared(fds[at], ways[way]);
            }
            zombie(pid);
            for (int at = 0; at < 2; at++) {
                if (at) reaped(pid);
                printf(at ? "; reaped" : "; a zombie");
                if (fds[at] >= 0) then(fds[at], ways[way]);
            }
            puts("");
            for (int at = 0; at < 2; at++)
                if (fds[at] >= 0) close(fds[at]);
        }
}

static const char *const directories[] = {"", "task", "task/T", "fd", "fdinfo", "map_files", "ns", "net", "task/T/fd", "task/T/ns", "task/T/net"};
enum { DIRECTORIES = sizeof directories / sizeof *directories };
static void named(char *path, const char *base, const char *name, int tid) {
    if (!strncmp(name, "task/T", 6))
        sprintf(path, "%s/task/%d%s", base, tid, name + 6);
    else
        sprintf(path, "%s/%s", base, name);
}
/* How many directories are in `path`. */
static int listed(const char *path) {
    int count = 0;
    DIR *d = opendir(path);
    if (!d) return 0;
    for (struct dirent *e; (e = readdir(d));) count += e->d_type == DT_DIR && *e->d_name != '.';
    closedir(d);
    return count;
}
/* The links, but for that of `attr`, which is there with a security module
   alone, and those in `net`, which the modules loaded make. */
static void links(const char *path, int fd, const char *name) {
    struct stat s;
    int task = !*name || !strcmp(name, "task/T");
    if (fd >= 0 ? fstat(fd, &s) : stat(path, &s)) {
        printf(" %d", -errno);
        return;
    }
    static int attr = -1;
    if (attr < 0) attr = !access("/proc/self/attr", F_OK);
    int net = strstr(name, "net") && s.st_nlink != 2 ? listed(path) : 0;
    printf(" %d", (int)s.st_nlink - (task && attr) - net);
}
static void counted(const char *who, const char *base, int tid, const int *held) {
    for (int i = 0; i < DIRECTORIES; i++) {
        char path[96];
        named(path, base, directories[i], tid);
        printf("%s, %s: by its path", who, directories[i]);
        links(path, -1, directories[i]);
        int fd = open(path, O_RDONLY | O_DIRECTORY);
        if (fd >= 0) {
            printf(" open");
            links(path, fd, directories[i]);
            close(fd);
        }
        fd = open(path, O_PATH);
        if (fd >= 0) {
            printf(" O_PATH");
            links(path, fd, directories[i]);
            close(fd);
        }
        if (held && held[i] >= 0) {
            printf(" held");
            links(path, held[i], directories[i]);
        }
        puts("");
    }
}
static void hold(const char *base, int tid, int *held) {
    for (int i = 0; i < DIRECTORIES; i++) {
        char path[96];
        named(path, base, directories[i], tid);
        held[i] = open(path, O_RDONLY | O_DIRECTORY);
        need(held[i] >= 0, path);
    }
}
static void directories_of_another(void) {
    int held[DIRECTORIES];
    char base[32], path[64];
    for (int more = 0; more < 3; more += 2) {
        int pid = child(more), tid = more ? shared->tid : pid;
        sprintf(base, "/proc/%d", pid);
        hold(base, tid, held);
        counted(more ? "of three threads" : "of one", base, tid, held);
        if (more) {
            sprintf(path, "%s/task/%d", base, tid);
            shared->end = 1;
            gone(path);
            counted("one of them ended", base, tid, held);
        }
        zombie(pid);
        counted("a zombie", base, tid, held);
        reaped(pid);
        counted("reaped", base, tid, held);
        for (int i = 0; i < DIRECTORIES; i++) close(held[i]);
    }
    /* Its first thread has ended, another lives. */
    int pid = child(2);
    sprintf(base, "/proc/%d", pid);
    hold(base, pid, held);
    shared->end = 1;
    sprintf(path, "%s/task/%d", base, shared->tid);
    gone(path);
    shared->end = 2;
    sprintf(path, "%s/stat", base);
    for (char state = 0; state != 'Z'; usleep(1000)) {
        FILE *f = fopen(path, "r");
        need(f && fscanf(f, "%*d %*s %c", &state) == 1, path);
        fclose(f);
    }
    counted("its first thread ended", base, pid, held);
    need(!kill(pid, SIGKILL), "kill");
    reaped(pid);
    for (int i = 0; i < DIRECTORIES; i++) close(held[i]);
}
static void *of_a_thread(void *unused) {
    (void)unused;
    counted("self, by a second thread", "/proc/self", gettid(), NULL);
    counted("thread-self", "/proc/thread-self", gettid(), NULL);
    return NULL;
}
int main(void) {
    static const char *const files[] = {"maps", "smaps", "numa_maps", "smaps_rollup"};
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    first = getpid();
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    need(shared != MAP_FAILED, "mmap");
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
        maps(files[i]);
        maps_of_a_thread(files[i]);
        fflush(stdout);
    }
    others();
    fflush(stdout);
    counted("self", "/proc/self", getpid(), NULL);
    pthread_t t;
    need(!pthread_create(&t, NULL, of_a_thread, NULL) && !pthread_join(t, NULL), "a thread");
    fflush(stdout);
    directories_of_another();
    puts("end");
    return 0;
}
