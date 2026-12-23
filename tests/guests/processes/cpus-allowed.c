/* The CPUs and memory nodes a thread may use, as /proc/<pid>/status shows
 * them: of itself, of a child, of each thread, after sched_setaffinity, fork
 * and execve, and of a zombie.
 *
 * How many CPUs there are is the machine's, so a whole mask is not printed:
 * only that it holds what sched_getaffinity gives and is as wide as the
 * machine's CPUs need. A mask of CPUs 0 and 1 is printed as it is, without
 * its leading zeros. How wide the mask of memory nodes is only "memory-nodes"
 * prints: Linux 7.0 shows every node the kernel was built for, and master
 * those the machine may have (c4f392a35c4f). With "raw" it prints the lines
 * themselves, to be read by eye. */
#define _GNU_SOURCE
/* Threads. */
#include <pthread.h>
#include <errno.h>
/* Affinity. */
#include <sched.h>
/* Calls the library has no name for. */
#include <sys/syscall.h>
/* Text. */
#include <stdio.h>
#include <string.h>
/* Children. */
#include <sys/wait.h>
/* Pipes and execve. */
#include <unistd.h>
/* Numbers. */
#include <stdlib.h>

static const char *const NAMES[4] = {"Cpus_allowed:\t", "Cpus_allowed_list:\t", "Mems_allowed:\t",
                                     "Mems_allowed_list:\t"};
static int raw;

/* What a file holds, as a string in `text` of `room` bytes: its length. */
static size_t whole(const char *name, char *text, size_t room) {
    size_t length = 0;
    FILE *from = fopen(name, "re");
    if (from != NULL) {
        length = fread(text, 1, room - 1, from);
        fclose(from);
    }
    text[length] = 0;
    return length;
}
static int lines(const char *path, char out[4][4096], char *before, char *after) {
    static char text[65536];
    size_t held = whole(path, text, sizeof text);
    if (!held) return -1;
    int found = 0;
    char last[4096] = "";
    before[0] = after[0] = 0;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        if (found < 4 && !strncmp(line, NAMES[found], strlen(NAMES[found]))) {
            if (!found) strcpy(before, last);
            snprintf(out[found], 4096, "%s", line + strlen(NAMES[found]));
            found++;
        } else if (found == 4 && !after[0]) {
            snprintf(after, 4096, "%s", line);
        }
        snprintf(last, sizeof last, "%s", line);
    }
    return found;
}

/* Groups of eight lower-case hex digits, the first one maybe shorter. */
static int well_formed(const char *mask) {
    size_t group = strcspn(mask, ",");
    if (group < 1 || group > 8) return 0;
    for (const char *p = mask;; p += group + 1) {
        group = strcspn(p, ",");
        if (p != mask && group != 8) return 0;
        if (strspn(p, "0123456789abcdef") != group) return 0;
        if (!p[group]) return 1;
    }
}
static int digits(const char *mask) {
    int count = 0;
    for (; *mask; mask++) count += *mask != ',';
    return count;
}
static const char *significant(const char *mask) {
    while ((*mask == '0' || *mask == ',') && mask[1]) mask++;
    return mask;
}
static int in_list(const char *list, int cpu) {
    while (*list) {
        char *end;
        long first = strtol(list, &end, 10), last = first;
        if (*end == '-') last = strtol(end + 1, &end, 10);
        if (cpu >= first && cpu <= last) return 1;
        if (*end != ',') break;
        list = end + 1;
    }
    return 0;
}
/* The machine's CPU numbers, from sysfs. */
static int possible(void) {
    char text[256];
    if (!whole("/sys/devices/system/cpu/possible", text, sizeof text)) return -1;
    char *dash = strrchr(text, '-');
    return atoi(dash ? dash + 1 : text) + 1;
}

static void show(const char *label, const char *path) {
    static char got[4][4096], before[4096], after[4096];
    int found = lines(path, got, before, after);
    if (raw) {
        printf("%s: %d\n", label, found);
        printf("  before %s\n", before);
        for (int name = 0; name < found; name++) printf("  %s%s\n", NAMES[name], got[name]);
        printf("  after %s\n", after);
        return;
    }
    if (found != 4) {
        printf("%s: %d lines\n", label, found);
        return;
    }
    int wide = digits(got[0]) == (possible() + 3) / 4;
    printf("%s: mask %s list %s", label, significant(got[0]), got[1]);
    printf(" formed %d width %d", well_formed(got[0]), wide);
    printf(" mems formed %d", well_formed(got[2]));
    printf(" node 0 %d", in_list(got[3], 0));
    after[strcspn(after, ":")] = 0;
    printf(" after %s\n", after);
}
/* A mask of every CPU, whose value is the machine's. */
static void show_all(const char *label) {
    static char got[4][4096], before[4096], after[4096];
    int found = lines("/proc/self/status", got, before, after);
    if (raw) {
        show(label, "/proc/self/status");
        return;
    }
    cpu_set_t set[8];
    CPU_ZERO_S(sizeof set, set);
    int size = (int)syscall(SYS_sched_getaffinity, 0, sizeof set, set), held = 1;
    for (int cpu = 0; cpu < (int)sizeof set * 8; cpu++)
        if (CPU_ISSET_S(cpu, sizeof set, set) && (found != 4 || !in_list(got[1], cpu))) held = 0;
    int wide = digits(got[0]) == (possible() + 3) / 4;
    printf("%s: lines %d affinity %d", label, found, size > 0);
    printf(" held %d", held);
    printf(" formed %d width %d\n", well_formed(got[0]), wide);
}
static int only(pid_t tid, unsigned long mask) {
    return syscall(SYS_sched_setaffinity, tid, sizeof mask, &mask) ? errno : 0;
}
static void show_of(const char *label, pid_t pid, const char *rest) {
    char status[128];
    snprintf(status, sizeof status, "/proc/%d%s/status", pid, rest);
    show(label, status);
}

static pthread_barrier_t barrier;
static pid_t thread;
static void *second(void *arg) {
    thread = (pid_t)syscall(SYS_gettid);
    if (arg) only(0, 2);
    show("in the thread, its own", "/proc/thread-self/status");
    show("in the thread, the process's", "/proc/self/status");
    pthread_barrier_wait(&barrier);
    pthread_barrier_wait(&barrier);
    return NULL;
}
static void with_thread(int own) {
    pthread_t t;
    pthread_barrier_init(&barrier, NULL, 2);
    if (pthread_create(&t, NULL, second, own ? &barrier : NULL)) return;
    pthread_barrier_wait(&barrier);
    char rest[64];
    snprintf(rest, sizeof rest, "/task/%d", thread);
    show_of("the thread, by its task", getpid(), rest);
    show_of("the thread, by its number", thread, "");
    show("the process", "/proc/self/status");
    pthread_barrier_wait(&barrier);
    pthread_join(t, NULL);
}

/* A byte through a pipe: one process waits for another. */
static void tell(const int *pipe_ends) {
    if (write(pipe_ends[1], "", 1) < 1) _exit(1);
}
static void wait_for(const int *pipe_ends) {
    char told;
    if (read(pipe_ends[0], &told, 1) < 1) _exit(1);
}

int main(int count, char **words) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = count > 1 ? words[1] : "";
    raw = !strncmp(mode, "raw", 3);
    if (!strcmp(mode, "cpus-allowed-after") || !strcmp(mode, "raw-after")) {
        show("after execve", "/proc/self/status");
        return 0;
    }
    if (!strcmp(mode, "memory-nodes")) {
        static char got[4][4096], before[4096], after[4096];
        int found = lines("/proc/self/status", got, before, after);
        printf("%d lines, nodes %s, list %s\n", found, got[2], got[3]);
        return 0;
    }
    show_all("at first");
    unsigned long every[128];
    memset(every, 0xff, sizeof every);
    printf("every CPU: %d\n", syscall(SYS_sched_setaffinity, 0, sizeof every, every) ? errno : 0);
    show_all("every CPU");
    printf("CPU 0: %d\n", only(0, 1));
    show("CPU 0", "/proc/self/status");
    memset(every, 0, sizeof every);
    every[0] = 3;
    every[127] = 1UL << 63;
    printf("a CPU there is not: %d\n",
           syscall(SYS_sched_setaffinity, 0, sizeof every, every) ? errno : 0);
    show("a CPU there is not", "/proc/self/status");
    memset(every, 0, sizeof every);
    printf("none: %d\n", syscall(SYS_sched_setaffinity, 0, sizeof every, every) ? errno : 0);
    show("none", "/proc/self/status");
    only(0, 1);

    puts("threads");
    with_thread(0);
    with_thread(1);
    show("the process after them", "/proc/self/status");

    puts("a child");
    int go[2], ready[2];
    if (pipe(go) != 0 || pipe(ready) != 0) return 2;
    pid_t child = fork();
    if (child == 0) {
        show("after fork", "/proc/self/status");
        tell(ready);
        wait_for(go);
        show("the child, set by its parent", "/proc/self/status");
        execl("/proc/self/exe", words[0], raw ? "raw-after" : "cpus-allowed-after", (char *)NULL);
        _exit(1);
    }
    wait_for(ready);
    show_of("the child, from its parent", child, "");
    printf("CPU 1 for the child: %d\n", only(child, 2));
    show_of("the child after that", child, "");
    show("the parent", "/proc/self/status");
    tell(go);
    siginfo_t info;
    waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT);
    show_of("the zombie", child, "");
    waitpid(child, NULL, 0);
    return 0;
}
