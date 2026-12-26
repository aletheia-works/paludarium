/* What /sys/devices/system/cpu tells of the machine's CPUs. How many there
 * are is the machine's, so the rows say only the names, their modes, and
 * whether the lists agree with each other and with the calls that tell the
 * same. No CPU is taken offline: a switch is written only what it holds. */
#define _GNU_SOURCE
#include <dirent.h>
#include <unistd.h>
/* The affinity, and a child that is nobody. */
#include <sched.h>
#include <grp.h>
#include <sys/wait.h>
/* The numbers in a list. */
#include <stdlib.h>
#include <ctype.h>

#define CPUS "/sys/devices/system/cpu"
#define MOST 8192

#include <string.h>
#include <errno.h>

/* A list of CPUs and what printf shows of it. */
#define WELL "%s well-written=%d"
#include <stdio.h>
#include <fcntl.h>

/* The modes of a file of root's. */
#define MODES "%s mode=%o size=%ld uid=%u gid=%u\n"
#include <sys/stat.h>

typedef struct {
    int count;
    char has[MOST];
} list;

/* A descriptor of the file `name` of the CPUs' directory, or the error. */
static int open_at(const char *name, int flags) {
    char path[128];
    snprintf(path, sizeof path, CPUS "/%s", name);
    int made = open(path, flags, 0644);
    return made < 0 ? -errno : made;
}

/* What the file `name` reads, "" when it gives an error. */
static int contents(const char *name, char *text, size_t size) {
    int file = open_at(name, O_RDONLY);
    text[0] = 0;
    if (file < 0) return file;
    ssize_t got = read(file, text, size - 1);
    int error = got < 0 ? -errno : 0;
    text[error ? 0 : got] = 0;
    close(file);
    return error;
}

/* The CPUs a list file names; `well` is whether it is as one is written. */
static list cpus_in(const char *name, int *well) {
    static char text[4096];
    list found = {0};
    *well = !contents(name, text, sizeof text);
    char *at = text;
    while (isdigit((unsigned char)*at) || *at == ',') {
        if (*at == ',') at++;
        long first = strtol(at, &at, 10), last = first;
        if (*at == '-') last = strtol(at + 1, &at, 10);
        for (long cpu = first; cpu <= last && cpu < MOST; cpu++) {
            found.count += !found.has[cpu];
            found.has[cpu] = 1;
        }
    }
    *well = *well && !strcmp(at, "\n");
    return found;
}

static int within(const list *inner, const list *outer) {
    for (int cpu = 0; cpu < MOST; cpu++)
        if (inner->has[cpu] && !outer->has[cpu]) return 0;
    return 1;
}

static void show_mode(const char *name) {
    char path[128];
    struct stat st;
    snprintf(path, sizeof path, CPUS "%s", name);
    if (lstat(path, &st)) {
        printf("%s error=%d\n", path, errno);
        return;
    }
    printf(MODES, path, st.st_mode, (long)st.st_size, st.st_uid,
           st.st_gid);
}

static int opens(const char *name, int flags) {
    int file = open_at(name, flags);
    if (file >= 0) close(file);
    return file < 0 ? file : 0;
}

static int writes(const char *name, const char *text) {
    int file = open_at(name, O_WRONLY);
    if (file < 0) return file;
    ssize_t taken = write(file, text, strlen(text));
    int result = taken < 0 ? -errno : (int)taken;
    close(file);
    return result;
}

static void lists(void) {
    static const char *const names[] = {"online", "present", "possible", "enabled", "offline",
                                        "isolated"};
    list of[6];
    int well;
    for (size_t i = 0; i < sizeof of / sizeof *of; i++) {
        of[i] = cpus_in(names[i], &well);
        printf(WELL "\n", names[i], well);
    }
    printf("some online=%d enabled=%d isolated=%d\n", of[0].count > 0, of[3].count > 0,
           of[5].count > 0);
    printf("online within present=%d\n", within(&of[0], &of[1]));
    printf("present within possible=%d\n", within(&of[1], &of[2]));
    int both = 0;
    for (int cpu = 0; cpu < MOST; cpu++) both += of[0].has[cpu] && of[4].has[cpu];
    printf("online and offline=%d\n", both);
    printf("sysconf online=%d\n", sysconf(_SC_NPROCESSORS_ONLN) == of[0].count);
    cpu_set_t *may = CPU_ALLOC(MOST);
    size_t size = CPU_ALLOC_SIZE(MOST);
    CPU_ZERO_S(size, may);
    int differ = sched_getaffinity(0, size, may);
    for (int cpu = 0; cpu < MOST; cpu++) differ += !CPU_ISSET_S(cpu, size, may) != !of[0].has[cpu];
    printf("affinity differs=%d\n", differ);
    CPU_FREE(may);
    /* One directory for each CPU present, and one switch but for the first. */
    int directories = 0, strange = 0, switches = 0, on = 0;
    DIR *dir = opendir(CPUS);
    for (struct dirent *entry; dir && (entry = readdir(dir));) {
        char *end, name[300], text[16];
        if (strncmp(entry->d_name, "cpu", 3) || !isdigit((unsigned char)entry->d_name[3])) continue;
        long cpu = strtol(entry->d_name + 3, &end, 10);
        directories++;
        strange += *end || entry->d_type != DT_DIR || cpu >= MOST || !of[1].has[cpu];
        snprintf(name, sizeof name, "%s/online", entry->d_name);
        if (contents(name, text, sizeof text)) continue;
        switches++;
        on += !strcmp(text, "1\n");
    }
    if (dir) closedir(dir);
    printf("directories=%d strange=%d switches=%d on=%d\n", directories == of[1].count, strange,
           switches == directories - 1, on == of[0].count - 1);
    char text[32];
    printf("kernel_max error=%d", contents("kernel_max", text, sizeof text));
    printf(" text=%s", text);
}

static void changes(void) {
    printf("list to write=%d\n", opens("online", O_WRONLY));
    printf("list to read and write=%d\n", opens("possible", O_RDWR));
    static const char *const held[] = {"1", "y\n", "", "2", "x"};
    for (size_t i = 0; i < sizeof held / sizeof *held; i++)
        printf("switch row=%zu result=%d\n", i, writes("cpu1/online", held[i]));
    /* A new file is EOPNOTSUPP on master after 7.4 and was EACCES: the unit
       tests have it. */
    printf("made directory=%d", mkdir(CPUS "/new", 0755) ? -errno : 0);
    printf(" removed=%d", unlink(CPUS "/online") ? -errno : 0);
    printf(" directory removed=%d\n", rmdir(CPUS "/cpu1") ? -errno : 0);
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) ||
            setresuid(65534, 65534, 65534))
            _exit(90);
        printf("nobody reads=%d\n", opens("cpu1/online", O_RDONLY));
        printf("nobody writes=%d\n", opens("cpu1/online", O_WRONLY));
        fflush(stdout);
        _exit(0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    printf("child=%d\n", status);
}

/* What only the newest kernels tell. */
static void latest(void) {
    static const char *const newer[] = {"/preferred", "/housekeeping", "/nohz_full", NULL};
    for (const char *const *name = newer; *name; name++) {
        int well;
        show_mode(*name);
        list found = cpus_in(*name + 1, &well);
        printf(WELL " any=%d\n", *name, well, found.count > 0);
    }
    char text[16];
    show_mode("/cpu1/cpu_capacity");
    printf("cpu_capacity error=%d\n", contents("cpu1/cpu_capacity", text, sizeof text));
}

int main(int count, char **arguments) {
    // The harness gives the mode first, then what other guests want.
    if (count > 1 && strstr(arguments[1], "latest")) {
        latest();
        return 0;
    }
    static const char *const names[] = {"",          "/online",  "/present",     "/possible",
                                        "/enabled",  "/offline", "/isolated",    "/kernel_max",
                                        "/cpu0",     "/cpu1",    "/cpu1/online", "/cpu0/online",
                                        "/cpu01",    "/nothing"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) show_mode(names[i]);
    lists();
    changes();
    return 0;
}
