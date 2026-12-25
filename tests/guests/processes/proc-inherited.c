/* Descriptors of /proc/self in another process: a child's of its parent, and a
   process's of a child that shared its table and has ended. A process is
   named by a letter: P the parent, C the child, E the ended one. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int parent = -1, child = -1, ended = -1;

static char letter(int pid) {
    return pid == parent ? 'P' : pid == child ? 'C' : pid == ended ? 'E' : '?';
}
/* `text` with the number of each process as its letter. */
static void show(const char *what, char *text, ssize_t length) {
    printf("  %s ", what);
    if (length < 0) {
        printf("errno %d\n", errno);
        return;
    }
    /* A link's target has no end of its own. */
    text[length] = 0;
    for (ssize_t i = 0; i < length;) {
        int used = 0, pid = 0;
        if (text[i] >= '0' && text[i] <= '9' && sscanf(text + i, "%d%n", &pid, &used) == 1
            && letter(pid) != '?') {
            putchar(letter(pid));
            i += used;
        } else {
            putchar(text[i++]);
        }
    }
    putchar('\n');
}
/* Whose `stat` a file is: its first number. */
static void whose(const char *what, int fd) {
    char text[512] = "";
    if (fd < 0) {
        printf("  %s errno %d\n", what, errno);
        return;
    }
    ssize_t length = pread(fd, text, sizeof text - 1, 0);
    if (length < 0) printf("  %s read errno %d\n", what, errno);
    else printf("  %s %c\n", what, letter(atoi(text)));
    close(fd);
}
/* An open by the link `by` to write, and one with `flags` by way of a
   descriptor that is only its place. */
static void other_opens(char by[64], int flags) {
    char text[512];
    int place = open(by, O_PATH);
    printf("  place %d\n", place < 0 ? errno : 0);
    int write = open(by, O_WRONLY);
    printf("  to write %d\n", write < 0 ? errno : 0);
    if (write >= 0) close(write);
    if (place < 0) return;
    sprintf(by, "/proc/self/fd/%d", place);
    show("place's link", text, readlink(by, text, sizeof text - 1));
    int again = open(by, flags);
    printf("  place's open %d\n", again < 0 ? errno : 0);
    if (again >= 0 && !(flags & O_DIRECTORY)) whose("place's", again);
    else if (again >= 0) close(again);
    write = open(by, O_WRONLY);
    printf("  place's to write %d\n", write < 0 ? errno : 0);
    if (write >= 0) close(write);
    close(place);
}
/* What the descriptor `fd` leads to in this process. */
static void look(const char *name, int fd) {
    char again_by[64], text[512], names[4096];
    struct stat now = {0}, other = {0};
    printf("%c %s\n", letter(getpid()), name);
    sprintf(again_by, "/proc/self/fd/%d", fd);
    show("link", text, readlink(again_by, text, sizeof text - 1));
    show("itself", text, readlinkat(fd, "", text, sizeof text - 1));
    int r = fstat(fd, &now) ? errno : 0;
    printf("  fstat %d\n", r);
    if (!r && S_ISREG(now.st_mode)) {
        whose("again", open(again_by, O_RDONLY));
        other_opens(again_by, O_RDONLY);
        return;
    }
    if (!r && S_ISLNK(now.st_mode)) return;
    r = fstatat(fd, ".", &other, 0) ? errno : 0;
    printf("  . %d %d\n", r, !r && other.st_ino == now.st_ino);
    r = fstatat(fd, "..", &other, 0) ? errno : 0;
    printf("  .. %d %d\n", r, !r && other.st_ino == now.st_ino);
    /* Linux's `net` has a directory of that name. */
    if (!strstr(name, "/net")) whose("stat", openat(fd, "stat", O_RDONLY));
    whose("../stat", openat(fd, "../stat", O_RDONLY));
    whose("self/stat", openat(fd, "../self/stat", O_RDONLY));
    r = fstatat(fd, "pagemap", &other, 0) ? errno : 0;
    printf("  pagemap %d\n", r);
    int again = open(again_by, O_RDONLY | O_DIRECTORY);
    printf("  again %d\n", again < 0 ? errno : 0);
    if (again >= 0) {
        whose("again's ../stat", openat(again, "../stat", O_RDONLY));
        close(again);
    }
    other_opens(again_by, O_RDONLY | O_DIRECTORY);
    long listed = syscall(SYS_getdents64, fd, names, sizeof names);
    printf("  listing %d\n", listed < 0 ? errno : listed > 0);
    lseek(fd, 0, SEEK_SET);
    if (fchdir(fd)) {
        printf("  fchdir errno %d\n", errno);
        return;
    }
    show("cwd", text, syscall(SYS_getcwd, text, sizeof text) - 1);
    if (chdir("/")) printf("  chdir errno %d\n", errno);
}
static off_t size(int fd) {
    struct stat s;
    return fstat(fd, &s) ? -errno : s.st_size;
}

static const struct { const char *path; int flags; } opened[] = {
    {"/proc/self", O_RDONLY}, {"/proc/self/", O_PATH}, {"/proc/thread-self", O_RDONLY},
    {"/proc/self/fd", O_RDONLY}, {"/proc/self/fdinfo", O_RDONLY}, {"/proc/self/task", O_RDONLY},
    {"/proc/self/ns", O_RDONLY}, {"/proc/net", O_RDONLY}, {"/proc/self/net", O_RDONLY},
    {"/proc/self/stat", O_RDONLY}, {"/proc/self/status", O_RDONLY},
    {"/proc/thread-self/stat", O_RDONLY}, {"/proc//thread-self/stat", O_RDONLY},
    {"/proc//self", O_PATH | O_NOFOLLOW}, {"/proc/thread-self/pagemap", O_RDONLY},
    {"/proc/self/mem", O_RDONLY}, {"/proc/self/maps", O_RDONLY},
    {"/proc/self/environ", O_RDONLY}, {"/proc/self/uid_map", O_RDONLY},
    {"/proc/net/dev", O_RDONLY}, {"/proc/mounts", O_RDONLY},
    {"/proc/self", O_PATH | O_NOFOLLOW}, {"/proc/thread-self", O_PATH | O_NOFOLLOW},
    {"/proc/net", O_PATH | O_NOFOLLOW}, {"/proc/mounts", O_PATH | O_NOFOLLOW},
    {"/proc/self/cwd", O_PATH | O_NOFOLLOW}, {"/proc/thread-self/cwd", O_PATH | O_NOFOLLOW},
};
#define OPENED (int)(sizeof opened / sizeof *opened)
static int held[OPENED];

static void open_all(void) {
    for (int i = 0; i < OPENED; i++) {
        held[i] = open(opened[i].path, opened[i].flags);
        if (held[i] < 0) printf("%s: errno %d\n", opened[i].path, errno);
    }
}
static void look_at_all(void) {
    for (int i = 0; i < OPENED; i++) look(opened[i].path, held[i]);
}
static int wait_for(int pid) {
    int how = 0;
    if (waitpid(pid, &how, 0) != pid) return -1;
    return WIFEXITED(how) ? WEXITSTATUS(how) : -2;
}

/* The owner that `fd`, a `/proc/net/udp`, shows of the socket at `port`. */
static void owner(const char *what, int fd, int port) {
    char text[4096] = "", *line;
    ssize_t length = pread(fd, text, sizeof text - 1, 0);
    if (length < 0) printf("%s: errno %d\n", what, errno);
    for (line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned at;
        int uid;
        if (sscanf(line, "%*s %*8c:%x %*s %*s %*s %*s %*s %d", &at, &uid) == 2 && (int)at == port)
            printf("%s: owner %d\n", what, uid);
    }
}
/* An open by the link shows owners as the user namespace of who opens. */
static int in_another_user_namespace(void) {
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = htons(4000)};
    char by[64];
    if (unshare(CLONE_NEWNET)) return 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (bind(s, (struct sockaddr *)&at, sizeof at)) return 2;
    int fd = open("/proc/net/udp", O_RDONLY);
    if (fd < 0) return 3;
    owner("as opened", fd, 4000);
    if (unshare(CLONE_NEWUSER)) return 4;
    sprintf(by, "/proc/self/fd/%d", fd);
    int again = open(by, O_RDONLY);
    owner("the first still", fd, 4000);
    owner("opened again", again, 4000);
    return 0;
}
static int become_user(void) {
    return setresuid(1000, 1000, 1000) || prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
}
/* The owner of an ended process's directory is as its last lookup left it. */
static int owned_by_the_last_lookup(void) {
    char by[64];
    struct stat s;
    int probe = dup(0);
    close(probe);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) return 1;
    if (pid == 0) {
        if (open("/proc/self/fd", O_RDONLY) != probe) _exit(1);
        if (open("/proc/thread-self/fd", O_RDONLY) != probe + 1) _exit(2);
        _exit(become_user() || stat("/proc/self/fd", &s) ? 3 : 0);
    }
    printf("opened: %d\n", wait_for(pid));
    if (become_user()) return 2;
    for (int i = 0; i < 2; i++) {
        sprintf(by, "/proc/self/fd/%d", probe + i);
        int again = open(by, O_RDONLY);
        printf("%s: %d\n", i ? "not looked up" : "looked up", again < 0 ? errno : 0);
    }
    return 0;
}
/* One of `net` keeps its mode when the file is changed by another open. */
static int changed_by_another_open(void) {
    char by[64];
    struct stat s = {0};
    if (unshare(CLONE_NEWNET)) return 1;
    int fd = open("/proc/net/dev", O_RDONLY);
    if (fd < 0 || chmod("/proc/net/dev", 0600)) return 2;
    int later = open("/proc/net/dev", O_RDONLY);
    if (later < 0) return 3;
    for (int i = 0; i < 2; i++)
        printf("%s: mode %o\n", i ? "later" : "before", fstat(i ? later : fd, &s) ? 0 : s.st_mode);
    if (become_user()) return 4;
    for (int i = 0; i < 2; i++) {
        sprintf(by, "/proc/self/fd/%d", i ? later : fd);
        int again = open(by, O_RDONLY);
        printf("%s: again %d\n", i ? "later" : "before", again < 0 ? errno : 0);
    }
    printf("by its path: %d\n", open("/proc/net/dev", O_RDONLY) < 0 ? errno : 0);
    return 0;
}
/* Each file of a process's directory, opened again once it has ended. */
static int each_file(void) {
    static const char *const names[] = {
        "status", "stat", "cmdline", "environ", "auxv", "limits", "statm", "comm", "maps", "smaps",
        "smaps_rollup", "numa_maps", "pagemap", "mem", "clear_refs", "io", "oom_score", "oom_adj",
        "oom_score_adj", "coredump_filter", "cgroup", "loginuid", "sessionid", "timerslack_ns",
        "timers", "arch_status", "autogroup", "ksm_merging_pages", "ksm_stat", "personality",
        "wchan", "schedstat", "sched", "syscall", "mounts", "mountinfo", "mountstats", "uid_map",
        "gid_map", "projid_map", "setgroups", "timens_offsets", "fdinfo/0",
        "task/self/children", "task/self/comm",
    };
    enum { NAMES = sizeof names / sizeof *names };
    char path[64], byte;
    int probe = dup(0);
    close(probe);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) return 1;
    if (pid == 0) {
        for (int i = 0; i < NAMES; i++) {
            sprintf(path, "/proc/self/%s", names[i]);
            if (!strncmp(names[i], "task/self/", 10))
                sprintf(path, "/proc/thread-self/%s", names[i] + 10);
            int fd = open(path, strcmp(names[i], "clear_refs") ? O_RDONLY : O_WRONLY);
            if (fd < 0) printf("%s: errno %d\n", names[i], errno);
            if (fd != probe + i) dup2(0, probe + i);
        }
        _exit(0);
    }
    printf("opened: %d\n", wait_for(pid));
    for (int i = 0; i < NAMES; i++) {
        struct stat held = {0}, place = {0};
        sprintf(path, "/proc/self/fd/%d", probe + i);
        int fd = open(path, O_RDONLY);
        printf("%s: read %d", names[i], fd < 0 ? errno : 0);
        if (fd >= 0) {
            ssize_t got = read(fd, &byte, 1);
            printf(" gives %d", got < 0 ? -errno : (int)got);
            close(fd);
        }
        fd = open(path, O_WRONLY);
        printf(", write %d", fd < 0 ? errno : 0);
        if (fd >= 0) {
            /* A number, and an offset of a clock. */
            ssize_t put = write(fd, "1", 1);
            printf(" gives %d", put < 0 ? -errno : (int)put);
            put = write(fd, "boottime 1 0", 12);
            printf(" and %d", put < 0 ? -errno : (int)put);
            close(fd);
        }
        fd = open(path, O_PATH);
        fstat(probe + i, &held);
        printf(", place %d", fd < 0 ? errno : 0);
        printf(" same %d\n", !fstat(fd, &place) && held.st_ino && held.st_ino == place.st_ino);
        close(fd);
    }
    return 0;
}
/* The place of a zombie's file that no longer opens is that file's. */
static int a_zombies_places(void) {
    static const char *const names[] = {"mounts", "pagemap", "mem"};
    char path[64];
    int pid = fork();
    if (pid == 0) _exit(0);
    siginfo_t gone;
    if (waitid(P_PID, pid, &gone, WEXITED | WNOWAIT)) return 1;
    for (int i = 0; i < 3; i++) {
        struct stat by_path = {0}, held = {0};
        sprintf(path, "/proc/%d/%s", pid, names[i]);
        int fd = open(path, O_PATH);
        printf("%s: place %d, ", names[i], fd < 0 ? errno : 0);
        int r = stat(path, &by_path) || fstat(fd, &held);
        printf("same %d\n", !r && held.st_ino && held.st_ino == by_path.st_ino);
    }
    return wait_for(pid);
}
/* The same of a second proc mount, whose files are others. */
static int on_another_mount(void) {
    char by[64], text[512];
    struct stat s;
    static const char *const paths[] = {"/tmp/thread-self", "/tmp/thread-self/stat",
                                        "/tmp/thread-self/fd", "/proc/thread-self/stat"};
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    if (mount("proc", "/tmp", "proc", 0, NULL)) return 2;
    int probe = dup(0);
    close(probe);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) return 3;
    if (pid == 0) {
        for (int i = 0; i < 4; i++)
            if (open(paths[i], O_RDONLY) != probe + i) _exit(1);
        _exit(0);
    }
    ended = pid;
    printf("opened: %d\n", wait_for(pid));
    for (int looked = 0; looked < 3; looked++) {
        /* By a name, which unlinks that file. */
        if (looked) {
            int r = fstatat(probe, looked == 1 ? "stat" : "fd", &s, 0);
            printf("lookup %d\n", r ? errno : 0);
        }
        for (int i = 0; i < 4; i++) {
            sprintf(by, "/proc/self/fd/%d", probe + i);
            show(paths[i], text, readlink(by, text, sizeof text - 1));
            sprintf(by, "/tmp/self/fd/%d", probe + i);
            show("by the other", text, readlink(by, text, sizeof text - 1));
        }
    }
    return 0;
}
/* A directory of an ended thread opened again, and the first closed, before a
   lookup of its name and after. */
static int opened_again(void) {
    char by[64], text[512];
    struct stat s;
    static const char *const names[] = {"fd", "ns", "fdinfo", "net"};
    int first = dup(0);
    close(first);
    int pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) return 1;
    if (pid == 0) {
        if (open("/proc/thread-self", O_RDONLY) != first) _exit(1);
        for (int i = 0; i < 4; i++) {
            sprintf(text, "/proc/thread-self/%s", names[i]);
            if (open(text, O_RDONLY) != first + 1 + i) _exit(1);
        }
        _exit(0);
    }
    ended = pid;
    printf("opened: %d\n", wait_for(pid));
    for (int i = 0; i < 4; i++) {
        int fd = first + 1 + i;
        for (int looked = 0; looked < 3; looked++) {
            if (looked) {
                sprintf(by, "/proc/self/fd/%d", fd);
                int new = open(by, looked == 1 ? O_RDONLY : O_PATH);
                printf("%s again: %d\n", names[i], new < 0 ? errno : 0);
                if (new >= 0) {
                    dup2(new, fd);
                    close(new);
                }
            }
            if (looked < 2 && i % 2 == looked) {
                int r = fstatat(first, names[i], &s, 0);
                printf("lookup of %s %d\n", names[i], r ? errno : 0);
            }
            sprintf(by, "/proc/self/fd/%d", fd);
            show(names[i], text, readlink(by, text, sizeof text - 1));
        }
    }
    return 0;
}
/* How many names of `net` at `fd` have a number that `stat` does not give. */
static void listing(const char *what, int fd) {
    static char buffer[32768];
    struct stat s;
    int names = 0, others = 0;
    lseek(fd, 0, SEEK_SET);
    for (long got; (got = syscall(SYS_getdents64, fd, buffer, sizeof buffer)) > 0;)
        for (long i = 0; i < got; i += *(unsigned short *)(buffer + i + 16)) {
            const char *name = buffer + i + 19;
            if (!strcmp(name, "..")) continue;
            names++;
            if (fstatat(fd, name, &s, 0) || s.st_ino != *(unsigned long *)(buffer + i)) others++;
        }
    printf("%s: %s, %d numbered otherwise\n", what, names > 10 ? "listed" : "not listed", others);
}
static int net_of_another_namespace(void) {
    if (unshare(CLONE_NEWNS | CLONE_NEWPID) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL))
        return 1;
    int pid = fork();
    if (pid == 0) {
        if (unshare(CLONE_NEWNET) || mount("proc", "/tmp", "proc", 0, NULL)) _exit(1);
        int inner = open("/tmp/net", O_RDONLY), outer = open("/proc/net", O_RDONLY);
        listing("the mount's", inner);
        printf("the first: %d\n", outer < 0 ? errno : 0);
        fflush(stdout);
        int heir = fork();
        if (heir == 0) {
            if (unshare(CLONE_NEWNET)) _exit(1);
            listing("inherited", inner);
            _exit(0);
        }
        printf("the heir: %d\n", wait_for(heir));
        _exit(0);
    }
    printf("the first of its namespace: %d\n", wait_for(pid));
    return 0;
}
static void in_a_child(const char *what, int (*run)(void)) {
    int pid = fork();
    if (pid == 0) _exit(run());
    printf("%s: %d\n", what, wait_for(pid));
}

int main(void) {
    setbuf(stdout, NULL);
    if (chdir("/")) return 1;
    parent = getpid();
    open_all();
    look_at_all();
    /* `fd`'s size is of the opener's descriptors now, whoever asks. */
    int own = open("/proc/self/fd", O_RDONLY);
    off_t first = size(own);
    int more = dup(0);
    printf("own fd: %d then %d more\n", first > OPENED, (int)(size(own) - first));
    int go[2], done[2];
    if (pipe(go) || pipe(done)) return 1;
    first = size(own);
    int forked = fork();
    if (forked < 0) {
        perror("no child");
        exit(2);
    }
    if (forked == 0) {
        char byte;
        child = getpid();
        look_at_all();
        close(more);
        printf("the child closes one: %d more\n", (int)(size(own) - first));
        if (write(done[1], "x", 1) != 1 || read(go[0], &byte, 1) != 1) return 1;
        printf("the parent opened two: %d more\n", (int)(size(own) - first));
        return 0;
    }
    char byte;
    if (read(done[0], &byte, 1) != 1) return 1;
    int two[2] = {dup(0), dup(0)};
    if (write(go[1], "x", 1) != 1) return 1;
    printf("the child: %d\n", wait_for(forked));
    close(two[0]);
    close(two[1]);
    for (int i = 0; i < OPENED; i++) close(held[i]);
    /* One that shares the table opens them, and ends. */
    int sharing = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (sharing < 0) printf("clone: errno %d\n", errno);
    if (sharing == 0) {
        /* The same numbers, as they are the lowest free ones here too. */
        open_all();
        _exit(0);
    }
    ended = sharing;
    /* A zombie has left its namespaces, but not the file it opened. */
    siginfo_t gone;
    if (waitid(P_PID, sharing, &gone, WEXITED | WNOWAIT)) printf("waitid: errno %d\n", errno);
    puts("a zombie's:");
    look_at_all();
    printf("the one that shares: %d\n", wait_for(sharing));
    look_at_all();
    in_a_child("another user namespace", in_another_user_namespace);
    in_a_child("changed by another open", changed_by_another_open);
    in_a_child("each file", each_file);
    in_a_child("a zombie's places", a_zombies_places);
    in_a_child("another mount", on_another_mount);
    in_a_child("opened again", opened_again);
    in_a_child("net of another namespace", net_of_another_namespace);
    in_a_child("the last lookup's owner", owned_by_the_last_lookup);
    return 0;
}
