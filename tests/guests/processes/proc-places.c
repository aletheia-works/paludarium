/* What an open file answers by what it was opened as and not by its path: a
   directory reached by odd paths, and the directories, links and files of a
   task's /proc directory while the task is alive, a zombie and reaped, by the
   descriptor held and by one opened again by the link to it. Left out, as
   docs/guide/limitations.md tells, are fd/<n> and ns/net opened themselves, a
   file of net, and the ns of a process that is not dumpable. A zombie of
   another user is left out too: the CI runner's kernel gives its files to
   root, where Linux master keeps them the user's (the unit test
   `a_zombies_files_are_its_users` has that). */
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int me, opener, thread;
static char text[8192];
static char entries[32768];

static long failed(long r) { return r < 0 ? -(long)errno : r; }
/* `text` with the IDs in it as letters. */
static void show(const char *name) {
    while (*name) {
        if (*name >= '0' && *name <= '9') {
            char *end;
            long n = strtol(name, &end, 10);
            if (n == thread && thread != opener) printf("T");
            else if (n == opener) printf("P");
            else if (n == me) printf("M");
            else printf("%ld", n);
            name = end;
        } else {
            putchar(*name++);
        }
    }
}
static const char *link_to(int fd) {
    static char by[32];
    sprintf(by, "/proc/self/fd/%d", fd);
    return by;
}
static void name_of(int fd) {
    ssize_t length = readlink(link_to(fd), text, sizeof text - 1);
    if (length < 0) {
        printf(" name %ld", failed(length));
        return;
    }
    text[length] = 0;
    printf(" name ");
    if (!strncmp(text, "/proc/", 6) || !strncmp(text, "/tmp/", 5)) show(text);
    else printf("elsewhere");
}
static void status(int fd) {
    struct stat s;
    if (fstat(fd, &s)) printf(" stat %d", -errno);
    else printf(" stat %o %d:%d%s", s.st_mode, s.st_uid, s.st_gid, s.st_mtim.tv_sec == 2 ? " changed" : "");
}
static int by_name(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}
/* The names a listing gives: each, or how many of a directory of /proc. */
static void listing(int fd, int each) {
    static char *names[512];
    static char kept[sizeof entries];
    char *to = kept;
    int count = 0, others = 0;
    long got;
    struct stat s;
    lseek(fd, 0, SEEK_SET);
    while ((got = syscall(SYS_getdents64, fd, entries, sizeof entries)) > 0)
        for (long at = 0; at < got; at += *(unsigned short *)(entries + at + 16)) {
            const char *name = entries + at + 19;
            if (each && count < 512) {
                names[count] = strcpy(to, name);
                to += strlen(name) + 1;
            }
            if (!strcmp(name, ".") && !fstat(fd, &s) && s.st_ino != *(unsigned long *)(entries + at))
                others = 1;
            count++;
        }
    if (got < 0) printf(" list %ld", failed(got));
    else if (!each) printf(" list %s", count > 2 ? "some" : count ? "dots" : "none");
    else {
        qsort(names, count, sizeof *names, by_name);
        printf(" list");
        for (int i = 0; i < count; i++) printf(" %s", names[i]);
    }
    if (others) printf(" of another");
}

/* Directories by paths that `..`, `//` and links make differ from their text. */
static void by_paths(void) {
    static const char *const paths[] = {
        "a/link/..", "a//link/..", "a//link/../", "a/link//..", "a/./link/..", "a//link/../child",
        "a//link/.", "a//link", "a//link/../../a//link/..", "a//link/../../a",
        "a//task/..", "a/task//..", "a//task/../fd", "a//task/../task//.",
        "a//b//..", "/tmp/places//a//link/..", "//tmp/places/a/link/..",
        "/proc//self/cwd/a//link/..", "/proc/self//cwd//a/link/..", "/proc//self//root//tmp/places/a",
        "/proc//self/cwd/a/link/..", "/proc//self/fd/../task", "/proc//self/task/..",
        "/proc//self/../self/task", "/proc/self/..", "/proc//self/..",
    };
    static const int ways[] = {O_RDONLY, O_RDONLY | O_DIRECTORY, O_PATH, O_PATH | O_DIRECTORY};
    static const char *const made[] = {"a", "a/in_a", "a/b", "b", "b/in_b", "b/child", "b/child/in_child"};
    struct stat s, named;
    mkdir("/tmp/places", 0755);
    if (chdir("/tmp/places")) exit(1);
    for (int i = 0; i < 7; i++) mkdir(made[i], 0755);
    symlink("../b/child", "a/link");
    symlink("/proc/self/task", "a/task");
    for (unsigned i = 0; i < sizeof paths / sizeof *paths; i++)
        for (int w = 0; w < 4; w++) {
            printf("path %s way %d:", paths[i], w);
            int fd = open(paths[i], ways[w]);
            if (fd < 0) {
                printf(" %d\n", -errno);
                continue;
            }
            printf(" %s", fstat(fd, &s) || stat(paths[i], &named) || s.st_ino != named.st_ino
                              ? "another" : "itself");
            name_of(fd);
            int plain = !strstr(paths[i], "task") && strcmp(paths[i], "/proc/self/..") &&
                        strcmp(paths[i], "/proc//self/..");
            listing(fd, plain);
            int again = open(link_to(fd), O_RDONLY | O_DIRECTORY);
            printf(" again %d", again < 0 ? -errno : 0);
            if (again >= 0) {
                name_of(again);
                listing(again, plain);
                close(again);
            }
            printf(" below %ld", failed(fstatat(fd, "in_b", &s, 0)));
            printf(" chdir %ld", failed(fchdir(fd)));
            if (getcwd(text, sizeof text)) { printf(" "); show(text); }
            printf(" back %ld\n", failed(chdir("/tmp/places")));
            close(fd);
        }
}

static const struct {
    const char *path;
    int flags;
} objects[] = {
    {"self/", O_RDONLY}, {"self/task", O_RDONLY}, {"self/fd", O_RDONLY}, {"self/fdinfo", O_RDONLY},
    {"self/ns", O_RDONLY}, {"self/net", O_RDONLY}, {"self/map_files", O_RDONLY},
    {"thread-self/", O_RDONLY}, {"thread-self/fd", O_RDONLY}, {"thread-self/fdinfo", O_RDONLY},
    {"thread-self/ns", O_RDONLY}, {"thread-self/net", O_RDONLY},
    {"self/ns", O_PATH}, {"self/fd", O_PATH}, {"thread-self/ns", O_PATH},
    {"self/cwd", O_PATH | O_NOFOLLOW}, {"self/root", O_PATH | O_NOFOLLOW},
    {"self/exe", O_PATH | O_NOFOLLOW},
    {"thread-self/cwd", O_PATH | O_NOFOLLOW},
    {"thread-self/root", O_PATH | O_NOFOLLOW}, {"thread-self/exe", O_PATH | O_NOFOLLOW},
    {"self/stat", O_RDONLY}, {"self/status", O_RDONLY}, {"self/comm", O_RDONLY},
    {"self/maps", O_RDONLY}, {"self/environ", O_RDONLY}, {"self/pagemap", O_RDONLY},
    {"self/mem", O_RDONLY}, {"self/clear_refs", O_WRONLY}, {"self/oom_score_adj", O_RDONLY},
    {"self/mounts", O_RDONLY},
    {"thread-self/stat", O_RDONLY}, {"thread-self/comm", O_RDONLY},
    {"thread-self/children", O_RDONLY}, {"thread-self/environ", O_RDONLY},
    {"self/stat", O_PATH}, {"self/environ", O_PATH}, {"thread-self/comm", O_PATH},
};
enum { OBJECTS = sizeof objects / sizeof *objects };
static const char *const users[] = {"root", "user", "undumpable user", "thread"};
enum { ROOT, USER, UNDUMPABLE, THREAD };

static int held, above, ready[2], go[2];
/* The object and the directory its name is in. */
static int open_it(int object) {
    char path[64];
    sprintf(path, "/proc/%s", objects[object].path);
    int fd = open(path, objects[object].flags);
    if (fd < 0) return 1;
    size_t length = strlen(path);
    if (path[length - 1] == '/') path[length - 1] = 0;
    *strrchr(path, '/') = 0;
    int up = open(path, O_RDONLY);
    if (up < 0) return 1;
    held = fd;
    above = up;
    return 0;
}
static void *in_a_thread(void *object) {
    char byte;
    thread = syscall(SYS_gettid);
    byte = open_it((int)(long)object);
    write(ready[1], &byte, 1);
    read(go[0], &byte, 1);
    return NULL;
}
static void about(const char *what, int fd) {
    printf("  %s:", what);
    if (fd < 0) {
        printf(" %d\n", -errno);
        return;
    }
    struct stat s;
    status(fd);
    if (!fstat(fd, &s) && S_ISDIR(s.st_mode)) listing(fd, 0);
    if (!fstat(fd, &s) && S_ISLNK(s.st_mode)) {
        long r = readlinkat(fd, "", text, sizeof text);
        printf(" leads %ld", r < 0 ? failed(r) : 1);
    }
    name_of(fd);
    printf("\n");
}
static void look(void) {
    about("held", held);
    int again = open(link_to(held), O_RDONLY);
    about("again", again);
    if (again >= 0) close(again);
    again = open(link_to(held), O_PATH);
    about("place", again);
    if (again >= 0) close(again);
}
static void change(int which) {
    struct timespec times[2] = {{1, 0}, {2, 0}};
    int plain = !(objects[which].flags & O_PATH);
    printf("  chmod %ld", failed(chmod(link_to(held), 0700)));
    printf(" chown %ld", failed(chown(link_to(held), 1234, 5678)));
    status(held);
    printf(" group %ld", failed(chown(link_to(held), -1, 77)));
    status(held);
    printf(" none %ld", failed(chown(link_to(held), -1, -1)));
    printf(" times %ld", failed(utimensat(AT_FDCWD, link_to(held), times, 0)));
    if (plain) {
        printf(" fchmod %ld", failed(fchmod(held, 0711)));
        printf(" fchown %ld", failed(fchown(held, 4321, 8765)));
        printf(" ftimes %ld", failed(futimens(held, times)));
    }
    printf(" at %ld", failed(fchownat(held, "", 11, 22, AT_EMPTY_PATH)));
    status(held);
    printf("\n");
    about("held", held);
    int again = open(link_to(held), O_PATH);
    about("place", again);
    if (again >= 0) close(again);
}
/* `user`'s `object`, changed at `changed` (none, alive, zombie, reaped). */
static void of_a_task(int user, int object, int changed) {
    static const char *const states[] = {"alive", "zombie", "reaped"};
    char byte = 1;
    pthread_t started;
    const char *name = strrchr(objects[object].path, '/') + 1;
    pipe(ready);
    pipe(go);
    fflush(stdout);
    held = above = -1;
    int first = dup(0);
    close(first);
    if (user == THREAD) {
        opener = me;
        if (pthread_create(&started, NULL, in_a_thread, (void *)(long)object)) exit(2);
    } else {
        opener = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
        thread = opener;
        if (opener < 0) exit(3);
        if (opener == 0) {
            if (user != ROOT) {
                if (setgroups(0, NULL) || setresgid(2000, 2000, 2000) || setresuid(1000, 1000, 1000)) _exit(1);
                prctl(PR_SET_DUMPABLE, user == USER);
            }
            byte = open_it(object);
            write(ready[1], &byte, 1);
            read(go[0], &byte, 1);
            _exit(0);
        }
    }
    read(ready[0], &byte, 1);
    held = first;
    above = first + 1;
    printf("%s %s %s%s%s:%s\n", users[user], objects[object].path,
           objects[object].flags & O_PATH ? "place" : "open", changed >= 0 ? " changed " : "",
           changed >= 0 ? states[changed] : "", byte ? " not opened" : "");
    for (int state = 0; state < 3; state++) {
        siginfo_t info;
        if (state == 1) {
            if (user == THREAD) continue;
            write(go[1], "", 1);
            waitid(P_PID, opener, &info, WEXITED | WNOWAIT);
        } else if (state == 2) {
            if (user == THREAD) {
                write(go[1], "", 1);
                pthread_join(started, NULL);
                while (syscall(SYS_tgkill, me, thread, 0) == 0) sched_yield();
            } else {
                waitpid(opener, NULL, 0);
            }
        }
        if (byte || (state == 1 && user == USER)) continue;
        if (changed >= 0) {
            if (state == changed) {
                printf(" %s\n", states[state]);
                change(object);
            }
            continue;
        }
        printf(" %s\n", states[state]);
        look();
        if (*name) {
            struct stat s;
            int r = fstatat(above, name, &s, AT_SYMLINK_NOFOLLOW);
            printf("  lookup %d\n", r ? -errno : 0);
            look();
        }
    }
    if (!byte) {
        close(held);
        close(above);
    }
    for (int i = 0; i < 2; i++) {
        close(ready[i]);
        close(go[i]);
    }
}
int main(void) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    me = getpid();
    opener = thread = me;
    by_paths();
    for (int user = 0; user < 4; user++)
        for (int object = 0; object < OBJECTS; object++) {
            if (user == THREAD && strncmp(objects[object].path, "thread-self", 11)) continue;
            if (user == UNDUMPABLE && strstr(objects[object].path, "/ns")) continue;
            for (int changed = -1; changed < 3; changed++) {
                if ((user == THREAD || user == USER) && changed == 1) continue;
                of_a_task(user, object, changed);
            }
        }
    printf("end\n");
    return 0;
}
