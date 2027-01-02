// What a Landlock domain says of an open by a link of a process's directory
// (/proc/self/fd/3, cwd, root, exe): it asks for the file the link leads to,
// where that is by now. Each row is a rule on one place, and the errors of the
// opens under it, with the links themselves let through. Mounts file systems, as
// root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXECUTE (1ull << 0)
#define WRITE_FILE (1ull << 1)
#define READ_FILE (1ull << 2)
#define READ_DIR (1ull << 3)
#define TRUNCATE (1ull << 14)
#define ALL (WRITE_FILE | READ_FILE | READ_DIR | TRUNCATE)

static void need(long r, const char *what) {
    if (r < 0) {
        int error = errno;
        printf("SETUP %s: errno %d\n", what, error);
        fflush(stdout);
        dprintf(2, "cut short: %s: errno %d\n", what, error);
        _exit(1);
    }
}

static int failed(long r) { return r < 0 ? errno : 0; }

// The error of an open of `path`.
static int opens(const char *path, int flags) {
    int fd = open(path, flags | O_NONBLOCK, 0600);
    int error = failed(fd);
    if (fd >= 0)
        close(fd);
    return error;
}

static void make(const char *path) {
    int fd = open(path, O_CREAT | O_RDWR, 0644);
    need(fd, path);
    need(write(fd, "some", 4), path);
    close(fd);
}

static int ruleset(void) {
    uint64_t handled = ALL;
    int fd = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    need(fd, "ruleset");
    return fd;
}

static void beneath(int ruleset, const char *path) {
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {ALL, open(path, O_PATH | O_CLOEXEC)};
    struct stat s;
    need(rule.fd, path);
    need(fstat(rule.fd, &s), path);
    if (!S_ISDIR(s.st_mode))
        rule.access &= ~READ_DIR;
    need(syscall(SYS_landlock_add_rule, ruleset, 1, &rule, 0), path);
    close(rule.fd);
}

// Lets the links themselves through.
static void let_links(int ruleset) {
    beneath(ruleset, "/proc");
    beneath(ruleset, "/dev");
}

static void enforce(int ruleset) {
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(SYS_landlock_restrict_self, ruleset, 0), "restrict");
    close(ruleset);
}

// The rows of the first process that ended early: none of them told what it
// was for. Any process that ends early is told on the standard error, which
// the comparison refuses.
static int cut_short;

static void done(pid_t child) {
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    if (status) {
        printf(" ended with %x\n", status);
        fflush(stdout);
        dprintf(2, "cut short: a row ended with %x\n", status);
        cut_short++;
    }
}

static pid_t begin(void) {
    fflush(stdout);
    pid_t child = fork();
    need(child, "fork");
    if (!child)
        alarm(20);
    return child;
}

static void end(void) {
    putchar('\n');
    fflush(stdout);
    _exit(0);
}

// The opens by the link of `fd`.
static void by_links(int fd, int regular) {
    static const char *const links[] = {"/proc/self/fd/%d", "/dev/fd/%d", "/proc/thread-self/fd/%d"};
    char path[64];
    for (int i = 0; i < 3; i++) {
        snprintf(path, sizeof path, links[i], fd);
        printf(" %d", opens(path, O_RDONLY));
        printf("/%d", opens(path, O_RDWR));
        printf("/%d", opens(path, O_PATH));
        if (regular) {
            printf("/%d", opens(path, O_WRONLY | O_TRUNC));
        }
    }
}

static const char *const places[] = {"/", "a", "a/f", "b", "/proc", "/dev", NULL};

// A directory of its own for each row, as the rows change it.
static void fresh(void) {
    static int count;
    char name[32];
    snprintf(name, sizeof name, "row%d", count++);
    need(mkdir(name, 0755), name);
    need(chdir(name), name);
    need(mkdir("a", 0755), "a");
    need(mkdir("b", 0755), "b");
    need(mkdir("new", 0755), "new");
}

enum state { THERE, NEW_NAMESPACE };
static const char *const states[] = {"there", "in a new namespace"};

static void of_a_file(enum state state, int fifo, const char *place) {
    fresh();
    if (fifo)
        need(mkfifo("a/f", 0644), "a/f");
    else
        make("a/f");
    make("new/f");
    int fd = open("a/f", O_PATH), kept = open("a/f", O_RDWR), rules = ruleset();
    need(fd, "a/f");
    need(kept, "a/f");
    // A rule on the file itself is made while it has that name.
    int itself = place && !strcmp(place, "a/f");
    if (itself)
        beneath(rules, place);
    switch (state) {
    case THERE:
        break;
    case NEW_NAMESPACE:
        need(unshare(CLONE_NEWNS), "unshare");
        break;
    }
    if (place && !itself)
        beneath(rules, place);
    let_links(rules);
    enforce(rules);
    by_links(fd, !fifo);
    end();
}

static void of_directories(const char *place) {
    fresh();
    make("a/f");
    int fd = open("a", O_PATH), rules = ruleset();
    need(fd, "a");
    if (place)
        beneath(rules, place);
    need(chdir("a"), "a");
    let_links(rules);
    enforce(rules);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    printf(" fd %d", opens(path, O_RDONLY | O_DIRECTORY));
    printf("/%d", opens(path, O_WRONLY));
    snprintf(path, sizeof path, "/proc/self/fd/%d/f", fd);
    printf(" through %d", opens(path, O_RDONLY));
    printf("/%d", opens(path, O_RDWR));
    printf(" cwd %d", opens("/proc/self/cwd", O_RDONLY));
    printf("/%d", opens("/proc/self/cwd", O_WRONLY));
    printf(" by cwd %d", opens("/proc/self/cwd/f", O_RDONLY));
    printf("/%d", opens("/proc/self/cwd/f", O_RDWR));
    printf(" root %d", opens("/proc/self/root", O_RDONLY));
    printf(" exe %d", opens("/proc/self/exe", O_RDONLY));
    end();
}

// The rights an open file keeps are those of its file.
static void kept_rights(const char *place) {
    fresh();
    make("a/f");
    int fd = open("a/f", O_PATH);
    uint64_t handled = TRUNCATE;
    int rules = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule;
    const char *const all[] = {place, "/proc"};
    for (int i = 0; i < 2; i++) {
        rule.access = TRUNCATE;
        rule.fd = open(all[i], O_PATH | O_CLOEXEC);
        need(rule.fd, all[i]);
        need(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0), all[i]);
    }
    enforce(rules);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int again = open(path, O_WRONLY);
    printf(" open %d", failed(again));
    printf(" ftruncate %d", failed(ftruncate(again, 1)));
    printf(" O_TRUNC %d", opens(path, O_WRONLY | O_TRUNC));
    end();
}

// Files on mounts of the kernel's own, which no rule is needed for.
static void in_no_hierarchy(void) {
    int ends[2], rules = ruleset();
    need(pipe(ends), "pipe");
    int memory = memfd_create("m", 0), names = open("/proc/self/ns/uts", O_RDONLY);
    need(memory, "memfd");
    need(names, "uts");
    beneath(rules, "/proc");
    enforce(rules);
    int all[] = {ends[0], ends[1], memory, names};
    for (int i = 0; i < 4; i++) {
        char path[64];
        snprintf(path, sizeof path, "/proc/self/fd/%d", all[i]);
        printf(" %d", opens(path, i == 1 ? O_WRONLY : O_RDONLY));
    }
    printf(" ns %d", opens("/proc/self/ns/uts", O_RDONLY));
    printf(" null %d", opens("/dev/null", O_RDONLY));
    end();
}
// What an open by a link refuses of the file, under a domain that
// allows the links alone.
static void refused_first(void) {
    need(mkdir("ro", 0755), "ro");
    make("ro/f");
    need(mount("ro", "ro", NULL, MS_BIND, NULL), "bind");
    need(mount(NULL, "ro", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL), "read-only");
    char task[32];
    pid_t ended = fork();
    need(ended, "fork");
    if (!ended) {
        alarm(20);
        pause();
        _exit(0);
    }
    snprintf(task, sizeof task, "/proc/%d", ended);
    int gone = open(task, O_PATH), file = open("ro/f", O_RDONLY), directory = open("ro", O_PATH);
    int null = open("/dev/null", O_RDONLY), rules = ruleset();
    need(gone, task);
    need(file, "ro/f");
    need(directory, "ro");
    need(null, "null");
    need(chdir("ro"), "ro");
    need(kill(ended, SIGKILL), "kill");
    need(waitpid(ended, NULL, 0), "wait");
    beneath(rules, "/proc");
    enforce(rules);
    char links[3][32];
    int fds[] = {file, directory, null};
    for (int i = 0; i < 3; i++)
        snprintf(links[i], sizeof links[i], "/proc/self/fd/%d", fds[i]);
    const char *const paths[] = {links[0], links[1], "/proc/self/cwd", "/proc/self/exe", links[2]};
    static const char *const names[] = {"file", "directory", "cwd", "exe", "null"};
    for (int i = 0; i < 5; i++) {
        printf(" %s", names[i]);
        printf(" %d", opens(paths[i], O_RDONLY));
        printf("/%d", opens(paths[i], O_WRONLY));
        printf("/%d", opens(paths[i], O_RDONLY | O_TRUNC));
        printf("/%d", opens(paths[i], O_WRONLY | O_TRUNC));
    }
    char ended_task[32];
    snprintf(ended_task, sizeof ended_task, "/proc/self/fd/%d", gone);
    printf(" ended %d", opens(ended_task, O_RDONLY));
    printf("/%d", opens(ended_task, O_WRONLY));
    end();
}

// The running program under a domain that lets it be read, or written too, but
// not emptied.
static void of_the_program(uint64_t allowed) {
    char program[256];
    ssize_t n = readlink("/proc/self/exe", program, sizeof program - 1);
    need(n, "exe");
    program[n] = 0;
    int rules = ruleset();
    struct __attribute__((packed)) {
        uint64_t access;
        int32_t fd;
    } rule = {allowed, open(program, O_PATH | O_CLOEXEC)};
    need(rule.fd, "program");
    need(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0), "rule");
    beneath(rules, "/proc");
    enforce(rules);
    const char *link = "/proc/self/exe";
    printf(" %d", opens(link, O_RDONLY));
    printf("/%d", opens(link, O_WRONLY));
    printf("/%d", opens(link, O_RDONLY | O_TRUNC));
    printf("/%d", opens(link, O_WRONLY | O_TRUNC));
    end();
}

// The kernel's files by a descriptor.
static void of_the_kernels(const char *place) {
    int status = open("/proc/self/status", O_RDONLY), null = open("/dev/null", O_PATH);
    int rules = ruleset();
    need(status, "status");
    need(null, "null");
    beneath(rules, place);
    beneath(rules, "/proc");
    enforce(rules);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", status);
    printf(" status %d", opens(path, O_RDONLY));
    snprintf(path, sizeof path, "/proc/self/fd/%d", null);
    printf(" null %d", opens(path, O_RDONLY));
    printf("/%d", opens(path, O_RDWR));
    end();
}
// Rules on `place` and on the links alone.
static void only(const char *place) {
    int rules = ruleset();
    beneath(rules, place);
    beneath(rules, "/proc/self/fd");
    enforce(rules);
}

// A file the kernel makes, through its own mount or a bind mount of that, and in
// a copy of the namespace: under a rule on each directory above it.
static void where_its_mount_is(const char *from, const char *name, int flags) {
    char in[2][64] = {"", "a"}, path[96];
    snprintf(in[0], sizeof in[0], "%s", from);
    fresh();
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(from, "a", NULL, MS_BIND, NULL), "bind");
    for (int i = 0; i < 4; i++) {
        const char *at = in[i / 2];
        snprintf(path, sizeof path, "%s/%s", at, name);
        const char *const rules[] = {at, from, path, "/", ".", "b"};
        printf(" %s%s", i / 2 ? "bound" : "own", i % 2 ? ", copied" : "");
        for (int j = 0; j < 6; j++) {
            fflush(stdout);
            pid_t child = fork();
            need(child, "fork");
            if (!child) {
                alarm(20);
                int fd = open(path, flags | O_NOCTTY, 0600);
                need(fd, path);
                if (i % 2)
                    need(unshare(CLONE_NEWNS), "unshare");
                only(rules[j]);
                char link[64];
                snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
                printf(" %d", opens(link, O_RDONLY | O_NOCTTY));
                fflush(stdout);
                _exit(0);
            }
            done(child);
        }
    }
    end();
}

// A file the kernel makes, by its name below a bind mount of its file system or
// of a directory of that, or below a proc file system made there (no `from`):
// under a rule on each place.
static void by_its_name(const char *from, const char *name) {
    const char *const rules[] = {"/dev", "/proc", ".", "a", "b", from ? from : "/"};
    char path[96];
    snprintf(path, sizeof path, "a/%s", name);
    fresh();
    need(unshare(CLONE_NEWNS), "unshare");
    if (from)
        need(mount(from, "a", NULL, MS_BIND | MS_REC, NULL), "bind");
    else
        need(mount("proc", "a", "proc", 0, NULL), "proc");
    for (int j = 0; j < 6; j++) {
        fflush(stdout);
        pid_t child = fork();
        need(child, "fork");
        if (!child) {
            alarm(20);
            int set = ruleset();
            beneath(set, rules[j]);
            enforce(set);
            printf(" %d", opens(path, O_RDONLY | O_NOCTTY));
            fflush(stdout);
            _exit(0);
        }
        done(child);
    }
    end();
}

// The directories the kernel makes: under a rule on each, and on another.
static void of_its_directories(void) {
    static const char *const all[] = {"/dev", "/dev/pts", "/dev/mqueue", "/proc"};
    fresh();
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 2; j++) {
            fflush(stdout);
            pid_t child = fork();
            need(child, "fork");
            if (!child) {
                alarm(20);
                int fd = open(all[i], O_PATH);
                need(fd, all[i]);
                only(j ? "b" : all[i]);
                char link[64];
                snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
                printf(" %d", opens(link, O_RDONLY | O_DIRECTORY));
                fflush(stdout);
                _exit(0);
            }
            done(child);
        }
    end();
}

// A file of a proc file system on a, bound or new, while another is on /proc.
static void of_another_proc(int bound) {
    fresh();
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(bound ? "/proc" : "proc", "a", "proc", bound ? MS_BIND : 0, NULL), "a");
    need(mount("proc", "/proc", "proc", 0, NULL), "proc");
    static const char *const rules[] = {"a", ".", "/", "/proc", "b"};
    for (int i = 0; i < 5; i++) {
        // paludarium asks for the link in the new one too (limitations.md).
        if (i == 1 && !bound)
            continue;
        fflush(stdout);
        pid_t child = fork();
        need(child, "fork");
        if (!child) {
            alarm(20);
            int fd = open("a/version", O_RDONLY);
            need(fd, "version");
            only(rules[i]);
            char link[64];
            snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
            printf(" %d", opens(link, O_RDONLY));
            fflush(stdout);
            _exit(0);
        }
        done(child);
    }
    end();
}
// A file of the parent, which left the mount namespace that it opened it in.
static void of_one_that_left(void) {
    fresh();
    make("a/f");
    int fd = open("a/f", O_RDWR);
    need(fd, "a/f");
    static const char *const rules[] = {"/", "a", "b"};
    for (int i = 0; i < 3; i++) {
        fflush(stdout);
        pid_t child = begin();
        if (!child) {
            int all = ruleset(), ready[2];
            beneath(all, rules[i]);
            beneath(all, "/proc");
            enforce(all);
            need(pipe(ready), "pipe");
            pid_t parent = getpid(), last = fork();
            need(last, "fork");
            if (!last) {
                char byte, link[64];
                alarm(20);
                close(ready[1]);
                need(read(ready[0], &byte, 1), "ready");
                snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)parent, fd);
                printf(" %d", opens(link, O_RDONLY));
                fflush(stdout);
                _exit(0);
            }
            need(unshare(CLONE_NEWNS), "unshare");
            need(write(ready[1], "", 1), "write");
            done(last);
            fflush(stdout);
            _exit(0);
        }
        done(child);
    }
    end();
}

// Files that were opened again since, or by another call: under a rule on each of
// `rules`.
static const struct {
    const char *what, *rules[5];
} since[] = {
    {"a device opened again in a new namespace", {"/dev", "b"}},
    {"a terminal of its master", {"/", "/dev", "/dev/pts", "b"}},
    {"a directory with a slash", {"/", "/dev", "b"}},
};

static void of_since(int what, const char *rule) {
    char link[64];
    int fd = -1, flags = O_RDONLY | O_NOCTTY, zero = 0;
    fresh();
    make("a/f");
    need(unshare(CLONE_NEWNS), "unshare");
    switch (what) {
    case 0:
        need(fd = open("/dev/null", O_RDONLY), "open");
        for (int i = 0; i < 2; i++) {
            need(unshare(CLONE_NEWNS), "unshare");
            snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
            need(fd = open(link, O_RDONLY), "again");
        }
        break;
    case 1: {
        int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        need(master, "ptmx");
        need(ioctl(master, TIOCSPTLCK, &zero), "unlock");
        need(fd = ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY), "peer");
        break;
    }
    default:
        need(fd = open("/dev/", O_RDONLY | O_DIRECTORY), "/dev/");
    }
    only(rule);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    printf(" %d", opens(link, flags));
    end();
}

// The file of a process with another root: by a child.
static void of_another_root(const char *rule) {
    fresh();
    need(unshare(CLONE_NEWNS), "unshare");
    int fd = open("/dev/null", O_RDONLY), ready[2];
    need(fd, "in /dev");
    need(pipe(ready), "pipe");
    int rules = ruleset();
    beneath(rules, rule);
    beneath(rules, "/proc");
    enforce(rules);
    pid_t parent = getpid(), child = begin();
    if (!child) {
        char byte, link[64];
        close(ready[1]);
        need(read(ready[0], &byte, 1), "ready");
        snprintf(link, sizeof link, "/proc/%d/fd/%d", (int)parent, fd);
        printf(" %d", opens(link, O_RDONLY));
        fflush(stdout);
        _exit(0);
    }
    need(chroot("a"), "chroot");
    need(write(ready[1], "", 1), "write");
    done(child);
    end();
}

int main(void) {
    char top[] = "/tmp/landlock-links-XXXXXX";
    if (!mkdtemp(top))
        need(-1, top);
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mount("top", top, "tmpfs", 0, NULL), top);
    need(chdir(top), top);
    pid_t child;
    int row = 0;
    for (int state = THERE; state <= NEW_NAMESPACE; state++)
        for (int fifo = 0; fifo < 2; fifo++)
            for (int i = 0; i <= 6; i++) {
                const char *place = places[i];
                char own[32];
                snprintf(own, sizeof own, "%d", row++);
                need(mkdir(own, 0755), own);
                printf("a %s, %s, rule on %s:", fifo ? "FIFO" : "file", states[state], place ? place : "nothing");
                if (!(child = begin())) {
                    need(chdir(own), own);
                    of_a_file(state, fifo, place);
                }
                done(child);
            }
    for (int i = 0; i <= 6; i++) {
        char own[32];
        snprintf(own, sizeof own, "%d", row++);
        need(mkdir(own, 0755), own);
        printf("directories, rule on %s:", places[i] ? places[i] : "nothing");
        if (!(child = begin())) {
            need(chdir(own), own);
            if (places[i] && !strcmp(places[i], "a/f"))
                end();
            of_directories(places[i]);
        }
        done(child);
    }
    // No row has a working directory that was removed: it is kept by its name
    // here, so its link leads elsewhere than on Linux (limitations.md).
    for (int i = 0; i < 6; i++) {
        char own[32];
        snprintf(own, sizeof own, "%d", row++);
        need(mkdir(own, 0755), own);
        printf("kept, rule on %s:", places[i]);
        if (!(child = begin())) {
            need(chdir(own), own);
            kept_rights(places[i]);
        }
        done(child);
    }
    for (int i = 0; i < 6; i++)
        if (places[i][0] == '/') {
            printf("the kernel's, rule on %s:", places[i]);
            if (!(child = begin()))
                of_the_kernels(places[i]);
            done(child);
        }
    printf("refused for the file first:");
    if (!(child = begin())) {
        need(mkdir("order", 0755), "order");
        need(chdir("order"), "order");
        refused_first();
    }
    done(child);
    char queue[32];
    snprintf(queue, sizeof queue, "landlock-links-%d", (int)getpid());
    const struct {
        const char *from, *name;
        int flags;
    } kernels[] = {
        {"/dev", "null", O_RDONLY},
        {"/dev/pts", "ptmx", O_RDONLY},
        {"/dev/mqueue", queue, O_RDWR | O_CREAT},
        {"/proc", "version", O_RDONLY},
    };
    for (int i = 0; i < 7; i++) {
        char own[32];
        snprintf(own, sizeof own, "%d", row++);
        need(mkdir(own, 0755), own);
        printf("mounts of the kernel's %d:", i);
        if (!(child = begin())) {
            need(chdir(own), own);
            if (i < 4)
                where_its_mount_is(kernels[i].from, kernels[i].name, kernels[i].flags);
            if (i == 4)
                of_its_directories();
            of_another_proc(i - 5);
        }
        done(child);
    }
    char made[64];
    snprintf(made, sizeof made, "/dev/mqueue/%s", queue);
    unlink(made);
    static const char *const named[][2] = {
        {"/dev/pts", "ptmx"},     {"/dev", "null"},
        {"/dev", "pts/ptmx"},     {"/proc", "version"},
        {"/proc", "sys/kernel/ostype"}, {"/proc/sys", "kernel/ostype"},
        {NULL, "version"},        {NULL, "sys/kernel/ostype"},
    };
    for (int i = 0; i < 8; i++) {
        char own[32];
        snprintf(own, sizeof own, "%d", row++);
        need(mkdir(own, 0755), own);
        printf("by its name, %s, %s:", named[i][0] ? named[i][0] : "a proc made", named[i][1]);
        if (!(child = begin())) {
            need(chdir(own), own);
            by_its_name(named[i][0], named[i][1]);
            _exit(0);
        }
        done(child);
    }
    need(mkdir("left", 0755), "left");
    printf("of one that left:");
    if (!(child = begin())) {
        need(chdir("left"), "left");
        of_one_that_left();
    }
    done(child);
    for (int i = 0; i < (int)(sizeof since / sizeof *since); i++)
        for (int j = 0; j < 5 && since[i].rules[j]; j++) {
            char own[32];
            snprintf(own, sizeof own, "%d", row++);
            need(mkdir(own, 0755), own);
            printf("%s, rule on %s:", since[i].what, since[i].rules[j]);
            if (!(child = begin())) {
                need(chdir(own), own);
                of_since(i, since[i].rules[j]);
            }
            done(child);
        }
    for (int i = 0; i < 3; i++) {
        static const char *const rules[] = {"/", "/dev", "b"};
        char own[32];
        snprintf(own, sizeof own, "%d", row++);
        need(mkdir(own, 0755), own);
        printf("in a chroot, rule on %s:", rules[i]);
        if (!(child = begin())) {
            need(chdir(own), own);
            of_another_root(rules[i]);
        }
        done(child);
    }
    printf("in no hierarchy:");
    if (!(child = begin()))
        in_no_hierarchy();
    done(child);
    for (int i = 0; i < 2; i++) {
        printf("the program, to read%s:", i ? " and write" : "");
        if (!(child = begin()))
            of_the_program(i ? READ_FILE | WRITE_FILE : READ_FILE);
        done(child);
    }
    need(chdir("/"), "/");
    need(umount2(top, MNT_DETACH), top);
    need(rmdir(top), top);
    if (cut_short) {
        printf("cut short: %d rows\n", cut_short);
        return 1;
    }
    puts("the end");
    return 0;
}
