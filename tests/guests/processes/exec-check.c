/* execveat's AT_EXECVE_CHECK: whether a file may run, without running it.
 * What files it lets through and what each other gives, which error comes
 * first, what the call leaves as it was, and what it tells the watches of
 * the file, its lease's holder and Landlock. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK 0x10000
#define NOBODY 65534

static char dir[] = "/tmp/exec-check-XXXXXX";
static char *args[] = {"check", NULL};
static char *env[] = {NULL};

static int call(int at, const char *path, void *argv, void *envp, unsigned flags) {
    long result = syscall(SYS_execveat, at, path, argv, envp, flags);
    return result < 0 ? -errno : (int)result;
}
static int check(const char *path) { return call(AT_FDCWD, path, args, env, CHECK); }
static int check_fd(int fd) { return call(fd, "", args, env, CHECK | AT_EMPTY_PATH); }

static void put(const char *name, const void *bytes, size_t len, int mode) {
    int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, bytes, len) != (ssize_t)len || fchmod(fd, mode) || close(fd)) {
        printf("cannot write %s: %d\n", name, errno);
        exit(1);
    }
}

/* A program that exits with 7, or one that names an interpreter. */
static void put_program(const char *name, const char *interpreter, int mode) {
    unsigned char image[512] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    uint64_t at = 0x400000, text = 0x180, where = 0x100, headers = 64, entry = at + text;
    uint16_t half[] = {2, 62}, sizes[] = {64, 56, interpreter ? 2 : 1, 64, 0, 0};
    uint32_t version = 1;
    memcpy(image + 16, half, sizeof half);
    memcpy(image + 20, &version, 4);
    memcpy(image + 24, &entry, 8);
    memcpy(image + 32, &headers, 8);
    memcpy(image + 52, sizes, sizeof sizes);
    unsigned char *header = image + 64;
    if (interpreter) {
        uint64_t len = strlen(interpreter) + 1;
        uint32_t kind[] = {3, 4};
        uint64_t rest[] = {where, at + where, at + where, len, len, 1};
        memcpy(header, kind, sizeof kind);
        memcpy(header + 8, rest, sizeof rest);
        memcpy(image + where, interpreter, len);
        header += 56;
    }
    uint32_t kind[] = {1, 5};
    uint64_t rest[] = {0, at, at, sizeof image, sizeof image, 0x1000};
    memcpy(header, kind, sizeof kind);
    memcpy(header + 8, rest, sizeof rest);
    /* mov edi, 7; mov eax, exit_group; syscall */
    unsigned char run[] = {0xbf, 7, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05};
    memcpy(image + text, run, sizeof run);
    put(name, image, sizeof image, mode);
}

static void files(void) {
    const char *names[] = {"program", "plain", "empty", "script", "lost-script", "lost-loader", "setuid",
                           "not-executable", "folder", "fifo", "link", "dangling", "missing", "folder/",
                           "program/", "", "owner-only", "/dev/null", "/proc/self/exe"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        int followed = check(names[i]);
        int not_followed = call(AT_FDCWD, names[i], args, env, CHECK | AT_SYMLINK_NOFOLLOW);
        printf("file \"%s\": %d, not followed %d\n", names[i], followed, not_followed);
    }
}

static void descriptors(void) {
    struct { const char *what; int fd; } open_files[] = {
        {"program", open("program", O_RDONLY)},
        {"program by O_PATH", open("program", O_PATH)},
        {"program close-on-exec", open("program", O_RDONLY | O_CLOEXEC)},
        {"plain", open("plain", O_RDONLY)},
        {"script close-on-exec", open("script", O_RDONLY | O_CLOEXEC)},
        {"not executable", open("not-executable", O_RDONLY)},
        {"folder", open("folder", O_RDONLY)},
        {"link by O_PATH", open("link", O_PATH | O_NOFOLLOW)},
        {"memfd", memfd_create("m", 0)},
        {"memfd not executable", memfd_create("m", 8)},
        {"none", 999},
        {"the working directory", AT_FDCWD},
    };
    for (size_t i = 0; i < sizeof open_files / sizeof *open_files; i++) {
        int fd = open_files[i].fd;
        char path[64];
        snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
        int empty = check_fd(fd), through = check(path);
        printf("descriptor of %s: %d, through its link %d\n", open_files[i].what, empty, through);
        if (fd >= 0 && fd != 999) close(fd);
    }
    int ends[2], pair[2];
    if (pipe(ends) || socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) exit(2);
    int of_pipe = check_fd(ends[0]), of_socket = check_fd(pair[0]);
    printf("descriptor of a pipe: %d, of a socket: %d\n", of_pipe, of_socket);
    put_program("removed", NULL, 0755);
    int removed = open("removed", O_RDONLY);
    unlink("removed");
    int at_removed = check_fd(removed);
    printf("descriptor of a removed program: %d\n", at_removed);
    int folder = open("folder", O_RDONLY);
    int below = call(folder, "../program", args, env, CHECK), no_flag = call(folder, "", args, env, CHECK);
    int not_folder = call(removed, "program", args, env, CHECK);
    printf("below a descriptor: %d, no path %d, below a file %d\n", below, no_flag, not_folder);
    close(removed);
    close(folder);
    close(ends[0]), close(ends[1]), close(pair[0]), close(pair[1]);

    int writer = open("program", O_WRONLY);
    int written = check("program"), written_fd = check_fd(writer);
    close(writer);
    printf("open for writing: %d, by that descriptor %d, closed %d\n", written, written_fd, check("program"));
    /* The check leaves the file writable. */
    writer = open("program", O_WRONLY);
    printf("opened for writing after it: %d\n", writer >= 0);
    close(writer);
}

static void arguments(void) {
    char *bad = (char *)8;
    char *bad_strings[] = {"check", bad, NULL};
    char *none[] = {NULL};
    size_t large = 1 << 20;
    char *text = malloc(large);
    memset(text, 'a', large - 1);
    text[large - 1] = 0;
    char *big[] = {text, NULL};
    const char *names[] = {"program", "plain", "not-executable", "missing"};
    for (size_t i = 0; i < 4; i++) {
        const char *n = names[i];
        int no_argv = call(AT_FDCWD, n, NULL, NULL, CHECK), empty = call(AT_FDCWD, n, none, env, CHECK);
        int argv = call(AT_FDCWD, n, bad, env, CHECK), envp = call(AT_FDCWD, n, args, bad, CHECK);
        int string = call(AT_FDCWD, n, bad_strings, env, CHECK), too_big = call(AT_FDCWD, n, big, env, CHECK);
        int flags = call(AT_FDCWD, n, args, env, CHECK | 0x200), high = call(AT_FDCWD, n, args, env, CHECK | 0x20000);
        printf("arguments of %s: none %d, empty %d, bad argv %d, bad envp %d, bad string %d, too big %d, "
               "flag 0x200 %d, flag 0x20000 %d\n",
               n, no_argv, empty, argv, envp, string, too_big, flags, high);
    }
    int path = call(AT_FDCWD, bad, args, env, CHECK), flag_first = call(AT_FDCWD, bad, args, env, CHECK | 0x200);
    printf("bad path: %d, with a bad flag %d\n", path, flag_first);
    /* A run finds the file before it reads the arguments too. */
    int run_missing = call(AT_FDCWD, "missing", bad, env, 0), run_denied = call(AT_FDCWD, "not-executable", bad, env, 0);
    int run_bad = call(AT_FDCWD, "program", bad, env, 0);
    printf("bad argv to run: missing %d, not executable %d, program %d\n", run_missing, run_denied, run_bad);
    /* The flags come first without the check too. */
    path = call(AT_FDCWD, bad, args, env, 0), flag_first = call(AT_FDCWD, bad, args, env, 0x200);
    int missing = call(AT_FDCWD, "missing", args, env, 0x200), high = call(AT_FDCWD, bad, args, env, 0x20000);
    printf("bad path to run: %d, with a bad flag %d, a missing file with one %d, flag 0x20000 %d\n",
           path, flag_first, missing, high);
    char *long_name = malloc(5000);
    memset(long_name, 'n', 4999);
    long_name[4999] = 0;
    printf("long path: %d\n", check(long_name));
    free(long_name);
    free(text);
}

static volatile int beats, stop;
static void *beat(void *unused) {
    (void)unused;
    while (!stop) {
        beats++;
        usleep(1000);
    }
    return NULL;
}
static void on_signal(int number) { (void)number; }
static void *check_there(void *result) {
    *(int *)result = check("setuid");
    return NULL;
}

static void untouched(void) {
    char name[17] = "", before[256] = "", after[256] = "";
    struct sigaction action, was;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigaction(SIGUSR1, &action, NULL);
    prctl(PR_SET_NAME, "before");
    int kept = open("plain", O_RDONLY | O_CLOEXEC);
    if (readlink("/proc/self/exe", before, sizeof before - 1) < 0) exit(3);
    pthread_t thread, other;
    pthread_create(&thread, NULL, beat, NULL);
    int here = check("setuid"), there = -1;
    pthread_create(&other, NULL, check_there, &there);
    pthread_join(other, NULL);
    int seen = beats;
    for (int i = 0; i < 2000 && beats == seen; i++) usleep(1000);
    int still = beats != seen;
    stop = 1;
    pthread_join(thread, NULL);
    prctl(PR_GET_NAME, name);
    if (readlink("/proc/self/exe", after, sizeof after - 1) < 0) exit(3);
    sigaction(SIGUSR1, NULL, &was);
    int kept_flags = fcntl(kept, F_GETFD), dumpable = prctl(PR_GET_DUMPABLE), uid = (int)geteuid();
    printf("after a check: %d, by a thread %d, threads run %d, name %s, same program %d, handler %d, "
           "descriptor %d, dumpable %d, uid %d\n",
           here, there, still, name, !strcmp(before, after), was.sa_handler == on_signal,
           kept_flags, dumpable, uid);
    close(kept);
    /* A parent may still move a child that only checked to another group,
     * and one that shares its parent's memory keeps it waiting. */
    fflush(stdout);
    int ends[2], go[2];
    char byte = 0;
    if (pipe(ends) || pipe(go)) exit(4);
    pid_t child = fork();
    if (child == 0) {
        byte = (char)-check("program");
        if (write(ends[1], &byte, 1) != 1 || read(go[0], &byte, 1) != 1) _exit(1);
        _exit(0);
    }
    if (read(ends[0], &byte, 1) != 1) exit(5);
    int moved = setpgid(child, child) ? -errno : 0;
    if (write(go[1], &byte, 1) != 1) exit(5);
    waitpid(child, NULL, 0);
    printf("a child that checked: %d, moved to a group %d\n", -byte, moved);
    close(ends[0]), close(ends[1]), close(go[0]), close(go[1]);
}

/* The events of the file name that a check, or a run, of it tells. */
static void told(const char *name, int answer) {
    int notify = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(notify, name, IN_ALL_EVENTS);
    int result = check(name);
    _Alignas(8) char buf[4096];
    printf("inotify of %s: %d,", name, result);
    ssize_t n = read(notify, buf, sizeof buf);
    for (char *at = buf; n > 0 && at < buf + n;) {
        struct inotify_event *event = (void *)at;
        printf(" 0x%x", event->mask);
        at += sizeof *event + event->len;
    }
    printf("\n");
    close(notify);

    int group = fanotify_init(FAN_CLASS_CONTENT | FAN_NONBLOCK, O_RDONLY);
    if (group < 0) {
        printf("no fanotify group: %d\n", errno);
        return;
    }
    fanotify_mark(group, FAN_MARK_ADD,
                  FAN_OPEN | FAN_OPEN_EXEC | FAN_ACCESS | FAN_CLOSE | FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_ACCESS_PERM,
                  AT_FDCWD, name);
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) _exit(-check(name));
    printf("fanotify of %s, answer %d:", name, answer);
    int status = 0, done = 0;
    /* What was told since the last question, as one: the kernel merges an
     * event into one still unread, so how many there are depends on when
     * they are read. */
    unsigned long long merged = 0;
    while (!done) {
        done = waitpid(child, &status, WNOHANG) == child;
        struct pollfd ready = {group, POLLIN, 0};
        if (!done) poll(&ready, 1, 20);
        while ((n = read(group, buf, sizeof buf)) > 0) {
            struct fanotify_event_metadata *event = (void *)buf;
            for (; FAN_EVENT_OK(event, n); event = FAN_EVENT_NEXT(event, n)) {
                if (!(event->mask & (FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_ACCESS_PERM))) {
                    merged |= event->mask;
                } else {
                    if (merged) printf(" 0x%llx", merged);
                    merged = 0;
                    printf(" 0x%llx", (unsigned long long)event->mask);
                    struct fanotify_response response = {event->fd, answer};
                    if (write(group, &response, sizeof response) != sizeof response) printf(" unanswered");
                }
                close(event->fd);
            }
        }
    }
    if (merged) printf(" 0x%llx", merged);
    printf(", result %d\n", -WEXITSTATUS(status));
    close(group);
}

static volatile sig_atomic_t broke;
static void on_break(int number) {
    (void)number;
    broke = 1;
}

static void leased(void) {
    signal(SIGIO, on_break);
    int held = open("program", O_RDONLY);
    int taken = fcntl(held, F_SETLEASE, F_WRLCK) ? -errno : 0;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) _exit(-check("program"));
    int status = 0, early = 0;
    for (int i = 0; i < 5000 && !broke && !early; i++) {
        early = waitpid(child, &status, WNOHANG) == child;
        usleep(1000);
    }
    int broken = broke;
    fcntl(held, F_SETLEASE, F_UNLCK);
    if (!early) waitpid(child, &status, 0);
    printf("write lease: taken %d, broken %d, result %d\n", taken, broken, -WEXITSTATUS(status));
    close(held);
    signal(SIGIO, SIG_DFL);
}

static void mounted(void) {
    mkdir("mnt", 0755);
    if (mount("none", "mnt", "tmpfs", MS_NOEXEC, NULL)) {
        printf("no mount: %d\n", errno);
        return;
    }
    put_program("mnt/program", NULL, 0755);
    int fd = open("mnt/program", O_RDONLY);
    int path = check("mnt/program"), by_fd = check_fd(fd);
    printf("noexec mount: %d, by descriptor %d\n", path, by_fd);
    close(fd);
    umount("mnt");
}

/* Runs f in a child, whose changes of itself end with it. */
static void apart(void (*f)(void)) {
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        f();
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    if (status) printf("ended with 0x%x\n", status);
}

static void confined(void) {
    uint64_t handles[1] = {1}; /* LANDLOCK_ACCESS_FS_EXECUTE */
    int rules = (int)syscall(444, handles, sizeof handles, 0);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int on = syscall(446, rules, 0) ? -errno : 0;
    int allowed = check("program"), not_executable = check("not-executable"), folder = check("folder");
    printf("Landlock: %d, program %d, not executable %d, folder %d\n", on, allowed, not_executable, folder);
}

static void securebits(void) {
    int set = prctl(PR_SET_SECUREBITS, 0xf00) ? -errno : 0;
    int bits = prctl(PR_GET_SECUREBITS), plain = check("plain"), no = check("not-executable");
    printf("securebits: %d, 0x%x, plain %d, not executable %d\n", set, bits, plain, no);
    fflush(stdout);
    int run = call(AT_FDCWD, "script", args, env, 0);
    printf("a script did not run: %d\n", run);
}

static void as_nobody(void) {
    if (setgid(NOBODY) || setuid(NOBODY)) exit(6);
    int program = check("program"), owner = check("owner-only"), setuid_program = check("setuid");
    printf("nobody: program %d, owner's %d, setuid %d, uid %d\n", program, owner, setuid_program, (int)geteuid());
}

int main(void) {
    alarm(100);
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir)) return 1;
    put_program("program", NULL, 0755);
    put_program("setuid", NULL, 0755);
    if (chown("setuid", 1, 1) || chmod("setuid", 06755)) return 1;
    put_program("lost-loader", "/no/such/loader", 0755);
    put_program("owner-only", NULL, 0700);
    put_program("not-executable", NULL, 0644);
    put("plain", "some text\n", 10, 0755);
    put("empty", "", 0, 0755);
    put("script", "#!/proc/self/cwd/program\n", 25, 0755);
    put("lost-script", "#!/no/such/interpreter\n", 23, 0755);
    if (mkdir("folder", 0755) || mkfifo("fifo", 0755) || symlink("program", "link") || symlink("nowhere", "dangling"))
        return 1;
    apart(files);
    apart(descriptors);
    apart(arguments);
    apart(untouched);
    told("program", FAN_ALLOW);
    told("program", FAN_DENY);
    told("script", FAN_ALLOW);
    told("not-executable", FAN_ALLOW);
    leased();
    apart(mounted);
    apart(confined);
    apart(as_nobody);
    apart(securebits);
    const char *made[] = {"program", "setuid", "lost-loader", "owner-only", "not-executable", "plain", "empty",
                          "script", "lost-script", "fifo", "link", "dangling"};
    for (size_t i = 0; i < sizeof made / sizeof *made; i++) unlink(made[i]);
    rmdir("folder"), rmdir("mnt");
    if (chdir("/") || rmdir(dir)) printf("left something behind: %d\n", errno);
    return 0;
}
