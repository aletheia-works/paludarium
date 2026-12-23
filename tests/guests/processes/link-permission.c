/* The permission an open through a descriptor's link in /proc needs: that of
 * the file itself, whoever holds the descriptor. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define USER 1000

static char dir[] = "/tmp/link-permission-XXXXXX";

static int try(const char *path, int flags) {
    int fd = open(path, flags | O_NONBLOCK);
    int result = fd < 0 ? errno : 0;
    if (fd >= 0) close(fd);
    return result;
}
/* The errors of opens to read, write, do both, empty, append and take the
 * path alone. */
static void row(const char *what, const char *path) {
    static const struct {
        const char *name;
        int flags;
    } opens[] = {{"read", O_RDONLY}, {"write", O_WRONLY}, {"both", O_RDWR}, {"empty", O_RDONLY | O_TRUNC},
                 {"path", O_PATH}, {"folder", O_RDONLY | O_DIRECTORY}};
    printf("%s:", what);
    for (size_t i = 0; i < sizeof opens / sizeof *opens; i++) {
        printf(" %s %d", opens[i].name, try(path, opens[i].flags));
    }
    printf("\n");
}
static void link_row(const char *what, int fd) {
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    row(what, path);
}
static int make(const char *name, int mode) {
    int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || fchmod(fd, (mode_t)mode)) printf("cannot make %s: %d\n", name, errno);
    return fd;
}

/* Another user, in none of the groups root may be in here. */
static void become_user(void) {
    if (setgroups(0, NULL) || setresgid(USER, USER, USER) || setresuid(USER, USER, USER)) {
        printf("cannot become a user: %d\n", errno);
    }
}
/* A copy of this program that its user may run and not read. */
static void copy_program(const char *name) {
    char buf[65536];
    ssize_t n;
    int from = open("/proc/self/exe", O_RDONLY), to = open(name, O_WRONLY | O_CREAT | O_EXCL, 0700);
    while ((n = read(from, buf, sizeof buf)) > 0)
        if (write(to, buf, (size_t)n) != n) printf("cannot copy: %d\n", errno);
    if (fchmod(to, 0711)) printf("fchmod: %d\n", errno);
    close(from);
    close(to);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "again") == 0) {
        /* Run again as that copy, by its user. */
        row("the program", "/proc/self/exe");
        return 0;
    }
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!mkdtemp(dir) || chmod(dir, 0755) || chdir(dir)) return 1;
    static const int modes[] = {0, 0600, 0604, 0602, 0666};
    enum { MODES = sizeof modes / sizeof *modes };
    int named[MODES], gone[MODES], memory[MODES], fifo[MODES];
    char name[32];
    for (int i = 0; i < MODES; i++) {
        snprintf(name, sizeof name, "named%d", i);
        named[i] = make(name, modes[i]);
        gone[i] = make("gone", modes[i]);
        unlink("gone");
        memory[i] = memfd_create("memory", 0);
        fchmod(memory[i], (mode_t)modes[i]);
        mkfifo("fifo", 0600);
        fifo[i] = open("fifo", O_RDWR);
        fchmod(fifo[i], (mode_t)modes[i]);
        unlink("fifo");
    }
    int plain = memfd_create("plain", 0), ends[2], pair[2];
    if (pipe(ends) || socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
    int events = eventfd(0, 0), epoll = epoll_create1(0);
    int null = open("/dev/null", O_RDONLY), self = (int)syscall(SYS_pidfd_open, getpid(), 0);
    int space = open("/proc/self/ns/uts", O_RDONLY), status = open("/proc/self/status", O_RDONLY);
    int kernel = open("/proc/sys/kernel/hostname", O_RDONLY);
    mkdir("shut", 0700);
    mkdir("open", 0755);
    int shut = open("shut", O_RDONLY | O_DIRECTORY), wide = open("open", O_RDONLY | O_DIRECTORY);
    int path = open("named0", O_PATH), inner = open("shut/inner", O_RDWR | O_CREAT, 0666);
    fchmod(inner, 0666);
    printf("pipe mode %o\n", ({ struct stat s; fstat(ends[0], &s); s.st_mode; }));

    copy_program("unread");
    mkdir("jail", 0711);
    int proc = open("/proc", O_RDONLY | O_DIRECTORY);

    /* Another process, whose descriptors only root may see. */
    pid_t child = fork();
    if (child == 0) {
        /* No longer than this one, whose alarm it does not inherit. */
        alarm(20);
        pause();
        _exit(0);
    }
    for (int user = 0; user < 2; user++) {
        pid_t one = fork();
        if (one == 0) {
            if (user) become_user();
            /* Its own /proc files stay its own. */
            prctl(PR_SET_DUMPABLE, 1);
            printf("- user %d\n", (int)getuid());
            for (int i = 0; i < MODES; i++) {
                printf("mode %o\n", modes[i]);
                link_row("named", named[i]);
                link_row("removed", gone[i]);
                link_row("memfd", memory[i]);
                link_row("fifo", fifo[i]);
            }
            link_row("plain memfd", plain);
            link_row("pipe to read", ends[0]);
            link_row("pipe to write", ends[1]);
            link_row("socket", pair[0]);
            link_row("eventfd", events);
            link_row("epoll", epoll);
            link_row("/dev/null", null);
            link_row("pidfd", self);
            link_row("namespace", space);
            link_row("status", status);
            link_row("sysctl", kernel);
            link_row("shut folder", shut);
            link_row("open folder", wide);
            link_row("path alone", path);
            link_row("in a shut folder", inner);
            /* By the working directory. */
            if (fchdir(shut)) printf("fchdir: %d\n", errno);
            int own = open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
            snprintf(name, sizeof name, "%d", named[1]);
            int fd = openat(own, name, O_RDONLY);
            printf("by its folder: %d\n", fd < 0 ? errno : 0);
            snprintf(name, sizeof name, "/dev/fd/%d", named[1]);
            row("by /dev/fd", name);
            char other[64];
            snprintf(other, sizeof other, "/proc/%d/fd/%d", (int)child, named[4]);
            row("another process", other);
            snprintf(other, sizeof other, "/proc/self/fd/%d", named[1]);
            row("the working folder", "/proc/self/cwd");
            printf("made there: %d\n", try(other, O_RDWR | O_CREAT));
            printf("made there, only new: %d\n", try(other, O_RDWR | O_CREAT | O_EXCL));
            _exit(0);
        }
        waitpid(one, NULL, 0);
    }
    for (int user = 0; user < 2; user++) {
        fflush(stdout);
        pid_t one = fork();
        if (one == 0) {
            if (user) become_user();
            execl("unread", "unread", "again", (char *)NULL);
            printf("exec: %d\n", errno);
            _exit(1);
        }
        waitpid(one, NULL, 0);
        one = fork();
        if (one == 0) {
            if (chroot("jail") || chdir("/")) printf("chroot: %d\n", errno);
            if (user) become_user();
            prctl(PR_SET_DUMPABLE, 1);
            int fd = openat(proc, "self/root", O_RDONLY | O_DIRECTORY);
            printf("the root, user %d: %d", user, fd < 0 ? errno : 0);
            fd = openat(proc, "self/root", O_PATH);
            printf(" path %d\n", fd < 0 ? errno : 0);
            _exit(0);
        }
        waitpid(one, NULL, 0);
    }
    /* Another process's working folder and root, from a chroot that has a
     * folder of other permissions at the same place. */
    static const struct { const char *name; int mode; } folders[] = {{"private", 0700}, {"public", 0755}};
    char inside[256];
    mkdir("jail/tmp", 0755);
    snprintf(inside, sizeof inside, "jail%s", dir);
    mkdir(inside, 0755);
    for (int i = 0; i < 2; i++) {
        mkdir(folders[i].name, folders[i].mode);
        chmod(folders[i].name, (mode_t)folders[i].mode);
        snprintf(inside, sizeof inside, "jail%s/%s", dir, folders[i].name);
        mkdir(inside, 0755);
        chmod(inside, (mode_t)folders[1 - i].mode);
        struct stat meant;
        stat(folders[i].name, &meant);
        for (int root = 0; root < 2; root++) {
            int ready[2];
            char byte = 0;
            if (pipe(ready)) {
                printf("pipe: %d\n", errno);
                break;
            }
            fflush(stdout);
            pid_t other = fork();
            if (other == 0) {
                alarm(20);
                if (root ? chroot(folders[i].name) || chdir("/") : chdir(folders[i].name)) printf("enter: %d\n", errno);
                become_user();
                prctl(PR_SET_DUMPABLE, 1);
                if (write(ready[1], "r", 1) != 1) _exit(1);
                for (;;) pause();
            }
            /* The end of the pipe, not a wait, if the child is not there. */
            close(ready[1]);
            int entered = read(ready[0], &byte, 1) == 1;
            close(ready[0]);
            if (!entered) {
                printf("not ready\n");
                if (other > 0) {
                    kill(other, SIGKILL);
                    waitpid(other, NULL, 0);
                }
                break;
            }
            pid_t one = fork();
            if (one == 0) {
                if (chroot("jail") || chdir("/")) printf("chroot: %d\n", errno);
                become_user();
                char link[64];
                snprintf(link, sizeof link, "%d/%s", (int)other, root ? "root" : "cwd");
                int fd = openat(proc, link, O_RDONLY | O_DIRECTORY);
                int why = fd < 0 ? errno : 0;
                struct stat found = {0};
                if (fd >= 0) fstat(fd, &found);
                printf("from a chroot, %s of a %s folder: %d, the one meant %d\n", root ? "root" : "cwd",
                       folders[i].name, why, fd >= 0 && found.st_ino == meant.st_ino && found.st_dev == meant.st_dev);
                fflush(stdout);
                _exit(0);
            }
            /* Its row may not go missing unseen, and with no child this
             * would wait for the other one. */
            int ended = 0;
            if (one < 0) printf("no observer: %d\n", errno);
            else if (waitpid(one, &ended, 0) != one || ended)
                printf("the observer ended with %#x\n", (unsigned)ended);
            kill(other, SIGKILL);
            waitpid(other, NULL, 0);
        }
        rmdir(inside);
        rmdir(folders[i].name);
    }
    snprintf(inside, sizeof inside, "jail%s", dir);
    rmdir(inside);
    rmdir("jail/tmp");
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    for (int i = 0; i < MODES; i++) {
        snprintf(name, sizeof name, "named%d", i);
        unlink(name);
    }
    unlink("shut/inner");
    rmdir("shut");
    rmdir("open");
    rmdir("jail");
    unlink("unread");
    if (chdir("/") || rmdir(dir)) printf("left something behind: %d\n", errno);
    return 0;
}
