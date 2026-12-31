// What a Landlock domain says of a terminal that TIOCGPTPEER opens by its
// master, beside an open of the same terminal by its name; what one it refuses
// leaves; and whether each of the two asks a fanotify group first. Mounts file
// systems, as root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define WRITE_FILE (1ull << 1)
#define READ_FILE (1ull << 2)
#define IOCTL_DEV (1ull << 15)
#define ALL (READ_FILE | WRITE_FILE | IOCTL_DEV)
#ifndef TIOCGPTPEER
#define TIOCGPTPEER 0x5441
#endif

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        fflush(stdout);
        _exit(1);
    }
}

static int failed(long r) { return r < 0 ? errno : 0; }

static int number;

// A master opened by `ptmx`, whose terminal is unlocked.
static int opened(const char *ptmx) {
    int master = open(ptmx, O_RDWR | O_NOCTTY), zero = 0;
    need(master, ptmx);
    need(ioctl(master, TIOCSPTLCK, &zero), "unlock");
    need(ioctl(master, TIOCGPTN, &number), "number");
    return master;
}

// A domain that handles `handled` and allows it below `place`, if any.
static void enforce(uint64_t handled, const char *place) {
    int rules = (int)syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    need(rules, "ruleset");
    if (place) {
        struct __attribute__((packed)) {
            uint64_t access;
            int32_t fd;
        } rule = {handled, open(place, O_PATH | O_CLOEXEC)};
        need(rule.fd, place);
        need(syscall(SYS_landlock_add_rule, rules, 1, &rule, 0), "rule");
        close(rule.fd);
    }
    need(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs");
    need(syscall(SYS_landlock_restrict_self, rules, 0), "restrict");
    close(rules);
}

// The errors of the open that gave `fd` and of TCGETS on it.
static void told(const char *how, int fd) {
    int error = failed(fd), gets = 0;
    struct termios t;
    if (fd >= 0) {
        gets = failed(tcgetattr(fd, &t));
        close(fd);
    }
    printf(" %s %d/%d", how, error, gets);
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
    printf("\n");
    fflush(stdout);
    _exit(0);
}

static void done(pid_t child) {
    int status = 0;
    need(waitpid(child, &status, 0), "wait");
    if (status)
        printf(" ENDED %#x\n", status);
}

static char in_p[64]; // the bind mount of /dev/pts

static void row(int bound, uint64_t handled, const char *place) {
    const char *devpts = bound ? in_p : "/dev/pts";
    printf("in %s, %#llx on %s:", bound ? "p" : devpts, (unsigned long long)handled, place ? place : "nothing");
    pid_t child = begin();
    if (!child) {
        char path[96];
        snprintf(path, sizeof path, "%s/ptmx", devpts);
        int master = opened(path);
        enforce(handled, place);
        snprintf(path, sizeof path, "%s/%d", devpts, number);
        for (int mode = O_RDONLY; mode <= O_RDWR; mode++) {
            // Not in the bind mount: paludarium checks a name there by
            // /dev/pts (limitations.md).
            if (!bound)
                told("name", open(path, mode | O_NOCTTY));
            told("master", ioctl(master, TIOCGPTPEER, mode | O_NOCTTY));
        }
        end();
    }
    done(child);
}

// What is there after an open by the master that the domain refuses, beside
// one that it allows.
static void left(int refused) {
    printf("%s:", refused ? "refused" : "allowed");
    pid_t child = begin();
    if (!child) {
        need(setsid(), "setsid");
        int master = opened("/dev/ptmx"), one = 1;
        enforce(READ_FILE | WRITE_FILE, refused ? "/proc" : "/dev");
        int next = open("/", O_PATH);
        close(next);
        int terminal = ioctl(master, TIOCGPTPEER, O_RDWR);
        printf(" open %d", failed(terminal));
        int then = open("/", O_PATH);
        printf(" numbers %d", then - next);
        close(then);
        pid_t session = 0;
        int error = failed(ioctl(master, TIOCGSID, &session));
        printf(" session %d/%d", error, session == getpid());
        signal(SIGHUP, SIG_IGN);
        if (terminal >= 0)
            close(terminal);
        char c;
        need(fcntl(master, F_SETFL, O_NONBLOCK), "nonblock");
        ssize_t n = read(master, &c, 1);
        printf(" read %d", failed(n));
        need(ioctl(master, TIOCSPTLCK, &one), "lock");
        printf(" locked %d", failed(ioctl(master, TIOCGPTPEER, O_RDWR)));
        end();
    }
    done(child);
}

// An open while a fanotify group waits to be asked for it, which says `answer`.
static void asked(int by_name, uint32_t answer) {
    printf("asked for an open by its %s, %s:", by_name ? "name" : "master", answer == FAN_ALLOW ? "allowed" : "denied");
    int master = opened("/dev/ptmx");
    char path[64];
    snprintf(path, sizeof path, "/dev/pts/%d", number);
    int group = fanotify_init(FAN_CLASS_CONTENT | FAN_NONBLOCK | FAN_CLOEXEC, O_RDONLY | O_CLOEXEC);
    need(group, "group");
    int marked = failed(fanotify_mark(group, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, path));
    printf(" mark %d", marked);
    pid_t child = begin();
    if (!child) {
        int fd = by_name ? open(path, O_RDWR | O_NOCTTY) : ioctl(master, TIOCGPTPEER, O_RDWR | O_NOCTTY);
        _exit(failed(fd));
    }
    int events = 0, status = 0;
    while (waitpid(child, &status, WNOHANG) == 0) {
        struct pollfd p = {group, POLLIN, 0};
        if (poll(&p, 1, 10) != 1)
            continue;
        struct fanotify_event_metadata event;
        ssize_t n = read(group, &event, sizeof event);
        if (n < 0)
            continue;
        events += event.pid == child && event.mask == FAN_OPEN_PERM;
        struct fanotify_response response = {event.fd, answer};
        need(write(group, &response, sizeof response), "answer");
        close(event.fd);
    }
    printf(" events %d, open %d\n", events, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    close(group);
    close(master);
}

int main(void) {
    alarm(50);
    char dir[] = "/tmp/landlock-terminal-XXXXXX";
    need(mkdtemp(dir) ? 0 : -1, "directory");
    need(chdir(dir), "chdir");
    snprintf(in_p, sizeof in_p, "%s/p", dir);
    need(unshare(CLONE_NEWNS), "namespace");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mkdir("p", 0755), "p");
    need(mount("/dev/pts", "p", NULL, MS_BIND, NULL), "bind");
    static const char *const places[] = {NULL, "/", "/dev", "/dev/pts", ".", "p", "/proc"};
    static const uint64_t handled[] = {READ_FILE | WRITE_FILE, IOCTL_DEV, READ_FILE, WRITE_FILE, ALL};
    for (int devpts = 0; devpts < 2; devpts++) {
        for (int i = 0; i < 7; i++)
            row(devpts, ALL, places[i]);
        for (int i = 0; i < 4; i++) {
            row(devpts, handled[i], NULL);
            row(devpts, handled[i], "/dev/pts");
        }
    }
    left(1);
    left(0);
    for (int by_name = 1; by_name >= 0; by_name--) {
        asked(by_name, FAN_ALLOW);
        asked(by_name, FAN_DENY);
    }
    need(umount2("p", MNT_DETACH), "umount");
    need(rmdir("p"), "remove p");
    need(chdir("/"), "chdir back");
    need(rmdir(dir), "remove");
    printf("the end\n");
    return 0;
}
