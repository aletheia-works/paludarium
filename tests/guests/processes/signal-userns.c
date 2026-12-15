/* The si_uid of a signal sent across user namespaces, compared with Linux:
   send_signal_locked reads a kill's or a queued siginfo's si_uid in the
   sender's namespace and shows it in the receiver's, the overflow ID for
   one that names nobody there; a layout without a sender keeps its bytes.
   Before the sender's maps, what a kill shows is not compared: Linux 7.0
   shows the overflow ID, as pidfd_send_signal does, and master
   (306d71b09190), which the emulator follows, the sender's own.

   The case runs as user 1234 when started as root, so it needs no
   privilege; an ID equal to the case's own prints as "own". */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SIG (SIGRTMIN + 6)

static uid_t own;

static void show(const char *what, unsigned uid) {
    if (uid == own)
        printf("%s own\n", what);
    else
        printf("%s %u\n", what, uid);
}

static int queue(pid_t pid, int code, unsigned uid) {
    siginfo_t info;
    memset(&info, 0, sizeof info);
    info.si_signo = SIG;
    info.si_code = code;
    memcpy((char *)&info + 20, &uid, sizeof uid);
    return syscall(SYS_rt_sigqueueinfo, pid, SIG, &info) ? -errno : 0;
}

/* The si_uid of the next SIG, or -1 if none comes in 5 s. */
static long take(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIG);
    struct timespec wait = {5, 0};
    siginfo_t info;
    if (sigtimedwait(&set, &info, &wait) != SIG) return -1;
    unsigned uid;
    memcpy(&uid, (char *)&info + 20, sizeof uid);
    return uid;
}

static int inner(pid_t outer, int go) {
    /* Before its maps, the thread's own ID is the overflow ID. */
    int pidfd = syscall(434 /* pidfd_open */, outer, 0);
    int sent = syscall(424 /* pidfd_send_signal */, pidfd, SIG, NULL, 0) ? -errno : 0;
    int before = kill(outer, SIG) ? -errno : 0;
    char map[32];
    int length = snprintf(map, sizeof map, "0 %u 1", (unsigned)own);
    int fd = open("/proc/self/uid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, (size_t)length) != length || close(fd)) {
        printf("uid_map errno=%d\n", errno);
        return 1;
    }
    int mapped = kill(outer, SIG) ? -errno : 0;
    /* One at a time: a call's arguments come in no set order. */
    int zero = queue(outer, SI_QUEUE, 0);
    int five = queue(outer, SI_QUEUE, 5);
    int timer = queue(outer, SI_TIMER, 5);
    /* It prints once the outer process has, so the lines keep one order. */
    char byte;
    if (read(go, &byte, 1) != 1) return 2;
    printf("inner pidfd %d kill %d %d\n", sent, before, mapped);
    printf("inner queue %d %d %d\n", zero, five, timer);
    long first = take();
    long second = take();
    printf("inner took %ld %ld\n", first, second);
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (getuid() == 0 && (setresgid(1234, 1234, 1234) || setresuid(1234, 1234, 1234))) return 90;
    /* Dumpable again, as a program the user started is, so that its /proc
       files, uid_map among them, are its own. */
    prctl(PR_SET_DUMPABLE, 1);
    own = getuid();
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIG);
    sigprocmask(SIG_BLOCK, &set, NULL);
    int pipes[2];
    if (pipe(pipes)) return 91;
    pid_t outer = getpid();
    fflush(stdout);
    pid_t kid = fork();
    if (kid < 0) return 92;
    if (kid == 0) {
        close(pipes[1]);
        if (unshare(CLONE_NEWUSER)) {
            printf("unshare errno=%d\n", errno);
            _exit(0);
        }
        _exit(inner(outer, pipes[0]));
    }
    close(pipes[0]);
    show("pidfd before maps", (unsigned)take());
    printf("kill before maps came %d\n", take() != -1);
    show("kill", (unsigned)take());
    show("queued 0", (unsigned)take());
    show("queued 5", (unsigned)take());
    show("timer 5", (unsigned)take());
    /* To the inner namespace: the case's own ID is its root there. */
    int root = queue(kid, SI_QUEUE, own);
    int seven = queue(kid, SI_QUEUE, 7);
    printf("outer queue %d %d\n", root, seven);
    printf("outer to itself %d\n", queue(outer, SI_QUEUE, 7));
    show("self 7", (unsigned)take());
    fflush(stdout);
    if (write(pipes[1], "g", 1) != 1) return 93;
    int status = 0;
    waitpid(kid, &status, 0);
    printf("inner status %#x\n", status);
    return 0;
}
