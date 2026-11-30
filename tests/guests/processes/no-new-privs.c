/* PR_SET_NO_NEW_PRIVS is a task's, as Linux keeps it: the thread that sets
 * it has it, its other threads do not, a thread or process it makes starts
 * with it, and exec keeps it. A seccomp filter installed with SECCOMP_FILTER_FLAG_TSYNC,
 * or a Landlock domain with LANDLOCK_RESTRICT_SELF_TSYNC, by a thread that
 * has it gives it to every other thread. Each part runs in a child of its
 * own, as the flag cannot be cleared. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* <linux/filter.h> and <linux/seccomp.h>, which musl has not. */
struct sock_filter {
    unsigned short code;
    unsigned char jt, jf;
    unsigned int k;
};
struct sock_fprog {
    unsigned short len;
    struct sock_filter *filter;
};
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_FILTER_FLAG_TSYNC 1
#define SECCOMP_RET_ALLOW 0x7fff0000U

/* What /proc/self/task/<tid>/status says of NoNewPrivs, or -1. */
static int shown(long tid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/self/task/%ld/status", tid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int value = -1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, "NoNewPrivs:", 11)) value = atoi(line + 11);
    fclose(f);
    return value;
}

static int got(void) { return prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); }

/* The setter: a thread that sets the flag, then does what `what` names and
 * says what it saw. */
static int what;
static long setter_tid;
static int setter_saw[3];

static void *made(void *out) {
    *(int *)out = got();
    return NULL;
}

static long allow_all(void) {
    struct sock_filter allow = {0x06 /* BPF_RET | BPF_K */, 0, 0, SECCOMP_RET_ALLOW};
    struct sock_fprog prog = {.len = 1, .filter = &allow};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
}

/* A Landlock domain that handles reading files and allows it beneath /,
 * restricted with LANDLOCK_RESTRICT_SELF_TSYNC. */
static long landlock_all(void) {
    unsigned long long handled[3] = {1ULL << 2, 0, 0};
    long r = syscall(444, handled, sizeof handled, 0L);
    if (r < 0) return -2;
    int root = (int)syscall(SYS_open, "/", 010000000 /* O_PATH */);
    struct __attribute__((packed)) {
        unsigned long long allowed;
        int parent;
    } beneath = {1ULL << 2, root};
    if (syscall(445, r, 1L, &beneath, 0L) < 0) return -3;
    long done = syscall(446, r, 1L << 3);
    close(root);
    close((int)r);
    return done < 0 ? -1 : 0;
}

static void *setter(void *arg) {
    (void)arg;
    setter_tid = syscall(SYS_gettid);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    setter_saw[0] = got();
    if (what == 1) {
        pthread_t t;
        pthread_create(&t, NULL, made, &setter_saw[1]);
        pthread_join(t, NULL);
        pid_t pid = fork();
        /* Through an exec too. */
        if (pid == 0) {
            char *args[] = {"no-new-privs", "no-new-privs-exec", NULL};
            execv("/proc/self/exe", args);
            _exit(9);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        setter_saw[2] = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    } else if (what == 2) {
        setter_saw[1] = allow_all() == 0;
    } else if (what == 3) {
        setter_saw[1] = (int)landlock_all();
    }
    return NULL;
}

static void part(int which) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        what = which;
        long main_tid = syscall(SYS_gettid);
        pthread_t t;
        pthread_create(&t, NULL, setter, NULL);
        pthread_join(t, NULL);
        if (which == 1) {
            int other = -1;
            pthread_t u;
            pthread_create(&u, NULL, made, &other);
            pthread_join(u, NULL);
            printf("own setter=%d main=%d main-shown=%d main-made=%d setter-made=%d "
                   "setter-forked-exec=%d\n",
                   setter_saw[0], got(), shown(main_tid), other, setter_saw[1], setter_saw[2]);
        } else {
            printf("%s setter=%d synced=%d main=%d main-shown=%d\n",
                   which == 2 ? "seccomp-tsync" : "landlock-tsync", setter_saw[0], setter_saw[1],
                   got(), shown(main_tid));
        }
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}

/* A thread that waits in a read while another sets the flag keeps its own:
 * /proc shows each task's. */
static int ready[2], go[2];
static long waiter_tid;
static void *waiter(void *arg) {
    (void)arg;
    char c = 0;
    waiter_tid = syscall(SYS_gettid);
    if (write(ready[1], &c, 1) != 1 || read(go[0], &c, 1) != 1) return NULL;
    return NULL;
}

static void part_shown(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (pipe(ready) || pipe(go)) _exit(80);
        long main_tid = syscall(SYS_gettid);
        pthread_t t;
        pthread_create(&t, NULL, waiter, NULL);
        char c;
        if (read(ready[0], &c, 1) != 1) _exit(81);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        printf("shown main=%d waiter=%d\n", shown(main_tid), shown(waiter_tid));
        if (write(go[1], "x", 1) != 1) _exit(82);
        pthread_join(t, NULL);
        fflush(stdout);
        _exit(0);
    }
    waitpid(pid, NULL, 0);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "no-new-privs-exec")) return got() == 1 ? 7 : 8;
    if (strcmp(mode, "no-new-privs")) return 99;
    part(1);
    part(2);
    part(3);
    part_shown();
    return 0;
}
