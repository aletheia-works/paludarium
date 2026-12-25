/* What `access` says of the files of a task's /proc directory to a reader
   whose real and effective users differ, by the real one and, with
   `AT_EACCESS`, by the effective one: by name, by a descriptor and its link,
   in /proc and in a `proc` that hides tasks. It leaves out (`-`) what
   limitations.md tells of. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *const names[] = {
    "", "/", "/fdinfo", "/fdinfo/", "/fdinfo/0", "/fd", "/fd/0",
    "/fd/3/stat", "/environ", "/maps", "/pagemap", "/mem", "/stat", "/comm", "/oom_score_adj",
    "/timerslack_ns", "/io", "/task", "/ns", "/ns/net", "/net", "/net/dev", "/map_files",
    "/cwd", "/cwd/", "/root/", "/exe", "/none", "/fdinfo/99", "/fd/99",
};
static const char *const held[] = {"", "/fdinfo", "/fd", "/environ", "/stat", "/task", "/ns", "/map_files"};
static const int readers[][2] = {
    {0, 0}, {0, 1000}, {1000, 0}, {1000, 1000}, {1000, 2000}, {2000, 1000}, {2000, 0}, {0, 2000},
};
static const char *const mounts[] = {"/proc", "/tmp/proc-access/1", "/tmp/proc-access/2", "/tmp/proc-access/4"};
enum { N = sizeof names / sizeof *names, H = sizeof held / sizeof *held };
enum { R = sizeof readers / sizeof *readers, M = sizeof mounts / sizeof *mounts };

static long failed(long r) { return r < 0 ? -(long)errno : 0; }
static void ids(int real, int effective, int groups) {
    if (setgroups(0, NULL) || (groups && setresgid(real, effective, effective)) ||
        setresuid(real, effective, real && effective ? effective : 0))
        _exit(9);
    prctl(PR_SET_DUMPABLE, 1);
}
/* Whether the comparison has the answer for `name` in mount `m`, of the reader
   itself or of another task. */
static int compared(const char *name, int mode, int m, int self) {
    /* The process's directory is immutable. */
    if (name[0] == 0 || strcmp(name, "/") == 0) return mode != W_OK;
    /* Who may write the program is the host's to say. */
    if (strcmp(name, "/exe") == 0) return mode == F_OK || mode == R_OK;
    if (self && (strcmp(name, "/fd") == 0 || strcmp(name, "/map_files") == 0)) return mode == F_OK;
    if (m > 0 && strcmp(name, "/fd/3/stat") == 0) return 0;
    if (m > 0 && self && (strcmp(name, "/cwd/") == 0 || strcmp(name, "/root/") == 0)) return 0;
    return 1;
}
static void asked(int dir, const char *path, int flags, const char *name, int mount, int self) {
    static const int modes[] = {F_OK, R_OK, W_OK, X_OK};
    for (int effective = 0; effective < 2; effective++) {
        for (int m = 0; m < 4; m++) {
            if (!compared(name, modes[m], mount, self)) {
                printf(" -");
                continue;
            }
            printf(" %ld", failed(syscall(SYS_faccessat2, dir, path, modes[m],
                                          flags | (effective ? AT_EACCESS : 0))));
        }
        printf(effective ? "\n" : " |");
    }
}
static void row(const char *whose, int fd, const char *path, int flags, int m, int self) {
    printf("  %s:", whose);
    asked(fd < 0 ? AT_FDCWD : fd, path, flags, whose, m, self);
}
int main(void) {
    char path[128], by[64], byte;
    static const int users[] = {1000, 0, 2000};
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (unshare(CLONE_NEWNS)) return 1;
    mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mkdir("/tmp/proc-access", 0755);
    for (int m = 1; m < M; m++) {
        char option[32];
        mkdir(mounts[m], 0755);
        sprintf(option, "hidepid=%c", mounts[m][strlen(mounts[m]) - 1]);
        printf("%s %ld\n", option, failed(mount("proc", mounts[m], "proc", 0, option)));
    }
    chdir("/");
    close(0);
    open("/dev/null", O_RDONLY);
    int self = open("/proc/self", O_RDONLY | O_DIRECTORY);
    if (self != 3) dup2(self, 3);
    for (int u = 0; u < 3; u++) {
        int up[2], down[2], fds[H];
        pipe(up);
        pipe(down);
        fflush(stdout);
        int pid = fork();
        if (pid == 0) {
            ids(users[u], users[u], 1);
            write(up[1], "", 1);
            close(down[1]);
            read(down[0], &byte, 1);
            _exit(0);
        }
        read(up[0], &byte, 1);
        for (int h = 0; h < H; h++) {
            sprintf(path, "/proc/%d%s", pid, held[h]);
            fds[h] = open(path, O_RDONLY);
        }
        for (int r = 0; r < R; r++)
            for (int m = 0; m < M; m++) {
                printf("task of %d, reader %d/%d, %s\n", users[u], readers[r][0], readers[r][1], mounts[m]);
                fflush(stdout);
                int reader = fork();
                if (reader == 0) {
                    close(down[1]);
                    ids(readers[r][0], readers[r][1], 0);
                    /* Whether `hidepid=4` finds a task it hides is a matter of
                       who has looked it up before. */
                    for (int n = 0; m < 3 && n < N; n++) {
                        sprintf(path, "%s/%d%s", mounts[m], pid, names[n]);
                        row(names[n], -1, path, 0, m, 0);
                    }
                    for (int n = 0; n < N; n++) {
                        sprintf(path, "%s/self%s", mounts[m], names[n]);
                        printf(" self");
                        row(names[n], -1, path, 0, m, 1);
                    }
                    for (int h = 0; m == 0 && h < H; h++) {
                        printf(" held %d", fds[h] >= 0);
                        row(held[h], fds[h], "", AT_EMPTY_PATH, 0, 0);
                        sprintf(by, "/proc/self/fd/%d", fds[h]);
                        printf(" link");
                        row(held[h], -1, by, 0, 0, 0);
                        printf(" link itself");
                        row(held[h], -1, by, AT_SYMLINK_NOFOLLOW, 0, 0);
                        /* `fdinfo`, `fd` and `map_files` ask who looks in them. */
                        if (h == 1 || h == 2 || h == 7) continue;
                        printf(" below");
                        row(held[h], fds[h], "stat", 0, 0, 0);
                    }
                    fflush(stdout);
                    _exit(0);
                }
                waitpid(reader, NULL, 0);
            }
        close(down[1]);
        waitpid(pid, NULL, 0);
        close(down[0]);
        close(up[0]);
        close(up[1]);
        for (int h = 0; h < H; h++) close(fds[h]);
    }
    for (int m = 1; m < M; m++) {
        umount2(mounts[m], MNT_DETACH);
        rmdir(mounts[m]);
    }
    rmdir("/tmp/proc-access");
    printf("end\n");
    return 0;
}
