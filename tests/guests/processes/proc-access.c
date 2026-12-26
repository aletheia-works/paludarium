/* What `access` says of the files of a task's /proc directory to a reader
   whose real and effective users differ, by the real one and, with
   `AT_EACCESS`, by the effective one: by name, by a descriptor and its link,
   in /proc and in a `proc` that hides tasks. It leaves out (`-`) what
   limitations.md tells of. Then which capabilities it asks with, by the real
   user, those the reader has in effect and may take, and whether
   `SECBIT_NO_SETUID_FIXUP` is set. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* linux/capability.h and linux/securebits.h, which musl does not have. */
enum { CAP_DAC_OVERRIDE = 1, CAP_DAC_READ_SEARCH = 2, CAP_SYS_PTRACE = 19 };
enum { SECBIT_NO_SETUID_FIXUP = 1 << 2 };
struct caps_header {
    unsigned version;
    int pid;
};
struct caps {
    unsigned effective, permitted, inheritable;
};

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
/* Waits for a reader; the guest stops when there is none to wait for. */
static void ended(int reader) {
    int status;
    if (reader < 0 || waitpid(reader, &status, 0) != reader) {
        printf("no reader: %d\n", errno);
        exit(1);
    }
    if (status) printf("  ended with %#x\n", status);
}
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
            long r = failed(syscall(SYS_faccessat2, dir, path, modes[m],
                                    flags | (effective ? AT_EACCESS : 0)));
            /* Which of the two hides another task depends on who looked it up. */
            if (strncmp(path, "/tmp/proc-access/4/", 19) == 0 && path[19] != 's' &&
                (r == -EPERM || r == -ENOENT))
                printf(" hidden");
            else printf(" %ld", r);
        }
        printf(effective ? "\n" : " |");
    }
}
static void row(const char *whose, int fd, const char *path, int flags, int m, int self) {
    printf("  %s:", whose);
    asked(fd < 0 ? AT_FDCWD : fd, path, flags, whose, m, self);
}
/* The answers to a reader with the capabilities `effective`, and all or only
   those permitted, about the task `pid` of another user and about files. */
static void by_capabilities(int pid) {
    static const int ids[][2] = {{0, 0}, {0, 1000}, {1000, 0}, {1000, 1000}, {1000, 2000}};
    static const unsigned effective[] = {
        0, 1u << CAP_SYS_PTRACE, 1u << CAP_DAC_OVERRIDE, 1u << CAP_DAC_READ_SEARCH,
        1u << CAP_SYS_PTRACE | 1u << CAP_DAC_OVERRIDE,
    };
    static const char *const called[] = {"none", "ptrace", "override", "search", "both"};
    static const char *const files[] = {
        "/proc/%d/fdinfo", "/proc/%d/fdinfo/0", "/proc/%d/fd", "/proc/%d/fd/0", "/proc/%d/fd/99",
        "/proc/%d/ns/net", "/proc/%d/environ", "/tmp/proc-access/1/%d/stat",
        "/tmp/proc-access/1/%d/fdinfo", "/tmp/proc-access/2/%d/stat", "/tmp/proc-access/4/%d/stat", "/tmp/proc-access/file",
        "/tmp/proc-access/dir/file",
    };
    for (int i = 0; i < 5; i++)
        for (int kept = 0; kept < 2; kept++)
            for (int e = 0; e < 5; e++)
                for (int all = 0; all < 2; all++) {
                    printf("reader %d/%d, %s in effect, %s, fixup %s\n", ids[i][0], ids[i][1],
                           called[e], all ? "all permitted" : "no more", kept ? "off" : "on");
                    fflush(stdout);
                    int reader = fork();
                    if (reader == 0) {
                        struct caps_header header = {0x20080522, 0};
                        struct caps data[2] = {{effective[e], effective[e], 0}};
                        if (all) {
                            if (syscall(SYS_capget, &header, data)) _exit(8);
                            data[0].effective = effective[e];
                            data[1].effective = 0;
                        }
                        if (setgroups(0, NULL) || prctl(PR_SET_KEEPCAPS, 1) ||
                            (kept && prctl(PR_SET_SECUREBITS, SECBIT_NO_SETUID_FIXUP)) ||
                            setresuid(ids[i][0], ids[i][1], ids[i][1]) ||
                            syscall(SYS_capset, &header, data))
                            _exit(9);
                        for (unsigned f = 0; f < sizeof files / sizeof *files; f++) {
                            char path[64];
                            sprintf(path, files[f], pid);
                            printf("  %s:", files[f]);
                            asked(AT_FDCWD, path, 0, files[f], 0, 0);
                        }
                        fflush(stdout);
                        _exit(0);
                    }
                    ended(reader);
                }
}
int main(void) {
    char path[128], by[64], byte;
    static const int users[] = {1000, 0, 2000};
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    /* A /tmp of its own, so that no file of another is met or changed. */
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
        mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777") || mkdir("/tmp/proc-access", 0755)) {
        printf("no place to work in: %d\n", errno);
        return 1;
    }
    for (int m = 1; m < M; m++) {
        char option[32];
        mkdir(mounts[m], 0755);
        /* Readers of the group 0, the default, would see every task. */
        sprintf(option, "hidepid=%c,gid=77", mounts[m][strlen(mounts[m]) - 1]);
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
        close(up[1]);
        if (pid < 0 || read(up[0], &byte, 1) != 1) return 1;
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
                ended(reader);
            }
        close(down[1]);
        waitpid(pid, NULL, 0);
        close(down[0]);
        close(up[0]);
        for (int h = 0; h < H; h++) close(fds[h]);
    }
    fflush(stdout);
    int up[2], pid;
    pipe(up);
    if ((pid = fork()) == 0) {
        ids(3000, 3000, 1);
        write(up[1], "", 1);
        pause();
    }
    close(up[1]);
    if (pid < 0 || read(up[0], &byte, 1) != 1) return 1;
    int file = open("/tmp/proc-access/file", O_CREAT | O_EXCL | O_WRONLY, 0600);
    int made = mkdir("/tmp/proc-access/dir", 0700);
    int below = open("/tmp/proc-access/dir/file", O_CREAT | O_EXCL | O_WRONLY, 0700);
    /* The directory is closed to all once its file is there. */
    if (file < 0 || made || below < 0 || fchmod(file, 0) || fchmod(below, 0777) ||
        chmod("/tmp/proc-access/dir", 0)) {
        printf("no files to ask about: %d\n", errno);
        kill(pid, SIGKILL);
        return 1;
    }
    close(file);
    close(below);
    by_capabilities(pid);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    printf("end\n");
    return 0;
}
