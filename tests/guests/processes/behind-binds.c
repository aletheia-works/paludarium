/* What calls answer for a name of the kernel's - in /proc, /dev, /dev/pts or
   /dev/mqueue - that a bind mount shows behind a directory the caller may not
   search: the way is asked first, whatever the name is and whatever it is
   written as. Then the same names behind a directory that may be searched.
   Runs as root in a mount namespace of its own, and asks as a user. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
#define BASE "/tmp/behind-binds"
#define QUEUE "behind-binds"

static long need(long r, const char *what) {
    if (r >= 0) return r;
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}

/* The calls, each of which leaves what it finds as it was. */
static const char *const calls[] = {"stat",     "lstat",    "statx",   "access",  "eaccess", "statfs", "readlink",
                                    "getxattr", "listxattr", "inotify", "connect", "opentree", "handle", "link",
                                    "open",     "path",     "chdir",   "exec",    "truncate", "chmod",  "chown",
                                    "utimes",   "setxattr", "unxattr", "unlink",  "rmdir",   "rename"};
enum { READS = 18 };
static int ask(unsigned call, const char *at) {
    static struct stat is;
    static struct statfs on;
    static struct timeval times[2];
    static char some[4096];
    static struct {
        uint32_t size;
        int32_t type;
        char bytes[128];
    } handle;
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    long r = -1;
    int fd;
    errno = 0;
    switch (call) {
    case 0: r = stat(at, &is); break;
    case 1: r = lstat(at, &is); break;
    case 2: r = syscall(SYS_statx, AT_FDCWD, at, 0, 0x7ff, some); break;
    case 3: r = access(at, F_OK); break;
    case 4: r = syscall(SYS_faccessat2, AT_FDCWD, at, R_OK, AT_EACCESS); break;
    case 5: r = statfs(at, &on); break;
    case 6: r = readlink(at, some, sizeof some); break;
    case 7: r = getxattr(at, "user.a", some, sizeof some); break;
    case 8: r = listxattr(at, some, sizeof some); break;
    case 9:
        fd = (int)need(inotify_init1(IN_CLOEXEC), "inotify");
        r = inotify_add_watch(fd, at, IN_OPEN);
        fd = errno + 1000 * close(fd);
        errno = fd;
        break;
    case 10:
        fd = (int)need(socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), "socket");
        need((long)(sizeof address.sun_path - 1 - strlen(at)), at);
        strcpy(address.sun_path, at);
        r = connect(fd, (struct sockaddr *)&address, sizeof address);
        fd = errno + 1000 * close(fd);
        errno = fd;
        break;
    case 11: r = syscall(SYS_open_tree, AT_FDCWD, at, 0); break;
    case 12:
        handle.size = sizeof handle.bytes;
        r = syscall(SYS_name_to_handle_at, AT_FDCWD, at, &handle, &fd, 0);
        break;
    case 13: r = link(at, BASE "/made"); break;
    case 14: r = open(at, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC); break;
    case 15: r = open(at, O_PATH | O_CLOEXEC); break;
    case 16: r = chdir(at); break;
    case 17: {
        fflush(stdout);
        pid_t child = (pid_t)need(fork(), "fork");
        if (!child) {
            execl(at, at, (char *)NULL);
            _exit(errno);
        }
        int status = 0;
        need(waitpid(child, &status, 0), "wait");
        return WEXITSTATUS(status);
    }
    case 18: r = truncate(at, 0); break;
    case 19: r = chmod(at, 0600); break;
    case 20: r = lchown(at, 1000, 1000); break;
    case 21: r = utimes(at, times); break;
    case 22: r = lsetxattr(at, "user.a", "b", 1, 0); break;
    case 23: r = lremovexattr(at, "user.a"); break;
    case 24: r = unlink(at); break;
    case 25: r = rmdir(at); break;
    default: r = rename(at, BASE "/made");
    }
    int error = r < 0 ? errno : 0;
    if (r > 2 && (call == 11 || call == 14 || call == 15)) close((int)r);
    return error;
}

static void asked(const char *from, const char *name, unsigned count) {
    char at[108];
    snprintf(at, sizeof at, "%s%s", from, name);
    int first = ask(0, at);
    printf("%s%s: %d", *from == '/' ? from + sizeof BASE : "here/", name, first);
    for (unsigned call = 1; call < count; call++) {
        int error = ask(call, at);
        if (error != first) printf(" %s=%d", calls[call], error);
    }
    printf("\n");
}

static void show(const char *what, const char *in, const char *name) {
    char at[64];
    snprintf(at, sizeof at, BASE "/%s/%s", in, name);
    need(mkdir(at, 0777), at);
    need(mount(what, at, NULL, MS_BIND, NULL), at);
}

int main(void) {
    static const char *const behind[] = {
        "queues/" QUEUE,    "queues/none",        "queues/" QUEUE "/x", "queues/none/x",  "queues/.",
        "proc/version",     "proc/none",          "proc/version/x",     "proc/none/x",    "proc/self/none/x",
        "proc/self/exe",    "proc/self/fd/77",    "proc/self/fd/77/x",  "proc/self/fd/30", "proc/self/fd/30/x",
        "proc/version/..",  "proc/version/../x",  "proc/none/../x",     "dev/null",       "dev/none",
        "dev/null/x",       "dev/none/x",         "dev/fd/30",          "dev/fd/77",      "pts/ptmx",
        "pts/none",         "pts/ptmx/x",         "pts/none/x"};
    /* Where nothing but the name decides. */
    static const char *const reached[] = {"queues/" QUEUE "/x", "queues/none/x", "proc/version/x",    "proc/none/x",
                                          "dev/null/x",         "dev/none/x",    "pts/ptmx/x",        "pts/none/x",
                                          "proc/none",          "proc/self/fd/77"};
    setvbuf(stdout, NULL, _IOLBF, 0);
    need(unshare(CLONE_NEWNS), "unshare");
    need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
    need(mkdir(BASE, 0755), BASE);
    need(mount("tmpfs", BASE, "tmpfs", 0, NULL), "tmpfs");
    need(chmod(BASE, 0777), BASE);
    int queue = (int)need(open("/dev/mqueue/" QUEUE, O_CREAT | O_RDWR | O_CLOEXEC, 0666), "a queue");
    close(queue);
    static const char *const in[] = {"closed", "open"};
    for (unsigned i = 0; i < COUNT(in); i++) {
        char at[64];
        snprintf(at, sizeof at, BASE "/%s", in[i]);
        need(mkdir(at, 0755), at);
        show("/dev/mqueue", in[i], "queues");
        show("/proc", in[i], "proc");
        show("/dev", in[i], "dev");
        show("/dev/pts", in[i], "pts");
    }
    need(chmod(BASE "/closed", 0700), "closed");
    need(dup3((int)need(open("/proc/self/exe", O_RDONLY | O_CLOEXEC), "exe"), 30, 0), "30");
    fflush(stdout);
    pid_t child = (pid_t)need(fork(), "fork");
    if (!child) {
        need(chdir(BASE "/closed"), "closed");
        need(setgroups(0, NULL), "groups");
        need(setresgid(1000, 1000, 1000), "gid");
        need(setresuid(1000, 1000, 1000), "uid");
        for (unsigned i = 0; i < COUNT(behind); i++) asked("", behind[i], COUNT(calls));
        for (unsigned i = 0; i < COUNT(behind); i++) asked(BASE "/closed/", behind[i], COUNT(calls));
        for (unsigned i = 0; i < COUNT(reached); i++) asked(BASE "/open/", reached[i], READS);
        printf("link of a queue: %d\n", ask(13, BASE "/open/queues/" QUEUE));
        printf("link of none: %d\n", ask(13, BASE "/open/queues/none"));
        exit(0);
    }
    int status = -1;
    need(waitpid(child, &status, 0), "wait");
    printf("child %d\n", status);
    printf("the queue is there: %d\n", unlink("/dev/mqueue/" QUEUE) ? errno : 0);
    need(umount2(BASE, MNT_DETACH), "umount");
    need(rmdir(BASE), BASE);
    printf("end\n");
    return 0;
}
