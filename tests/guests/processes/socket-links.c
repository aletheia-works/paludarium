// Sockets' files named through the links of /proc: connect, the calls that
// send to a name, and bind.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        exit(1);
    }
}

static void show(const char *what, long r) {
    if (r < 0)
        printf("  %s: errno %d\n", what, errno);
    else
        printf("  %s: %ld\n", what, r);
}

static socklen_t name(struct sockaddr_un *a, const char *path) {
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    strncpy(a->sun_path, path, sizeof a->sun_path - 1);
    return offsetof(struct sockaddr_un, sun_path) + strlen(a->sun_path) + 1;
}

static int bound(int type, const char *path) {
    struct sockaddr_un a;
    int s = socket(AF_UNIX, type, 0);
    need(s, "socket");
    need(bind(s, (void *)&a, name(&a, path)), path);
    if (type == SOCK_STREAM)
        need(listen(s, 64), "listen");
    return s;
}

// The bound datagram socket, which every process here has.
static int datagram;

// What each call says of a stream and of a datagram socket named `path`.
static void use(const char *what, const char *path) {
    struct sockaddr_un a;
    socklen_t length = name(&a, path);
    struct iovec v = {"x", 1};
    struct msghdr m = {.msg_name = &a, .msg_namelen = length, .msg_iov = &v, .msg_iovlen = 1};
    struct mmsghdr mm = {.msg_hdr = m};
    int s = socket(AF_UNIX, SOCK_STREAM, 0), d = socket(AF_UNIX, SOCK_DGRAM, 0);
    printf("%s\n", what);
    show("connect, stream", connect(s, (void *)&a, length));
    show("connect, datagram", connect(d, (void *)&a, length));
    close(d);
    d = socket(AF_UNIX, SOCK_DGRAM, 0);
    show("sendto", sendto(d, "x", 1, MSG_DONTWAIT, (void *)&a, length));
    show("sendmsg", sendmsg(d, &m, MSG_DONTWAIT));
    show("sendmmsg", sendmmsg(d, &mm, 1, MSG_DONTWAIT));
    close(s);
    close(d);
    // What reached it, which also keeps its queue from filling up.
    char b[8];
    int received = 0;
    while (recv(datagram, b, sizeof b, MSG_DONTWAIT) > 0)
        received++;
    printf("  received: %d\n", received);
}

static void make(const char *what, const char *path, const char *real) {
    struct sockaddr_un a;
    struct stat st;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    printf("bind %s\n", what);
    show("bind", bind(s, (void *)&a, name(&a, path)));
    socklen_t length = sizeof a;
    getsockname(s, (void *)&a, &length);
    // The numbers of descriptors and processes vary.
    printf("  the name given is kept: %d\n",
           length > 2 && !strcmp(a.sun_path, path));
    if (real) {
        show("its file", stat(real, &st) ? -1 : S_ISSOCK(st.st_mode));
        show("listen", listen(s, 1));
        int t = socket(AF_UNIX, SOCK_STREAM, 0);
        show("connect by its own path", connect(t, (void *)&a, name(&a, real)));
        close(t);
        unlink(real);
    }
    close(s);
}

static char text[16][108];

static const char *f(const char *format, long n) {
    static int at;
    char *t = text[at++ % 16];
    snprintf(t, 108, format, n);
    return t;
}

int main(void) {
    char top[] = "/tmp/socket-links-XXXXXX";
    setvbuf(stdout, 0, _IOLBF, 0);
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    need(chdir(top), "chdir");
    need(chmod(".", 0755), "chmod");
    need(mkdir("dir", 0755), "mkdir");
    umask(0);
    int stream = bound(SOCK_STREAM, "dir/s");
    datagram = bound(SOCK_DGRAM, "dir/d");
    close(open("dir/file", O_CREAT | O_RDWR, 0666));
    int s = open("dir/s", O_PATH), d = open("dir/d", O_PATH), dir = open("dir", O_RDONLY);
    int pdir = open("dir", O_PATH), file = open("dir/file", O_RDWR);
    need(s < 0 || d < 0 || dir < 0 || pdir < 0 || file < 0 ? -1 : 0, "open");
    need(symlink("s", "dir/link"), "symlink");
    int link = open("dir/link", O_PATH | O_NOFOLLOW), through = open("dir/link", O_PATH);
    need(link, "open the link");

    use("the file itself", "dir/s");
    use("the datagram socket's file", "dir/d");
    use("/proc/self/fd, stream", f("/proc/self/fd/%ld", s));
    use("/proc/self/fd, datagram", f("/proc/self/fd/%ld", d));
    use("/proc/<pid>/fd", f(f("/proc/%ld/fd/%%ld", getpid()), s));
    use("/proc/thread-self/fd", f("/proc/thread-self/fd/%ld", d));
    use("/proc/self/task/<tid>/fd", f(f("/proc/self/task/%ld/fd/%%ld", getpid()), s));
    use("/dev/fd", f("/dev/fd/%ld", d));
    use("a directory's link", f("/proc/self/fd/%ld/s", dir));
    use("an O_PATH directory's link", f("/proc/self/fd/%ld/d", pdir));
    use("and .. on the way", f("/proc/self/fd/%ld/../dir/s", pdir));
    use("cwd", "/proc/self/cwd/dir/s");
    use("cwd of the thread", "/proc/thread-self/cwd/dir/d");
    use("root", f("/proc/self/root/proc/self/fd/%ld", s));
    char long_[108];
    snprintf(long_, sizeof long_, "/proc/self/root%s/dir/d", top);
    use("root and the whole path", long_);
    use("a symbolic link's target", f("/proc/self/fd/%ld", through));
    use("a symbolic link itself", f("/proc/self/fd/%ld", link));
    need(symlink(f("/proc/self/fd/%ld", s), "to-fd"), "symlink");
    need(symlink("/proc/self/cwd/dir", "to-cwd"), "symlink");
    use("a symbolic link to a descriptor's", "to-fd");
    use("a symbolic link to cwd on the way", "to-cwd/d");
    use("a symbolic link to cwd, by a descriptor", f("/proc/self/fd/%ld/../to-cwd/s", dir));

    pid_t child = fork();
    if (!child) {
        // The parent's, from a process with neither descriptor nor directory.
        close(s);
        close(d);
        need(chdir("/"), "chdir");
        use("another process's fd, stream", f(f("/proc/%ld/fd/%%ld", getppid()), s));
        use("another process's fd, datagram", f(f("/proc/%ld/fd/%%ld", getppid()), d));
        use("another process's directory", f(f("/proc/%ld/fd/%%ld/s", getppid()), dir));
        use("another process's cwd", f("/proc/%ld/cwd/dir/d", getppid()));
        use("the calling socket's own descriptor", f("/proc/self/fd/%ld", s));
        exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child ended with %d\n", status);

    use("no such descriptor", "/proc/self/fd/999");
    use("no such process", "/proc/2147483647/fd/3");
    use("a trailing slash", f("/proc/self/fd/%ld/", s));
    use("a name below a socket", f("/proc/self/fd/%ld/x", s));
    use("no such name", f("/proc/self/fd/%ld/none", dir));
    use("a directory", f("/proc/self/fd/%ld", dir));
    use("a regular file", f("/proc/self/fd/%ld", file));
    use("a listening socket's own descriptor", f("/proc/self/fd/%ld", stream));
    use("a bound socket's own descriptor", f("/proc/self/fd/%ld", datagram));
    int p[2];
    need(pipe(p), "pipe");
    use("a pipe", f("/proc/self/fd/%ld", p[1]));
    use("/dev/null", "/dev/null");
    use("/proc/self/cwd", "/proc/self/cwd");

    make("in a descriptor's directory", f("/proc/self/fd/%ld/new", dir), "dir/new");
    make("in an O_PATH descriptor's", f("/proc/self/fd/%ld/new", pdir), "dir/new");
    make("in /dev/fd's", f("/dev/fd/%ld/new", dir), "dir/new");
    make("in cwd", "/proc/self/cwd/new", "new");
    make("in /proc/<pid>/cwd", f("/proc/%ld/cwd/new", getpid()), "new");
    snprintf(long_, sizeof long_, "/proc/self/root%s/new", top);
    make("in root", long_, "new");
    make("by a symbolic link to cwd", "to-cwd/new", "dir/new");
    make("on a descriptor's link", f("/proc/self/fd/%ld", s), 0);
    make("on a directory's link", f("/proc/self/fd/%ld", dir), 0);
    make("on cwd", "/proc/self/cwd", 0);
    make("on a symbolic link to a descriptor's", "to-fd", 0);
    make("on no descriptor", "/proc/self/fd/999", 0);
    make("in no descriptor's directory", "/proc/self/fd/999/new", 0);
    make("below a socket", f("/proc/self/fd/%ld/new", s), 0);
    make("on a name there", f("/proc/self/fd/%ld/file", dir), 0);
    make("in /proc", "/proc/new", 0);

    // Its owner's mode says who may write it; a file in a directory nobody
    // may search is still reached by a descriptor.
    need(chmod("dir/s", 0), "chmod");
    need(chmod("dir", 0), "chmod");
    child = fork();
    if (!child) {
        if (!getuid())
            need(setresuid(65534, 65534, 65534), "setresuid");
        use("no permission on the file", f("/proc/self/fd/%ld", s));
        use("none on its directory only", f("/proc/self/fd/%ld", d));
        use("by that directory", f("/proc/self/fd/%ld/d", pdir));
        make("in that directory", f("/proc/self/fd/%ld/new", pdir), 0);
        exit(0);
    }
    waitpid(child, &status, 0);
    printf("child ended with %d\n", status);
    need(chmod("dir", 0755), "chmod");
    need(chmod("dir/s", 0777), "chmod");

    need(rename("dir/s", "dir/moved"), "rename");
    use("renamed", f("/proc/self/fd/%ld", s));
    need(unlink("dir/moved"), "unlink");
    use("removed", f("/proc/self/fd/%ld", s));
    int other = bound(SOCK_STREAM, "dir/s");
    close(other);
    use("removed, another socket's file there", f("/proc/self/fd/%ld", s));
    use("that one, closed", "dir/s");
    close(stream);
    use("removed and closed", f("/proc/self/fd/%ld", s));
    unlink("dir/s");
    unlink("dir/d");
    unlink("dir/link");
    unlink("dir/file");
    need(rmdir("dir"), "rmdir");
    use("a removed directory", f("/proc/self/fd/%ld/d", pdir));
    make("in a removed directory", f("/proc/self/fd/%ld/new", pdir), 0);
    unlink("to-fd");
    unlink("to-cwd");
    chdir("/");
    need(rmdir(top), "rmdir");
    return 0;
}
