/* What a file opened with the access mode 3 may do: Linux asks for reading
 * and writing at the open and then allows neither, but for ioctl and what
 * else asks for no access. */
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
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

/* musl has no <linux/aio_abi.h> and <linux/fs.h>. */
#define IOCB_CMD_PREAD 0
#define IOCB_CMD_PWRITE 1
#define FS_IOC_SETFLAGS _IOW('f', 2, long)
#define FS_IMMUTABLE_FL 0x10
#define FS_APPEND_FL 0x20
#ifndef SYS_cachestat
#define SYS_cachestat 451
#endif

struct iocb {
    uint64_t aio_data;
    uint32_t aio_key;
    uint32_t aio_rw_flags;
    uint16_t aio_lio_opcode;
    int16_t aio_reqprio;
    uint32_t aio_fildes;
    uint64_t aio_buf;
    uint64_t aio_nbytes;
    int64_t aio_offset;
    uint64_t aio_reserved2;
    uint32_t aio_flags;
    uint32_t aio_resfd;
};

static int err(long result) { return result < 0 ? errno : 0; }

static void row(const char *name, const char *path, int flags) {
    int fd = open(path, 3 | flags);
    printf("%s: opened %d", name, err(fd));
    if (fd < 0) {
        printf("\n");
        return;
    }
    char b[8] = "abcdefg";
    struct iovec v = {b, 4};
    struct stat st;
    int pipes[2], other = memfd_create("other", 0);
    if (pipe2(pipes, O_NONBLOCK) || write(pipes[1], "xyz", 3) != 3 || write(other, "xyz", 3) != 3) exit(1);
    printf(", flags %o", fcntl(fd, F_GETFL) & (O_ACCMODE | O_APPEND | O_PATH));
    printf(", read %d", err(read(fd, b, 4)));
    printf(" %d", err(read(fd, b, 0)));
    printf(" %d", err(pread(fd, b, 4, 0)));
    printf(" %d", err(readv(fd, &v, 1)));
    printf(", write %d", err(write(fd, b, 4)));
    printf(" %d", err(write(fd, b, 0)));
    printf(" %d", err(pwrite(fd, b, 4, 0)));
    printf(" %d", err(writev(fd, &v, 1)));
    printf(", seek %d", err(lseek(fd, 0, SEEK_SET)));
    printf(", stat %d", err(fstat(fd, &st)));
    printf(", truncate %d", err(ftruncate(fd, 2)));
    printf(", allocate %d", err(fallocate(fd, 0, 0, 8)));
    printf(", sync %d", err(fsync(fd)));
    printf(", advise %d", posix_fadvise(fd, 0, 0, POSIX_FADV_NORMAL));
    printf(", ahead %d", err(readahead(fd, 0, 4)));
    static const int prots[] = {PROT_NONE, PROT_READ, PROT_WRITE};
    printf(", map");
    for (int i = 0; i < 6; i++) {
        void *m = mmap(NULL, 4096, prots[i % 3], i < 3 ? MAP_SHARED : MAP_PRIVATE, fd, 0);
        printf(" %d", m == MAP_FAILED ? errno : 0);
    }
    printf(", send %d", err(sendfile(pipes[1], fd, NULL, 2)));
    printf(" %d", err(sendfile(fd, other, &(off_t){0}, 2)));
    printf(", splice %d", err(splice(fd, NULL, pipes[1], NULL, 2, SPLICE_F_NONBLOCK)));
    printf(" %d", err(splice(pipes[0], NULL, fd, NULL, 2, SPLICE_F_NONBLOCK)));
    printf(", copy %d", err(copy_file_range(fd, &(off_t){0}, other, &(off_t){0}, 2, 0)));
    printf(" %d", err(copy_file_range(other, &(off_t){0}, fd, &(off_t){0}, 2, 0)));
    printf(", flock %d", err(flock(fd, LOCK_SH | LOCK_NB)));
    printf(" %d", err(flock(fd, LOCK_EX | LOCK_NB)));
    printf(", unlock %d", err(flock(fd, LOCK_UN)));
    struct flock l = {.l_type = F_RDLCK, .l_len = 1};
    int shared = err(fcntl(fd, F_SETLK, &l));
    l.l_type = F_WRLCK;
    printf(", lock %d %d", shared, err(fcntl(fd, F_SETLK, &l)));
    printf(", lease %d", err(fcntl(fd, F_SETLEASE, F_RDLCK)));
    printf(" %d", err(fcntl(fd, F_SETLEASE, F_WRLCK)));
    fcntl(fd, F_SETLEASE, F_UNLCK);
    int n = 0;
    printf(", FIONREAD %d", err(ioctl(fd, FIONREAD, &n)));
    printf(", FIONBIO %d", err(ioctl(fd, FIONBIO, &n)));
    struct pollfd p = {fd, POLLIN | POLLOUT, 0};
    poll(&p, 1, 0);
    if (strncmp(path, "/sys", 4)) printf(", poll %x", p.revents);
    if (strncmp(path, "/proc", 5)) {
        printf(", mode %d", err(fchmod(fd, st.st_mode & 07777)));
        printf(", times %d", err(futimens(fd, NULL)));
    }
    char link[40];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    struct stat at;
    printf(", link %o", lstat(link, &at) ? 0 : at.st_mode & 0777);
    static const int again[] = {O_RDONLY, O_WRONLY, 3};
    printf(", again");
    for (int i = 0; i < 3; i++) {
        int f = open(link, again[i] | O_NONBLOCK);
        printf(" %d", err(f));
        if (f >= 0) close(f);
    }
    printf("\n");
    close(fd), close(other), close(pipes[0]), close(pipes[1]);
}

/* Runs f in a child, which may change what it is. */
static void apart(void (*f)(void)) {
    fflush(stdout);
    int status;
    pid_t pid = fork();
    if (!pid) {
        alarm(20);
        f();
        fflush(stdout);
        _exit(0);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status) printf("the child ended with %x\n", status);
}

static void modes(void) {
    static const int modes[] = {0, 0400, 0200, 0600};
    for (int i = 0; i < 4; i++) {
        char name[32];
        snprintf(name, sizeof name, "m%o", modes[i]);
        close(open(name, O_CREAT | O_WRONLY, 0600));
        if (chmod(name, modes[i]) || chown(name, 65534, 65534)) exit(1);
    }
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) exit(1);
    for (int i = 0; i < 4; i++) {
        char name[32];
        snprintf(name, sizeof name, "m%o", modes[i]);
        int fd = open(name, 3);
        printf("mode %o as nobody: %d\n", modes[i], err(fd));
    }
    printf("/proc/version as nobody: %d", err(open("/proc/version", 3)));
    printf(", /proc/sys/kernel/ostype: %d", err(open("/proc/sys/kernel/ostype", 3)));
    printf(", /dev/null: %d\n", err(open("/dev/null", 3)));
}

static void fifo(void) {
    if (mkfifo("p", 0600)) exit(1);
    printf("a fifo alone, nonblock: %d\n", err(open("p", 3 | O_NONBLOCK)));
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) {
        alarm(1);
        _exit(open("p", 3) < 0 ? errno : 100);
    }
    int status;
    waitpid(pid, &status, 0);
    printf("a fifo alone, blocking: ended %x\n", status);
    int both = open("p", O_RDWR);
    printf("a fifo with both ends: %d\n", err(both));
    row("a fifo with both ends", "p", O_NONBLOCK);
}

static void mounts(void) {
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || mkdir("ro", 0755) ||
        mount("t", "ro", "tmpfs", 0, NULL))
        exit(1);
    close(open("ro/f", O_CREAT | O_WRONLY, 0755));
    int fd = open("ro/f", 3);
    printf("read-only while it is open: %d", err(mount(NULL, "ro", NULL, MS_REMOUNT | MS_RDONLY, NULL)));
    close(fd);
    printf(", closed: %d", err(mount(NULL, "ro", NULL, MS_REMOUNT | MS_RDONLY, NULL)));
    printf(", then opened %d", err(open("ro/f", 3)));
    printf(", with O_CREAT %d", err(open("ro/f", 3 | O_CREAT, 0600)));
    printf(", new %d\n", err(open("ro/n", 3 | O_CREAT, 0600)));
}

static void others(void) {
    int fd = open("new", 3 | O_CREAT | O_EXCL, 0400);
    printf("made: %d", err(fd));
    close(fd);
    fd = open("f", O_WRONLY);
    if (write(fd, "12345", 5) != 5) exit(1);
    close(fd);
    struct stat st;
    fd = open("f", 3 | O_TRUNC);
    stat("f", &st);
    printf(", emptied: %d, size %ld", err(fd), (long)st.st_size);
    close(fd);
    printf(", unnamed: %d", err(open(".", 3 | O_TMPFILE, 0600)));
    printf(", O_DIRECTORY: %d", err(open(".", 3 | O_DIRECTORY)));
    printf(", O_PATH: %o\n", fcntl(open("f", 3 | O_PATH), F_GETFL) & 3);
    struct {
        unsigned long flags, mode, resolve;
    } how = {3, 0, 0};
    printf("openat2: %d", err(syscall(SYS_openat2, AT_FDCWD, "f", &how, sizeof how)));
    int in = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(in, "f", IN_ALL_EVENTS);
    close(open("f", 3));
    char buffer[512];
    ssize_t n = read(in, buffer, sizeof buffer);
    printf(", events");
    for (ssize_t i = 0; i < n; i += 16 + ((struct inotify_event *)(buffer + i))->len)
        printf(" %x", ((struct inotify_event *)(buffer + i))->mask);
    fd = open("f", 3);
    int reader = open("f", O_RDONLY);
    printf(", a read lease beside it: %d", err(fcntl(reader, F_SETLEASE, F_RDLCK)));
    fcntl(reader, F_SETLEASE, F_UNLCK);
    chmod("f", 0755);
    execl("f", "f", (char *)NULL);
    printf(", run beside it: %d\n", errno);
}

static void tell(const char *name, int flags) {
    int a = open(name, 1 | flags, 0600), b = err(a), c = open(name, 3 | flags, 0600);
    printf(" %d %d", b, err(c));
    close(a), close(c);
}

static void created(void) {
    struct {
        unsigned long flags, mode, resolve;
    } how = {3 | O_CREAT, 0600, 0};
    int fd = open("c", 3 | O_CREAT, 0600);
    printf("with O_CREAT, new: %d", err(fd));
    char b[1];
    printf(", read %d", err(read(fd, b, 1)));
    printf(" write %d", err(write(fd, "x", 1)));
    printf(", there: %d", err(open("c", 3 | O_CREAT, 0600)));
    printf(", with O_TRUNC: %d", err(open("c", 3 | O_CREAT | O_TRUNC, 0600)));
    printf(", with O_EXCL: %d", err(open("c", 3 | O_CREAT | O_EXCL, 0600)));
    printf(", openat2: %d", err(syscall(SYS_openat2, AT_FDCWD, "c", &how, sizeof how)));
    printf(", new %d", err(syscall(SYS_openat2, AT_FDCWD, "d", &how, sizeof how)));
    printf(", a folder: %d\n", err(open(".", 3 | O_CREAT, 0600)));
}

static void bound(void) {
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || mkdir("b", 0755) ||
        mount(".", "b", NULL, MS_BIND, NULL) || mount(NULL, "b", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL))
        exit(1);
    printf("to write or with 3, on a read-only bind mount:");
    tell("b/f", 0);
    printf(", with O_CREAT:");
    tell("b/f", O_CREAT);
    printf(", with O_TRUNC:");
    tell("b/f", O_TRUNC);
    printf(", new:");
    tell("b/n", O_CREAT);
    printf(", unnamed:");
    tell("b", O_TMPFILE);
    printf("\n");
}

static void program(void) {
    int in = open("/proc/self/exe", O_RDONLY), out = open("prog", O_CREAT | O_WRONLY, 0755);
    while (sendfile(out, in, NULL, 1 << 20) > 0) {}
    close(out);
    execl("prog", "prog", "running", (char *)NULL);
}

static void leases(void) {
    signal(SIGIO, SIG_IGN);
    int file = open("f", O_RDONLY);
    printf("a read lease, opened with 3: %d", err(fcntl(file, F_SETLEASE, F_RDLCK)));
    printf(" %d", err(open("f", 3 | O_NONBLOCK)));
    fcntl(file, F_SETLEASE, F_UNLCK);
    int other = open("f", 3);
    printf(", a write lease beside it: %d", err(fcntl(file, F_SETLEASE, F_WRLCK)));
    close(other);
    printf(", closed: %d\n", err(fcntl(file, F_SETLEASE, F_WRLCK)));
}

static void seals(void) {
    char link[40];
    int m = memfd_create("m", MFD_ALLOW_SEALING);
    snprintf(link, sizeof link, "/proc/self/fd/%d", m);
    int three = open(link, 3);
    printf("a memfd by its link: %d", err(three));
    printf(", seals %d", fcntl(three, F_GET_SEALS));
    printf(", add %d", err(fcntl(three, F_ADD_SEALS, F_SEAL_GROW)));
    printf(", sealed %d, then to write or with 3:", err(fcntl(m, F_ADD_SEALS, F_SEAL_WRITE)));
    tell(link, 0);
    printf("\n");
}

static void ruled(void) {
    unsigned long handled = 0xf | 1 << 14; /* EXECUTE, WRITE_FILE, READ_FILE, READ_DIR, TRUNCATE */
    int rules = syscall(SYS_landlock_create_ruleset, &handled, sizeof handled, 0);
    if (rules < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(SYS_landlock_restrict_self, rules, 0)) exit(1);
    printf("Landlock allows nothing, to write or with 3:");
    tell("f", 0);
    printf(", with O_TRUNC:");
    tell("f", O_TRUNC);
    printf(", to read: %d\n", err(open("f", O_RDONLY)));
}

static void marked(void) {
    int fd = open("f", O_RDONLY), mark = FS_APPEND_FL;
    printf("append-only: %d, to write or with 3:", err(ioctl(fd, FS_IOC_SETFLAGS, &mark)));
    tell("f", 0);
    printf(", appending:");
    tell("f", O_APPEND);
    mark = FS_IMMUTABLE_FL;
    printf(", immutable: %d:", err(ioctl(fd, FS_IOC_SETFLAGS, &mark)));
    tell("f", 0);
    mark = 0;
    printf(", neither: %d\n", err(ioctl(fd, FS_IOC_SETFLAGS, &mark)));
}

/* Files of the kernel's own whose open asks whether it lets them be written,
 * or read, or neither. */
static void asked(void) {
    static const char *const paths[] = {"/proc/net/tcp", "/proc/net/unix", "/proc/self/net/snmp", "/proc/net/dev"};
    printf("a list of the network, to write or with 3:");
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) tell(paths[i], 0);
    int folder = open("/sys/devices/system/cpu", O_RDONLY), file = open("/sys/devices/system/cpu/online", O_RDONLY);
    printf("\nsynchronised, a folder of sysfs: %d", err(fsync(folder)));
    printf(" %d", err(fdatasync(folder)));
    printf(", a file: %d", err(fsync(file)));
    printf(" %d\n", err(fdatasync(file)));
    int main = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(main), unlockpt(main);
    printf("a terminal of its opener, by 3:");
    if (setsid() < 0) exit(1);
    static const int modes[] = {3, O_WRONLY, O_RDONLY};
    for (int i = 0; i < 3; i++) {
        int side = open(ptsname(main), modes[i]);
        if (i) printf(", then by %d:", modes[i]);
        printf(" %d", err(side));
        printf(" %d", err(open("/dev/tty", O_RDONLY)));
    }
    if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534) || prctl(PR_SET_DUMPABLE, 1)) exit(1);
    printf("\nsetgroups as nobody, to write or with 3:");
    tell("/proc/self/setgroups", 0);
    printf("\n");
}

/* A memfd whose program runs. */
static void busy(void) {
    int in = open("/proc/self/exe", O_RDONLY), m = memfd_create("prog", 0), out[2], end[2];
    while (sendfile(m, in, NULL, 1 << 20) > 0) {}
    if (pipe(out) || pipe(end)) exit(1);
    pid_t pid = fork();
    if (!pid) {
        alarm(20);
        dup2(end[0], 0), dup2(out[1], 1);
        close(end[1]);
        char *const args[] = {"prog", "waiting", NULL};
        syscall(SYS_execveat, m, "", args, NULL, AT_EMPTY_PATH);
        _exit(1);
    }
    char b, link[40];
    close(out[1]);
    printf("a running memfd, started %d, to write or with 3:", (int)read(out[0], &b, 1));
    snprintf(link, sizeof link, "/proc/self/fd/%d", m);
    tell(link, 0);
    printf(", with O_TRUNC:");
    tell(link, O_TRUNC);
    printf("\n");
    close(end[1]);
    waitpid(pid, NULL, 0);
}

static void rest(void) {
    int fd = open("f", 3);
    char name[40], line[128] = "", b[8] = "";
    snprintf(name, sizeof name, "/proc/self/fdinfo/%d", fd);
    FILE *info = fopen(name, "r");
    while (fgets(line, sizeof line, info) && strncmp(line, "flags:", 6)) {}
    printf("fdinfo %s", line);
    int pipes[2];
    if (pipe(pipes)) exit(1);
    snprintf(name, sizeof name, "/proc/self/fd/%d", pipes[0]);
    printf("a pipe by its link: %d\n", err(open(name, 3)));
    unsigned long ctx = 0;
    struct iocb cb = {.aio_fildes = fd, .aio_lio_opcode = IOCB_CMD_PREAD, .aio_buf = (unsigned long)b, .aio_nbytes = 4};
    struct iocb *list[] = {&cb};
    printf("aio setup %d", err(syscall(SYS_io_setup, 1, &ctx)));
    printf(", read %d", err(syscall(SYS_io_submit, ctx, 1, list)));
    cb.aio_lio_opcode = IOCB_CMD_PWRITE;
    printf(", write %d", err(syscall(SYS_io_submit, ctx, 1, list)));
    struct iovec v = {b, 4};
    printf(", vmsplice %d", err(vmsplice(fd, &v, 1, 0)));
    unsigned long range[2] = {0, 0}, stat[5];
    printf(", cachestat %d", err(syscall(SYS_cachestat, fd, range, stat, 0)));
    int main = posix_openpt(O_RDWR | O_NOCTTY);
    grantpt(main), unlockpt(main);
    int side = open(ptsname(main), 3 | O_NOCTTY);
    printf(", terminal %d", err(side));
    printf(", read %d", err(read(side, b, 1)));
    printf(", write %d", err(write(side, b, 1)));
    fflush(stdout);
    fd = open("prog", 3);
    char *const args[] = {"prog", "started", NULL};
    syscall(SYS_execveat, fd, "", args, NULL, AT_EMPTY_PATH);
    printf(", run by it: %d\n", errno);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "running")) {
        printf("a running program, to write or with 3:");
        tell("prog", 0);
        printf(", with O_TRUNC:");
        tell("prog", O_TRUNC);
        printf("\n");
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "waiting")) {
        char b;
        return write(1, "x", 1) != 1 || read(0, &b, 1) != 0;
    }
    if (argc > 1 && !strcmp(argv[1], "started")) {
        printf(", run by it\n");
        return 0;
    }
    signal(SIGPIPE, SIG_IGN);
    char dir[] = "/tmp/open-mode-3-XXXXXX";
    if (!mkdtemp(dir) || chdir(dir) || mount("t", dir, "tmpfs", 0, NULL) || chdir(dir) || chmod(".", 0755)) return 1;
    close(open("f", O_CREAT | O_WRONLY, 0600));
    row("a file", "f", 0);
    row("a file, appending", "f", O_APPEND);
    row("a folder", ".", 0);
    static const char *const paths[] = {
        "/dev/null", "/dev/zero", "/dev/full", "/dev/ptmx", "/dev/tty", "/proc/version", "/proc/self/status",
        "/proc/self/comm", "/proc/self/mem", "/proc/self/maps", "/proc/self/oom_score_adj", "/proc/sys/kernel/ostype",
        "/proc/sys/kernel/domainname", "/proc/self/ns/uts", "/sys/devices/system/cpu/online",
        "/sys/devices/system/cpu/cpu1/online"};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) row(paths[i], paths[i], O_NONBLOCK);
    apart(modes);
    apart(fifo);
    apart(mounts);
    apart(others);
    apart(created);
    apart(bound);
    apart(program);
    apart(leases);
    apart(seals);
    apart(ruled);
    apart(marked);
    apart(asked);
    apart(busy);
    apart(rest);
    chdir("/");
    umount2(dir, MNT_DETACH);
    rmdir(dir);
    return 0;
}
