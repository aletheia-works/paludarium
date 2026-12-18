// O_TMPFILE: the open's own errors, a file with no name made with the
// umask, its link in /proc/self/fd, and the names linkat gives it through
// AT_EMPTY_PATH or that link: once, again, never with O_EXCL, and with
// AT_EMPTY_PATH only from the credentials it was opened with (a thread's,
// not a child's of fork) or with CAP_DAC_READ_SEARCH. As root, then as a user.
// The same through io_uring's IORING_OP_OPENAT and _OPENAT2, whose file is
// opened by an io-wq worker with the submitter's credentials, and a name
// given by IORING_OP_LINKAT.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <pthread.h>
#include <unistd.h>

static char top[] = "/tmp/tmpfile-XXXXXX";

static void out(const char *what, long r) {
    printf("%s: %ld\n", what, r < 0 ? -errno : r);
}

// The link in /proc/self/fd, with the directory and the inode as words.
static void shown(const char *what, int fd) {
    char link[64], to[256], plain[256];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, to, sizeof to - 1);
    if (n < 0) {
        printf("%s: link %d\n", what, -errno);
        return;
    }
    to[n] = 0;
    size_t t = strlen(top);
    const char *rest = strncmp(to, top, t) == 0 ? to + t : to;
    char *hash = strchr(rest, '#');
    if (hash) {
        char *end = hash + 1;
        while (*end >= '0' && *end <= '9')
            end++;
        snprintf(plain, sizeof plain, "DIR%.*s#INO%s", (int)(hash - rest), rest, end);
    } else {
        snprintf(plain, sizeof plain, "DIR%s", rest);
    }
    printf("%s: link %s\n", what, plain);
}

static void status(const char *what, int fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) {
        printf("%s: fstat %d\n", what, -errno);
        return;
    }
    printf("%s: mode %o, links %ld, size %ld, owner %d\n", what, st.st_mode,
           (long)st.st_nlink, (long)st.st_size, (int)st.st_uid);
}

// io_uring, from <linux/io_uring.h> and <linux/openat2.h>, which musl has not.
#define IORING_OP_OPENAT 18
#define IORING_OP_OPENAT2 28
#define IORING_OP_LINKAT 39
struct ring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    struct {
        uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
        uint64_t user_addr;
    } sq_off;
    struct {
        uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
        uint64_t user_addr;
    } cq_off;
};
struct ring_sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, op_flags;
    uint64_t user_data;
    uint16_t buf_index, personality;
    uint32_t file_index;
    uint64_t addr3, pad;
};
struct ring_cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
struct open_how {
    uint64_t flags, mode, resolve;
};

static int ring;
static char *ring_map;
static struct ring_sqe *ring_sqes;
static struct ring_params ring_params;

static uint32_t *ring_word(uint32_t off) { return (uint32_t *)(ring_map + off); }

// A ring of this process's own.
static int ring_start(void) {
    memset(&ring_params, 0, sizeof ring_params);
    ring = (int)syscall(SYS_io_uring_setup, 4L, &ring_params);
    if (ring < 0)
        return -1;
    size_t sq = ring_params.sq_off.array + ring_params.sq_entries * 4;
    size_t cq = ring_params.cq_off.cqes + ring_params.cq_entries * sizeof(struct ring_cqe);
    ring_map = mmap(NULL, sq > cq ? sq : cq, PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0);
    ring_sqes = mmap(NULL, ring_params.sq_entries * sizeof(struct ring_sqe),
                     PROT_READ | PROT_WRITE, MAP_SHARED, ring, 0x10000000);
    return ring_map == MAP_FAILED || ring_sqes == MAP_FAILED ? -1 : 0;
}

// One request's result, with errno set from a negative one.
static long ring_run(struct ring_sqe e) {
    uint32_t tail = *ring_word(ring_params.sq_off.tail);
    uint32_t slot = tail & *ring_word(ring_params.sq_off.ring_mask);
    ring_sqes[slot] = e;
    ring_word(ring_params.sq_off.array)[slot] = slot;
    __atomic_store_n(ring_word(ring_params.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring, 1L, 1L, 1L /* GETEVENTS */, NULL, 0L) != 1) {
        errno = 1000 + errno;
        return -1;
    }
    uint32_t head = *ring_word(ring_params.cq_off.head);
    struct ring_cqe *cqes = (struct ring_cqe *)(ring_map + ring_params.cq_off.cqes);
    int res = cqes[head & *ring_word(ring_params.cq_off.ring_mask)].res;
    __atomic_store_n(ring_word(ring_params.cq_off.head), head + 1, __ATOMIC_RELEASE);
    if (res < 0) {
        errno = -res;
        return -1;
    }
    return res;
}

// IORING_OP_OPENAT, or with `two` IORING_OP_OPENAT2, of `name` from `dir`.
static int uring_open(int two, int dir, const char *name, int flags, int mode) {
    static struct open_how how;
    struct ring_sqe e = {.fd = dir, .addr = (uintptr_t)name, .user_data = 1};
    if (two) {
        how = (struct open_how){.flags = (uint64_t)flags, .mode = (uint64_t)mode};
        e.opcode = IORING_OP_OPENAT2;
        e.off = (uintptr_t)&how;
        e.len = sizeof how;
    } else {
        e.opcode = IORING_OP_OPENAT;
        e.op_flags = (uint32_t)flags;
        e.len = (uint32_t)mode;
    }
    return (int)ring_run(e);
}

// IORING_OP_LINKAT of `from`'s file, by AT_EMPTY_PATH.
static long uring_link(int from, const char *to) {
    struct ring_sqe e = {.opcode = IORING_OP_LINKAT, .fd = from, .addr = (uintptr_t)"",
                         .len = (uint32_t)AT_FDCWD, .off = (uintptr_t)to,
                         .op_flags = AT_EMPTY_PATH, .user_data = 2};
    return ring_run(e);
}

static int shared_fd;
static char shared_path[512];
static void *in_thread(void *unused) {
    (void)unused;
    long r = linkat(shared_fd, "", AT_FDCWD, shared_path, AT_EMPTY_PATH);
    return (void *)(r < 0 ? (long)-errno : r);
}

static int entries(void) {
    DIR *d = opendir(top);
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        n += strcmp(e->d_name, ".") && strcmp(e->d_name, "..");
    closedir(d);
    return n;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!mkdtemp(top))
        return 1;
    char path[512], link[64];
    struct stat st;
    // The open's own errors.
    out("O_TMPFILE O_RDONLY", open(top, O_TMPFILE | O_RDONLY, 0600));
    out("O_TMPFILE O_CREAT", open(top, O_TMPFILE | O_CREAT | O_RDWR, 0600));
    out("__O_TMPFILE alone", open(top, 020000000 | O_RDWR, 0600));
    snprintf(path, sizeof path, "%s/file", top);
    close(open(path, O_CREAT | O_WRONLY, 0600));
    out("O_TMPFILE of a file", open(path, O_TMPFILE | O_RDWR, 0600));
    unlink(path);
    snprintf(path, sizeof path, "%s/missing", top);
    out("O_TMPFILE of nothing", open(path, O_TMPFILE | O_RDWR, 0600));
    out("O_TMPFILE in /proc", open("/proc", O_TMPFILE | O_RDWR, 0600));
    out("O_TMPFILE O_PATH", open(top, O_TMPFILE | O_PATH | O_RDWR, 0600));
    // An unnamed file, made with the umask.
    umask(027);
    stat(top, &st);
    long dir_links = st.st_nlink;
    int fd = open(top, O_TMPFILE | O_RDWR, 0666);
    out("O_TMPFILE O_RDWR", fd >= 0 ? 0 : -1);
    status("unnamed", fd);
    shown("unnamed", fd);
    out("write", write(fd, "hello", 5));
    status("written", fd);
    stat(top, &st);
    printf("directory: links %+ld, entries %d\n", (long)st.st_nlink - dir_links, entries());
    // A name through AT_EMPTY_PATH.
    snprintf(path, sizeof path, "%s/named", top);
    out("linkat AT_EMPTY_PATH", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    status("named", fd);
    shown("named", fd);
    printf("directory: entries %d\n", entries());
    out("linkat AT_EMPTY_PATH again", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    snprintf(path, sizeof path, "%s/second", top);
    out("linkat AT_EMPTY_PATH second", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    status("twice named", fd);
    char b[8] = {0};
    snprintf(path, sizeof path, "%s/named", top);
    int r = open(path, O_RDONLY);
    out("read by its name", read(r, b, sizeof b));
    printf("read: %s\n", b);
    close(r);
    close(fd);
    // A name through its link in /proc, with O_WRONLY.
    umask(0);
    fd = open(top, O_TMPFILE | O_WRONLY, 0640);
    status("write only", fd);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    snprintf(path, sizeof path, "%s/by-proc", top);
    out("linkat its /proc link, no FOLLOW", linkat(AT_FDCWD, link, AT_FDCWD, path, 0));
    out("linkat its /proc link FOLLOW", linkat(AT_FDCWD, link, AT_FDCWD, path, AT_SYMLINK_FOLLOW));
    status("by /proc", fd);
    shown("by /proc", fd);
    out("unlink its name", unlink(path));
    status("name removed", fd);
    shown("name removed", fd);
    out("linkat it again", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    close(fd);
    // O_EXCL: never named.
    fd = open(top, O_TMPFILE | O_EXCL | O_RDWR, 0600);
    status("O_EXCL", fd);
    shown("O_EXCL", fd);
    snprintf(path, sizeof path, "%s/excl", top);
    out("linkat O_EXCL", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    out("linkat O_EXCL /proc", linkat(AT_FDCWD, link, AT_FDCWD, path, AT_SYMLINK_FOLLOW));
    close(fd);
    // A removed file, never a temporary one.
    snprintf(path, sizeof path, "%s/plain", top);
    fd = open(path, O_CREAT | O_RDWR, 0600);
    unlink(path);
    out("linkat a removed file", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
    close(fd);
    // Through io_uring: the same errors, a file with no name and its names.
    // A ring refused (seccomp, io_uring_disabled) says so and skips
    // only these rows.
    if (ring_start()) {
        printf("uring unavailable\n");
    } else {
        static const char *opens[] = {"uring openat", "uring openat2"};
        char what[96];
        for (int two = 0; two < 2; two++) {
            const char *call = opens[two];
            snprintf(what, sizeof what, "%s O_TMPFILE O_RDONLY", call);
            out(what, uring_open(two, AT_FDCWD, top, O_TMPFILE | O_RDONLY, 0600));
            snprintf(what, sizeof what, "%s O_TMPFILE O_CREAT", call);
            out(what, uring_open(two, AT_FDCWD, top, O_TMPFILE | O_CREAT | O_RDWR, 0600));
            snprintf(what, sizeof what, "%s __O_TMPFILE alone", call);
            out(what, uring_open(two, AT_FDCWD, top, 020000000 | O_RDWR, 0600));
            snprintf(path, sizeof path, "%s/file", top);
            close(open(path, O_CREAT | O_WRONLY, 0600));
            snprintf(what, sizeof what, "%s O_TMPFILE of a file", call);
            out(what, uring_open(two, AT_FDCWD, path, O_TMPFILE | O_RDWR, 0600));
            unlink(path);
            snprintf(what, sizeof what, "%s O_TMPFILE in /proc", call);
            out(what, uring_open(two, AT_FDCWD, "/proc", O_TMPFILE | O_RDWR, 0600));
            umask(022);
            fd = uring_open(two, AT_FDCWD, top, O_TMPFILE | O_RDWR, 0666);
            snprintf(what, sizeof what, "%s O_TMPFILE O_RDWR", call);
            out(what, fd >= 0 ? 0 : -1);
            status(what, fd);
            shown(what, fd);
            out("write", write(fd, "uring", 5));
            snprintf(path, sizeof path, "%s/uring-%d", top, two);
            snprintf(what, sizeof what, "%s: linkat AT_EMPTY_PATH", call);
            out(what, linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
            status(what, fd);
            shown(what, fd);
            close(fd);
        }
        // A name by IORING_OP_LINKAT, the worker linking with the submitter's
        // credentials; and not for a file made with O_EXCL.
        fd = uring_open(1, AT_FDCWD, top, O_TMPFILE | O_RDWR, 0600);
        snprintf(path, sizeof path, "%s/uring-linkat", top);
        out("uring linkat AT_EMPTY_PATH", uring_link(fd, path));
        status("uring linkat", fd);
        shown("uring linkat", fd);
        close(fd);
        fd = uring_open(0, AT_FDCWD, top, O_TMPFILE | O_EXCL | O_RDWR, 0600);
        snprintf(path, sizeof path, "%s/uring-excl", top);
        out("uring linkat O_EXCL", uring_link(fd, path));
        close(fd);
        printf("directory: entries %d\n", entries());
        umask(0);
    }
    // O_TMPFILE of a descriptor's directory, and a name taken.
    int dfd = open(top, O_DIRECTORY | O_RDONLY);
    fd = openat(dfd, ".", O_TMPFILE | O_RDWR, 0600);
    out("openat . O_TMPFILE", fd >= 0 ? 0 : -1);
    out("linkat to a name taken", linkat(fd, "", dfd, "named", AT_EMPTY_PATH));
    out("linkat relative", linkat(fd, "", dfd, "rel", AT_EMPTY_PATH));
    close(fd);
    close(dfd);
    // The credentials it was opened with: another's descriptor.
    if (getuid() == 0) {
        chmod(top, 0777);
        snprintf(path, sizeof path, "%s/closed", top);
        mkdir(path, 0755);
        fd = open(top, O_TMPFILE | O_RDWR, 0666);
        pid_t pid = fork();
        if (pid == 0) {
            setgroups(0, NULL);
            if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534))
                _exit(9);
            snprintf(path, sizeof path, "%s/theirs", top);
            out("nobody: linkat root's AT_EMPTY_PATH", linkat(fd, "", AT_FDCWD, path, AT_EMPTY_PATH));
            snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
            out("nobody: linkat root's /proc link", linkat(AT_FDCWD, link, AT_FDCWD, path, AT_SYMLINK_FOLLOW));
            int own = open(top, O_TMPFILE | O_RDWR, 0666);
            status("nobody's", own);
            snprintf(path, sizeof path, "%s/mine", top);
            out("nobody: linkat own AT_EMPTY_PATH", linkat(own, "", AT_FDCWD, path, AT_EMPTY_PATH));
            // Through io_uring: a directory it cannot write, and its own
            // file, opened by a worker with its credentials, which linkat
            // takes as its own.
            if (ring_start()) {
                printf("nobody: uring unavailable\n");
                _exit(0);
            }
            snprintf(path, sizeof path, "%s/closed", top);
            out("nobody: uring openat in a closed directory",
                uring_open(0, AT_FDCWD, path, O_TMPFILE | O_RDWR, 0600));
            out("nobody: uring openat2 in a closed directory",
                uring_open(1, AT_FDCWD, path, O_TMPFILE | O_RDWR, 0600));
            int by_ring = uring_open(0, AT_FDCWD, top, O_TMPFILE | O_RDWR, 0666);
            status("nobody's by io_uring", by_ring);
            snprintf(path, sizeof path, "%s/mine-by-ring", top);
            out("nobody: linkat own io_uring AT_EMPTY_PATH",
                linkat(by_ring, "", AT_FDCWD, path, AT_EMPTY_PATH));
            snprintf(path, sizeof path, "%s/theirs-by-ring", top);
            out("nobody: uring linkat root's", uring_link(fd, path));
            _exit(0);
        }
        int w;
        waitpid(pid, &w, 0);
        printf("child: %d\n", WEXITSTATUS(w));
        // Root with CAP_DAC_READ_SEARCH, a descriptor opened as nobody.
        pid = fork();
        if (pid == 0) {
            setgroups(0, NULL);
            if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 0))
                _exit(9);
            int theirs = open(top, O_TMPFILE | O_RDWR, 0666);
            if (setresuid(0, 0, 0))
                _exit(8);
            snprintf(path, sizeof path, "%s/as-root", top);
            out("root: linkat nobody's AT_EMPTY_PATH", linkat(theirs, "", AT_FDCWD, path, AT_EMPTY_PATH));
            _exit(0);
        }
        waitpid(pid, &w, 0);
        printf("child: %d\n", WEXITSTATUS(w));
        // As nobody: a thread shares the credentials, a child of fork has
        // its own.
        pid = fork();
        if (pid == 0) {
            setgroups(0, NULL);
            if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534))
                _exit(9);
            shared_fd = open(top, O_TMPFILE | O_RDWR, 0666);
            snprintf(shared_path, sizeof shared_path, "%s/by-thread", top);
            pthread_t t;
            void *r;
            pthread_create(&t, NULL, in_thread, NULL);
            pthread_join(t, &r);
            out("nobody: linkat from a thread", (long)r);
            int theirs = open(top, O_TMPFILE | O_RDWR, 0666);
            pid_t inner = fork();
            if (inner == 0) {
                snprintf(path, sizeof path, "%s/by-child", top);
                out("nobody: linkat from a child", linkat(theirs, "", AT_FDCWD, path, AT_EMPTY_PATH));
                _exit(0);
            }
            waitpid(inner, NULL, 0);
            snprintf(path, sizeof path, "%s/by-parent", top);
            out("nobody: linkat in the parent", linkat(theirs, "", AT_FDCWD, path, AT_EMPTY_PATH));
            _exit(0);
        }
        waitpid(pid, &w, 0);
        printf("child: %d\n", WEXITSTATUS(w));
        close(fd);
    }
    // Clean up.
    snprintf(path, sizeof path, "%s/closed", top);
    rmdir(path);
    DIR *d = opendir(top);
    struct dirent *e;
    while ((e = readdir(d)))
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
            snprintf(path, sizeof path, "%s/%s", top, e->d_name);
            unlink(path);
        }
    closedir(d);
    out("rmdir", rmdir(top));
    return 0;
}
