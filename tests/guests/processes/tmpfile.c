// O_TMPFILE: the open's own errors, a file with no name made with the
// umask, its link in /proc/self/fd, and the names linkat gives it through
// AT_EMPTY_PATH or that link: once, again, never with O_EXCL, and with
// AT_EMPTY_PATH only from the credentials it was opened with (a thread's,
// not a child's of fork) or with CAP_DAC_READ_SEARCH. As root, then as a user.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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
