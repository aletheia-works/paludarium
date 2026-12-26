/* What an open that may make its file answers when its last name is a
   symbolic link: the file is made where the link leads, so the mount there,
   its directory's permission and Landlock's rules for it decide, and not the
   link's own. Each row has the links of a BPF file system and of a plain
   directory, and then the name they lead to itself. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
/* The flags of the opens. */
#include <fcntl.h>
/* Mounts of its own. */
#include <sched.h>
#include <sys/mount.h>
/* Output, and names put together. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* Landlock, whose rules take no way back. */
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
/* A child for each caller. */
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static char base[] = "/tmp/links-to-make-XXXXXX";
static const char *const from[] = {"bpf", "plain"};
/* Where the links lead: writable, a read-only mount, a read-only bind mount
   of the writable one, and a directory only root may write. */
static const char *const to[] = {"rw", "ro", "bound", "closed"};
/* What they name there. */
static const char *const ends[] = {
    "new", "new/", "new/.", "new/..", "none/new", "file", "file/", "file/new", "dir", "dir/", "dir/new", "to-new", "to-ro",
};

/* The opens of one link, each with what is there after it, which goes. */
static void ask(const char *link, const char *made) {
    static const int flags[] = {
        O_CREAT, O_CREAT | O_WRONLY, O_CREAT | O_RDWR | O_TRUNC, O_CREAT | O_EXCL, O_CREAT | O_NOFOLLOW, O_WRONLY,
    };
    for (unsigned i = 0; i < COUNT(flags); i++) {
        int fd = open(link, flags[i] | O_CLOEXEC, 0644);
        printf(" %d", fd < 0 ? errno : 0);
        if (fd >= 0) close(fd);
        struct stat stat;
        if (!lstat(made, &stat)) {
            printf("+");
            unlink(made);
        }
    }
}

static void all(const char *who, const char *root) {
    printf("%s\n", who);
    for (unsigned t = 0; t < COUNT(to); t++)
        for (unsigned e = 0; e < COUNT(ends); e++) {
            char made[128];
            snprintf(made, sizeof made, "%s/%s/%s", root, to[t], strcmp(ends[e], "dir/new") ? "new" : "dir/new");
            printf("%s/%s:", to[t], ends[e]);
            for (unsigned f = 0; f < COUNT(from); f++) {
                char link[128];
                snprintf(link, sizeof link, "%s/%s/%u-%u", root, from[f], t, e);
                printf("%s", f ? " |" : "");
                ask(link, made);
            }
            char itself[128];
            snprintf(itself, sizeof itself, "%s/%s/%s", root, to[t], ends[e]);
            printf(" |");
            ask(itself, made);
            printf("\n");
        }
}

enum { READ_FILE = 1 << 2, WRITE_FILE = 1 << 1, MAKE_REG = 1 << 8 };

/* Handles `handled`, and allows `allowed` below `dir`, if any. */
static int rules(uint64_t handled, uint64_t allowed, const char *dir) {
    int fd = (int)syscall(444, &handled, sizeof handled, 0);
    if (fd < 0) return 1;
    if (dir) {
        struct __attribute__((packed)) {
            uint64_t allowed;
            int fd;
        } rule = {allowed, open(dir, O_PATH | O_CLOEXEC)};
        if (rule.fd < 0 || syscall(445, fd, 1, &rule, 0)) return 2;
        close(rule.fd);
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || syscall(446, fd, 0)) return 3;
    close(fd);
    return 0;
}

static int caller(unsigned who) {
    char dir[64];
    snprintf(dir, sizeof dir, "%s/%s", base, who == 3 ? "bpf" : who == 4 ? "plain" : "rw");
    switch (who) {
    case 0: all("root", base); return 0;
    case 1:
        if (setegid(65534) || seteuid(65534)) return 1;
        all("nobody", base);
        return 0;
    case 2:
        if (rules(MAKE_REG, 0, NULL)) return 2;
        all("no file to make", base);
        return 0;
    case 3:
    case 4:
    case 5:
        if (rules(MAKE_REG, MAKE_REG, dir)) return 3;
        all(who == 3 ? "files to make by the links of bpf" : who == 4 ? "files to make by the plain links" : "files to make where they lead", base);
        return 0;
    case 6:
        if (rules(MAKE_REG | READ_FILE | WRITE_FILE, MAKE_REG | READ_FILE, base)) return 4;
        all("files to make and read", base);
        return 0;
    default:
        /* The links are absolute, so they lead nowhere from this root but
           through the directory made for it. */
        if (chroot(base) || chdir("/")) return 5;
        all("another root", "");
        return 0;
    }
}

int main(void) {
    if (!mkdtemp(base) || chmod(base, 0755) || chdir(base)) return 1;
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 2;
    if (mount("links", base, "tmpfs", 0, "mode=755") || chdir(base)) return 3;
    for (unsigned i = 0; i < COUNT(from); i++) mkdir(from[i], 0755);
    for (unsigned i = 0; i < COUNT(to); i++) mkdir(to[i], 0755);
    if (mount("bpf", "bpf", "bpf", 0, "mode=755") || mount("ro", "ro", "tmpfs", 0, "mode=777")) return 4;
    chmod("rw", 0777);
    for (unsigned i = 0; i < COUNT(to); i++) {
        if (!strcmp(to[i], "bound") || chdir(to[i])) continue;
        close(open("file", O_CREAT | O_WRONLY, 0666));
        chmod("file", 0666);
        mkdir("dir", 0777);
        chmod("dir", 0777);
        if (symlink("new", "to-new") || symlink("../ro/new", "to-ro")) return 5;
        if (chdir(base)) return 6;
    }
    if (mount("rw", "bound", NULL, MS_BIND, NULL)) return 7;
    if (mount(NULL, "bound", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)) return 8;
    if (mount(NULL, "ro", NULL, MS_REMOUNT | MS_RDONLY, NULL)) return 9;
    /* The base from its own root: the links are read there too. */
    char inner[64];
    snprintf(inner, sizeof inner, ".%s", base);
    if (mkdir("tmp", 0755) || symlink("..", inner + 2)) return 10;
    for (unsigned f = 0; f < COUNT(from); f++)
        for (unsigned t = 0; t < COUNT(to); t++)
            for (unsigned e = 0; e < COUNT(ends); e++) {
                char text[128], name[32];
                snprintf(text, sizeof text, "%s/%s/%s", base, to[t], ends[e]);
                snprintf(name, sizeof name, "%s/%u-%u", from[f], t, e);
                if (symlink(text, name)) return 11;
            }
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (unsigned who = 0; who < 8; who++) {
        fflush(stdout);
        pid_t child = fork();
        if (!child) {
            umask(0);
            int failed = caller(who);
            fflush(stdout);
            _exit(failed);
        }
        int status;
        waitpid(child, &status, 0);
        printf("caller %u: %d\n", who, status);
    }
    printf("the end\n");
    chdir("/");
    umount2(base, MNT_DETACH);
    rmdir(base);
    return 0;
}
