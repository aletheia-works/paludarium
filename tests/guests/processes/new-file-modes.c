// The mode and group of what each call makes: in a directory with the
// set-group-ID bit and in one without, by root, by a user of the directory's
// group and by one outside it, under three umasks.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define GROUP 1012
#define USER 65534

static void need(int good, int line) {
    if (good) return;
    fflush(stdout);
    fprintf(stderr, "cut short: line %d: %s\n", line, strerror(errno));
    exit(1);
}
#define NEED(x) need((x), __LINE__)

static const char *const ways[] = {"open", "openat2", "by a link", "unnamed", "file", "no type", "fifo", "socket", "mkdir"};
#define WAYS (sizeof ways / sizeof *ways)

// Makes one thing by `way`, tells its mode and group, and takes it away.
static void one(unsigned way, mode_t mode) {
    struct {
        uint64_t flags, mode, resolve;
    } how = {O_CREAT | O_WRONLY, mode, 0};
    struct stat st;
    int fd = -1, made = 0;
    errno = 0;
    switch (way) {
    case 0: made = fd = open("new", O_CREAT | O_EXCL | O_WRONLY, mode); break;
    case 1: made = fd = (int)syscall(SYS_openat2, AT_FDCWD, "new", &how, sizeof how); break;
    case 2: made = fd = open("../link", O_CREAT | O_WRONLY, mode); break;
    case 3: made = fd = open(".", O_TMPFILE | O_WRONLY, mode); break;
    case 4: made = mknod("new", S_IFREG | mode, 0); break;
    case 5: made = mknod("new", mode, 0); break;
    case 6: made = mknod("new", S_IFIFO | mode, 0); break;
    case 7: made = mknod("new", S_IFSOCK | mode, 0); break;
    default: made = mkdir("new", mode);
    }
    if (made < 0) {
        printf(" %s=error %d", ways[way], errno);
        return;
    }
    NEED(!(fd >= 0 ? fstat(fd, &st) : stat("new", &st)));
    printf(" %s=%o:%s", ways[way], st.st_mode & 07777, st.st_gid == GROUP ? "directory's" : "own");
    if (fd >= 0) close(fd);
    if (way == 8)
        NEED(!rmdir("new"));
    else if (way != 3)
        NEED(!unlink("new"));
}

int main(void) {
    static const char *const callers[] = {"root", "member", "outsider"};
    static const mode_t dirs[] = {02777, 0777}, masks[] = {0, 010, 022};
    static const mode_t modes[] = {02775, 02765, 02711, 06755, 02010, 0775, 04755, 07775};
    char top[] = "/tmp/new-file-modes-XXXXXX";
    setvbuf(stdout, NULL, _IOLBF, 1 << 12);
    NEED(mkdtemp(top) && !chmod(top, 0755) && !chdir(top));
    // Dangling until the open makes what it names.
    NEED(!mkdir("in", 0777) && !symlink("in/new", "link"));
    for (int d = 0; d < 2; d++) {
        NEED(!chown("in", 0, GROUP) && !chmod("in", dirs[d]));
        for (int who = 0; who < 3; who++) {
            fflush(stdout);
            pid_t pid = fork();
            NEED(pid >= 0);
            if (!pid) {
                gid_t group = GROUP;
                NEED(!chdir("in"));
                if (who)
                    NEED(!setgroups(who == 1, &group) && !setresgid(USER, USER, USER) && !setresuid(USER, USER, USER));
                for (int m = 0; m < 3; m++)
                    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
                        umask(masks[m]);
                        printf("in %o, %s, umask %o, %o:", dirs[d], callers[who], masks[m], modes[i]);
                        for (unsigned way = 0; way < WAYS; way++) one(way, modes[i]);
                        printf("\n");
                    }
                fflush(stdout);
                _exit(0);
            }
            int status;
            NEED(waitpid(pid, &status, 0) == pid && !status);
        }
    }
    NEED(!unlink("link") && !rmdir("in") && !chdir("/") && !rmdir(top));
    printf("done\n");
    return 0;
}
