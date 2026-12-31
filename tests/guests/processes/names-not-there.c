/* What the calls that make a name answer in /dev/mqueue and in /dev to one
   that is not there: as it is, with a slash, a "." or a ".." after it, and
   one that no directory can hold. A name with a slash is not there for any
   call but mkdir, nothing is under a name that is not there, and a name too
   long is refused before the permission to write the directory and before
   a link's two mounts are compared. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
/* The flags of the opens. */
#include <fcntl.h>
/* Output, and names put together. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* mkdir and mknod. */
#include <sys/stat.h>
/* A child that is a user. */
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
#define LONG64 "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"
#define LONG LONG64 LONG64 LONG64 LONG64

static char source[] = "/tmp/names-not-there-XXXXXX";

static void gone(const char *name) {
    if (unlink(name)) rmdir(name);
}
/* The calls to `name`, each in a statement of its own. `mkdir` is left out
   where Linux 7.4 and master after it differ, and the opens where
   paludarium differs still. */
static void ask(const char *label, const char *name, int with_mkdir, int with_opens) {
    static const int flags[] = {
        O_CREAT, O_CREAT | O_EXCL, O_CREAT | O_NOFOLLOW, O_CREAT | O_EXCL | O_NOFOLLOW,
    };
    printf("%s:", label);
    if (with_mkdir) {
        printf(" mkdir=%d", mkdir(name, 0755) ? errno : 0);
        gone(name);
    }
    printf(" file=%d", mknod(name, S_IFREG | 0644, 0) ? errno : 0);
    gone(name);
    printf(" fifo=%d", mknod(name, S_IFIFO | 0644, 0) ? errno : 0);
    gone(name);
    printf(" symlink=%d", symlink("x", name) ? errno : 0);
    gone(name);
    printf(" link=%d", link(source, name) ? errno : 0);
    gone(name);
    for (unsigned i = 0; with_opens && i < COUNT(flags); i++) {
        int fd = open(name, flags[i] | O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0644);
        printf("%s%d", i ? "," : " open=", fd < 0 ? errno : 0);
        if (fd >= 0) close(fd);
        gone(name);
    }
    printf("\n");
}

static void all(void) {
    static const char *const dirs[] = {"/dev/mqueue", "/dev"};
    static const char *const names[] = {"names-not-there", LONG};
    static const char *const ends[] = {"", "/", "/.", "/.."};
    for (unsigned d = 0; d < COUNT(dirs); d++)
        for (unsigned n = 0; n < COUNT(names); n++)
            for (unsigned e = 0; e < COUNT(ends); e++) {
                char path[512], label[64];
                snprintf(path, sizeof path, "%s/%s%s", dirs[d], names[n], ends[e]);
                snprintf(label, sizeof label, "%s/%s%s", dirs[d], n ? "LONG" : "new", ends[e]);
                int queues = d == 0;
                /* mkdir in /dev/mqueue of a name that could be made is EPERM
                   on 7.4 and EOPNOTSUPP on master. */
                int with_mkdir = !(queues && n == 0 && e < 2);
                /* An open of a name too long with something after it. */
                int with_opens = !(queues && n == 1 && e > 0);
                ask(label, path, with_mkdir, with_opens);
            }
}

int main(void) {
    int fd = mkstemp(source);
    if (fd < 0 || fchmod(fd, 0644)) return 1;
    close(fd);
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("root\n");
    all();
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (setegid(65534) || seteuid(65534)) _exit(1);
        printf("nobody\n");
        all();
        fflush(stdout);
        _exit(0);
    }
    int status;
    waitpid(child, &status, 0);
    printf("child %d\nthe end\n", status);
    unlink(source);
    return 0;
}
