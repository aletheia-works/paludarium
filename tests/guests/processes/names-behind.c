/* What the calls that make a name answer when a directory on the way to it
   may not be searched: the way is asked first, whatever is behind it. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
/* The flags of the opens. */
#include <fcntl.h>
/* A queue that is there. */
#include <mqueue.h>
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
#define QUEUE "names-behind-queue"

static char closed[] = "/tmp/names-behind-XXXXXX";
static char source[64];
static int closed_fd;

/* The calls to `name` from `dir`, each in a statement of its own. */
static void ask(const char *label, int dir, const char *name) {
    static const int flags[] = {O_CREAT, O_CREAT | O_EXCL, 0};
    printf("%s:", label);
    printf(" mkdir=%d", mkdirat(dir, name, 0755) ? errno : 0);
    printf(" file=%d", mknodat(dir, name, S_IFREG | 0644, 0) ? errno : 0);
    printf(" fifo=%d", mknodat(dir, name, S_IFIFO | 0644, 0) ? errno : 0);
    printf(" symlink=%d", symlinkat("x", dir, name) ? errno : 0);
    printf(" link=%d", linkat(AT_FDCWD, source, dir, name, 0) ? errno : 0);
    for (unsigned i = 0; i < COUNT(flags); i++) {
        int fd = openat(dir, name, flags[i] | O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0644);
        printf("%s%d", i ? "," : " open=", fd < 0 ? errno : 0);
        if (fd >= 0) close(fd);
    }
    printf("\n");
}

/* A link's old name that is not there comes before the new name's way,
   and a link that is there is the name, with a slash after it too, though
   it leads behind the closed directory. */
static void others(void) {
    static const char *const olds[] = {"-missing", "-file/x", NULL};
    static const char *const news[] = {"x", "plain/x", "dev/x"};
    for (unsigned o = 0; o < COUNT(olds); o++)
        for (unsigned n = 0; n < COUNT(news); n++) {
            char old[128], new[128];
            snprintf(old, sizeof old, "%s%s", closed, olds[o] ? olds[o] : "");
            snprintf(new, sizeof new, "%s/%s", closed, news[n]);
            printf("old %u to %s: %d\n", o, news[n], link(olds[o] ? old : "/proc/missing", new) ? errno : 0);
        }
    static const char *const ends[] = {"", "/"};
    for (unsigned e = 0; e < COUNT(ends); e++) {
        char name[128];
        snprintf(name, sizeof name, "%s-link%s", closed, ends[e]);
        printf("a link%s: link=%d", ends[e], link(source, name) ? errno : 0);
        printf(" mkdir=%d\n", mkdir(name, 0755) ? errno : 0);
    }
    /* The same link through the working directory's own link. */
    char name[128];
    snprintf(name, sizeof name, "/proc/self/cwd/%s-link/", closed + sizeof "/tmp/" - 1);
    printf("from here: %d", chdir("/tmp") ? errno : 0);
    printf(" link=%d", link(source, name) ? errno : 0);
    printf(" mkdir=%d\n", mkdir(name, 0755) ? errno : 0);
    /* And a new name so written, behind the closed directory. */
    snprintf(name, sizeof name, "/proc/self/cwd/%s/dev/new/", closed + sizeof "/tmp/" - 1);
    printf("from here, behind: mkdir=%d", mkdir(name, 0755) ? errno : 0);
    printf(" file=%d", mknod(name, S_IFREG | 0644, 0) ? errno : 0);
    printf(" fifo=%d", mknod(name, S_IFIFO | 0644, 0) ? errno : 0);
    printf(" symlink=%d\n", symlink("x", name) ? errno : 0);
}

static void all(void) {
    static const char *const links[] = {"dev", "queues", "proc", "plain"};
    static const char *const names[] = {"null", QUEUE, "self", "new", "new/", LONG};
    static const char *const shown[] = {"null", "queue", "self", "new", "new/", "LONG"};
    for (unsigned l = 0; l < COUNT(links); l++)
        for (unsigned n = 0; n < COUNT(names); n++) {
            char path[512], label[64];
            snprintf(path, sizeof path, "%s/%s/%s", closed, links[l], names[n]);
            snprintf(label, sizeof label, "%s/%s", links[l], shown[n]);
            ask(label, AT_FDCWD, path);
            snprintf(path, sizeof path, "%s/%s", links[l], names[n]);
            snprintf(label, sizeof label, "from it, %s/%s", links[l], shown[n]);
            ask(label, closed_fd, path);
        }
}

int main(void) {
    char name[128];
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (!mkdtemp(closed)) return 1;
    snprintf(source, sizeof source, "%s-file", closed);
    int fd = open(source, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    if (fd < 0) return 1;
    close(fd);
    mqd_t queue = mq_open("/" QUEUE, O_CREAT | O_RDONLY, 0644, NULL);
    printf("queue %d\n", queue == (mqd_t)-1 ? errno : 0);
    snprintf(name, sizeof name, "%s/dev", closed);
    if (symlink("/dev", name)) return 1;
    snprintf(name, sizeof name, "%s/queues", closed);
    if (symlink("/dev/mqueue", name)) return 1;
    snprintf(name, sizeof name, "%s/proc", closed);
    if (symlink("/proc", name)) return 1;
    snprintf(name, sizeof name, "%s/plain", closed);
    if (mkdir(name, 0777) || chmod(name, 0777)) return 1;
    char behind[128];
    snprintf(behind, sizeof behind, "%s/x", closed);
    snprintf(name, sizeof name, "%s-link", closed);
    if (symlink(behind, name)) return 1;
    closed_fd = open(closed, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (closed_fd < 0) return 1;
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        if (setegid(65534) || seteuid(65534)) _exit(1);
        all();
        others();
        fflush(stdout);
        _exit(0);
    }
    int status = -1;
    waitpid(child, &status, 0);
    printf("child %d\n", status);
    /* Nothing was made. */
    static const char *const made[] = {"/dev/new", "/dev/mqueue/new", "/proc/new"};
    for (unsigned i = 0; i < COUNT(made); i++)
        printf("made %u: %d\n", i, access(made[i], F_OK) ? errno : 0);
    mq_unlink("/" QUEUE);
    snprintf(name, sizeof name, "%s/plain", closed);
    rmdir(name);
    snprintf(name, sizeof name, "%s/dev", closed);
    unlink(name);
    snprintf(name, sizeof name, "%s/queues", closed);
    unlink(name);
    snprintf(name, sizeof name, "%s/proc", closed);
    unlink(name);
    rmdir(closed);
    snprintf(name, sizeof name, "%s-link", closed);
    unlink(name);
    unlink(source);
    printf("the end\n");
    return 0;
}
