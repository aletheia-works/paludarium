/* What the calls that make a name answer to one that is there, or that no
   walk finds, on file systems that make some kinds of files and not others:
   whether the name is there comes before whether its directory can make it.
   Names that could be made are left to other cases, as what 7.4 answers to
   them differs from master after it. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
/* The flags of the opens. */
#include <fcntl.h>
/* Mounts of its own. */
#include <sched.h>
#include <sys/mount.h>
/* Output, and names put together. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* mkdir and mknod. */
#include <sys/stat.h>
/* A pinned map. */
#include <sys/syscall.h>
/* A child that is a user. */
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static char base[] = "/tmp/names-there-XXXXXX";
static char source[64];

/* The seven calls to `name`, each on a line of its own statement: C leaves
   the order of a call's arguments open. */
static void ask(const char *label, const char *name) {
    static const int flags[] = {
        O_CREAT, O_CREAT | O_EXCL, O_CREAT | O_NOFOLLOW, O_CREAT | O_EXCL | O_NOFOLLOW,
    };
    printf("%s:", label);
    printf(" mkdir=%d", mkdir(name, 0755) ? errno : 0);
    printf(" file=%d", mknod(name, S_IFREG | 0644, 0) ? errno : 0);
    printf(" fifo=%d", mknod(name, S_IFIFO | 0644, 0) ? errno : 0);
    printf(" symlink=%d", symlink("x", name) ? errno : 0);
    printf(" link=%d", link(source, name) ? errno : 0);
    printf(" open");
    for (unsigned i = 0; i < COUNT(flags); i++) {
        int fd = open(name, flags[i] | O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC, 0644);
        printf("%c%d", i ? ',' : '=', fd < 0 ? errno : 0);
        if (fd >= 0) close(fd);
    }
    printf("\n");
}

struct place {
    const char *dir;
    /* What is there, up to the first NULL. */
    const char *names[8];
};
static const struct place places[] = {
    {"/sys", {"", "kernel", "devices/system/cpu", "devices/system/cpu/online"}},
    {"/dev/pts", {"", "ptmx"}},
    {"/dev/mqueue", {""}},
    {"/proc", {"", "self", "sys", "uptime", "self/comm", "sys/kernel", "sys/kernel/ostype", "self/fd"}},
    {"/dev", {"", "null", "fd", "pts", "stdin"}},
};

/* Each name as it is, and what is written after it. */
static void there(const char *dir, const char *name) {
    static const char *const ends[] = {"", "/", "/.", "/.."};
    for (unsigned i = 0; i < COUNT(ends); i++) {
        char path[256];
        snprintf(path, sizeof path, "%s%s%s%s", dir, *name ? "/" : "", name, ends[i]);
        ask(strncmp(path, base, strlen(base)) ? path : path + strlen(base) + 1, path);
    }
}

static int all(void) {
    for (unsigned i = 0; i < COUNT(places); i++)
        for (unsigned k = 0; k < 8 && places[i].names[k]; k++) there(places[i].dir, places[i].names[k]);
    /* Files, directories and links of a BPF file system and of the
       directory that holds it. */
    static const char *const dirs[] = {"bpf", "plain"};
    static const char *const names[] = {"", "file", "dir", "to-file", "to-dir", "to-none", "to-below"};
    for (unsigned i = 0; i < 2; i++)
        for (unsigned k = 0; k < COUNT(names); k++) {
            char dir[64];
            snprintf(dir, sizeof dir, "%s/%s", base, dirs[i]);
            there(dir, names[k]);
        }
    return 0;
}

int main(void) {
    /* BPF_MAP_CREATE of an array of one 8-byte value. */
    unsigned map[16] = {2, 4, 8, 1};
    if (!mkdtemp(base) || chmod(base, 0755) || chdir(base)) return 1;
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 2;
    if (mkdir("bpf", 0755) || mkdir("plain", 0755) || mount("bpf", "bpf", "bpf", 0, "mode=755")) return 3;
    snprintf(source, sizeof source, "%s/source", base);
    close(open(source, O_CREAT | O_WRONLY, 0644));
    close(open("plain/file", O_CREAT | O_WRONLY, 0644));
    int fd = (int)syscall(SYS_bpf, 0, map, sizeof map);
    /* BPF_OBJ_PIN: the path, then the descriptor. */
    unsigned long pin[2] = {(unsigned long)"bpf/file", (unsigned)fd};
    if (fd < 0 || syscall(SYS_bpf, 6, pin, sizeof pin)) return 4;
    for (unsigned i = 0; i < 2; i++) {
        if (chdir(i ? "../plain" : "bpf")) return 5;
        if (mkdir("dir", 0755) || symlink("file", "to-file") || symlink("dir", "to-dir")) return 6;
        /* To names that nothing could make. */
        if (symlink("none/below", "to-none") || symlink("file/below", "to-below")) return 7;
    }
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
    chdir(base);
    umount2("bpf", MNT_DETACH);
    const char *made[] = {"plain/to-file", "plain/to-dir", "plain/to-none", "plain/to-below", "plain/file", "source"};
    for (unsigned i = 0; i < COUNT(made); i++) unlink(made[i]);
    rmdir("plain/dir");
    rmdir("plain");
    rmdir("bpf");
    chdir("/");
    rmdir(base);
    return 0;
}
