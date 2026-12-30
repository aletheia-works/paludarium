/* What access answers by the links to memory that is on no mount: a memfd by
   its descriptor's link and its mapping's, and the mappings of shared memory
   of no name, of /dev/zero and of System V. For root, a child and nobody. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAPPED 0x10000000ul
static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static void ask(const char *name, const char *path) {
    static const int modes[] = {F_OK, R_OK, W_OK, X_OK, R_OK | X_OK, W_OK | X_OK};
    printf("  %s:", name);
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
        long answer = syscall(SYS_faccessat2, AT_FDCWD, path, modes[i], 0);
        printf(" %d", answer < 0 ? -errno : 0);
    }
    struct stat st;
    if (stat(path, &st)) printf(" stat %d\n", -errno);
    else printf(" mode %o\n", (unsigned)st.st_mode);
}
static void asks(const char *of) {
    static const char *const names[] = {"fd/20", "fd/21", "map_files/10000000-10001000", "map_files/10002000-10003000",
                                        "map_files/10004000-10005000", "map_files/10006000-10007000", "map_files/10008000-10009000"};
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++) {
        char path[96];
        snprintf(path, sizeof path, "/proc/%s/%s", of, names[i]);
        ask(names[i], path);
    }
}
int main(void) {
    alarm(20);
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    static const unsigned modes[] = {0777, 0666};
    for (int i = 0; i < 2; i++) {
        int fd = memfd_create("held", 0);
        if (fd < 0 || dup2(fd, 20 + i) < 0 || fchmod(fd, modes[i]) || ftruncate(fd, 4096)) fail("memfd");
        if (mmap((void *)(MAPPED + 0x2000 * i), 4096, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) fail("map");
        close(fd);
    }
    /* Shared memory of no name, of /dev/zero and of System V. */
    if (mmap((void *)(MAPPED + 0x4000), 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) fail("shared");
    int zero = open("/dev/zero", O_RDWR);
    if (zero < 0 || mmap((void *)(MAPPED + 0x6000), 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, zero, 0) == MAP_FAILED) fail("zero");
    close(zero);
    int segment = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
    if (segment < 0) fail("segment");
    /* Removed whether or not it attached, so that none is left behind. */
    void *attached = shmat(segment, (void *)(MAPPED + 0x8000), 0);
    if (shmctl(segment, IPC_RMID, NULL) || attached == (void *)-1) fail("attach");
    char parent[16];
    snprintf(parent, sizeof parent, "%d", getpid());
    puts("root, its own");
    asks("self");
    fflush(stdout);
    for (int who = 0; who < 2; who++) {
        int pid = fork(), status;
        if (pid < 0) fail("fork");
        if (pid == 0) {
            if (who && (setgroups(0, NULL) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534))) fail("nobody");
            if (who && prctl(PR_SET_DUMPABLE, 1)) fail("dumpable");
            printf("%s, its own\n", who ? "nobody" : "a child");
            asks("self");
            printf("%s, the first one's\n", who ? "nobody" : "a child");
            asks(parent);
            fflush(stdout);
            _exit(0);
        }
        if (waitpid(pid, &status, 0) != pid || status) fail("a child");
    }
    puts("end");
    return 0;
}
