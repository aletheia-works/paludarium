/* O_EMPTYPATH under a new root: a file opened again by its descriptor is
 * the file the descriptor holds, so its link in /proc/self/fd reads as the
 * original's, from the reader's root for a file under it and from the
 * machine's root for one outside it (Linux's d_path). Root makes the root
 * and binds /proc into it, in a mount namespace of its own. Linux 7.0 has
 * no O_EMPTYPATH, so its opens fail there. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define O_EMPTYPATH_FLAG (1 << 26)

static char base[64];

/* The link of descriptor `fd`, with the test's own directory as <base>. */
static void show(const char *what, int fd) {
    if (fd < 0) {
        printf("%s: errno %d\n", what, errno);
        return;
    }
    char name[64], text[256];
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(name, text, sizeof text - 1);
    if (n < 0) {
        printf("%s: readlink errno %d\n", what, errno);
        return;
    }
    text[n] = 0;
    size_t len = strlen(base);
    if (strncmp(text, base, len) == 0) {
        printf("%s: <base>%s\n", what, text + len);
    } else {
        printf("%s: %s\n", what, text);
    }
}

static int jailed(int inside, int outside) {
    char root[96];
    snprintf(root, sizeof root, "%s/r", base);
    if (chdir(root) || chroot(".")) return 2;
    show("inside held", inside);
    show("inside again", openat(inside, "", O_RDONLY | O_EMPTYPATH_FLAG));
    show("inside path", openat(inside, "", O_PATH | O_EMPTYPATH_FLAG));
    show("outside held", outside);
    show("outside again", openat(outside, "", O_RDONLY | O_EMPTYPATH_FLAG));
    show("outside path", openat(outside, "", O_PATH | O_EMPTYPATH_FLAG));
    show("cwd", openat(AT_FDCWD, "", O_DIRECTORY | O_EMPTYPATH_FLAG));
    fflush(stdout);
    return 0;
}

int main(void) {
    snprintf(base, sizeof base, "/tmp/open-emptypath-chroot-%d", (int)getpid());
    char root[96], proc[96], inside[96], outside[96];
    snprintf(root, sizeof root, "%s/r", base);
    snprintf(proc, sizeof proc, "%s/r/proc", base);
    snprintf(inside, sizeof inside, "%s/r/in", base);
    snprintf(outside, sizeof outside, "%s/out", base);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 80;
    if (mkdir(base, 0755) || mkdir(root, 0755) || mkdir(proc, 0755)) return 81;
    if (mount("/proc", proc, NULL, MS_BIND | MS_REC, NULL)) return 82;
    int made = open(inside, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (made < 0 || close(made)) return 83;
    made = open(outside, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (made < 0 || close(made)) return 84;
    int held_inside = open(inside, O_PATH);
    int held_outside = open(outside, O_PATH);
    if (held_inside < 0 || held_outside < 0) return 85;
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) _exit(jailed(held_inside, held_outside));
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child) return 86;
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    printf("jailed: exit %d\n", code);
    umount2(proc, MNT_DETACH);
    unlink(inside);
    unlink(outside);
    rmdir(proc);
    rmdir(root);
    rmdir(base);
    return 0;
}
