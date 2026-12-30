/* What access answers by the exe link of a process as the mount its program
   was run from changes: remounted, covered by another mount, in another mount
   namespace than the program's process, and detached; and of a program run
   by a descriptor (by its link, by the descriptor itself that was opened
   through a symbolic link, and as the interpreter a script names by the
   link), whose path leads to another mount by then. For root and for nobody,
   a process's own link and another's. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#define PLACE "/tmp/exe-mounts"
#define BESIDE "/tmp/exe-beside"
enum { NEXT = 23, ANSWER, LED = 30, HOLDERS = 6 };

static void fail(const char *what) {
    fflush(stdout);
    fprintf(stderr, "cut short: %s: %s\n", what, strerror(errno));
    exit(1);
}
static void ask(const char *name, const char *path, int flags) {
    static const int modes[] = {F_OK, R_OK, W_OK, X_OK, R_OK | X_OK, W_OK | X_OK};
    printf("  %s:", name);
    for (unsigned i = 0; i < sizeof modes / sizeof *modes; i++) {
        long answer = syscall(SYS_faccessat2, AT_FDCWD, path, modes[i], flags);
        printf(" %d", answer < 0 ? -errno : 0);
    }
    puts("");
}
static void ask_exe(const char *of) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%s/exe", of);
    ask("exe", path, 0);
    ask("the link", path, AT_SYMLINK_NOFOLLOW);
}
/* Runs the asking as root and as nobody. */
static void as_both(const char *who, const char *of) {
    printf(" %s, root\n", who);
    ask_exe(of);
    fflush(stdout);
    int pid = fork(), status;
    if (pid < 0) fail("fork");
    if (pid == 0) {
        if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) fail("nobody");
        if (prctl(PR_SET_DUMPABLE, 1)) fail("dumpable");
        printf(" %s, nobody\n", who);
        ask_exe(of);
        fflush(stdout);
        _exit(0);
    }
    if (waitpid(pid, &status, 0) != pid || status) fail("nobody's");
}
/* A process whose program is on the place: `kind` h stays in the namespace
   it was run in, a takes a copy of the mounts, o takes one and makes its own
   copy of the place run nothing and read-only. Asks of its own at each byte. */
static int holder(const char *kind) {
    alarm(30);
    if (*kind != 'h' && unshare(CLONE_NEWNS)) fail("a holder's namespace");
    if (*kind == 'o' && mount(NULL, PLACE, NULL, MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_RDONLY, NULL)) fail("a holder's remount");
    char byte;
    if (write(ANSWER, "x", 1) != 1) return 1;
    while (read(NEXT, &byte, 1) == 1) {
        as_both("its own", "self");
        fflush(stdout);
        if (write(ANSWER, "x", 1) != 1) return 1;
    }
    return 0;
}
static void copy_program(void) {
    int from = open("/proc/self/exe", O_RDONLY), to = open(PLACE "/program", O_CREAT | O_EXCL | O_WRONLY, 0755);
    char bytes[4096];
    ssize_t got;
    if (from < 0 || to < 0) fail("program");
    while ((got = read(from, bytes, sizeof bytes)) > 0)
        if (write(to, bytes, got) != got) fail("write");
    if (got) fail("read");
    close(from);
    close(to);
}
static int next[HOLDERS][2], answers[HOLDERS][2];
static pid_t held[HOLDERS];
static void scene(const char *name) {
    static const char *const who[HOLDERS] = {"another's", "another's in a copy of the mounts", "another's whose own copy runs nothing", "another's run by a link",
                                             "another's run by a descriptor", "another's run by a script"};
    char byte;
    printf("%s\n", name);
    for (int j = 0; j < HOLDERS; j++) {
        char of[16];
        snprintf(of, sizeof of, "%d", held[j]);
        as_both(who[j], of);
        fflush(stdout);
        if (write(next[j][1], "x", 1) != 1 || read(answers[j][0], &byte, 1) != 1) fail("a turn");
    }
}
static void remount(unsigned long flags) {
    if (mount(NULL, PLACE, NULL, MS_REMOUNT | flags, NULL)) fail("remount");
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    if (argc == 3 && !strcmp(argv[1], "hold")) return holder(argv[2]);
    alarm(30);
    umask(0);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) fail("namespace");
    if (mount("tmpfs", "/tmp", "tmpfs", 0, "mode=755") || mkdir(PLACE, 0755)) fail("tmp");
    if (mount("tmpfs", PLACE, "tmpfs", 0, "mode=755")) fail("place");
    copy_program();
    int script = open(PLACE "/here-script", O_CREAT | O_EXCL | O_WRONLY, 0755);
    static const char line[] = "#!/proc/self/fd/30 hold\n";
    if (script < 0 || write(script, line, sizeof line - 1) != sizeof line - 1 || close(script)) fail("script");
    char byte;
    for (int i = 0; i < HOLDERS; i++) {
        if (pipe2(next[i], O_CLOEXEC) || pipe2(answers[i], O_CLOEXEC)) fail("pipe");
        held[i] = fork();
        if (held[i] < 0) fail("fork");
        if (held[i] == 0) {
            if (dup2(next[i][0], NEXT) < 0 || dup2(answers[i][1], ANSWER) < 0) fail("dup2");
            if (i >= 3) {
                /* Opened on a mount beside the place, which a read-only one
                   then covers: the descriptor leads to the file that was
                   opened. */
                char beside[40], program[64];
                snprintf(beside, sizeof beside, BESIDE "-%d", i);
                snprintf(program, sizeof program, "%s/program", beside);
                if (mkdir(beside, 0755) || mount(PLACE, beside, NULL, MS_BIND, NULL)) fail("beside");
                if (i == 4 && symlink(program, "/tmp/exe-link")) fail("symlink");
                int opened = open(i == 4 ? "/tmp/exe-link" : program, O_RDONLY);
                if (opened < 0 || dup2(opened, LED) < 0 || close(opened)) fail("open beside");
                if (mount(PLACE, beside, NULL, MS_BIND, NULL)) fail("a cover");
                if (mount(NULL, beside, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)) fail("a read-only cover");
                if (i == 3) execl("/proc/self/fd/30", "program", "hold", "here", NULL);
                if (i == 4) {
                    char *const arguments[] = {"program", "hold", "here", NULL};
                    syscall(SYS_execveat, LED, "", arguments, environ, AT_EMPTY_PATH);
                }
                /* The script is run by a name that begins as "here" does,
                   which is what its interpreter is told to hold as. */
                if (i == 5 && !chdir(PLACE)) execl("here-script", "here-script", NULL);
                fail("exec by a descriptor");
            }
            execl(PLACE "/program", "program", "hold", i == 0 ? "here" : i == 1 ? "apart" : "own", NULL);
            fail("exec");
        }
        close(next[i][0]);
        close(answers[i][1]);
        if (read(answers[i][0], &byte, 1) != 1) fail("a holder");
    }
    scene("plain");
    remount(MS_BIND | MS_NOEXEC);
    scene("runs nothing");
    remount(MS_BIND | MS_RDONLY);
    scene("read-only");
    remount(MS_BIND | MS_NOEXEC | MS_RDONLY);
    scene("both");
    if (mount("tmpfs", PLACE, "tmpfs", 0, "mode=755")) fail("cover");
    scene("both, below a plain mount");
    if (umount(PLACE)) fail("uncover");
    remount(MS_BIND);
    if (mount("tmpfs", PLACE, "tmpfs", MS_NOEXEC | MS_RDONLY, "mode=755")) fail("cover");
    scene("plain, below a mount that is both");
    if (umount(PLACE)) fail("uncover");
    remount(MS_RDONLY);
    scene("a read-only file system");
    remount(0);
    remount(MS_BIND | MS_NOEXEC | MS_RDONLY);
    if (umount2(PLACE, MNT_DETACH)) fail("detach");
    scene("both, detached");
    for (int j = 0; j < HOLDERS; j++) {
        int status;
        close(next[j][1]);
        if (waitpid(held[j], &status, 0) != held[j] || status) fail("the end of a holder");
    }
    puts("end");
    return 0;
}
