/* Which error an execve gives when more than one thing is wrong with its
   strings: every order of a string that is fine, one with a bad pointer, one
   that is too long and so on, in the arguments and in the environment; the
   vectors themselves, of a script too; and what an inotify watch of the
   program has seen by then. The program is a file of no known format, so an
   execve whose strings are all taken is ENOEXEC and this process goes on. */
#define _GNU_SOURCE
/* The errors asked for. */
#include <errno.h>
#include <fcntl.h>
/* Output, and the strings put together. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

enum { PAGE = 4096, MAX = 32 * PAGE };

static char base[] = "/tmp/exec-strings-XXXXXX", program[64], closed[64], absent[64], script[64], lost[64];
/* A string for each letter: g is fine, b has a bad pointer, l is one byte too
   long, m is too long and then runs into no page, u runs into no page while it
   is short enough, x is fine but two of them are too many. */
static const char letters[] = "gblmux";
static char *strings[6];

/* `size` bytes that end where no page is. */
static char *before_nothing(size_t size) {
    size_t whole = (size + PAGE - 1) / PAGE * PAGE;
    char *at = mmap(0, whole + PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memset(at, 's', whole);
    mprotect(at + whole, PAGE, PROT_NONE);
    return at + whole - size;
}

static int run(const char *path, char *const *argv, char *const *envp) {
    execve(path, argv, envp);
    return errno;
}

static char *of(char letter) { return strings[strchr(letters, letter) - letters]; }

/* The error with these arguments and this environment. */
static int with(const char *path, const char *arguments, const char *environment) {
    char *argv[8] = {0}, *envp[8] = {0};
    for (int i = 0; arguments[i]; i++) argv[i] = of(arguments[i]);
    for (int i = 0; environment[i]; i++) envp[i] = of(environment[i]);
    return run(path, argv, envp);
}

/* Every word of `length` letters, `split` of them the arguments. */
static void words(int length, int split) {
    int count = 1;
    for (int i = 0; i < length; i++) count *= 6;
    for (int n = 0; n < count; n++) {
        char argv[8] = "", envp[8] = "";
        for (int i = 0, rest = n; i < length; i++, rest /= 6)
            if (i < split) argv[i] = letters[rest % 6];
            else envp[i - split] = letters[rest % 6];
        printf("%s%s|%s %d", n % 8 ? "  " : n ? "\n" : "", argv, envp, with(program, argv, envp));
    }
    printf("\n");
}

static void vectors(void) {
    char **cut = (char **)before_nothing(16), **bad = (char **)8;
    char *none[] = {0}, *wrong[] = {of('b'), 0}, *big[] = {of('l'), 0};
    char **all[] = {none, wrong, big, cut, bad, 0};
    static const char *const names[] = {"none", "b", "l", "cut", "bad", "null"};
    const char *paths[] = {program, closed, absent, script, lost, (char *)8, ""};
    static const char *const called[] = {"program", "closed", "absent", "script", "lost script", "bad", "empty"};
    cut[0] = cut[1] = of('g');
    for (int p = 0; p < 7; p++)
        for (int e = 0; e < 6; e++) {
            printf("%s, environment %s:", called[p], names[e]);
            for (int a = 0; a < 6; a++) printf(" %s %d", names[a], run(paths[p], all[a], all[e]));
            printf("\n");
        }
}

/* What a watch of the program has seen. */
static void seen(int watch, const char *what, int error) {
    char buffer[4096] __attribute__((aligned(8)));
    long size = read(watch, buffer, sizeof buffer);
    printf("%s: %d, events", what, error);
    for (long at = 0; at < size;) {
        struct inotify_event *event = (struct inotify_event *)(buffer + at);
        printf(" %d:%x", event->wd, event->mask);
        at += sizeof *event + event->len;
    }
    printf("\n");
}

int main(void) {
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    if (!mkdtemp(base)) return 1;
    snprintf(program, sizeof program, "%s/program", base);
    snprintf(closed, sizeof closed, "%s/closed", base);
    snprintf(absent, sizeof absent, "%s/absent", base);
    for (int i = 0; i < 2; i++) {
        int fd = open(i ? closed : program, O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        if (write(fd, "nothing known", 13) != 13) return 1;
        fchmod(fd, i ? 0644 : 0755);
        close(fd);
    }
    snprintf(script, sizeof script, "%s/script", base);
    snprintf(lost, sizeof lost, "%s/lost", base);
    for (int i = 0; i < 2; i++) {
        char line[256];
        int size = snprintf(line, sizeof line, "#!%s %.100s\n", i ? "/no/such" : program,
                            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        int fd = open(i ? lost : script, O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        if (write(fd, line, size) != size) return 1;
        fchmod(fd, 0755);
        close(fd);
    }
    /* The strings have 128 KiB in all, less a pointer for each. */
    struct rlimit stack;
    getrlimit(RLIMIT_STACK, &stack);
    stack.rlim_cur = 512 << 10;
    setrlimit(RLIMIT_STACK, &stack);
    strings[0] = "good";
    strings[1] = (char *)8;
    strings[2] = before_nothing(MAX + PAGE);
    strings[3] = before_nothing(MAX + 1);
    strings[4] = before_nothing(100000);
    strings[5] = before_nothing(70000);
    strings[2][MAX] = strings[5][69999] = 0;
    for (int length = 0; length < 4; length++)
        for (int split = 0; split <= length; split++) {
            printf("%d arguments, %d of the environment\n", split, length - split);
            words(length, split);
        }
    vectors();
    int watch = inotify_init1(IN_NONBLOCK);
    inotify_add_watch(watch, program, IN_ALL_EVENTS);
    static const char *const rows[] = {"g", "b", "l", "xx"};
    for (int i = 0; i < 4; i++) {
        int error = with(program, rows[i], "");
        seen(watch, rows[i], error);
    }
    int error = run(program, (char **)8, 0);
    seen(watch, "a bad vector", error);
    close(watch);
    fflush(stdout);
    unlink(script), unlink(lost), unlink(program), unlink(closed), rmdir(base);
    return 0;
}
