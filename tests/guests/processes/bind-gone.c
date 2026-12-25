/* The root of a bind mount whose source is gone, by each way it goes, to each
   call. Each result is 0 or the errno. Left out as docs/guide/limitations.md
   lists them: a source whose name another file has, by a rename over it or made
   anew, and `open_tree` of the root. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int e(long r) { return r < 0 ? errno : 0; }
static void need(long r, const char *what) {
    if (r >= 0) return;
    printf("%s: %s\n", what, strerror(errno));
    fflush(stdout);
    _exit(1);
}
static const char *of;
static char *at(const char *name) {
    static char p[8][160];
    static int i;
    i = (i + 1) % 8;
    snprintf(p[i], 160, "%s/%s", of, name);
    return p[i];
}
static void make(const char *path, int directory) {
    if (directory) { need(mkdir(path, 0755), path); return; }
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0644);
    need(fd, path);
    need(write(fd, "text", 4), path);
    close(fd);
}
static void clean(void) {
    static const char *names[] = {"dir/src", "dir/away", "dir/new", "dir", "moved/src", "moved", "other", "to/in", "to", "to2", "d", "f", "l", "dl"};
    for (int i = 0; i < 14; i++) if (unlink(at(names[i]))) rmdir(at(names[i]));
}
static const char *ways[] = {"kept", "removed", "renamed", "exchanged", "parent removed", "parent a file", "parent renamed", "parent anew"};
static void vanish(int way, int directory) {
    const char *src = at("dir/src");
    if (way == 1 || way == 4 || way == 5 || way == 7) need(directory ? rmdir(src) : unlink(src), "remove");
    if (way == 2) need(rename(src, at("dir/away")), "rename");
    if (way == 3) {
        make(at("dir/new"), directory);
        need(chmod(at("dir/new"), 0711), "chmod new");
        need(syscall(316, AT_FDCWD, at("dir/new"), AT_FDCWD, src, 2), "exchange");
    }
    if (way == 4 || way == 5 || way == 7) need(rmdir(at("dir")), "parent");
    if (way == 5) make(at("dir"), 0);
    if (way == 6) need(rename(at("dir"), at("moved")), "parent rename");
    if (way == 7) make(at("dir"), 1);
}
static long inode;
static void look(const char *place) {
    struct stat s = {0};
    printf(" stat=%d", e(stat(place, &s)));
    printf(" same=%d mode=%o links=%d", (long)s.st_ino == inode, s.st_mode, S_ISDIR(s.st_mode) ? s.st_nlink != 0 : (int)s.st_nlink);
}
static void roots(void) {
    char line[1024], r[512], p[256];
    FILE *f = fopen("/proc/self/mountinfo", "r");
    printf(" roots");
    while (f && fgets(line, sizeof line, f))
        if (sscanf(line, "%*d %*d %*s %511s %255s", r, p) == 2 && !strncmp(p, of, strlen(of)) && strcmp(p, of)) {
            char *cut = strncmp(r, of, strlen(of)) ? r : r + strlen(of);
            printf("[%s %s]", cut, p + strlen(of));
        }
    if (f) fclose(f);
}
static const char *calls[] = {"look", "statfs", "bind", "rbind", "tree", "copy", "copy attach", "clone before", "attach d", "attach f", "attach d by link", "attach f by link", "attach d by link T", "attach f by link T", "move away", "remount", "fspick", "setattr", "private", "tmpfs", "umount", "umount link", "expire", "chdir", "mountinfo", "bind onto"};
#define CALLS 26
static void ask(int c, int directory, int before) {
    const char *to = at("to"), *to2 = at("to2");
    struct statfs f;
    int fd;
    unsigned long long set[4] = {1, 0, 0, 0};
    switch (c) {
    case 0: look(to); break;
    case 1: printf(" %d", e(statfs(to, &f))); break;
    case 2: case 3: printf(" %d", e(mount(to, to2, NULL, MS_BIND | (c == 3 ? MS_REC : 0), NULL))); look(to2); roots(); break;
    case 4: case 5: case 6:
        fd = syscall(428, AT_FDCWD, to, c == 4 ? 0 : 1);
        printf(" %d", e(fd));
        if (c == 6) { printf(" attach=%d", e(syscall(429, fd, "", AT_FDCWD, to2, 4))); look(to2); roots(); }
        break;
    case 7: printf(" %d", e(syscall(429, before, "", AT_FDCWD, to2, 4))); look(to2); roots(); break;
    case 8: case 9: printf(" %d", e(syscall(429, AT_FDCWD, at(c == 8 ? "d" : "f"), AT_FDCWD, to, 0))); break;
    case 10: case 11: case 12: case 13: printf(" %d", e(syscall(429, AT_FDCWD, at(c % 2 ? "f" : "d"), AT_FDCWD, at("l"), c > 11 ? 0x10 : 0))); break;
    case 14: printf(" %d", e(mount(to, to2, NULL, MS_MOVE, NULL))); look(to2); roots(); break;
    case 15: printf(" %d", e(mount(NULL, to, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL))); break;
    case 16: printf(" %d", e(syscall(433, AT_FDCWD, to, 0))); break;
    case 17: printf(" %d", e(syscall(442, AT_FDCWD, to, 0, set, 32))); break;
    case 18: printf(" %d", e(mount(NULL, to, NULL, MS_PRIVATE, NULL))); break;
    case 19: printf(" %d", e(mount("none", to, "tmpfs", 0, NULL))); break;
    case 20: printf(" %d", e(umount2(to, 0))); look(to); break;
    case 21: printf(" %d", e(umount2(at("l"), 0))); break;
    case 22: printf(" %d", e(umount2(to, MNT_EXPIRE))); break;
    case 23: printf(" %d", e(chdir(to))); break;
    case 24: roots(); break;
    case 25: printf(" %d", e(mount(at(directory ? "d" : "f"), to, NULL, MS_BIND, NULL))); break;
    }
}
int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    static const char *places[] = {"/tmp/bind-gone", "/tmp/bind-gone-root"};
    static const char *kinds[] = {"file", "linked file", "directory"};
    for (int root = 0; root < 2; root++) for (int kind = 0; kind < 3; kind++) for (int way = 0; way < 8; way++) {
        of = places[root];
        printf("%s, %s, %s\n", root ? "root" : "tmpfs", kinds[kind], ways[way]);
        for (int c = 0; c < CALLS; c++) {
            if (c >= 4 && c <= 6) continue;
            fflush(stdout);
            mkdir(of, 0755);
            pid_t child = fork();
            if (!child) {
                int directory = kind == 2;
                struct stat s;
                need(unshare(CLONE_NEWNS), "unshare");
                need(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), "private");
                if (!root) need(mount("none", of, "tmpfs", 0, NULL), "tmpfs");
                make(at("dir"), 1);
                make(at("dir/src"), directory);
                if (kind == 1) need(link(at("dir/src"), at("other")), "link");
                make(at("to"), directory);
                make(at("to2"), directory);
                make(at("d"), 1);
                make(at("f"), 0);
                need(symlink("to", at("l")), "symlink");
                if (c >= 8 && c < 14) {
                    need(mount(at("d"), at("d"), NULL, MS_BIND, NULL), "d");
                    need(mount(at("f"), at("f"), NULL, MS_BIND, NULL), "f");
                }
                need(mount(at("dir/src"), at("to"), NULL, MS_BIND, NULL), "bind");
                need(stat(at("dir/src"), &s), "stat");
                inode = s.st_ino;
                int before = syscall(428, AT_FDCWD, at("dir/src"), 1);
                need(before, "before");
                need(chmod(at("dir/src"), 0700), "chmod");
                vanish(way, directory);
                printf("  %s:", calls[c]);
                ask(c, directory, before);
                printf("\n");
                fflush(stdout);
                _exit(0);
            }
            waitpid(child, NULL, 0);
            if (root) clean();
            rmdir(of);
        }
    }
    printf("end\n");
    fflush(stdout);
    return 0;
}
