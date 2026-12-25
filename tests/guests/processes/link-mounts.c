#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A symbolic link on one tmpfs to a file, a folder or nothing on another:
 * which of the two each call takes the link, or what it leads to, to be on. */

static void check(const char *what, int failed) {
    if (!failed) return;
    printf("%s: %d\n", what, errno);
    exit(1);
}
static dev_t links, files;
static const char *side(dev_t device) {
    return device == links ? "the link's" : device == files ? "the file's" : "another";
}
static uint64_t mount_of(const char *path, int flags) {
    /* `STATX_MNT_ID`, and `stx_mnt_id`'s place, which the C library may not name. */
    struct statx s = {0};
    uint64_t id;
    if (statx(AT_FDCWD, path, flags, 0x1000, &s)) return 0;
    memcpy(&id, (const char *)&s + 144, sizeof id);
    return id;
}
/* The file system of the open file `fd` by its `f_fsid`. */
static const char *system_of(int fd) {
    struct statfs s, link, file;
    if (fstatfs(fd, &s) || statfs("a", &link) || statfs("b", &file)) return "none";
    return !memcmp(&s.f_fsid, &link.f_fsid, sizeof s.f_fsid)   ? "the link's"
           : !memcmp(&s.f_fsid, &file.f_fsid, sizeof s.f_fsid) ? "the file's"
                                                               : "another";
}
static void mounts(const char *path) {
    struct stat s;
    uint64_t link = mount_of("a", 0), file = mount_of("b", 0), bound = mount_of("c", 0);
    printf("%s:", path);
    if (stat(path, &s)) printf(" stat %d,", errno);
    else printf(" stat %s,", side(s.st_dev));
    if (lstat(path, &s)) printf(" lstat %d,", errno);
    else printf(" lstat %s,", side(s.st_dev));
    for (int i = 0; i < 2; i++) {
        uint64_t on = mount_of(path, i ? AT_SYMLINK_NOFOLLOW : 0);
        printf(" statx %s,", !on ? "none" : on == link ? "the link's" : on == file ? "the file's" : on == bound ? "the bind's" : "another");
    }
    static const int flags[] = {O_RDONLY, O_PATH, O_PATH | O_NOFOLLOW};
    for (int i = 0; i < 3; i++) {
        int fd = open(path, flags[i]);
        if (fd < 0) printf(" open %d", errno);
        else printf(" fstat %s", fstat(fd, &s) ? "none" : side(s.st_dev));
        printf(",");
        if (i == 2 && fd >= 0) printf(" fstatfs %s", system_of(fd));
        printf(i < 2 ? "" : "\n");
        if (fd >= 0) close(fd);
    }
}
static int heard(int fd) {
    char events[4096] __attribute__((aligned(8)));
    ssize_t got = read(fd, events, sizeof events);
    int any = 0;
    for (ssize_t at = 0; at < got; any++) {
        const struct inotify_event *event = (const void *)(events + at);
        printf(" %#x", event->mask);
        at += (ssize_t)(sizeof *event + event->len);
    }
    return any;
}
/* `openat2` from the folder `from`. */
static int walked(const char *from, const char *path, uint64_t flags, uint64_t resolve) {
    uint64_t how[3] = {flags, 0, resolve};
    int folder = open(from, O_PATH | O_DIRECTORY);
    long fd = syscall(437, folder, path, how, sizeof how);
    int error = errno;
    close(folder);
    if (fd < 0) return error;
    close((int)fd);
    return 0;
}
static int moved(const char *from, const char *to) { return rename(from, to) ? errno : 0; }
/* A file on a tmpfs mounted at `at`, by each way to name it, linked (`linkat`)
 * and renamed there and into another mount. */
static void named(const char *label, const char *at) {
    static const char *const ways[] = {"path", "folder", "empty path", "/proc", "removed", "unnamed"};
    char file[64], other[64], self[64];
    snprintf(file, sizeof file, "%s/f", at);
    snprintf(other, sizeof other, "%s/g", at);
    if (mount("named", at, "tmpfs", 0, "mode=0755")) {
        printf("on %s: %d\n", label, errno);
        return;
    }
    int folder = open(at, O_PATH | O_DIRECTORY);
    for (int way = 0; way < 6; way++) {
        printf("on %s, by %s:", label, ways[way]);
        for (int call = 0; call < 4; call++) {
            const char *to = call & 1 ? "b/g" : other;
            unlink(file);
            unlink(to);
            int fd = open(file, O_RDWR | O_CREAT, 0644);
            check("make a file", fd < 0);
            if (way == 4) check("remove it", unlink(file));
            if (way == 5) {
                close(fd);
                fd = open(at, O_TMPFILE | O_RDWR, 0644);
                check("make one of no name", fd < 0);
            }
            snprintf(self, sizeof self, "/proc/self/fd/%d", fd);
            int from = way == 0 || way == 3 ? AT_FDCWD : way == 1 ? folder : fd;
            const char *name = way == 0 ? file : way == 1 ? "f" : way == 3 ? self : "";
            int flags = way < 2 ? 0 : way == 3 ? AT_SYMLINK_FOLLOW : AT_EMPTY_PATH;
            int failed = call < 2 ? linkat(from, name, AT_FDCWD, to, flags) : renameat(from, name, AT_FDCWD, to);
            printf(" %s%s %d", call < 2 ? "link" : "rename", call & 1 ? " out" : "", failed ? errno : 0);
            close(fd);
        }
        printf("\n");
    }
    close(folder);
    unlink("b/g");
    int made = open(file, O_RDWR | O_CREAT, 0644);
    close(made);
    char above[64];
    snprintf(above, sizeof above, "%s", at);
    char *last = strrchr(above, '/');
    *last = 0;
    int within = walked(at, "f", O_RDONLY, 1), into = walked(above, file + (last + 1 - above), O_RDONLY, 1);
    printf("on %s, walked to: %d from its root, %d from above\n", label, within, into);
    check("unmount", umount(at));
}

/* Walks from the folder b/dir and the one in it, opened before something was
 * mounted on b/dir and after: with no flag, without following a link of /proc
 * and without crossing a mount. */
static void since(const char *label, const char *base, const char *from) {
    static const char *const names[2][9] = {
        {".", "..", "../sibling", "../dir", "../dir/name", "name", "sub/../name", "sub/../../sibling", NULL},
        {"..", "../name", "../..", "../../sibling", NULL},
    };
    int folders[2][2];
    for (int when = 0; when < 2; when++) {
        if (when) check("cover", from ? mount(from, "b/dir", NULL, MS_BIND, NULL) : mount("since", "b/dir", "tmpfs", 0, NULL));
        if (when && !from) check("fill", mkdir("b/dir/sub", 0755) || close(open("b/dir/name", O_CREAT | O_WRONLY, 0644)));
        folders[when][0] = open("b/dir", O_RDONLY | O_DIRECTORY);
        folders[when][1] = open("b/dir/sub", O_RDONLY | O_DIRECTORY);
        check("folders", folders[when][0] < 0 || folders[when][1] < 0);
    }
    uint64_t top = mount_of("b/dir", 0);
    for (int when = 0; when < 2; when++)
        for (int which = 0; which < 2; which++) {
            check("enter", fchdir(folders[when][which]));
            printf("%s on it, from %s opened %s:", label, which ? "the one in it" : "the folder", when ? "after" : "before");
            for (const char *const *name = names[which]; *name; name++) {
                printf(" %s", *name);
                for (uint64_t resolve = 0; resolve < 3; resolve++) {
                    uint64_t how[3] = {O_RDONLY, 0, resolve == 1 ? 2 : resolve == 2 ? 1 : 0};
                    long fd = syscall(437, folders[when][which], *name, how, sizeof how);
                    printf(" %d", fd < 0 ? errno : 0);
                    /* A step that comes to the folder is on what covers it. A
                     * name in the folder opened before is below that, which
                     * is not so here yet (limitations.md): not compared. */
                    if (!resolve && strstr(*name, "..")) {
                        struct statx on = {0};
                        uint64_t id;
                        check("statx", statx((int)fd, "", AT_EMPTY_PATH, 0x1000, &on));
                        memcpy(&id, (const char *)&on + 144, sizeof id);
                        printf(" %s", id == top ? "on top" : "elsewhere");
                    }
                    if (fd >= 0) close((int)fd);
                    /* And as the working directory. */
                    fd = syscall(437, AT_FDCWD, *name, how, sizeof how);
                    printf("/%d", fd < 0 ? errno : 0);
                    if (fd >= 0) close((int)fd);
                }
                printf("%s", name[1] ? "," : "\n");
            }
            close(folders[when][which]);
        }
    check("back", chdir(base));
    check("uncover", umount("b/dir"));
}

/* Walks that cross no mount, from folders whose place has been covered since they
   were opened, and among mounts in one another. */
static char top_folder[64];
static const char *in(const char *path) {
    static char all[4][128];
    static int next;
    char *to = all[next++ % 4];
    snprintf(to, sizeof all[0], "%s/b/r%s", top_folder, path);
    return to;
}
static void put_on(const char *from, const char *at, unsigned long flags) {
    check("walks mount", mount(from, at, "tmpfs", flags, NULL));
}
static uint64_t held_id(int fd) {
    struct statx on = {0};
    uint64_t id;
    check("walks statx", statx(fd, "", AT_EMPTY_PATH, 0x1000, &on));
    memcpy(&id, (const char *)&on + 144, sizeof id);
    return id;
}
static void file(const char *path) { check(path, close(open(path, O_CREAT | O_WRONLY, 0644))); }
/* `held` is the mount the walk starts on, or 0 where the emulator opens another
   file than Linux (see limitations.md), which is not printed then. */
static void go(const char *label, int dir, const char *path, uint64_t resolve, uint64_t held) {
    for (int by = 0; by < 2; by++) {
        uint64_t how[3] = {O_RDONLY, 0, resolve};
        check("walks enter", fchdir(dir));
        long fd = syscall(437, by ? AT_FDCWD : dir, path, how, sizeof how);
        int error = fd < 0 ? errno : 0;
        const char *on = fd < 0 || !held ? "" : held_id((int)fd) == held ? " held" : " another";
        if (fd >= 0) close((int)fd);
        printf("%s | %s with %d by %s: %d%s\n", label, path, (int)resolve, by ? "cwd" : "fd", error, on);
    }
}
static void tree(const char *at) {
    char path[160];
    static const char *const folders[] = {"", "/child"}, *const files_[] = {"/name", "/child/f"};
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s%s", at, folders[i]);
        mkdir(path, 0755);
    }
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s%s", at, files_[i]);
        file(path);
    }
    snprintf(path, sizeof path, "%s/abs", at);
    check("walks link", symlink("/name", path));
}
static void walks_that_cross_none(const char *dir) {
    char label[96];
    snprintf(top_folder, sizeof top_folder, "%s", dir);
    check("walks folder", mkdir("b/r", 0755));
    for (int kind = 0; kind < 2; kind++) {
        unsigned long flags = kind ? MS_BIND : 0;
        const char *of = kind ? "bind" : "tmpfs";
        put_on("walks", in(""), 0);
        mkdir(in("/a"), 0755), mkdir(in("/x"), 0755), mkdir(in("/x/b"), 0755);
        put_on(in("/x"), in("/a"), flags);
        mkdir(in("/a/b"), 0755);
        put_on(in("/x"), in("/a/b"), flags);
        file(in("/a/b/f"));
        static const char *const starts[] = {"/", "/a", "/a/b"};
        static const char *const paths[3][3] = {{"a", "a/b", "a/b/f"}, {"b", "b/f", "b/.."}, {"f", "..", "../.."}};
        for (int i = 0; i < 3; i++) {
            int at = open(in(starts[i]), O_RDONLY | O_DIRECTORY);
            check("walks open", at < 0);
            uint64_t held = held_id(at);
            snprintf(label, sizeof label, "nested %s from %s", of, starts[i]);
            for (int j = 0; j < 3; j++) go(label, at, paths[i][j], 1, held);
            close(at);
        }
        check("walks back", chdir(dir));
        check("walks off", umount2(in(""), MNT_DETACH));
    }
    static const char *const covers[] = {"itself", "another", "tmpfs"}, *const childs[] = {"none", "on the cover", "below"};
    for (int cover = 0; cover < 3; cover++)
        for (int child = 0; child < 3; child++) {
            put_on("walks", in(""), 0);
            mkdir(in("/dir"), 0755), mkdir(in("/other"), 0755);
            tree(in("/dir")), tree(in("/other"));
            if (child == 2) put_on("t", in("/dir/child"), 0), file(in("/dir/child/f"));
            int at[2];
            uint64_t held[2];
            at[0] = open(in("/dir"), O_RDONLY | O_DIRECTORY);
            held[0] = held_id(at[0]);
            put_on(in(cover == 1 ? "/other" : "/dir"), in("/dir"), cover == 2 ? 0 : MS_BIND);
            if (cover == 2) tree(in("/dir"));
            if (child == 1) put_on("t", in("/dir/child"), 0), file(in("/dir/child/f"));
            at[1] = open(in("/dir"), O_RDONLY | O_DIRECTORY);
            held[1] = held_id(at[1]);
            static const struct {
                const char *path;
                int resolve;
            } walks[] = {{"name", 1}, {"child", 1}, {"child/f", 1}, {"abs", 0x11}, {"/name", 0x11}, {"abs", 0x10}, {"child/../name", 1}, {"..", 0x11}, {"../name", 0x11}, {"../name", 0x10}};
            for (int when = 0; when < 2; when++) {
                snprintf(label, sizeof label, "%s covers, child %s, %s", covers[cover], childs[child], when ? "after" : "before");
                for (int i = 0; i < 10; i++) {
                    /* A name from the covered folder leads to the cover's file here, and to
                       a mount there (see limitations.md). */
                    if (!when && child == 1 && !strncmp(walks[i].path, "child", 5) && !strstr(walks[i].path, "..")) continue;
                    go(label, at[when], walks[i].path, walks[i].resolve, when ? held[when] : 0);
                }
                close(at[when]);
            }
            check("walks back", chdir(dir));
            check("walks off", umount2(in(""), MNT_DETACH));
        }
    check("walks folder gone", rmdir("b/r"));
}

int main(void) {
    char dir[] = "/tmp/link-mounts-XXXXXX";
    struct stat s;
    alarm(60);
    umask(0);
    check("mount namespace", unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL));
    check("folder", !mkdtemp(dir) || chdir(dir) || mkdir("a", 0755) || mkdir("b", 0755) || mkdir("c", 0755));
    check("mount", mount("a", "a", "tmpfs", 0, "mode=0755") || mount("b", "b", "tmpfs", 0, "mode=0755") ||
                       mount("a", "c", NULL, MS_BIND, NULL));
    check("stat", stat("a", &s));
    links = s.st_dev;
    check("stat", stat("b", &s));
    files = s.st_dev;
    int made = open("b/f", O_WRONLY | O_CREAT, 0644);
    check("make", made < 0 || write(made, "bytes", 5) != 5 || close(made) || mkdir("b/d", 0755) || mkdir("a/d", 0755));
    check("links", symlink("../b/f", "a/f") || symlink("../b/d", "a/to") || symlink("../b/none", "a/none") ||
                       symlink("../../b/f", "a/d/f") || symlink("a/f", "twice") || symlink("../c/d", "a/bound"));

    static const char *const paths[] = {"a/f", "a/to", "a/none", "a/d/f", "a/to/.", "b/f", "a/bound", "c/bound", "a/bound/f"};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) mounts(paths[i]);

    int file = inotify_init1(IN_NONBLOCK), link_ = inotify_init1(IN_NONBLOCK);
    check("watch", inotify_add_watch(file, "b", IN_ALL_EVENTS) < 0 || inotify_add_watch(link_, "a", IN_ALL_EVENTS) < 0);
    int fd = open("a/f", O_RDWR | O_TRUNC);
    check("change", fd < 0 || write(fd, "x", 1) != 1 || ftruncate(fd, 0) || fallocate(fd, 0, 0, 9) || close(fd));
    check("truncate", truncate("a/f", 3) || chmod("a/f", 0600));
    printf("the file's folder heard");
    heard(file);
    printf("; the link's");
    printf("%s\n", heard(link_) ? "" : " nothing");

    signal(SIGIO, SIG_IGN);
    fd = open("b/f", O_RDONLY);
    check("lease", fd < 0 || fcntl(fd, F_SETLEASE, F_RDLCK));
    int again = open("a/f", O_WRONLY | O_NONBLOCK);
    printf("a leased file, opened by the link: %d\n", again < 0 ? errno : 0);
    fcntl(fd, F_SETLEASE, F_UNLCK);
    close(fd);

    /* Without crossing a mount (`RESOLVE_NO_XDEV`), nor by a link
     * (`RESOLVE_NO_SYMLINKS`). */
    printf("the link itself, no mount crossed: %d\n", walked("a", "f", O_PATH | O_NOFOLLOW, 1));
    printf("through the link, no mount crossed: %d\n", walked("a", "f", O_RDONLY, 1));
    printf("through the link, no link either: %d\n", walked("a", "f", O_RDONLY, 1 | 4));
    printf("the file, no mount crossed: %d\n", walked("b", "f", O_RDONLY, 1));

    /* Links on the other file system, one of them of the file's inode
     * number, take nothing from the file (`F_SET_RW_HINT`, `F_GET_RW_HINT`). */
    uint64_t hint = 3, now = 0;
    char name[32];
    fd = open("b/f", O_RDWR);
    check("hint", fd < 0 || fcntl(fd, 1036, &hint));
    for (int i = 0; i < 64; i++) {
        snprintf(name, sizeof name, "a/link%d", i);
        check("many links", symlink("../b/f", name));
    }
    check("read the hint", fcntl(fd, 1035, &now));
    printf("the file's write hint, links made: %d\n", (int)now);
    close(fd);

    printf("the link to the file's mount: %d\n", moved("a/f", "b/link"));
    printf("the link in its mount: %d\n", moved("a/f", "a/g"));
    printf("the dangling link in its mount: %d\n", moved("a/none", "a/gone"));
    printf("a file onto the link: %d\n", moved("b/f", "a/g"));
    printf("a hard link of the link in its mount: %d\n", linkat(AT_FDCWD, "a/g", AT_FDCWD, "a/h", 0) ? errno : 0);
    printf("a hard link of the link in the file's: %d\n", linkat(AT_FDCWD, "a/g", AT_FDCWD, "b/h", 0) ? errno : 0);
    printf("a hard link of the file in the link's: %d\n",
           linkat(AT_FDCWD, "a/g", AT_FDCWD, "a/i", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a hard link of the file in its own: %d\n",
           linkat(AT_FDCWD, "a/g", AT_FDCWD, "b/i", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a hard link of the link to the bind in its mount: %d\n", linkat(AT_FDCWD, "a/bound", AT_FDCWD, "a/j", 0) ? errno : 0);
    printf("a hard link of the link to the bind in the bind: %d\n", linkat(AT_FDCWD, "a/bound", AT_FDCWD, "c/k", 0) ? errno : 0);

    /* A bind mount of the same file system is another mount: to a walk, a
     * rename and a hard link, but for a name it is mounted on. */
    check("inner bind", mkdir("a/e", 0755) || mkdir("a/z", 0755) || mount("a/d", "a/e", NULL, MS_BIND, NULL));
    printf("a folder, no mount crossed: %d\n", walked("a", "d", O_RDONLY, 1));
    printf("a bind mount of it, no mount crossed: %d\n", walked("a", "e", O_RDONLY, 1));
    printf("up from the bind mount, no mount crossed: %d\n", walked("a/e", "..", O_RDONLY, 1));
    printf("a folder to the bind: %d\n", moved("a/z", "c/z"));
    printf("a folder onto the inner bind: %d\n", moved("a/z", "a/e"));
    fd = open("a/file", O_RDWR | O_CREAT, 0644);
    check("cover", fd < 0 || close(open("a/cover", O_RDWR | O_CREAT, 0644)));
    struct statx held = {0};
    uint64_t opened, own = mount_of("a", 0);
    check("bind over the file", mount("a/cover", "a/file", NULL, MS_BIND, NULL));
    check("statx", statx(fd, "", AT_EMPTY_PATH, 0x1000, &held));
    memcpy(&opened, (const char *)&held + 144, sizeof opened);
    printf("the mount of a file since covered: %s\n", opened == own ? "its own" : "another");
    printf("the mount at its name: %s\n", mount_of("a/file", 0) == own ? "its own" : "another");
    check("unlink", umount("a/file") || unlink("a/file"));
    snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    printf("a removed file linked in its mount: %d\n",
           linkat(AT_FDCWD, name, AT_FDCWD, "a/file", AT_SYMLINK_FOLLOW) ? errno : 0);
    printf("a removed file linked in the bind: %d\n",
           linkat(AT_FDCWD, name, AT_FDCWD, "c/file", AT_SYMLINK_FOLLOW) ? errno : 0);
    close(fd);

    /* Every machine's runs share /dev. */
    char folder[64], in_dev[64];
    snprintf(folder, sizeof folder, "%s/t", dir);
    snprintf(in_dev, sizeof in_dev, "/dev/link-mounts-%d", (int)getpid());
    check("folders", mkdir(folder, 0755) || mkdir(in_dev, 0755));
    named("a folder", folder);
    named("one in /dev", in_dev);
    named("/dev/shm", "/dev/shm");
    check("folders gone", rmdir(folder) || rmdir(in_dev));

    check("a tree", mkdir("b/dir", 0755) || mkdir("b/dir/sub", 0755) || mkdir("b/other", 0755) || mkdir("b/other/sub", 0755) ||
                        close(open("b/dir/name", O_CREAT | O_WRONLY, 0644)) ||
                        close(open("b/other/name", O_CREAT | O_WRONLY, 0644)) ||
                        close(open("b/sibling", O_CREAT | O_WRONLY, 0644)));
    since("itself", dir, "b/dir");
    since("another folder", dir, "b/other");
    since("a tmpfs", dir, NULL);
    walks_that_cross_none(dir);
    check("clean", umount("a/e") || umount("c") || rmdir("c") || unlink("twice") || umount("a") || umount("b") || rmdir("a") || rmdir("b") || chdir("/") || rmdir(dir));
    printf("the end\n");
    return 0;
}
