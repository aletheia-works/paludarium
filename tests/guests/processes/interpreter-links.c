// Programs, and the interpreters of scripts and ELF programs, named through
// the links of /proc.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static void need(long r, const char *what) {
    if (r < 0) {
        printf("SETUP %s: errno %d\n", what, errno);
        exit(1);
    }
}

// Writes an ELF program to `fd` that says `says` and ends, with the
// interpreter `interpreter` where that is not null.
static void program(int fd, const char *interpreter, const char *says) {
    static const unsigned char code[] = {
        0xb8, 1, 0, 0, 0,                // mov eax, 1 (write)
        0xbf, 1, 0, 0, 0,                // mov edi, 1
        0x48, 0x8d, 0x35, 16, 0, 0, 0,   // lea rsi, [rip + 16]
        0xba, 16, 0, 0, 0,               // mov edx, 16
        0x0f, 0x05,                      // syscall
        0xb8, 231, 0, 0, 0,              // mov eax, 231 (exit_group)
        0x31, 0xff,                      // xor edi, edi
        0x0f, 0x05,                      // syscall
    };
    unsigned char file[4096] = {0};
    Elf64_Ehdr e = {
        .e_ident = {0x7f, 'E', 'L', 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT},
        .e_type = ET_DYN,
        .e_machine = EM_X86_64,
        .e_version = EV_CURRENT,
        .e_entry = 0x200,
        .e_phoff = sizeof e,
        .e_ehsize = sizeof e,
        .e_phentsize = sizeof(Elf64_Phdr),
        .e_phnum = interpreter ? 2 : 1,
    };
    Elf64_Phdr load = {.p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_filesz = 4096,
                       .p_memsz = 4096, .p_align = 4096};
    size_t length = interpreter ? strlen(interpreter) + 1 : 0;
    Elf64_Phdr interp = {.p_type = PT_INTERP, .p_flags = PF_R, .p_offset = 0x100,
                         .p_vaddr = 0x100, .p_filesz = length, .p_memsz = length, .p_align = 1};
    memcpy(file, &e, sizeof e);
    if (interpreter) {
        memcpy(file + sizeof e, &interp, sizeof interp);
        memcpy(file + sizeof e + sizeof interp, &load, sizeof load);
        memcpy(file + 0x100, interpreter, length);
    } else {
        memcpy(file + sizeof e, &load, sizeof load);
    }
    memcpy(file + 0x200, code, sizeof code);
    memset(file + 0x200 + sizeof code, ' ', 15);
    memcpy(file + 0x200 + sizeof code, says, strlen(says));
    file[0x200 + sizeof code + 15] = '\n';
    need(write(fd, file, sizeof file), "write");
}

static int file(const char *name, int mode) {
    unlink(name);
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0755);
    need(fd, name);
    need(fchmod(fd, mode), "fchmod");
    return fd;
}

static void run(const char *as, const char *path) {
    fflush(stdout);
    pid_t child = fork();
    if (!child) {
        execl(path, path, "argument", (char *)0);
        printf("errno %d\n", errno);
        exit(0);
    }
    int status;
    need(waitpid(child, &status, 0), "waitpid");
    if (status)
        printf("  %s: ended with %#x\n", as, status);
}

// `name` as the program, as a script's interpreter and as an ELF program's.
static void use(const char *what, const char *name) {
    printf("%s\n", what);
    run("program", name);
    int fd = file("script", 0755);
    dprintf(fd, "#!%s\n", name);
    close(fd);
    run("script", "script");
    fd = file("elf", 0755);
    program(fd, name, "not through it");
    close(fd);
    run("ELF", "elf");
}

static char text[8][200];
static const char *f(const char *format, long n) {
    static int at;
    char *t = text[at++ % 8];
    snprintf(t, sizeof text[0], format, n);
    return t;
}

int main(void) {
    char top[] = "/tmp/interpreter-links-XXXXXX", whole[100];
    setvbuf(stdout, 0, _IOLBF, 0);
    need(mkdtemp(top) ? 0 : -1, "mkdtemp");
    need(chdir(top), "chdir");
    need(mkdir("dir", 0755), "mkdir");
    int fd = file("dir/run", 0755);
    program(fd, 0, "it ran");
    close(fd);
    close(file("dir/plain", 0644));
    int run_ = open("dir/run", O_PATH), closes = open("dir/run", O_RDONLY | O_CLOEXEC);
    int dir = open("dir", O_RDONLY), plain = open("dir/plain", O_RDONLY);
    need(run_ < 0 || closes < 0 || dir < 0 || plain < 0 ? -1 : 0, "open");

    snprintf(whole, sizeof whole, "%s/dir/run", top);
    use("its path", whole);
    use("a relative path", "dir/run");
    use("/proc/self/fd", f("/proc/self/fd/%ld", run_));
    use("/proc/self/fd, closed on exec", f("/proc/self/fd/%ld", closes));
    use("/dev/fd", f("/dev/fd/%ld", run_));
    use("/proc/thread-self/fd", f("/proc/thread-self/fd/%ld", run_));
    use("a directory's link", f("/proc/self/fd/%ld/run", dir));
    use("a directory's link and ..", f("/proc/self/fd/%ld/../dir/run", dir));
    use("cwd", "/proc/self/cwd/dir/run");
    snprintf(whole, sizeof whole, "/proc/self/root%s/dir/run", top);
    use("root", whole);
    use("another process's fd", f(f("/proc/%ld/fd/%%ld", getpid()), run_));
    use("another process's directory", f(f("/proc/%ld/fd/%%ld/run", getpid()), dir));
    use("another process's cwd", f("/proc/%ld/cwd/dir/run", getpid()));
    need(symlink(f("/proc/self/fd/%ld", run_), "to-fd"), "symlink");
    need(symlink("/proc/self/cwd/dir", "to-cwd"), "symlink");
    use("a symbolic link to a descriptor's", "to-fd");
    use("a symbolic link to cwd on the way", "to-cwd/run");

    use("no such descriptor", "/proc/self/fd/999");
    use("no such name", f("/proc/self/fd/%ld/none", dir));
    use("a name below a file", f("/proc/self/fd/%ld/run", run_));
    use("a trailing slash", f("/proc/self/fd/%ld/", run_));
    use("a directory", f("/proc/self/fd/%ld", dir));
    use("cwd itself", "/proc/self/cwd");
    use("a file no one may execute", f("/proc/self/fd/%ld", plain));
    use("a device", "/dev/null");
    use("a file of /proc", "/proc/self/status");
    int link = open("to-fd", O_PATH | O_NOFOLLOW);
    need(link, "open the link");
    use("a symbolic link itself", f("/proc/self/fd/%ld", link));

    need(rename("dir/run", "dir/moved"), "rename");
    use("renamed", f("/proc/self/fd/%ld", run_));
    need(unlink("dir/moved"), "unlink");
    use("removed", f("/proc/self/fd/%ld", run_));
    int memory = memfd_create("program", 0);
    need(memory, "memfd_create");
    program(memory, 0, "a memfd ran");
    // It runs once nothing has it open for writing.
    int again = open(f("/proc/self/fd/%ld", memory), O_RDONLY);
    need(again, "open the memfd");
    close(memory);
    use("a memfd", f("/proc/self/fd/%ld", again));
    // A memfd that is a script, whose interpreter is the memfd above.
    int script = memfd_create("script", 0);
    need(script, "memfd_create");
    dprintf(script, "#!/proc/self/fd/%d\n", again);
    int text = open(f("/proc/self/fd/%ld", script), O_RDONLY);
    need(text, "open the script");
    close(script);
    use("a memfd script", f("/proc/self/fd/%ld", text));
    // Closed on exec: open_exec finds it before the descriptors close.
    int closing = open(f("/proc/self/fd/%ld", again), O_RDONLY | O_CLOEXEC);
    need(closing, "open the memfd again");
    use("a memfd, closed on exec", f("/proc/self/fd/%ld", closing));

    unlink("dir/plain");
    unlink("to-fd");
    unlink("to-cwd");
    unlink("script");
    unlink("elf");
    need(rmdir("dir"), "rmdir");
    need(chdir("/"), "chdir");
    need(rmdir(top), "rmdir");
    return 0;
}
