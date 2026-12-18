/* The modification time of a pipe and of a FIFO: an anonymous pipe takes
 * the time it is made, and its reads and writes leave it, while a write
 * that puts bytes in a FIFO stamps it, on the FIFO's file too, as the file
 * is the pipe's inode. Access and change times are left out, as no file
 * keeps them here (see limitations). */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* t before (<), equal to (=) or after (>) r, or 0 when it is zero. */
static char rel(struct timespec t, struct timespec r) {
    if (t.tv_sec == 0 && t.tv_nsec == 0) return '0';
    if (t.tv_sec != r.tv_sec) return t.tv_sec < r.tv_sec ? '<' : '>';
    if (t.tv_nsec != r.tv_nsec) return t.tv_nsec < r.tv_nsec ? '<' : '>';
    return '=';
}

static struct timespec start, last;

static void show(const char *what, int fd) {
    struct stat s;
    fstat(fd, &s);
    char from_start = rel(s.st_mtim, start), from_last = rel(s.st_mtim, last);
    printf("%s: mtime vs start %c, vs last %c\n", what, from_start, from_last);
    last = s.st_mtim;
}

/* Longer than the coarse clock's tick, so a new stamp is a later time. */
static void pause_a_bit(void) {
    struct timespec t = {0, 20000000};
    nanosleep(&t, 0);
}

int main(void) {
    clock_gettime(CLOCK_REALTIME, &start);
    start.tv_nsec = start.tv_nsec / 1000000 * 1000000;
    pause_a_bit();
    char buf[8];
    int p[2];
    if (pipe(p)) return 1;
    show("pipe made", p[0]);
    show("other end", p[1]);
    pause_a_bit();
    write(p[1], "x", 1);
    show("pipe write", p[0]);
    pause_a_bit();
    read(p[0], buf, 1);
    show("pipe read", p[0]);
    char dir[] = "/tmp/pipe-times-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    char path[64];
    snprintf(path, sizeof path, "%s/fifo", dir);
    mkfifo(path, 0600);
    int f = open(path, O_RDWR);
    show("fifo opened", f);
    pause_a_bit();
    write(f, "", 0);
    show("fifo empty write", f);
    pause_a_bit();
    write(f, "x", 1);
    show("fifo write", f);
    struct stat node, end;
    stat(path, &node);
    fstat(f, &end);
    char same = rel(node.st_mtim, end.st_mtim);
    printf("fifo file vs end: %c\n", same);
    pause_a_bit();
    read(f, buf, 1);
    show("fifo read", f);
    close(f);
    unlink(path);
    rmdir(dir);
    return 0;
}
