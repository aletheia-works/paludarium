/* A ring that a request of its own polls (IORING_OP_POLL_ADD on the ring's
 * descriptor). The ring holds the only write end of a pipe as a registered
 * file, so the pipe's reader sees end-of-file once the ring is gone. Each
 * test runs in a child: it closes the ring's descriptor and mappings, then
 * waits to be told to exit; the parent looks for end-of-file after the close
 * and after the child exits. A ring that no request polls, and one whose
 * poll of itself has completed, go with their descriptor; one that a
 * one-shot or multishot poll of its own holds, or two rings that poll each
 * other, stay until the task that submitted the polls exits, which cancels
 * them. A thread that exits alone cancels them too. */
#define _GNU_SOURCE
#include <errno.h>       /* a failed io_uring_enter's errno */
#include <poll.h>        /* POLLIN, and the parent's wait for end-of-file */
#include <pthread.h>     /* the thread that exits alone */
#include <signal.h>      /* SIGPIPE ignored */
#include <stdint.h>      /* the ABI's fixed-width fields */
#include <stdio.h>       /* the result lines */
#include <string.h>      /* memset, strcmp */
#include <sys/mman.h>    /* the ring's mappings */
#include <sys/syscall.h> /* SYS_io_uring_setup and the rest */
#include <sys/wait.h>    /* waitpid */
#include <unistd.h>      /* pipe, fork, usleep */

/* <linux/io_uring.h>, which musl has not. */
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    struct {
        uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
        uint64_t user_addr;
    } sq_off;
    struct {
        uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
        uint64_t user_addr;
    } cq_off;
};
struct sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, op_flags;
    uint64_t user_data;
    uint16_t buf_index, personality;
    uint32_t file_index;
    uint64_t addr3, pad;
};
#define IORING_OP_NOP 0
#define IORING_OP_POLL_ADD 6
#define IORING_ENTER_GETEVENTS 1
#define IORING_REGISTER_FILES 2
#define IORING_POLL_ADD_MULTI 1

/* What the child does before it closes the ring. */
enum how { UNPOLLED, POLLS_ITSELF, POLL_DONE, MULTISHOT, EACH_OTHER, THREAD_EXITS };

struct ring {
    int fd;
    char *shared;
    size_t shared_len;
    struct sqe *entries;
    size_t entries_len;
    struct io_uring_params p;
};

static uint32_t *word(struct ring *r, uint32_t off) { return (uint32_t *)(r->shared + off); }

static int make(struct ring *r) {
    memset(r, 0, sizeof *r);
    r->fd = (int)syscall(SYS_io_uring_setup, 4L, &r->p);
    if (r->fd < 0) return -1;
    size_t sq = r->p.sq_off.array + 4 * (size_t)r->p.sq_entries;
    size_t cq = r->p.cq_off.cqes + 16 * (size_t)r->p.cq_entries;
    r->shared_len = sq > cq ? sq : cq;
    r->shared = mmap(NULL, r->shared_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, 0);
    r->entries_len = sizeof(struct sqe) * r->p.sq_entries;
    r->entries = mmap(NULL, r->entries_len, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd,
                      0x10000000);
    return r->shared == MAP_FAILED || r->entries == MAP_FAILED ? -1 : 0;
}

/* Queues one entry and submits it, waiting for `wait` completions. */
static long submit(struct ring *r, uint8_t opcode, int fd, uint32_t events, uint32_t len,
                   unsigned wait) {
    uint32_t tail = *word(r, r->p.sq_off.tail);
    uint32_t slot = tail & *word(r, r->p.sq_off.ring_mask);
    struct sqe *e = &r->entries[slot];
    memset(e, 0, sizeof *e);
    e->opcode = opcode;
    e->fd = fd;
    e->op_flags = events;
    e->len = len;
    e->user_data = opcode;
    word(r, r->p.sq_off.array)[slot] = slot;
    __atomic_store_n(word(r, r->p.sq_off.tail), tail + 1, __ATOMIC_RELEASE);
    long n = syscall(SYS_io_uring_enter, r->fd, 1L, (long)wait, (long)IORING_ENTER_GETEVENTS,
                     NULL, 0L);
    return n < 0 ? -errno : n;
}

static void drop(struct ring *r) {
    munmap(r->shared, r->shared_len);
    munmap(r->entries, r->entries_len);
    close(r->fd);
}

/* A ring holding `writer` as its registered file, then `how`, then closed. */
static int rings(enum how how, int writer) {
    struct ring r, other;
    if (make(&r)) return 2;
    if (syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, &writer, 1L)) return 3;
    close(writer);
    if (how == EACH_OTHER) {
        if (make(&other)) return 2;
        if (submit(&r, IORING_OP_POLL_ADD, other.fd, POLLIN, 0, 0) != 1) return 4;
        if (submit(&other, IORING_OP_POLL_ADD, r.fd, POLLIN, 0, 0) != 1) return 4;
        drop(&other);
    } else if (how != UNPOLLED) {
        uint32_t multi = how == MULTISHOT ? IORING_POLL_ADD_MULTI : 0;
        if (submit(&r, IORING_OP_POLL_ADD, r.fd, POLLIN, multi, 0) != 1) return 4;
    }
    /* A completion makes the ring readable, which ends its one-shot poll of
       itself. */
    if (how == POLL_DONE && submit(&r, IORING_OP_NOP, -1, 0, 0, 2) < 0) return 5;
    drop(&r);
    return 0;
}

static int thread_writer;

static void *thread_main(void *unused) {
    (void)unused;
    return (void *)(intptr_t)rings(POLLS_ITSELF, thread_writer);
}

/* The child: [rings] in itself, or in a thread that then exits alone. */
static int child(enum how how, int writer, int told) {
    int code;
    if (how == THREAD_EXITS) {
        pthread_t thread;
        void *result;
        thread_writer = writer;
        if (pthread_create(&thread, NULL, thread_main, NULL)) return 7;
        if (pthread_join(thread, &result)) return 7;
        code = (int)(intptr_t)result;
    } else {
        code = rings(how, writer);
    }
    if (code) return code;
    char go;
    return read(told, &go, 1) == 1 ? 0 : 6;
}

/* Whether `reader` sees end-of-file within two seconds. */
static const char *ended(int reader) {
    struct pollfd p = {.fd = reader, .events = POLLIN};
    int n = poll(&p, 1, 2000);
    if (n < 0) return "poll-failed";
    if (n == 0) return "open";
    char byte;
    return read(reader, &byte, 1) == 0 ? "eof" : "data";
}

static void test(const char *name, enum how how) {
    int pipe_fds[2], tell[2];
    if (pipe(pipe_fds) || pipe(tell)) {
        printf("%s pipe %d\n", name, errno);
        return;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        close(pipe_fds[0]);
        close(tell[1]);
        _exit(child(how, pipe_fds[1], tell[0]));
    }
    close(pipe_fds[1]);
    close(tell[0]);
    /* The child has closed the ring once its own copy of the writer is
       gone: wait for that by giving it time, then look. */
    usleep(200000);
    const char *after_close = ended(pipe_fds[0]);
    if (write(tell[1], "x", 1) != 1) printf("%s tell failed\n", name);
    int status = 0;
    waitpid(pid, &status, 0);
    const char *after_exit = strcmp(after_close, "eof") ? ended(pipe_fds[0]) : "-";
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    printf("%s exit %d closed %s exited %s\n", name, code, after_close, after_exit);
    close(pipe_fds[0]);
    close(tell[1]);
}

/* Each test in turn, a line apiece. */
int main(int argc, char **argv) {
    alarm(20);
    const char *name = argc > 1 ? argv[1] : "";
    if (strcmp(name, "uring-self-poll")) return 99;
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    test("unpolled", UNPOLLED);
    test("polls-itself", POLLS_ITSELF);
    test("poll-done", POLL_DONE);
    test("multishot", MULTISHOT);
    test("each-other", EACH_OTHER);
    test("thread-exits", THREAD_EXITS);
    return 0;
}
