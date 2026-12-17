/* IORING_REGISTER_NAPI and IORING_UNREGISTER_NAPI: the settings given back,
 * the arguments' checks, and the static tracking's IDs.
 *
 * Two values depend on the system, so neither is printed: the busy-poll time
 * a ring starts with, which is net.core.busy_poll, and the first NAPI ID,
 * which is the kernel build's NR_CPUS + 1. The IDs asked are 0 and 2^30,
 * one side of it on every x86-64 kernel. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* <linux/io_uring.h>'s struct io_uring_napi. */
struct napi {
    uint32_t busy_poll_to;
    uint8_t prefer_busy_poll, opcode, pad[2];
    uint32_t op_param, resv;
};
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    uint32_t sq_off[10], cq_off[10];
};
#define REGISTER_NAPI 27
#define UNREGISTER_NAPI 28
#define ID (1u << 30)

static int ring;

static long reg(unsigned op, void *arg, long count) {
    long r = syscall(SYS_io_uring_register, ring, op, arg, count);
    return r < 0 ? -errno : r;
}

/* Registers `op` with `param`, `busy` and `prefer`: the result. */
static long napi(uint8_t op, uint32_t param, uint32_t busy, uint8_t prefer, struct napi *back) {
    struct napi a = {busy, prefer, op, {0, 0}, param, 0};
    long r = reg(REGISTER_NAPI, &a, 1);
    if (back) *back = a;
    return r;
}

static void show(const char *what, long r, const struct napi *a) {
    printf("%s %ld busy=%u prefer=%u op=%u param=%u resv=%u\n", what, r, a->busy_poll_to,
           a->prefer_busy_poll, a->opcode, a->op_param, a->resv);
}

static void settings(void) {
    struct napi a;
    long r = napi(0, 0, 50, 1, &a);
    printf("first %ld prefer=%u op=%u param=%u resv=%u\n", r, a.prefer_busy_poll, a.opcode,
           a.op_param, a.resv);
    r = napi(0, 1, 70, 0, &a);
    show("second", r, &a);
    memset(&a, 0xaa, sizeof a);
    r = reg(UNREGISTER_NAPI, &a, 1);
    show("unregister", r, &a);
    printf("unregister-null %ld\n", reg(UNREGISTER_NAPI, NULL, 1));
    r = napi(0, 0, 0, 0, &a);
    show("after", r, &a);
    /* A time past 10 ms is cut to it. */
    static const uint32_t times[] = {9999, 10000, 10001, UINT32_MAX};
    for (unsigned i = 0; i < sizeof times / sizeof *times; i++) {
        napi(0, 0, times[i], 0, NULL);
        r = reg(UNREGISTER_NAPI, &a, 1);
        show("capped", r, &a);
    }
}

static void arguments(void) {
    struct napi a = {5, 0, 0, {0, 0}, 0, 0};
    printf("count0 %ld\n", reg(REGISTER_NAPI, &a, 0));
    printf("count2 %ld\n", reg(REGISTER_NAPI, &a, 2));
    printf("null %ld\n", reg(REGISTER_NAPI, NULL, 1));
    printf("unregister-count0 %ld\n", reg(UNREGISTER_NAPI, NULL, 0));
    void *hole = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void *read_only = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    printf("hole %ld\n", reg(REGISTER_NAPI, hole, 1));
    printf("read-only %ld\n", reg(REGISTER_NAPI, read_only, 1));
    a.pad[1] = 1;
    long r = reg(REGISTER_NAPI, &a, 1);
    show("pad", r, &a);
    a.pad[1] = 0;
    a.resv = 1;
    r = reg(REGISTER_NAPI, &a, 1);
    show("resv", r, &a);
    static const struct {
        const char *name;
        uint8_t op;
        uint32_t param;
    } cases[] = {{"tracking2", 0, 2}, {"tracking255", 0, 255}, {"op3", 3, 0}};
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        r = napi(cases[i].op, cases[i].param, 7, 1, &a);
        show(cases[i].name, r, &a);
    }
    napi(0, 0, 9, 1, NULL);
    printf("unregister-read-only %ld\n", reg(UNREGISTER_NAPI, read_only, 1));
    r = napi(0, 0, 0, 0, &a);
    show("kept", r, &a);
}

static void ids(void) {
    printf("add-dynamic %ld\n", napi(1, ID, 0, 0, NULL));
    printf("del-dynamic %ld\n", napi(2, ID, 0, 0, NULL));
    napi(0, 1, 0, 0, NULL);
    printf("add-0 %ld\n", napi(1, 0, 0, 0, NULL));
    printf("del-0 %ld\n", napi(2, 0, 0, 0, NULL));
    printf("add %ld\n", napi(1, ID, 0, 0, NULL));
    printf("add-again %ld\n", napi(1, ID, 0, 0, NULL));
    printf("del-other %ld\n", napi(2, ID + 1, 0, 0, NULL));
    printf("del %ld\n", napi(2, ID, 0, 0, NULL));
    printf("del-again %ld\n", napi(2, ID, 0, 0, NULL));
    napi(1, ID, 0, 0, NULL);
    napi(0, 1, 0, 0, NULL);
    printf("del-after-register %ld\n", napi(2, ID, 0, 0, NULL));
    reg(UNREGISTER_NAPI, NULL, 1);
    printf("add-after-unregister %ld\n", napi(1, ID, 0, 0, NULL));
}

int main(int argc, char **argv) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2 || strcmp(argv[1], "uring-napi")) return 99;
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    ring = (int)syscall(SYS_io_uring_setup, 4L, &p);
    if (ring < 0) return 1;
    settings();
    arguments();
    ids();
    return 0;
}
