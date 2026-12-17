/* IORING_REGISTER_QUERY, with a ring and without: what each answer holds,
 * the sizes and zeros written, the headers' errors, and the chain's end.
 *
 * The answers' values depend on the kernel's version and build, so only
 * what every kernel from Linux 7.0 on has is printed: that it knows at least
 * 7.0's opcodes, flags and subjects. uring-rings-latest.c has Linux master's
 * answers, and subject 3, which only master knows. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/* <linux/io_uring/query.h>, which musl has not. */
struct hdr {
    uint64_t next_entry, query_data;
    uint32_t query_op, size;
    int32_t result;
    uint32_t resv[3];
};
struct opcodes {
    uint32_t nr_request_opcodes, nr_register_opcodes;
    uint64_t feature_flags, ring_setup_flags, enter_flags, sqe_flags;
    uint32_t nr_query_opcodes, pad;
};
struct zcrx {
    uint64_t register_flags, area_flags;
    uint32_t nr_ctrl_opcodes, features, rq_hdr_size, rq_hdr_alignment;
    uint64_t resv2;
};
struct scq {
    uint64_t hdr_size, hdr_alignment;
};
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd,
        resv[3];
    uint32_t sq_off[10], cq_off[10];
};
#define IORING_REGISTER_QUERY 35

static long query(int fd, void *arg, long count) {
    long r = syscall(SYS_io_uring_register, fd, IORING_REGISTER_QUERY, arg, count);
    return r < 0 ? -errno : r;
}

static void ask(struct hdr *h, void *next, void *data, uint32_t op, uint32_t size) {
    memset(h, 0, sizeof *h);
    h->next_entry = (uint64_t)(uintptr_t)next;
    h->query_data = (uint64_t)(uintptr_t)data;
    h->query_op = op;
    h->size = size;
}

/* Whether `have` holds every bit of `want`. */
static int covers(uint64_t have, uint64_t want) { return (have & want) == want; }

static int power_of_two(uint64_t n) { return n && !(n & (n - 1)); }

static void answers(int fd, const char *how) {
    static unsigned char data[256];
    struct hdr h;
    memset(data, 0xaa, sizeof data);
    ask(&h, NULL, data, 0, sizeof(struct opcodes));
    long r = query(fd, &h, 0);
    struct opcodes o;
    memcpy(&o, data, sizeof o);
    printf("%s opcodes %ld result=%d size=%u requests>=65 %d registers>=38 %d features %d "
           "setup %d enter %d sqe %d queries>=3 %d pad=%u\n",
           how, r, h.result, h.size, o.nr_request_opcodes >= 65, o.nr_register_opcodes >= 38,
           covers(o.feature_flags, (1u << 18) - 1), covers(o.ring_setup_flags, (1u << 21) - 1),
           covers(o.enter_flags, 0xff), covers(o.sqe_flags, 0x7f), o.nr_query_opcodes >= 3, o.pad);

    memset(data, 0xaa, sizeof data);
    ask(&h, NULL, data, 1, sizeof(struct zcrx));
    r = query(fd, &h, 0);
    struct zcrx z;
    memcpy(&z, data, sizeof z);
    printf("%s zcrx %ld result=%d size=%u import %d dmabuf %d ctrl>=2 %d page-size %d "
           "header %d alignment %d resv=%llu\n",
           how, r, h.result, h.size, covers(z.register_flags, 1), covers(z.area_flags, 1),
           z.nr_ctrl_opcodes >= 2, covers(z.features, 1), z.rq_hdr_size >= 8,
           power_of_two(z.rq_hdr_alignment), (unsigned long long)z.resv2);

    memset(data, 0xaa, sizeof data);
    ask(&h, NULL, data, 2, sizeof(struct scq));
    r = query(fd, &h, 0);
    struct scq s;
    memcpy(&s, data, sizeof s);
    printf("%s scq %ld result=%d size=%u alignment %d aligned %d\n", how, r, h.result, h.size,
           power_of_two(s.hdr_alignment), s.hdr_size && s.hdr_size % s.hdr_alignment == 0);
}

/* How many bytes of `data` from `from` are `byte`, up to `len`. */
static int run(const unsigned char *data, int from, int len, unsigned char byte) {
    int n = 0;
    while (n < len && data[from + n] == byte) n++;
    return n;
}

static void sizes(void) {
    static unsigned char data[0x1000];
    struct hdr h;
    /* A size short of the answer takes its start. */
    memset(data, 0xaa, sizeof data);
    ask(&h, NULL, data, 2, 8);
    long r = query(-1, &h, 0);
    printf("short %ld result=%d size=%u written %d after %d\n", r, h.result, h.size,
           8 - run(data, 0, 8, 0xaa), run(data, 8, 64, 0xaa));
    /* A size past the answer gets zeros after it, up to a page. */
    memset(data, 0xaa, sizeof data);
    ask(&h, NULL, data, 2, 4096);
    r = query(-1, &h, 0);
    printf("long %ld result=%d size=%u zeros %d\n", r, h.result, h.size,
           run(data, (int)h.size, 4096 - (int)h.size, 0));
    /* One past a page ends the chain, whatever the subject. */
    static const uint32_t subjects[] = {2, 100};
    for (unsigned i = 0; i < 2; i++) {
        memset(data, 0xaa, sizeof data);
        ask(&h, NULL, data, subjects[i], 4097);
        r = query(-1, &h, 0);
        printf("past-page %u %ld result=%d size=%u written %d\n", subjects[i], r, h.result, h.size,
               4096 - run(data, 0, 4096, 0xaa));
    }
}

static void errors(void) {
    static unsigned char data[64];
    struct hdr h, next;
    struct {
        const char *name;
        uint32_t op, size;
        int32_t result;
        uint32_t resv;
    } cases[] = {
        {"unknown", 100, 16, 0, 0},
        {"reserved", 0, 16, 0, 1},
        {"result", 0, 16, -1, 0},
        {"no-size", 0, 0, 0, 0},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        memset(data, 0xaa, sizeof data);
        ask(&h, &next, data, cases[i].op, cases[i].size);
        h.result = cases[i].result;
        h.resv[2] = cases[i].resv;
        ask(&next, NULL, data + 32, 2, 16);
        long r = query(-1, &h, 0);
        printf("%s %ld result=%d size=%u zeros %d next result=%d size=%u\n", cases[i].name, r,
               h.result, h.size, run(data, 0, 17, 0), next.result, next.size);
    }
    printf("count %ld\n", query(-1, &h, 1));
    printf("none %ld\n", query(-1, NULL, 0));
    printf("header-fault %ld\n", query(-1, (void *)16, 0));
    void *hole = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ask(&h, NULL, hole, 0, 48);
    long r = query(-1, &h, 0);
    printf("data-fault %ld result=%d size=%u\n", r, h.result, h.size);
    ask(&h, NULL, hole, 100, 0);
    r = query(-1, &h, 0);
    printf("unknown-hole %ld result=%d size=%u\n", r, h.result, h.size);
    ask(&h, NULL, hole, 100, 8);
    printf("unknown-hole-size %ld\n", query(-1, &h, 0));
    void *read_only = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ask(&h, NULL, read_only, 2, 16);
    r = query(-1, &h, 0);
    printf("read-only %ld result=%d size=%u\n", r, h.result, h.size);
}

static void chains(void) {
    static struct hdr list[1000];
    for (int n = 999; n <= 1000; n++) {
        for (int i = 0; i < n; i++) ask(&list[i], i + 1 < n ? &list[i + 1] : NULL, NULL, 100, 0);
        long r = query(-1, list, 0);
        printf("chain %d %ld last result=%d\n", n, r, list[n - 1].result);
    }
    static unsigned char data[16];
    ask(&list[0], &list[0], data, 2, 16);
    printf("cycle %ld\n", query(-1, list, 0));
}

int main(int argc, char **argv) {
    alarm(20);
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2 || strcmp(argv[1], "uring-query")) return 99;
    answers(-1, "blind");
    struct io_uring_params p;
    memset(&p, 0, sizeof p);
    int ring = (int)syscall(SYS_io_uring_setup, 4L, &p);
    if (ring < 0) return 1;
    answers(ring, "ring");
    sizes();
    errors();
    chains();
    return 0;
}
