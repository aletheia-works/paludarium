/* BPF_BTF_LOAD, compared with Linux: BTFs written out here as numbers
   (Documentation/bpf/btf.rst), without libbpf. For each, the error, the
   length of the log at level 1, a hash of the log, and its last line, which
   says why one was refused.
   bpf-btf-types: every kind of type, right and with each of its fields
   wrong in turn, and what each may refer to.
   bpf-btf-header: the header's fields and the places of the sections, and a
   log level that there is not.
   bpf-btf-random: BTFs of a few types with fields drawn at random, most of
   which are right one by one; what they refer to decides.
   bpf-btf-object: the log's arguments, the flags, the descriptor, its
   fdinfo and BPF_OBJ_GET_INFO_BY_FD, and the IDs, with their errors and as
   nobody. The kernel's own BTFs have IDs too, so what is printed of an ID
   is only how it compares with others. Its BTF has no kind that only Linux
   master has, unlike the other three modes', so that an older kernel takes
   it too.

   Master has changed since the 7.4 that these are compared with: a name may
   have 4,096 bytes and not 512 (00b7fccc41c7), an address may have a
   section's name (17fb63b1b3a3) and be of a value (5cd0f5e2c7de), and
   structures and arrays are looked at before the rest (9867cc99fb19). What
   the two answer in different ways is left out here, where NEWER is, and
   bpf_btf/measured.txt has it. It can come back with a 7.5 to compare with. */
#define _GNU_SOURCE
#define NEWER(what) if (what) continue
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))

static void say(const char *format, ...) {
    va_list list;
    va_start(list, format);
    vprintf(format, list);
    va_end(list);
    putchar('\n');
    fflush(stdout);
}

static long bpf(unsigned command, void *attr, unsigned size) {
    long r = syscall(SYS_bpf, command, attr, size);
    return r < 0 ? -errno : r;
}
enum { MAP_CREATE = 0, MAP_LOOKUP = 1, OBJ_PIN = 6, INFO = 15, BTF_LOAD = 18, BTF_BY_ID = 19, BTF_NEXT = 23 };

/* The members of union bpf_attr for BPF_BTF_LOAD, and room after them. */
struct load {
    uint64_t btf, log;
    uint32_t size, log_size, level, true_size, flags;
    int32_t token;
    uint32_t rest[22];
};

static char log_text[1 << 20];

enum {
    INT = 1, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC,
    PROTO, VAR, DATASEC, FLOAT, DECL_TAG, TYPE_TAG, ENUM64, LOC_PARAM, LOC_PROTO, LOCSEC, KINDS
};

/* The strings, and where each is. */
static const char strings[] = "\0int\0s\0a\0.data\0a-b\0\351t\0a b\0c\001";
enum { NONE = 0, WORD = 1, S = 5, A = 7, SECTION = 9, DASH = 15, BYTE = 19, SPACE = 22, ODD = 26, PAST = sizeof strings };

/* The BTF that is being made: its header, types and strings. */
static uint32_t made[4096];
static unsigned words;
static void word(uint32_t w) { made[words++] = w; }
static void type(unsigned name, unsigned kind, unsigned count, unsigned flag, uint32_t size) {
    word(name);
    word(flag << 31 | kind << 24 | count);
    word(size);
}
static void begin(void) { words = 6; }
static unsigned finish(void) {
    unsigned types = (words - 6) * 4;
    const uint32_t header[6] = {0x0001eb9f, 24, 0, types, types, sizeof strings};
    memcpy(made, header, sizeof header);
    memcpy(made + words, strings, sizeof strings);
    return words * 4 + sizeof strings;
}

static long load(const void *btf, unsigned size, struct load *a) {
    memset(a, 0, sizeof *a);
    a->btf = (uintptr_t)btf;
    a->size = size;
    a->level = 1;
    a->log = (uintptr_t)log_text;
    a->log_size = sizeof log_text;
    log_text[0] = 0;
    return bpf(BTF_LOAD, a, sizeof *a);
}

static void tell(const char *name, int n, int m, unsigned size) {
    struct load a;
    long fd = load(made, size, &a);
    if (fd >= 0) close((int)fd);
    size_t end = strlen(log_text), from = end;
    uint32_t hash = 2166136261u;
    for (size_t c = 0; c < end; c++) hash = (hash ^ (uint8_t)log_text[c]) * 16777619u;
    if (from) from--;
    while (from && log_text[from - 1] != '\n') from--;
    if (end && log_text[end - 1] == '\n') log_text[end - 1] = 0;
    say("%s %d %d: %ld, log %u %08x %s", name, n, m, fd < 0 ? fd : 0, a.true_size, hash,
        log_text + from);
}

/* 1 an int, 2 a prototype and 3 a function of it, which kernels have had for
   long. */
static void old_base(void) {
    begin();
    type(WORD, INT, 0, 0, 4), word(0x01000020);
    type(NONE, PROTO, 1, 0, 0), word(A), word(1);
    type(S, FUNC, 1, 0, 2);
}
/* What the BTFs of every kind begin with: those, 4 a location's parameter
   and 5 its prototype, which only Linux master has. */
static void base(void) {
    old_base();
    type(NONE, LOC_PARAM, 1, 0, 4), word(8), word(3);
    type(NONE, LOC_PROTO, 1, 0, 0), word(4);
}
enum { BASE = 5 };

/* A right type of each kind, and what it refers to, if anything. */
static void right(unsigned kind, uint32_t to) {
    switch (kind) {
    case INT: type(WORD, INT, 0, 0, 4), word(0x01000020); break;
    case ARRAY: type(NONE, ARRAY, 0, 0, 0), word(to), word(1), word(3); break;
    case STRUCT: type(S, STRUCT, 2, 0, 24), word(A), word(to), word(0), word(NONE), word(1), word(128); break;
    case UNION: type(S, UNION, 1, 0, 24), word(A), word(to), word(0); break;
    case ENUM: type(S, ENUM, 1, 1, 4), word(A), word(-2); break;
    case FWD: type(S, FWD, 0, 1, 0); break;
    case TYPEDEF:
    case TYPE_TAG: type(S, kind, 0, 0, to); break;
    case FUNC: type(S, FUNC, 0, 0, to); break;
    case PROTO: type(NONE, PROTO, 2, 0, to), word(A), word(to), word(NONE), word(0); break;
    case VAR: type(S, VAR, 0, 0, to), word(1); break;
    case DATASEC: type(SECTION, DATASEC, 1, 0, 8), word(to), word(0), word(4); break;
    case FLOAT: type(S, FLOAT, 0, 0, 8); break;
    case DECL_TAG: type(S, DECL_TAG, 0, 0, to), word(-1); break;
    case ENUM64: type(S, ENUM64, 1, 0, 8), word(A), word(-2), word(1); break;
    case LOC_PARAM: type(NONE, LOC_PARAM, 1, 0, 4), word(8), word(5); break;
    case LOC_PROTO: type(NONE, LOC_PROTO, 1, 0, 0), word(to); break;
    case LOCSEC: type(SECTION, LOCSEC, 1, 0, 0), word(to), word(5), word(16); break;
    default: type(NONE, kind, 0, 0, to);
    }
}
static uint32_t target(unsigned kind) {
    static const uint8_t to[KINDS] = {[FUNC] = 2, [DECL_TAG] = 3, [LOC_PROTO] = 4, [LOCSEC] = 3};
    return kind == DATASEC ? BASE + 1 : to[kind] ? to[kind] : 1;
}

/* What the rows of case_types do not come to one at a time. */
static void more_types(void) {
    /* An array counted by what begins with a number that an int could have. */
    static const uint8_t counts[] = {ARRAY, STRUCT, UNION, ENUM, ENUM64};
    for (unsigned k = 0; k < COUNT(counts); k++) {
        base();
        unsigned at = words;
        right(counts[k], 1);
        made[at + 3] = 16;
        type(NONE, ARRAY, 0, 0, 0), word(1), word(BASE + 1), word(3);
        while (counts[k] == ARRAY && words < 80) type(NONE, PTR, 0, 0, 0);
        tell("counted by", counts[k], 16, finish());
    }
    /* Structures whose bits do not fit in 32 of them. */
    static const uint32_t large[] = {8, 0x1fffffff, 0x20000000, 0x20000001, 0x40000000, 0x80000001, -1};
    for (unsigned in = 0; in < COUNT(large); in++)
        for (unsigned out = 0; out < COUNT(large); out++)
            for (unsigned flag = 0; flag < 2; flag++) {
                begin();
                type(S, STRUCT, 0, 0, large[in]);
                type(S, flag ? UNION : STRUCT, 1, flag, large[out]), word(A), word(1), word(0);
                tell("a large member", (int)(in * 10 + out), (int)flag, finish());
            }
    /* A location's flags, size, values and name. */
    for (unsigned flags = 0; flags < 128; flags++)
        for (unsigned n = 1; n < 4; n++) {
            begin();
            type(flags & 64 ? SECTION : NONE, LOC_PARAM, n, 0, 4), word(flags & 63);
            for (unsigned k = 0; k < n; k++) word(k);
            NEWER((flags & 68) == 68 || flags == 22);
            tell("a location's flags", (int)flags, (int)n, finish());
        }
    for (unsigned size = 1; size < 18; size++)
        for (unsigned n = 1; n < 6; n++) {
            begin();
            type(NONE, LOC_PARAM, n, 0, size), word(2);
            for (unsigned k = 0; k < n; k++) word(k);
            tell("a location of bytes", (int)size, (int)n, finish());
        }
    /* A variable in a section of fewer bytes than it has, or more. */
    for (unsigned size = 1; size < 20; size++) {
        begin();
        type(WORD, INT, 0, 0, 8), word(64);
        type(S, VAR, 0, 0, 1), word(1);
        type(SECTION, DATASEC, 1, 0, 24), word(2), word(0), word(size);
        tell("a variable of bytes", (int)size, 0, finish());
    }
    /* Each kind with two things wrong, and parts of every name. */
    static const uint32_t names[] = {NONE, WORD, SPACE, ODD, PAST - 1, PAST}, ids[] = {0, 1, 99, 0x100000};
    for (unsigned kind = INT; kind < KINDS; kind++)
        for (unsigned n = 0; n < COUNT(names); n++)
            for (unsigned way = 0; way < 16; way++) {
                base();
                if (kind == DATASEC) right(VAR, 1);
                unsigned at = words;
                right(kind, target(kind));
                made[at] = names[n];
                if (way & 1) made[at + 1] |= 1u << 31;
                if (way & 2) made[at + 1] += 1, word(0), word(0), word(0);
                if (way & 12) made[at + 2] = way & 8 ? way & 4 ? 0x100000 : 0 : 3;
                tell("two wrong", (int)(kind * 100 + n), (int)way, finish());
            }
    static const uint8_t owners[] = {STRUCT, UNION, ENUM, ENUM64, PROTO};
    for (unsigned k = 0; k < COUNT(owners); k++)
        for (unsigned n = 0; n < COUNT(names); n++)
            for (unsigned id = 0; id < COUNT(ids); id++) {
                base();
                unsigned at = words;
                right(owners[k], 1);
                made[at + 3] = names[n], made[at + 4] = ids[id];
                tell("a part's name", (int)(owners[k] * 100 + n), (int)id, finish());
            }
}

static int case_types(void) {
    static const uint32_t values[] = {0, 1, 2, 3, 5, 8, 9, 12, 16, 17, 31, 40, 0x80, 0x20000000, 0x7fffffff, -1};
    static const uint32_t names[] = {NONE, WORD, SECTION, DASH, BYTE, SPACE, ODD, PAST - 1, PAST};
    for (unsigned kind = INT; kind <= KINDS; kind++) {
        for (unsigned what = 0; what < 4; what++) {
            unsigned count = what == 1 ? COUNT(names) : what == 3 ? 4 : 1;
            for (unsigned n = 0; n < count; n++) {
                base();
                if (kind == DATASEC) right(VAR, 1);
                unsigned at = words;
                right(kind, target(kind));
                if (what == 1) made[at] = names[n];
                if (what == 2) made[at + 1] ^= 1u << 31;
                if (what == 3) made[at + 1] ^= n + 1;
                tell(what == 0 ? "right" : what == 1 ? "name" : what == 2 ? "flag" : "count", (int)kind, (int)n, finish());
            }
        }
        /* Every number after the first two, one at a time. */
        for (unsigned w = 2; w < 9; w++)
            for (unsigned n = 0; n < COUNT(values); n++) {
                base();
                if (kind == DATASEC) right(VAR, 1);
                unsigned at = words;
                right(kind, target(kind));
                if (at + w >= words) continue;
                made[at + w] = values[n];
                tell("number", (int)(kind * 100 + w), (int)values[n], finish());
            }
        /* What refers to it, by itself and through a typedef. */
        for (unsigned from = PTR; from < KINDS; from++)
            for (unsigned through = 0; through < 2; through++) {
                base();
                unsigned id = BASE + 1;
                if (kind == DATASEC) right(VAR, 1), id++;
                right(kind, target(kind));
                if (through) type(S, TYPEDEF, 0, 0, id++);
                right(from, id);
                NEWER(kind == FUNC && through && from >= ARRAY && from <= UNION);
                tell(through ? "to a typedef of" : "to", (int)kind, (int)from, finish());
            }
    }
    /* Ints of as many bits as their bytes have, and of fewer, where one is
       used: by an array, and by a member of any width and place, in a struct
       that ends with the bits, a byte later, or a byte after the bytes. */
    static const uint8_t sizes[] = {1, 2, 4, 8, 16}, bits[] = {8, 16, 32, 64, 128}, places[] = {0, 1, 7, 8};
    for (unsigned n = 0; n < COUNT(sizes); n++)
        for (unsigned b = 0; b <= n; b++) {
            for (unsigned use = 0; use < 2; use++) {
                begin();
                type(WORD, INT, 0, 0, 4), word(0x01000020);
                type(WORD, INT, 0, 0, sizes[n]), word(bits[b]);
                type(NONE, ARRAY, 0, 0, 0), word(use ? 1 : 2), word(use ? 2 : 1), word(3);
                tell("an array of an int", sizes[n] * 1000 + bits[b], (int)use, finish());
            }
            const uint32_t widths[] = {0, 1, bits[b] - 1u, bits[b], bits[b] + 1u, 255}, ends[] = {bits[b] / 8, bits[b] / 8 + 1u, sizes[n] + 1u};
            for (unsigned w = 0; w <= COUNT(widths); w++)
                for (unsigned at = 0; at < COUNT(places); at++)
                    for (unsigned end = 0; end < COUNT(ends); end++) {
                        unsigned flag = w < COUNT(widths);
                        begin();
                        type(WORD, INT, 0, 0, 4), word(0x01000020);
                        type(WORD, INT, 0, 0, sizes[n]), word(bits[b]);
                        type(S, STRUCT, 1, flag, ends[end]), word(A), word(2), word((flag ? widths[w] << 24 : 0) | places[at]);
                        tell("a member of an int", sizes[n] * 1000 + bits[b], (int)(w * 100 + at * 10 + end), finish());
                    }
        }
    static const uint8_t ways[] = {PTR, CONST, TYPEDEF, STRUCT, UNION, ARRAY, PROTO, VAR};
    /* A function that is wrong, or of a nameless argument, and good ones, far
       from what is looked at first; with locations of as many arguments or not. */
    for (unsigned way = PTR; way <= TYPE_TAG; way++)
        for (unsigned what = 0; what < 4; what++)
            for (unsigned alias = 0; alias < 2; alias++) {
                begin();
                type(WORD, INT, 0, 0, 4), word(0x01000020);
                right(way, 3 + !alias);
                if (alias) type(S, TYPEDEF, 0, 0, 4);
                else type(NONE, PTR, 0, 0, 0);
                type(S, FUNC, what == 3, 0, what ? 5 : 1);
                type(NONE, PROTO, 1, 0, 0), word(what == 1 ? A : NONE), word(1);
                tell("a function behind", (int)way, (int)(what * 2 + alias), finish());
            }
    for (unsigned a = 0; a < COUNT(ways); a++)
        for (unsigned b = 0; b < COUNT(ways); b++)
            for (unsigned good = 0; good < 2; good++) {
                begin();
                type(WORD, INT, 0, 0, 4), word(0x01000020);
                right(ways[a], 3), right(ways[b], 4);
                type(S, FUNC, 0, 0, good ? 5 : 1);
                type(NONE, PROTO, 0, 0, 0);
                tell("a function two behind", ways[a] * 100 + ways[b], (int)good, finish());
            }
    for (unsigned takes = 0; takes < 4; takes++)
        for (unsigned has = 0; has < 4; has++) {
            begin();
            type(WORD, INT, 0, 0, 4), word(0x01000020);
            type(NONE, PROTO, takes, 0, 0);
            for (unsigned k = 0; k < takes; k++) word(k == 2 ? NONE : A), word(k == 2 ? 0 : 1);
            type(S, FUNC, 0, 0, 2);
            type(NONE, LOC_PROTO, has, 0, 0);
            for (unsigned k = 0; k < has; k++) word(0);
            type(SECTION, LOCSEC, 2, 0, 0), word(3), word(4), word(0), word(3), word(takes == 1 ? 1 : 4), word(8);
            tell("locations", (int)takes, (int)has, finish());
        }
    /* Rounds and long ways, through each two kinds in turn. */
    for (unsigned a = 0; a < COUNT(ways); a++)
        for (unsigned b = 0; b < COUNT(ways); b++) {
            int newer = (ways[a] == TYPEDEF || ways[a] == CONST) && ways[b] >= ARRAY && ways[b] <= UNION;
            begin();
            type(WORD, INT, 0, 0, 4), word(0x01000020);
            right(ways[a], 3), right(ways[b], 2);
            if (!newer) tell("round", ways[a], ways[b], finish());
            for (unsigned deep = 31; deep < 35; deep++) {
                NEWER(newer && deep > 32);
                begin();
                type(WORD, INT, 0, 0, 4), word(0x01000020);
                for (unsigned k = 0; k < deep; k++) right(ways[k % 2 ? b : a], k + 1 < deep ? k + 3 : 1);
                tell("a long way", ways[a] * 100 + ways[b], (int)deep, finish());
            }
        }
    /* Long ways that come back to their first type. */
    static const uint8_t back[] = {PTR, CONST, TYPEDEF, STRUCT, VAR};
    for (unsigned a = 0; a < COUNT(back); a++)
        for (unsigned deep = 30; deep < 35; deep++) {
            begin();
            type(WORD, INT, 0, 0, 4), word(0x01000020);
            right(back[a], 3);
            for (unsigned k = 1; k < deep; k++) right(CONST, k + 1 < deep ? k + 3 : back[a] == VAR ? 3 : 2);
            tell("a long way back", back[a], (int)deep, finish());
        }
    more_types();
    return 0;
}

/* A load of what is made, of `size` bytes, with the attribute's other fields
   set by the rest: the error, and the log's length where it was written. */
#define ASK(what, ...) do {                                                             \
        memset(&a, 0, sizeof a);                                                        \
        a.btf = (uintptr_t)made; a.size = size; a.true_size = 77;                       \
        unsigned len = sizeof a;                                                        \
        __VA_ARGS__;                                                                    \
        long fd = bpf(BTF_LOAD, &a, len);                                               \
        if (fd >= 0) close((int)fd);                                                    \
        say("%s: %ld, true size %u", what, fd < 0 ? fd : 0, a.true_size);               \
    } while (0)

/* A log level that there is not is told of before a token or a missing
   capability only by master. */
static void wrong_levels(unsigned size) {
    struct load a;
    ASK("no such token, a wrong level", a.flags = 1 << 16, a.token = 900, a.level = 16);
    pid_t child = fork();
    if (!child) {
        if (setgid(65534) || setuid(65534)) _exit(9);
        ASK("as nobody, a wrong level", a.level = 16);
        _exit(0);
    }
    waitpid(child, NULL, 0);
}

static int case_header(void) {
    static const uint32_t values[] = {0, 1, 2, 3, 4, 8, 20, 23, 24, 25, 28, 32, 36, 40, 0xeb9f, 0x1eb9f, 0x101eb9f, 0x2eb9f, 0x7fffffff, 0xffffffff};
    unsigned size;
    for (unsigned longer = 0; longer < 2; longer++)
        for (unsigned w = 0; w < (longer ? 8 : 6); w++)
            for (unsigned n = 0; n < COUNT(values); n++) {
                begin();
                type(WORD, INT, 0, 0, 4), word(0x01000020);
                size = finish();
                if (longer) {
                    /* A header with the layout's place, and 8 bytes there. */
                    memmove((char *)made + 32, (char *)made + 24, size - 24);
                    made[1] = 32, made[6] = 16 + sizeof strings, made[7] = 8;
                    memset((char *)made + size + 8, 0, 8);
                    size += 16;
                }
                made[w] = values[n];
                tell(longer ? "long header" : "header", (int)w, (int)values[n], size);
            }
    begin();
    type(WORD, INT, 0, 0, 4), word(0x01000020);
    size = finish();
    wrong_levels(size);
    for (unsigned cut = 0; cut <= size + 1; cut++) tell("cut", (int)cut, 0, cut);
    ((char *)made)[size - 1] = 'x';
    tell("strings that do not end", 0, 0, size);
    ((char *)made)[40] = 'x';
    tell("strings that do not begin", 0, 0, size);
    /* Long names: of a section, a struct and an int, and one the log cuts. */
    static const unsigned long_kinds[] = {DATASEC, STRUCT, INT}, lengths[] = {511, 512, 513, 514, 2038, 2039, 2040, 3000, 4097};
    for (unsigned k = 0; k < COUNT(long_kinds); k++)
        for (unsigned n = 0; n < COUNT(lengths); n++) {
            NEWER(long_kinds[k] != INT && lengths[n] > 512 && lengths[n] <= 4096);
            begin();
            type(1, long_kinds[k], 0, 0, 4);
            if (long_kinds[k] == INT) word(0x01000020);
            finish();
            made[5] = lengths[n] + 2;
            memset((char *)(made + words), 'n', lengths[n] + 2);
            ((char *)(made + words))[0] = ((char *)(made + words))[lengths[n] + 1] = 0;
            tell("a long name", (int)long_kinds[k], (int)lengths[n], words * 4 + lengths[n] + 2);
        }
    return 0;
}

static uint64_t seed = 20261225;
static uint32_t any(uint32_t below) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 20) % below;
}
#define ONE_OF(...) ((const uint32_t[]){__VA_ARGS__}[any(COUNT(((const uint32_t[]){__VA_ARGS__})))])

/* Type `id` of any kind; it refers to one before it, sometimes to any of
   the `last` types, and rarely to none or past them. */
static void random_type(uint32_t id, uint32_t last) {
    unsigned kind = any(3) ? ONE_OF(PTR, ARRAY, STRUCT, STRUCT, UNION, CONST, TYPEDEF, TYPE_TAG, PROTO, VAR) : 1 + any(KINDS - 1);
    unsigned at = words, wrong = any(150);
#define TO (any(12) ? 1 + any(id - 1) : any(5) ? 1 + any(last) : any(last + 2))
    unsigned flag = any(3) == 0, count = any(4);
    switch (kind) {
    case INT: {
        type(WORD, INT, 0, 0, ONE_OF(1, 2, 4, 8, 16, 3));
        uint32_t encoding = any(3) << 24, offset = (any(8) ? 0 : any(9)) << 16;
        word(encoding | offset | ONE_OF(8, 32, 32, 16, 64, 5, 24));
        break;
    }
    case ARRAY: type(NONE, ARRAY, 0, 0, 0), word(TO), word(any(2) ? 1 : TO), word(ONE_OF(0, 1, 2, 5, 1 << 28, 1u << 31)); break;
    case STRUCT:
    case UNION: {
        /* A call's arguments are drawn in no set order, so one draws alone. */
        uint32_t bit = 0, size = ONE_OF(0, 4, 8, 16, 32, 64);
        type(any(2) ? S : NONE, kind, count, flag, size);
        for (unsigned k = 0; k < count; k++) {
            uint32_t bits = flag ? ONE_OF(0, 0, 1, 5, 8, 31, 32, 33, 64) : 0;
            word(any(4) ? A : NONE), word(TO), word(bits << 24 | bit);
            if (kind == STRUCT) bit += bits ? bits : ONE_OF(32, 64, 8, 1, 128);
        }
        break;
    }
    case PROTO:
        type(NONE, PROTO, count, 0, any(2) ? 0 : TO);
        for (unsigned k = 0; k < count; k++) {
            unsigned more = k + 1 == count && any(2);
            word(more || !any(5) ? NONE : A), word(more ? 0 : TO);
        }
        break;
    case DATASEC:
        type(SECTION, DATASEC, count, 0, 16);
        for (unsigned k = 0; k < count; k++) word(TO), word(4 * k), word(4);
        break;
    case DECL_TAG: type(S, DECL_TAG, 0, flag, TO), word(any(3) - 1); break;
    case LOC_PROTO:
        type(NONE, LOC_PROTO, count, 0, 0);
        for (unsigned k = 0; k < count; k++) word(any(2) ? 0 : TO);
        break;
    case LOCSEC:
        type(SECTION, LOCSEC, count, 0, 0);
        for (unsigned k = 0; k < count; k++) word(TO), word(TO), word(8 * k);
        break;
    default: right(kind, TO);
    }
    if (wrong == 0) made[at] = any(PAST + 1);
    if (wrong == 1) made[at + 1] ^= 1u << 31;
    if (wrong == 2 && words > at + 3) made[at + 3 + any(words - at - 3)] ^= 1u << any(32);
}

static int case_random(void) {
    /* Those with more than one thing wrong, of which master tells another
       since it looks at structures first. */
    static const short newer[] = {
        16, 30, 40, 51, 61, 66, 72, 74, 94, 100, 124, 134, 148, 149, 151, 158, 159, 162, 183, 225, 237, 246,
        258, 269, 270, 277, 285, 290, 312, 377, 379, 404, 412, 438, 461, 478, 482, 485, 489, 495, 507, 519, 532,
        537, 561, 564, 567, 576, 581, 588, 613, 618, 622, 635, 636, 647, 652, 657, 670, 673, 676, 680, 691, 692,
        712, 717, 722, 723, 729, 730, 735, 745, 793, 810, 812, 815, 818, 854, 859, 875, 880, 890, 896, 918, 985,
        990, 994, 1015, 1018, 1032, 1035, 1044, 1066, 1093, 1094, 1096, 1110, 1144, 1195, 1230, 1246, 1248,
        1264, 1284, 1286, 1295, 1301, 1308, 1310, 1319, 1340, 1345, 1360, 1363, 1371, 1380, 1400, 1437, 1442,
        1446, 1454, 1490, 1496, 1498, 1523, 1533, 1542, 1543, 1546, 1551, 1573, 1597, 1611, 1636, 1666, 1683,
        1720, 1734, 1758, 1778, 1791, 1801, 1826, 1838, 1840, 1862, 1876, 1891, 1902, 1903, 1930, 1939, 1943,
        1944, 1978, 1987, 1993, 1994, 1996, 2004, 2006, 2017, 2018, 2020, 2023, 2024, 2031, 2033, 2034, 2035,
        2073, 2095, 2104, 2129, 2158, 2162, 2164, 2176, 2207, 2216, 2223, 2244, 2256, 2265, 2273, 2277, 2296,
        2297, 2298, 2308, 2313, 2353, 2360, 2380, 2400, 2411, 2474, 2483, 2491, 2492, 2518, 2562, 2565, 2566,
        2577, 2595, 2598, 2599, 2613, 2615, 2657, 2673, 2686, 2690, 2703, 2718, 2743, 2744, 2756, 2759, 2790,
        2829, 2843, 2853, 2884, 2889, 2893, 2900, 2922, 2960, 2970, 2983, 2994, 3029, 3033, 3039, 3053, 3100,
        3118, 3164, 3165, 3169, 3172, 3190, 3207, 3210, 3221, 3222, 3224, 3229, 3230, 3244, 3256, 3273, 3275,
        3281, 3282, 3299, 3308, 3315, 3335, 3356, 3380, 3391, 3449, 3450, 3480, 3481, 3490, 3497, 3499, 3505,
        3510, 3520, 3527, 3560, 3570, 3571, 3577, 3597, 3598, 3618, 3631, 3634, 3648, 3663, 3668, 3669, 3701,
        3704, 3715, 3719, 3730, 3748, 3793, 3806, 3808, 3825, 3828, 3844, 3857, 3880, 3881, 3886, 3888, 3896,
        3908, 3916, 3918, 3933, 3948, 3961, 3978, 3980, 4001, 4006, 4011, 4018, 4047, 4065, 4067, 4079, 4088,
        4094, 4121, 4125, 4152, 4169, 4173, 4210, 4223, 4294, 4299, 4302, 4306, 4324, 4326, 4333, 4337, 4339,
        4356, 4365, 4395, 4405, 4407, 4408, 4410, 4423, 4431, 4448, 4475, 4501, 4507, 4508, 4537, 4543, 4544,
        4556, 4565, 4579, 4584, 4594, 4598, 4623, 4635, 4644, 4654, 4661, 4669, 4682, 4700, 4769, 4771, 4791,
        4806, 4841, 4846, 4856, 4860, 4866, 4894, 4909, 4927, 4942, 4970, 4988
    };
    unsigned next = 0;
    for (int n = 0; n < 5000; n++) {
        uint32_t last = 2 + any(8);
        begin();
        type(WORD, INT, 0, 0, 4), word(0x01000020);
        for (uint32_t id = 2; id <= last; id++) random_type(id, last);
        unsigned size = finish();
        if (next < COUNT(newer) && newer[next] == n) next++;
        else tell("random", n, (int)last, size);
    }
    return 0;
}

struct info { uint64_t btf; uint32_t size, id; uint64_t name; uint32_t name_len, kernel; };
static char given[256], name[16];
static long ask(const char *what, int fd, struct info *i, unsigned len) {
    struct { uint32_t fd, len; uint64_t at; } a = {(uint32_t)fd, len, (uintptr_t)i};
    long r = bpf(INFO, &a, sizeof a);
    if (what)
        say("info, %s: %ld, len %u size %u id %d name len %u kernel %u, byte %d, name %d", what, r, a.len, i->size,
            i->id != 0, i->name_len, i->kernel, given[0], name[0]);
    return r;
}
static uint32_t id_of(int fd) {
    struct info i = {0};
    return ask(NULL, fd, &i, sizeof i) ? 0 : i.id;
}
static long by_id(uint32_t id, uint32_t flags, uint32_t token, uint32_t past) {
    uint32_t a[32] = {id, 0, flags, token, past};
    long fd = bpf(BTF_BY_ID, a, sizeof a);
    return fd;
}
static long next_id(uint32_t from, uint32_t *next) {
    uint32_t a[4] = {from};
    long r = bpf(BTF_NEXT, a, sizeof a);
    *next = a[1];
    return r;
}
static void info(const char *what, int fd, struct info i, unsigned len) {
    memset(given, 7, sizeof given), memset(name, 7, sizeof name);
    ask(what, fd, &i, len);
}

static int case_object(void) {
    struct load a;
    old_base();
    unsigned size = finish();
    int one = (int)load(made, size, &a), two = (int)load(made, size, &a);
    say("two %d", one >= 0 && two >= 0);
    unsigned full = a.true_size;

#define LOG(l, n) a.level = (l), a.log = (uintptr_t)log_text, a.log_size = (n)
    ASK("no log", (void)0);
    ASK("a log", LOG(1, full));
    ASK("a log too small", LOG(1, full - 1));
    ASK("a fixed log too small", LOG(9, 40));
    ASK("level 2", LOG(2, full));
    ASK("level 4", LOG(4, full));
    ASK("level 16", LOG(16, full));
    ASK("a level and no buffer", a.level = 1);
    ASK("a buffer and no level", LOG(0, full));
    ASK("a log at 1", a.level = 1, a.log = 1, a.log_size = 100);
    ASK("no data", a.btf = 0);
    ASK("no size", a.size = 0, LOG(1, 100));
    ASK("too large", a.size = (16 << 20) + 1);
    ASK("the largest, not there", a.size = 16 << 20);
    ASK("a flag", a.flags = 1);
    ASK("a token and no flag", a.token = 900);
    ASK("no such token", a.flags = 1 << 16, a.token = 900);
    ASK("not a token", a.flags = 1 << 16, a.token = 0);
    ASK("a word past", a.rest[0] = 1);
    ASK("28 bytes", len = 28);
    ASK("20 bytes", len = 20);
    ASK("16 bytes", len = 16);

    char path[64], link[64] = "";
    snprintf(path, sizeof path, "/proc/self/fd/%d", one);
    readlink(path, link, sizeof link - 1);
    struct stat st = {0};
    fstat(one, &st);
    int closes = fcntl(one, F_GETFD), opened = fcntl(one, F_GETFL) & 3;
    say("%s, flags %d %d, mode %o size %ld", link, closes, opened, st.st_mode, (long)st.st_size);
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", one);
    FILE *file = fopen(path, "r");
    uint32_t id = id_of(one), id2 = id_of(two), next, shown = 0;
    while (file && fgets(link, sizeof link, file)) sscanf(link, "btf_id: %u", &shown);
    if (file) fclose(file);
    say("fdinfo's id %d", shown == id && id != 0);
    char byte = 0;
    long r = read(one, &byte, 1);
    say("read %ld %d", r, errno);
    r = write(one, &byte, 1);
    say("write %ld %d", r, errno);
    /* Whether it has a read at all shows where there is nothing to read to. */
    r = syscall(SYS_read, one, -4096L, 1);
    say("read to the kernel's memory %ld %d", r, errno);
    r = syscall(SYS_read, one, &byte, -1L);
    say("read of too many %ld %d", r, errno);
    r = syscall(SYS_read, one, &byte, 0);
    say("read of none %ld %d", r, r < 0 ? errno : 0);
    r = pread(one, &byte, 1, 0);
    say("read at a place %ld %d", r, errno);
    r = lseek(one, 0, SEEK_SET);
    say("seek %ld %d", r, errno);
    void *mapped = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, one, 0);
    say("mmap %d %d", mapped == MAP_FAILED, errno);
    struct { uint64_t at; uint32_t fd, flags; } pin = {(uintptr_t)"/tmp/btf-pin", (uint32_t)one, 0};
    say("pin %ld", bpf(OBJ_PIN, &pin, sizeof pin));
    struct { uint32_t fd; uint64_t key, value, flags; } element = {(uint32_t)one, (uintptr_t)link, (uintptr_t)link, 0};
    say("a lookup in it %ld", bpf(MAP_LOOKUP, &element, sizeof element));

    uint64_t to = (uintptr_t)given, text = (uintptr_t)name;
    info("nothing asked", one, (struct info){0}, 32);
    info("all", one, (struct info){to, sizeof given, 0, 0, 0, 0}, 32);
    info("one byte", one, (struct info){to, 1, 0, 0, 0, 0}, 32);
    info("a buffer at 1", one, (struct info){1, 10, 0, 0, 0, 0}, 32);
    info("a name", one, (struct info){to, 10, 0, text, 16, 0}, 32);
    info("a name and no length", one, (struct info){to, 10, 0, text, 0, 0}, 32);
    info("a length and no name", one, (struct info){to, 10, 0, 0, 16, 0}, 32);
    info("a name at 1", one, (struct info){to, 10, 0, 1, 16, 0}, 32);
    info("an id and a kernel flag given", one, (struct info){to, 10, 900, 0, 0, 1}, 32);
    for (unsigned len = 0; len <= 32; len += 4) info("a shorter one", one, (struct info){to, 10, 0, 0, 0, 0}, len);
    struct info longer[2] = {{0}};
    say("a longer one %ld", ask(NULL, one, longer, 64));
    longer[1].size = 1;
    say("with more in it %ld", ask(NULL, one, longer, 64));

    say("ids %d", id2 > id);
    /* Other cases load BTFs at the same time, so others may lie between. */
    next = id;
    do r = next_id(next, &next);
    while (r == 0 && next < id2);
    say("the second comes after the first %d", r == 0 && next == id2);
    r = next_id(0x7fffffff, &next);
    say("next of 2^31 - 1 %ld", r);
    int again = (int)by_id(id, 0, 0, 0);
    say("by id %d", again >= 0 && id_of(again) == id);
#define BY_ID(what, ...) r = by_id(__VA_ARGS__), say("by id, " what " %ld", r)
    BY_ID("0", 0, 0, 0, 0);
    BY_ID("with flags", id, 1, 0, 0);
    BY_ID("a word past it", id, 0, 0, 1);
    BY_ID("no such token", id, 1 << 16, 900, 0);
    BY_ID("not a token", id, 1 << 16, 0, 0);
    int third = (int)by_id(id, 0, 900, 0);
    say("a token and no flag %ld", third < 0 ? (long)third : 0);
    if (third >= 0) close(third);
    pid_t child = fork();
    if (!child) {
        if (setgid(65534) || setuid(65534)) _exit(9);
        ASK("as nobody", (void)0);
        ASK("as nobody, no such token", a.flags = 1 << 16, a.token = 900);
        ASK("as nobody, too large", a.size = (16 << 20) + 1);
        r = next_id(0, &next);
        say("as nobody, next %ld", r);
        BY_ID("as nobody", id, 0, 0, 0);
        BY_ID("as nobody, no such token", id, 1 << 16, 900, 0);
        say("as nobody, info %d", id_of(one) == id);
        fflush(stdout);
        _exit(0);
    }
    waitpid(child, NULL, 0);
    struct rlimit limit = {3, 3};
    getrlimit(RLIMIT_NOFILE, &limit);
    struct rlimit few = {3, limit.rlim_max};
    setrlimit(RLIMIT_NOFILE, &few);
    ASK("no descriptor left", LOG(1, full));
    ASK("no descriptor left, a log too small", LOG(1, full - 1));
    ASK("no descriptor left, no types", a.size = 24);
    BY_ID("no descriptor left", id, 0, 0, 0);
    BY_ID("0, no descriptor left", 0, 0, 0, 0);
    setrlimit(RLIMIT_NOFILE, &limit);
    close(one);
    int still = (int)by_id(id, 0, 0, 0);
    say("after a close %d", still >= 0);
    close(still), close(again);
    BY_ID("after the last close", id, 0, 0, 0);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "bpf-btf-types")) return case_types();
    if (!strcmp(mode, "bpf-btf-header")) return case_header();
    if (!strcmp(mode, "bpf-btf-random")) return case_random();
    if (!strcmp(mode, "bpf-btf-object")) return case_object();
    return 2;
}
