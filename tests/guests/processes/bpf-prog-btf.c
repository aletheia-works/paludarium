/* A program's BTF: prog_btf_fd and func_info of BPF_PROG_LOAD, compared with
   Linux (Documentation/bpf/btf.rst). For each program the error, the log at
   level 1 or 5 without its times and its count of states, and for one that
   was taken what BPF_OBJ_GET_INFO_BY_FD gives back of its functions.
   bpf-prog-btf-attributes: what is said in the attributes, and in which
   order it is looked at.
   bpf-prog-btf-functions: where functions may be and of which types, and
   where they are once the program is rewritten.
   bpf-prog-btf-random: records drawn at random for programs of a few
   functions, most of them right.
   bpf-prog-btf-tails: structures longer than the kernel's that end where
   nothing is.
   bpf-prog-btf-information: what is told of a program and to whom, and how
   long its BTF is there. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a) / sizeof *(a))
static char log_text[1 << 20];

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
enum { MAP_CREATE = 0, PROG_LOAD = 5, INFO = 15, BTF_LOAD = 18, BTF_BY_ID = 19 };

struct insn { uint8_t code, regs; int16_t off; int32_t imm; };
#define I(code, dst, src, off, imm) {(code), (uint8_t)((dst) | (src) << 4), (off), (imm)}
#define MOV(dst, imm) I(0xb7, dst, 0, 0, imm)
#define MOV_REG(dst, src) I(0xbf, dst, src, 0, 0)
#define EXIT() I(0x95, 0, 0, 0, 0)
#define FN(off) I(0x85, 0, 1, 0, off)
#define CALL(id) I(0x85, 0, 0, 0, id)
#define JA(off) I(0x05, 0, 0, off, 0)
#define JEQ(dst, imm, off) I(0x15, dst, 0, off, imm)
#define LDX_W(dst, src, off) I(0x61, dst, src, off, 0)
#define LD64(dst, lo, hi) I(0x18, dst, 0, 0, lo), I(0, 0, 0, 0, hi)
/* The packet's byte at `at`, through the context in R6. */
#define PACKET(at) I(0x30, 0, 0, 0, at)

/* The BTF: types that a function may be of and others. */
static char strings[8192] = "\0int\0main_prog\0sub\0other\0s\0a\0one\0";
static unsigned strings_len = 36;
static uint32_t str(const char *s) {
    for (uint32_t at = 0; at < strings_len; at += (uint32_t)strlen(strings + at) + 1)
        if (!strcmp(strings + at, s)) return at;
    return 0;
}
static uint32_t types[256];
static unsigned words, last;
static uint32_t type(uint32_t name, unsigned kind, unsigned count, uint32_t size) {
    types[words++] = name, types[words++] = kind << 24 | count, types[words++] = size;
    return ++last;
}
enum { INT_KIND = 1, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC_KIND, FUNC_PROTO };
static uint32_t INT, PROTO, MAIN, SUB, OTHER, NOTHING, S, PTR_S, GIVES_S, GIVES_PTR, GLOBAL, GLOBAL_MAIN, TAKES_INT, GIVES_LONG, SUB_TWO,
    GIVES_TYPEDEF, GIVES_ENUM, LONG_NAMED;
static int make_btf(void) {
    static uint8_t made[16384];
    uint32_t sub = str("sub"), a = str("a"), one = str("one"), proto;
    INT = type(str("int"), INT_KIND, 0, 4), types[words++] = 0x01000020;
    PROTO = type(0, FUNC_PROTO, 0, INT);
    MAIN = type(str("main_prog"), FUNC_KIND, 0, PROTO);
    SUB = type(sub, FUNC_KIND, 0, PROTO);
    OTHER = type(str("other"), FUNC_KIND, 0, PROTO);
    proto = type(0, FUNC_PROTO, 0, 0), NOTHING = type(sub, FUNC_KIND, 0, proto);
    S = type(str("s"), STRUCT, 1, 8), types[words++] = a, types[words++] = INT, types[words++] = 0;
    PTR_S = type(0, PTR, 0, S);
    proto = type(0, FUNC_PROTO, 0, S), GIVES_S = type(sub, FUNC_KIND, 0, proto);
    proto = type(0, FUNC_PROTO, 0, PTR_S), GIVES_PTR = type(sub, FUNC_KIND, 0, proto);
    GLOBAL = type(sub, FUNC_KIND, 1, PROTO);
    GLOBAL_MAIN = type(str("main_prog"), FUNC_KIND, 1, PROTO);
    proto = type(0, FUNC_PROTO, 1, INT), types[words++] = a, types[words++] = INT;
    TAKES_INT = type(sub, FUNC_KIND, 0, proto);
    uint32_t wide = type(one, INT_KIND, 0, 8);
    types[words++] = 0x01000040;
    proto = type(0, FUNC_PROTO, 0, wide), GIVES_LONG = type(sub, FUNC_KIND, 0, proto);
    proto = type(0, FUNC_PROTO, 2, INT), types[words++] = a, types[words++] = INT, types[words++] = str("s"), types[words++] = PTR_S;
    SUB_TWO = type(sub, FUNC_KIND, 0, proto);
    uint32_t of = type(one, TYPEDEF, 0, INT);
    proto = type(0, FUNC_PROTO, 0, of), GIVES_TYPEDEF = type(sub, FUNC_KIND, 0, proto);
    of = type(one, ENUM, 1, 4), types[words++] = a, types[words++] = 1;
    proto = type(0, FUNC_PROTO, 0, of), GIVES_ENUM = type(sub, FUNC_KIND, 0, proto);
    /* The longest name that every master takes. */
    memset(strings + strings_len, 'n', 511);
    LONG_NAMED = type(strings_len, FUNC_KIND, 0, PROTO);
    strings_len += 512;
    const uint32_t header[6] = {0x0001eb9f, 24, 0, words * 4, words * 4, strings_len};
    memcpy(made, header, sizeof header);
    memcpy(made + 24, types, words * 4);
    memcpy(made + 24 + words * 4, strings, strings_len);
    uint32_t attr[10] = {0};
    *(uint64_t *)attr = (uintptr_t)made;
    attr[4] = 24 + words * 4 + strings_len;
    *(uint64_t *)(attr + 2) = (uintptr_t)log_text, attr[5] = sizeof log_text, attr[6] = 1;
    int fd = (int)bpf(BTF_LOAD, attr, sizeof attr);
    if (fd < 0) say("the BTF %d %s", fd, log_text);
    return fd;
}

/* The program that is being made. */
static struct insn insns[64];
static unsigned count, level, func_size, funcs, relocations;
static uint32_t func[4096];
static int btf, btf_fd, other_file;
static uint64_t func_at;

static void code(const struct insn *of, unsigned n) { memcpy(insns, of, n * sizeof *of), count = n; }
#define CODE(...) code((const struct insn[]){__VA_ARGS__}, COUNT(((const struct insn[]){__VA_ARGS__})))
static void put_func(uint32_t at, uint32_t id) {
    if (!funcs) memset(func, 0, sizeof func);
    uint32_t *f = func + funcs * func_size / 4;
    funcs++;
    f[0] = at, f[1] = id;
}
static void list_funcs(const uint32_t (*f)[2], unsigned n) {
    for (funcs = 0; funcs < n;) put_func(f[funcs][0], f[funcs][1]);
}
#define FUNC(...) list_funcs((const uint32_t[][2]){__VA_ARGS__}, COUNT(((const uint32_t[][2]){__VA_ARGS__})))

/* A main program that calls one function. */
static void base(void) {
    memset(func, 0, sizeof func);
    level = 1 | 4, func_size = 8, funcs = relocations = 0;
    btf_fd = btf, func_at = (uintptr_t)func;
    CODE(FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    put_func(0, MAIN), put_func(3, SUB);
}

/* The log, but for the lines, and the ends of lines, that say how long it
   took and how many states there were. */
static void tell_log(void) {
    for (char *l = log_text; *l;) {
        char *end = strchr(l, '\n'), *next = end ? end + 1 : l + strlen(l), *cut;
        if (end) *end = 0;
        if ((cut = strstr(l, "processed ")) || (cut = strstr(l, "verification time "))) *cut = 0, end = cut;
        if (*l || !cut) say("  |%s%s", l, end ? "" : " (no end)");
        l = next;
    }
}

#define U32(at) (*(uint32_t *)(info + (at)))
#define U64(at) (*(uint64_t *)(info + (at)))
static long ask(int fd, uint8_t *info) {
    struct { uint32_t fd, len; uint64_t at; } a = {(uint32_t)fd, 232, (uintptr_t)info};
    return bpf(INFO, &a, sizeof a);
}
static uint32_t given[512];
static void tell_info(int fd) {
    uint8_t info[256] = {0};
    memset(given, 0xee, sizeof given);
    U32(132) = 8, U64(136) = (uintptr_t)given, U32(144) = COUNT(given) / 2;
    long r = ask(fd, info);
    uint32_t is_there = U32(128) != 0, told = U32(144), size = U32(132), lines = U32(148), line_size = U32(172);
    say("  info %ld, btf %u, func_info %u of %u, line_info %u of %u", r, is_there, told, size, lines, line_size);
    for (unsigned k = 0; k < told && k < COUNT(given) / 2; k++) say("  func %u %u", given[2 * k], given[2 * k + 1]);
}

/* The union bpf_attr, whose func_info_rec_size the kernel may write. */
static uint32_t attr[42];
static int load(void) {
    memset(attr, 0, sizeof attr);
    attr[0] = 1, attr[1] = count;
    *(uint64_t *)(attr + 2) = (uintptr_t)insns, *(uint64_t *)(attr + 4) = (uintptr_t) "GPL";
    attr[6] = level, attr[7] = level ? sizeof log_text : 0;
    if (level) *(uint64_t *)(attr + 8) = (uintptr_t)log_text;
    attr[18] = (uint32_t)btf_fd, attr[19] = func_size;
    *(uint64_t *)(attr + 20) = func_at;
    attr[22] = funcs, attr[29] = relocations;
    log_text[0] = 0;
    return (int)bpf(PROG_LOAD, attr, sizeof attr);
}
static void row(const char *name) {
    int fd = load();
    say("== %s: %d", name, fd < 0 ? fd : 0);
    if (attr[19] != func_size) say("  the size of a record is %u now", attr[19]);
    tell_log();
    if (fd < 0) return;
    tell_info(fd);
    close(fd);
}
#define ROW(name, ...) do { base(); __VA_ARGS__; row(name); } while (0)
static char title[200];
#define NAME(...) (snprintf(title, sizeof title, __VA_ARGS__), title)

static int case_attributes(void) {
    ROW("two functions", (void)0);
    ROW("a BTF and no function", funcs = 0);
    ROW("a BTF and no function, with a size and a place of nothing", funcs = 0, func_size = 3, func_at = 1);
    ROW("no function, no such file", funcs = 0, btf_fd = 999);
    ROW("no such file", btf_fd = 999);
    ROW("a file that is no BTF", btf_fd = 0);
    ROW("a map", btf_fd = other_file);
    ROW("no such file, no log", btf_fd = 999, level = 0);
    ROW("no such file, a bad instruction", btf_fd = 999, insns[1].code = 0xff);
    ROW("no such file, a function past the end", btf_fd = 999, insns[0].imm = 100);
    ROW("no such file, 3 bytes for a function", btf_fd = 999, func_size = 3);
    static const uint32_t sizes[] = {0, 1, 4, 7, 8, 9, 10, 12, 16, 20, 248, 252, 253, 256, 260, 4096, 0x80000008, 0xfffffffc};
    for (unsigned k = 0; k < COUNT(sizes); k++) {
        unsigned size = sizes[k] >= 8 && sizes[k] <= 4096 ? sizes[k] & ~3u : 8;
        ROW(NAME("functions of %u bytes", sizes[k]), funcs = 0, func_size = size, put_func(0, MAIN), put_func(3, SUB), func_size = sizes[k]);
        if (size < 12) continue;
        ROW(NAME("functions of %u bytes, something past the first", sizes[k]), funcs = 0, func_size = size, put_func(0, MAIN), put_func(3, SUB), func[size / 4 - 1] = 1, func_size = sizes[k]);
        ROW(NAME("functions of %u bytes, something past the second", sizes[k]), funcs = 0, func_size = size, put_func(0, MAIN), put_func(3, SUB), func[size / 4 + 2] = 1, func_size = sizes[k]);
        ROW(NAME("functions of %u bytes, something past a wrong first", sizes[k]), funcs = 0, func_size = size, put_func(1, 0), put_func(3, SUB), func[size / 4 - 1] = 1, func_size = sizes[k]);
        ROW(NAME("functions of %u bytes, a wrong first, something past the second", sizes[k]), funcs = 0, func_size = size, put_func(1, 0), put_func(3, SUB), func[size / 4 + 2] = 1, func_size = sizes[k]);
    }
    static const uint32_t counts[] = {1, 3, 4, 100, 0x08000000, 0x10000000, 0x20000000, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned k = 0; k < COUNT(counts); k++) ROW(NAME("%u functions", counts[k]), funcs = counts[k]);
    ROW("too many functions, of 3 bytes", funcs = 0x10000000, func_size = 3);
    ROW("too many functions, no such file", funcs = 0x10000000, btf_fd = 999);
    ROW("too many functions, nowhere", funcs = 0x10000000, func_at = 0);
    ROW("functions at 1", func_at = 1);
    ROW("functions nowhere", func_at = 0);
    ROW("functions of 12 bytes at 1", func_at = 1, func_size = 12);
    char *edge = (char *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + 4096;
    munmap(edge, 4096);
    ROW("the second where nothing is", memcpy(edge - 8, func, 8), func_at = (uintptr_t)edge - 8);
    ROW("the first wrong, the second where nothing is", func[0] = 1, memcpy(edge - 8, func, 8), func_at = (uintptr_t)edge - 8);
    ROW("half of the second where nothing is", memcpy(edge - 12, func, 12), func_at = (uintptr_t)edge - 12);
    ROW("the end of the second of 12 bytes where nothing is", funcs = 0, func_size = 12, put_func(0, MAIN), put_func(3, SUB), memcpy(edge - 20, func, 20), func_at = (uintptr_t)edge - 20);
    /* A record of 252 bytes that goes on where nothing is: with something in
       what is there past its 8 bytes, or nothing. */
    static const unsigned there[] = {4, 8, 9, 12, 16, 20, 128, 248, 251};
    for (unsigned k = 0; k < COUNT(there); k++)
        for (unsigned some = 0; some < 3; some++) {
            if (some && there[k] <= 8) continue;
            char *at = edge - there[k];
            ROW(NAME("%u of 252 bytes there, %s", there[k], some == 0 ? "zeros" : some == 1 ? "the last not 0" : "the ninth not 0"), funcs = 1, func_size = 252, memset(edge - 256, 0, 256),
                memcpy(at, func, there[k] < 8 ? there[k] : 8), some ? at[some == 1 ? there[k] - 1 : 8] = 1 : 0, func_at = (uintptr_t)at);
        }
    /* The other way: the record where nothing is, and what is past it there. */
    char *later = (char *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + 4096;
    munmap(later - 4096, 4096);
    for (int some = 0; some < 2; some++) ROW(NAME("the 8 bytes where nothing is, %d past them", some), funcs = 1, func_size = 12, *(uint32_t *)later = some, func_at = (uintptr_t)later - 8);
    /* The attributes where they cannot be written, without the member that
       the log's length goes to. */
    uint32_t *fixed = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (uint32_t tail = 0; tail < 2; tail++) {
        base();
        funcs = 0, func_size = 12, put_func(0, MAIN), put_func(3, SUB), func[2] = tail;
        int fd = load();
        if (fd >= 0) close(fd);
        attr[19] = 12, log_text[0] = 0;
        mprotect(fixed, 4096, PROT_READ | PROT_WRITE);
        memcpy(fixed, attr, sizeof attr);
        mprotect(fixed, 4096, PROT_READ);
        long r = bpf(PROG_LOAD, fixed, 120);
        say("== attributes that cannot be written, the first's tail %u: %ld", tail, r < 0 ? r : 0);
        tell_log();
        if (r >= 0) close((int)r);
    }
    ROW("relocations", relocations = 1);
    ROW("relocations and no function", relocations = 1, funcs = 0);
    ROW("relocations and no such file", relocations = 1, btf_fd = 999);
    ROW("relocations, the first function wrong", relocations = 1, func[0] = 1);
    ROW("relocations, a function past the end", relocations = 1, func[2] = 100);
    ROW("relocations, a bad instruction", relocations = 1, insns[1].code = 0xff);
    static const unsigned levels[] = {0, 1, 4, 5};
    for (unsigned k = 0; k < COUNT(levels); k++) {
        ROW(NAME("level %u", levels[k]), level = levels[k]);
        ROW(NAME("level %u, the first function wrong", levels[k]), level = levels[k], func[0] = 1);
        ROW(NAME("level %u, too few functions", levels[k]), level = levels[k], funcs = 1);
        ROW(NAME("level %u, a number returned that was never written", levels[k]), level = levels[k], insns[3] = (struct insn)MOV_REG(0, 5));
    }
    return 0;
}

static void three(void) {
    CODE(FN(3), FN(4), MOV(0, 0), EXIT(), MOV(0, 0), EXIT(), MOV(0, 1), EXIT());
}
static int case_functions(void) {
    const uint32_t ids[] = {0, INT, PROTO, MAIN, SUB, OTHER, NOTHING, S, PTR_S, GIVES_S, GIVES_PTR, GLOBAL, GLOBAL_MAIN, TAKES_INT, GIVES_LONG, SUB_TWO, GIVES_TYPEDEF,
                            GIVES_ENUM, LONG_NAMED, last, last + 1, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned k = 0; k < COUNT(ids); k++) {
        ROW(NAME("the main program is type %u", k), func[1] = ids[k]);
        /* A global function is checked in another way, which is not here yet. */
        if (ids[k] != GLOBAL && ids[k] != GLOBAL_MAIN) ROW(NAME("the function is type %u", k), func[3] = ids[k]);
        ROW(NAME("both are type %u, the second at 0", k), func[1] = func[3] = ids[k], func[2] = 0);
    }
    static const uint32_t places[] = {0, 1, 2, 3, 4, 5, 6, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned a = 0; a < COUNT(places); a++)
        for (unsigned b = 0; b < COUNT(places); b++) ROW(NAME("functions at %u and %u", places[a], places[b]), func[0] = places[a], func[2] = places[b]);
    ROW("a third function", put_func(4, OTHER));
    ROW("the first wrong in both, the second too", func[0] = 1, func[1] = 0, func[3] = 0);
    ROW("the first's type wrong, the second's place", func[1] = 0, func[2] = 0);
    ROW("the first good, the second wrong in both", func[2] = 0, func[3] = 0);
    ROW("three functions", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}));
    ROW("three functions, two in a wrong order", three(), FUNC({0, MAIN}, {6, SUB}, {4, OTHER}));
    ROW("three functions of one type", three(), FUNC({0, SUB}, {4, SUB}, {6, SUB}));
    ROW("three functions, two said", three(), FUNC({0, MAIN}, {4, SUB}));
    ROW("three functions, the last said and the second not", three(), FUNC({0, MAIN}, {6, SUB}));
    ROW("a function never called", CODE(MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {2, SUB}));
    ROW("a function alone", CODE(MOV(0, 0), EXIT()), FUNC({0, MAIN}));
    ROW("a function in the second half of the first instruction", CODE(LD64(0, 1, 2), EXIT()), FUNC({0, MAIN}, {1, SUB}));
    ROW("a function said to be in a second half", CODE(FN(2), MOV(0, 0), EXIT(), LD64(0, 1, 2), EXIT()), FUNC({0, MAIN}, {4, SUB}));
    ROW("a call into a second half", CODE(FN(3), MOV(0, 0), EXIT(), LD64(0, 1, 2), EXIT()), FUNC({0, MAIN}, {4, SUB}));
    ROW("a function said past the end, a call too", FUNC({0, MAIN}, {9, SUB}), insns[0].imm = 100);
    ROW("too few functions, a call past the end", funcs = 1, insns[0].imm = 100);
    ROW("too few functions, a bad instruction", funcs = 1, insns[1].code = 0xff);
    ROW("a bad instruction", insns[1].code = 0xff);
    ROW("a jump into the next function", CODE(FN(2), JA(1), EXIT(), MOV(0, 0), EXIT()));
    ROW("too few functions, a jump into the next", funcs = 1, CODE(FN(2), JA(1), EXIT(), MOV(0, 0), EXIT()));
    ROW("a function that goes on into the next", CODE(FN(2), MOV(0, 0), MOV(0, 0), MOV(0, 0), EXIT()));
    ROW("a function that calls itself", CODE(FN(2), MOV(0, 0), EXIT(), FN(-1), EXIT()));
    ROW("a function that calls the main program", CODE(FN(2), MOV(0, 0), EXIT(), FN(-4), EXIT()));
    ROW("two functions that call each other", CODE(FN(3), FN(4), MOV(0, 0), EXIT(), FN(1), EXIT(), FN(-3), EXIT()), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}));
    ROW("a register never written", insns[3] = (struct insn)MOV_REG(0, 5));
    ROW("a register the call took", CODE(FN(2), MOV_REG(0, 1), EXIT(), MOV(0, 0), EXIT()));
    ROW("a pointer to the stack returned", insns[3] = (struct insn)MOV_REG(0, 10));
    ROW("too much stack", CODE(I(0x7a, 10, 0, -2048, 0), FN(2), MOV(0, 0), EXIT(), I(0x7a, 10, 0, -16, 0), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {4, SUB}));
    ROW("a long name, a register never written", func[3] = LONG_NAMED, insns[3] = (struct insn)MOV_REG(0, 5));
    ROW("a long name, a function that calls itself", func[3] = LONG_NAMED, CODE(FN(2), MOV(0, 0), EXIT(), FN(-1), EXIT()));
    /* What a type says that a function takes and gives is not looked at. */
    const uint32_t kinds[] = {SUB, TAKES_INT, NOTHING, SUB_TWO, GIVES_PTR, GIVES_S, GIVES_LONG, GIVES_TYPEDEF, GIVES_ENUM};
    for (unsigned k = 0; k < COUNT(kinds); k++) {
        ROW(NAME("%u, called with a number", k), CODE(MOV(1, 5), FN(2), MOV(0, 0), EXIT(), MOV_REG(0, 1), EXIT()), FUNC({0, MAIN}, {4, kinds[k]}));
        ROW(NAME("%u, called with nothing", k), CODE(MOV_REG(6, 1), CALL(7), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, kinds[k]}));
        ROW(NAME("%u, whose result is used", k), CODE(MOV(1, 5), FN(1), EXIT(), MOV(0, 7), EXIT()), FUNC({0, MAIN}, {3, kinds[k]}));
        ROW(NAME("%u, that gives a pointer", k), CODE(MOV(1, 5), FN(2), MOV(0, 0), EXIT(), MOV_REG(0, 10), EXIT()), FUNC({0, MAIN}, {4, kinds[k]}));
        ROW(NAME("%u, that sets no R0", k), CODE(MOV(1, 5), FN(2), MOV(0, 0), EXIT(), EXIT()), FUNC({0, MAIN}, {4, kinds[k]}));
        ROW(NAME("%u, never come to", k), CODE(MOV(6, 0), JEQ(6, 0, 2), MOV(1, 5), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, kinds[k]}));
    }
    /* Where the functions are once the instructions before them are others. */
    ROW("fields of the context before a function", CODE(LDX_W(0, 1, 4), LDX_W(2, 1, 16), FN(2), MOV(0, 0), EXIT(), LDX_W(0, 1, 0), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, SUB}));
    ROW("a division before a function", CODE(CALL(7), MOV(1, 9), I(0x3f, 1, 0, 0, 0), FN(2), MOV(0, 0), EXIT(), I(0x34, 1, 0, 0, 3), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}));
    ROW("a division as a function begins", CODE(CALL(7), MOV_REG(1, 0), FN(2), MOV(0, 0), EXIT(), I(0x3f, 1, 1, 0, 0), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, SUB}));
    ROW("the packet before a function", CODE(MOV_REG(6, 1), PACKET(0), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, SUB}));
    ROW("jumps to the next before a function", CODE(JA(0), JA(0), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, SUB}));
    ROW("a function that begins with a jump to the next", CODE(FN(2), MOV(0, 0), EXIT(), JA(0), MOV(0, 0), EXIT()));
    ROW("a way never come to before a function", CODE(MOV(6, 0), JEQ(6, 0, 1), MOV(0, 1), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}));
    ROW("the first of two functions never come to", CODE(MOV(6, 0), JEQ(6, 0, 1), FN(3), FN(4), MOV(0, 0), EXIT(), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}, {8, OTHER}));
    ROW("the second of two functions never come to", CODE(MOV(6, 0), JEQ(6, 0, 1), FN(5), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}, {8, OTHER}));
    return 0;
}

static uint32_t seed;
static uint32_t draw(uint32_t below) {
    seed = seed * 1664525 + 1013904223;
    return (seed >> 8) % below;
}
/* Programs of 1 to 5 functions, each of which calls some of those after it,
   and a record for each, now and then a wrong one. */
static int case_random(void) {
    const uint32_t ids[] = {MAIN, SUB, OTHER, NOTHING, GIVES_S, GIVES_PTR, TAKES_INT, GIVES_LONG, SUB_TWO, GIVES_TYPEDEF, GIVES_ENUM};
    const uint32_t bad[] = {0, INT, PROTO, S, PTR_S, last + 1, 0xffffffff};
    for (unsigned n = 0; n < 600; n++) {
        seed = n;
        unsigned total = 1 + draw(5), start[6], len[5];
        base();
        funcs = count = 0;
        for (unsigned f = 0; f < total; f++) len[f] = draw(3), start[f] = f ? start[f - 1] + len[f - 1] + (total - f) + 2 : 0;
        for (unsigned f = 0; f < total; f++) {
            for (unsigned k = 0; k < len[f]; k++) insns[count++] = draw(4) ? (struct insn)MOV(0, (int)k) : (struct insn)JA(0);
            for (unsigned g = f + 1; g < total; g++) {
                unsigned called = draw(6) ? g : f + 1;
                insns[count] = (struct insn)FN((int)start[called] - (int)count - 1), count++;
            }
            insns[count++] = (struct insn)MOV(0, 0), insns[count++] = (struct insn)EXIT();
        }
        for (unsigned f = 0; f < total; f++) {
            if (!draw(24)) continue;
            uint32_t at = draw(24) ? start[f] : draw(count + 2), id = draw(24) ? ids[draw(COUNT(ids))] : bad[draw(COUNT(bad))];
            put_func(at, id);
        }
        if (!draw(24)) put_func(draw(count + 2), SUB);
        if (!draw(24)) insns[draw(count)] = (struct insn)MOV_REG(0, 5);
        if (!draw(24)) insns[draw(count)] = (struct insn)FN(-(int)draw(4));
        row(NAME("random %u", n));
    }
    return 0;
}

/* The structures a caller may have longer: with something past what the
   kernel knows, or nothing, before a page where nothing is. */
static int case_tails(void) {
    char *edge = (char *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + 4096;
    munmap(edge, 4096);
    uint32_t map_attr[32] = {2, 4, 8, 1};
    int map = (int)bpf(MAP_CREATE, map_attr, 72);
    base(), func_size = 8, count = 0;
    CODE(MOV(0, 0), EXIT()), FUNC({0, MAIN});
    int prog = load(), fds[] = {map, prog, btf};
    say("made %d %d", map >= 0, prog >= 0);
    static const unsigned there[] = {300, 512, 1000, 4096};
    for (unsigned k = 0; k < COUNT(there); k++)
        for (int some = 0; some < 3; some++) {
            char *at = edge - there[k];
            unsigned size = there[k] + 64 > 4096 ? 4096 : there[k] + 64;
            for (int longer = 0; longer < 2; longer++) {
                unsigned len = longer ? size : there[k];
                memset(edge - 4096, 0, 4096);
                memcpy(at, map_attr, sizeof map_attr);
                if (some) at[some == 1 ? there[k] - 1 : 280] = 1;
                long r = bpf(MAP_CREATE, at, len);
                say("%u bytes of %u there, %d: a map %ld", there[k], len, some, r < 0 ? r : 0);
                if (r >= 0) close((int)r);
                for (unsigned f = 0; f < COUNT(fds); f++) {
                    memset(edge - 4096, 0, 4096);
                    if (some) at[some == 1 ? there[k] - 1 : 280] = 1;
                    uint32_t ask[4] = {(uint32_t)fds[f], len};
                    *(uint64_t *)(ask + 2) = (uintptr_t)at;
                    r = bpf(INFO, ask, 16);
                    say("  information of %u: %ld, %u", f, r, ask[1]);
                }
                memset(edge - 4096, 0, 4096);
                if (some) at[some == 1 ? there[k] - 1 : 280] = 1;
                static char packet[64];
                uint32_t test[20] = {(uint32_t)prog, 0, sizeof packet};
                *(uint64_t *)(test + 4) = (uintptr_t)packet;
                test[10] = len, *(uint64_t *)(test + 12) = (uintptr_t)at;
                r = bpf(10, test, sizeof test);
                say("  a test run: %ld", r);
            }
        }
    return 0;
}

static int case_information(void) {
    base();
    int fd = load();
    say("loaded %d", fd >= 0);
    funcs = 0;
    int plain = load();
    static const struct { const char *name; uint32_t size, count; int place; } asked[] = {
        {"nothing", 0, 0, 1}, {"a size alone", 8, 0, 1}, {"one", 8, 1, 1}, {"two", 8, 2, 1}, {"more than there are", 8, 9, 1}, {"all, nowhere", 8, 9, 0},
        {"of 4 bytes", 4, 1, 1}, {"of 12 bytes", 12, 1, 1}, {"some and no size", 0, 1, 1}, {"none of 4 bytes", 4, 0, 1}, {"all, at a place that cannot be written", 8, 2, 2},
        {"none, at a place that cannot be written", 8, 0, 2}, {"4294967295", 8, 0xffffffff, 1}, {"536870912", 8, 0x20000000, 1}, {"536870913", 8, 0x20000001, 1},
    };
    for (unsigned who = 0; who < 4; who++) {
        pid_t child = fork();
        if (!child) {
            if (who & 1 && (setgid(65534) || setuid(65534))) _exit(9);
            for (unsigned k = 0; k < COUNT(asked); k++) {
                uint8_t info[256] = {0};
                memset(given, 0xee, sizeof given);
                U32(128) = 77, U32(132) = asked[k].size, U32(144) = asked[k].count;
                U64(136) = asked[k].place == 1 ? (uintptr_t)given : (uint64_t)asked[k].place / 2;
                long r = ask(who & 2 ? plain : fd, info);
                const char *btf_id = U32(128) == 77 ? "as it was" : U32(128) ? "there" : "0";
                uint32_t told = U32(144), size = U32(132);
                int place = U64(136) != 0;
                say("%s, %s, %s: %ld, btf %s, %u of %u, place %d", who & 2 ? "no function" : "two functions", who & 1 ? "nobody" : "root", asked[k].name, r, btf_id, told, size, place);
                for (unsigned n = 0; n < 5; n++) say("  %d", (int)given[n]);
            }
            _exit(0);
        }
        waitpid(child, NULL, 0);
    }
    /* The program keeps its BTF. */
    uint8_t info[256] = {0};
    ask(fd, info);
    uint32_t by_id[4] = {U32(128)};
    close(btf);
    int again = (int)bpf(BTF_BY_ID, by_id, sizeof by_id);
    say("the BTF while the program is there %d", again >= 0 ? 0 : again);
    if (again >= 0) close(again);
    close(fd), close(plain);
    /* A program may go a little after its last descriptor. */
    long r = 0;
    for (int k = 0; k < 500 && (r = bpf(BTF_BY_ID, by_id, sizeof by_id)) >= 0; k++) close((int)r), usleep(10000);
    say("and after it %ld", r);
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    uint32_t map[4] = {2, 4, 8, 1};
    btf = make_btf(), other_file = (int)bpf(MAP_CREATE, map, sizeof map);
    if (!strcmp(mode, "bpf-prog-btf-attributes")) return case_attributes();
    if (!strcmp(mode, "bpf-prog-btf-functions")) return case_functions();
    if (!strcmp(mode, "bpf-prog-btf-random")) return case_random();
    if (!strcmp(mode, "bpf-prog-btf-tails")) return case_tails();
    if (!strcmp(mode, "bpf-prog-btf-information")) return case_information();
    return 2;
}
