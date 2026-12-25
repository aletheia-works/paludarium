/* A program's BTF: prog_btf_fd, func_info and line_info of BPF_PROG_LOAD,
   compared with Linux (Documentation/bpf/btf.rst). For each program the error, the log at
   level 1 or 5 without its times and its count of states, and for one that
   was taken what BPF_OBJ_GET_INFO_BY_FD gives back of its functions and
   lines.
   bpf-prog-btf-attributes: what is said in the attributes, and in which
   order it is looked at.
   bpf-prog-btf-functions: where functions may be and of which types, and
   where they are once the program is rewritten.
   bpf-prog-btf-random: records drawn at random for programs of a few
   functions, most of them right.
   bpf-prog-btf-tails: structures longer than the kernel's that end where
   nothing is.
   bpf-prog-btf-lines: which lines a program may have, and where they are
   once it is rewritten.
   bpf-prog-btf-sources: the lines in the log of a refused program.
   bpf-prog-btf-lines-random: programs and lines drawn at random.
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
#define ADD(dst, imm) I(0x07, dst, 0, 0, imm)
#define JA(off) I(0x05, 0, 0, off, 0)
#define JEQ(dst, imm, off) I(0x15, dst, 0, off, imm)
#define LDX_W(dst, src, off) I(0x61, dst, src, off, 0)
#define LD64(dst, lo, hi) I(0x18, dst, 0, 0, lo), I(0, 0, 0, 0, hi)
/* The packet's byte at `at`, through the context in R6. */
#define PACKET(at) I(0x30, 0, 0, 0, at)

/* The BTF: types that a function may be of and others. */
#define FILE_C "/src/dir/file.c"
#define FIRST "int main(void) {"
#define SECOND "    return sub();"
#define TABBED "\treturn 0;"
#define MIXED "  \t  \tx = 1;"
#define CONTROL "x\ty\001z"
#define NEWLINE "a\nb"
#define TRAILING "x;  \t "
#define SPACES "   "
#define BYTES "\303\251 = \377;"
#define DIGITS "0123456789"
#define FIFTY DIGITS DIGITS DIGITS DIGITS DIGITS
#define LONG FIFTY "a" FIFTY "b" FIFTY "c"
#define LONG_WORDS "    if (one && two && three && four && five && six && seven && eight && nine && ten && eleven && twelve) {"
#define EIGHTY_FOUR "abcdefghijklmnopqrstuvwxyz abcd" FIFTY "123"
#define TEN "          "
#define FAR TEN TEN TEN TEN TEN TEN TEN TEN TEN TEN
#define LONG_FILE "dir/" FIFTY FIFTY ".c"
#define VERY 3000
static char strings[8192] = "\0int\0main_prog\0sub\0other\0s\0a\0one\0" FILE_C "\0b.c\0dir/\0" FIRST "\0" SECOND "\0" TABBED "\0}\0" MIXED "\0" CONTROL
                             "\0" NEWLINE "\0" TRAILING "\0" SPACES "\0" BYTES "\0" LONG "\0" LONG_WORDS "\0" LONG_FILE "\0" EIGHTY_FOUR "\0" FAR "x\0" FILE_C "\0last";
static unsigned strings_len;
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
    GIVES_TYPEDEF, GIVES_ENUM, LONG_NAMED, VERY_LONG;
static int make_btf(void) {
    static uint8_t made[16384];
    /* The last string's end, and one more to know it by. */
    strings_len = 1;
    while (strcmp(strings + strings_len, "last")) strings_len += (uint32_t)strlen(strings + strings_len) + 1;
    strings_len += 5;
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
    /* Its ends are the long texts and names of files, after a directory. */
    memcpy(strings + strings_len, "dir/", 4), VERY_LONG = strings_len + 4;
    for (unsigned k = 0; k < VERY; k++) strings[VERY_LONG + k] = DIGITS[(VERY - k) % 10];
    strings_len = VERY_LONG + VERY + 1;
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
static unsigned count, level, func_size, funcs, line_size, lines, relocations;
static uint32_t func[4096], line[4096];
static int btf, btf_fd, other_file;
static uint64_t func_at, line_at;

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

static void put_line(uint32_t at, const char *file, const char *text, uint32_t number, uint32_t column) {
    uint32_t *l = line + lines * line_size / 4;
    lines++;
    l[0] = at, l[1] = str(file), l[2] = str(text), l[3] = number << 10 | column;
}
static void list_lines(const uint32_t *at, unsigned n) {
    for (lines = 0; lines < n;) put_line(at[lines], FILE_C, lines % 2 ? SECOND : FIRST, lines + 1, 5);
}
#define LINES(...) list_lines((const uint32_t[]){__VA_ARGS__}, COUNT(((const uint32_t[]){__VA_ARGS__})))

/* A main program that calls one function. */
static void base(void) {
    memset(func, 0, sizeof func), memset(line, 0, sizeof line);
    level = 1 | 4, func_size = 8, line_size = 16, funcs = lines = relocations = 0;
    btf_fd = btf, func_at = (uintptr_t)func, line_at = (uintptr_t)line;
    CODE(FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    put_func(0, MAIN), put_func(3, SUB);
}
/* With a line for each of its instructions but one. */
static void with_lines(void) {
    put_line(0, FILE_C, FIRST, 1, 1), put_line(1, FILE_C, SECOND, 2, 5), put_line(3, "b.c", TABBED, 7, 2), put_line(4, "b.c", "}", 8, 0);
}

/* The log, but for the lines, and the ends of lines, that say how long it
   took and how many states there were. */
static void tell_log(void) {
    for (char *l = log_text; *l;) {
        char *end = strchr(l, '\n'), *next = end ? end + 1 : l + strlen(l), *cut;
        if (end) *end = 0;
        if ((cut = strstr(l, "processed ")) || (cut = strstr(l, "verification time "))) *cut = 0, end = cut;
        if (*l || !cut) say("  |%s%s", l, cut ? " (goes on)" : end ? "" : " (no end)");
        l = next;
    }
}

#define U32(at) (*(uint32_t *)(info + (at)))
#define U64(at) (*(uint64_t *)(info + (at)))
static long ask(int fd, uint8_t *info) {
    struct { uint32_t fd, len; uint64_t at; } a = {(uint32_t)fd, 232, (uintptr_t)info};
    return bpf(INFO, &a, sizeof a);
}
static uint32_t given[512], given_lines[512];
static void tell_info(int fd) {
    uint8_t info[256] = {0};
    memset(given, 0xee, sizeof given), memset(given_lines, 0xee, sizeof given_lines);
    U32(132) = 8, U64(136) = (uintptr_t)given, U32(144) = COUNT(given) / 2;
    U32(172) = 16, U64(152) = (uintptr_t)given_lines, U32(148) = COUNT(given_lines) / 4;
    long r = ask(fd, info);
    uint32_t is_there = U32(128) != 0, told = U32(144), size = U32(132), told_lines = U32(148), told_size = U32(172);
    say("  info %ld, btf %u, func_info %u of %u, line_info %u of %u", r, is_there, told, size, told_lines, told_size);
    for (unsigned k = 0; k < told && k < COUNT(given) / 2; k++) say("  func %u %u", given[2 * k], given[2 * k + 1]);
    for (unsigned k = 0; k < told_lines && k < COUNT(given_lines) / 4; k++) {
        const uint32_t *l = given_lines + 4 * k;
        say("  line %u %u %u %u", l[0], l[1], l[2], l[3]);
    }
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
    attr[22] = funcs, attr[23] = line_size;
    *(uint64_t *)(attr + 24) = line_at;
    attr[26] = lines, attr[29] = relocations;
    log_text[0] = 0;
    return (int)bpf(PROG_LOAD, attr, sizeof attr);
}
static void row(const char *name) {
    int fd = load();
    say("== %s: %d", name, fd < 0 ? fd : 0);
    if (attr[19] != func_size) say("  the size of a record is %u now", attr[19]);
    if (attr[23] != line_size) say("  the size of a line is %u now", attr[23]);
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

#define LINED(name, ...) do { base(); with_lines(); __VA_ARGS__; row(name); } while (0)
#define ONE(...) CODE(__VA_ARGS__), FUNC({0, MAIN})
static int case_lines(void) {
    LINED("lines for all", (void)0);
    LINED("lines without functions", funcs = 0);
    LINED("no lines, with a size and a place of nothing", lines = 0, line_size = 3, line_at = 1);
    LINED("no such file, lines alone", funcs = 0, btf_fd = 999);
    LINED("a map, lines alone", funcs = 0, btf_fd = other_file);
    LINED("lines alone, wrong", funcs = 0, line[8] = 2);
    static const uint32_t sizes[] = {0, 1, 4, 8, 15, 16, 17, 18, 20, 24, 248, 252, 253, 256, 4096, 0x80000010, 0xfffffffc};
    for (unsigned k = 0; k < COUNT(sizes); k++) {
        unsigned size = sizes[k] >= 16 && sizes[k] <= 4096 ? sizes[k] & ~3u : 16;
        LINED(NAME("lines of %u bytes", sizes[k]), lines = 0, line_size = size, with_lines(), line_size = sizes[k]);
        if (size < 20) continue;
        LINED(NAME("lines of %u bytes, something past the first", sizes[k]), lines = 0, line_size = size, memset(line, 0, sizeof line), with_lines(), line[size / 4 - 1] = 1, line_size = sizes[k]);
        LINED(NAME("lines of %u bytes, something past the last", sizes[k]), lines = 0, line_size = size, memset(line, 0, sizeof line), with_lines(), line[3 * size / 4 + 4] = 1, line_size = sizes[k]);
        LINED(NAME("lines of %u bytes, something past a wrong first", sizes[k]), lines = 0, line_size = size, memset(line, 0, sizeof line), with_lines(), line[0] = 1, line[4] = 1, line_size = sizes[k]);
    }
    static const uint32_t counts[] = {1, 2, 3, 5, 6, 100, 0x04000000, 0x07ffffff, 0x08000000, 0x10000000, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned k = 0; k < COUNT(counts); k++) LINED(NAME("%u lines", counts[k]), lines = counts[k]);
    LINED("too many lines, of 3 bytes", lines = 0xffffffff, line_size = 3);
    LINED("too many lines, no such file", lines = 0xffffffff, btf_fd = 999);
    LINED("too many lines, the functions wrong", lines = 0xffffffff, func[0] = 1);
    LINED("too many lines, a bad instruction", lines = 0xffffffff, insns[1].code = 0xff);
    LINED("lines at 1", line_at = 1);
    LINED("lines nowhere", line_at = 0);
    LINED("functions and lines at 1", func_at = line_at = 1);
    LINED("lines of 20 bytes at 1", line_at = 1, line_size = 20);
    char *edge = (char *)mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) + 4096;
    munmap(edge, 4096);
    LINED("the second where nothing is", memcpy(edge - 16, line, 16), line_at = (uintptr_t)edge - 16);
    LINED("the first wrong, the second where nothing is", line[1] = 9999, memcpy(edge - 16, line, 16), line_at = (uintptr_t)edge - 16);
    LINED("half of the last where nothing is", memcpy(edge - 56, line, 56), line_at = (uintptr_t)edge - 56);
    uint32_t *fixed = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (uint32_t tail = 0; tail < 2; tail++) {
        base();
        line_size = 20, with_lines(), line[4] = tail;
        int fd = load();
        if (fd >= 0) close(fd);
        attr[23] = 20, log_text[0] = 0;
        mprotect(fixed, 4096, PROT_READ | PROT_WRITE);
        memcpy(fixed, attr, sizeof attr);
        mprotect(fixed, 4096, PROT_READ);
        long r = bpf(PROG_LOAD, fixed, 120);
        say("== attributes that cannot be written, the first line's tail %u: %ld", tail, r < 0 ? r : 0);
        tell_log();
        if (r >= 0) close((int)r);
    }
    static const uint32_t places[] = {0, 1, 2, 3, 4, 5, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned k = 0; k < 4; k++)
        for (unsigned a = 0; a < COUNT(places); a++) LINED(NAME("line %u at %u", k, places[a]), line[4 * k] = places[a]);
    for (unsigned a = 0; a < COUNT(places); a++)
        for (unsigned b = 0; b < COUNT(places); b++) LINED(NAME("lines at %u and %u", places[a], places[b]), lines = 2, line[0] = places[a], line[4] = places[b]);
    const uint32_t offsets[] = {0, 1, strings_len - 2, strings_len - 1, strings_len, strings_len + 1, 0x7fffffff, 0x80000000, 0xffffffff};
    for (unsigned a = 0; a < COUNT(offsets); a++) {
        LINED(NAME("the file %u", a), line[1] = offsets[a], insns[3] = (struct insn)MOV_REG(0, 5));
        LINED(NAME("the text %u", a), line[2] = offsets[a]);
        LINED(NAME("the last's text %u", a), line[14] = offsets[a]);
    }
    LINED("the place wrong and the text", line[4] = 0, line[5] = 9999);
    LINED("the text wrong, then a place", line[2] = 9999, line[4] = 0);
    LINED("no line at the function, then a wrong text", line[8] = 4, line[12] = 5, line[10] = 9999);
    LINED("no line at the function, its text wrong", lines = 3, line[8] = 4, line[10] = 9999);
    LINED("the functions wrong and the lines", func[0] = 1, line[0] = 9);
    LINED("too few functions and the lines wrong", funcs = 1, line[0] = 9);
    LINED("the lines wrong and relocations", line[0] = 9, relocations = 1);
    LINED("relocations", relocations = 1);
    LINED("a line in a second half", ONE(LD64(0, 1, 2), EXIT()), LINES(0, 1, 2));
    LINED("a line in a second half, its text wrong", ONE(LD64(0, 1, 2), EXIT()), LINES(0, 1, 2), line[5] = 9999);
    LINED("a line in a second half alone", ONE(MOV(0, 0), LD64(0, 1, 2), EXIT()), LINES(0, 2, 3));
    LINED("a line at a 0 that is no half", ONE(MOV(0, 0), I(0, 0, 0, 0, 0), EXIT()), LINES(0, 1, 2));
    LINED("a line at a 0 of other fields", ONE(MOV(0, 0), I(0, 1, 0, 0, 5), EXIT()), LINES(0, 1, 2));
    LINED("a bad instruction, no line on it", insns[2].code = 0xff);
    LINED("a line on a bad instruction, its text wrong", insns[1].code = 0xff, line[5] = 9999);
    LINED("three functions, one line", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0));
    LINED("three functions, two lines", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0, 4));
    LINED("three functions, the second without", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0, 6));
    LINED("three functions, a line before the second", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0, 3, 5));
    LINED("three functions, lines for all alone", three(), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0, 4, 6));
    /* Where the lines are once the instructions are others. */
    LINED("fields of the context", ONE(LDX_W(0, 1, 0), LDX_W(2, 1, 4), LDX_W(3, 1, 16), MOV(0, 0), EXIT()), LINES(0, 1, 2, 3, 4));
    LINED("fields of the context, lines in between", ONE(LDX_W(0, 1, 4), LDX_W(2, 1, 4), LDX_W(3, 1, 0), MOV(0, 0), EXIT()), LINES(0, 2, 4));
    LINED("divisions", ONE(MOV(0, 7), MOV(2, 3), I(0x3f, 0, 2, 0, 0), I(0x9f, 0, 2, 0, 0), MOV(0, 0), EXIT()), LINES(0, 1, 2, 3, 4, 5));
    LINED("signed divisions", ONE(MOV(0, 7), MOV(2, 3), I(0x3f, 0, 2, 1, 0), I(0x9f, 0, 2, 1, 0), I(0x3c, 0, 2, 1, 0), I(0x9c, 0, 2, 1, 0), I(0x37, 0, 0, 1, -1), I(0x97, 0, 0, 1, -1), EXIT()), LINES(0, 1, 2, 3, 4, 5, 6, 7, 8));
    LINED("a division, a function after it", CODE(CALL(7), MOV(1, 9), I(0x3f, 1, 0, 0, 0), FN(2), MOV(0, 0), EXIT(), I(0x34, 1, 0, 0, 3), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}), LINES(0, 1, 2, 3, 4, 6, 7, 8));
    LINED("the packet", ONE(MOV_REG(6, 1), PACKET(0), I(0x50, 0, 0, 0, 1), I(0x40, 0, 6, 0, 0), MOV(0, 0), EXIT()), LINES(0, 1, 2, 3, 4), insns[3] = (struct insn)MOV(0, 0));
    LINED("a helper written out", ONE(CALL(8), MOV(0, 0), CALL(5), MOV(0, 0), EXIT()), LINES(0, 1, 2, 3, 4));
    static const uint32_t dead[][6] = {{0, 1, 2, 3, 4, 5}, {0, 1, 2}, {0, 1, 2, 5}, {0, 1, 2, 3}, {0, 3}, {0, 3, 4}, {0, 2}, {0, 1}, {0, 5}, {0, 4}};
    static const unsigned dead_lines[] = {6, 3, 4, 4, 2, 3, 2, 2, 2, 2};
    for (unsigned k = 0; k < COUNT(dead); k++)
        for (int taken = 0; taken < 2; taken++) LINED(NAME("a way never taken, %u, %d", k, taken), ONE(MOV(6, taken), JEQ(6, 0, 2), MOV(0, 1), EXIT(), MOV(0, 0), EXIT()), list_lines(dead[k], dead_lines[k]));
    LINED("dead instructions at the end of a function", CODE(FN(6), MOV(6, 1), JEQ(6, 0, 1), JA(1), MOV(0, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {7, SUB}), LINES(0, 4, 7));
    LINED("jumps to the next", ONE(JA(0), MOV(0, 0), JA(0), EXIT()), LINES(0, 1, 2, 3));
    LINED("jumps to the next, a line on one", ONE(JA(0), MOV(0, 0), JA(0), EXIT()), LINES(0, 2));
    LINED("three jumps to the next", ONE(MOV(0, 0), JA(0), JA(0), JA(0), EXIT()), LINES(0, 1, 2, 3, 4));
    LINED("three jumps to the next, a line on two", ONE(MOV(0, 0), JA(0), JA(0), JA(0), EXIT()), LINES(0, 1, 2));
    LINED("a function never come to", CODE(MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {5, SUB}), LINES(0, 1, 2, 3, 4, 5, 6));
    static const uint32_t gone[][10] = {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {0, 6, 8}, {0, 2, 6, 8}, {0, 6, 7, 8}, {0, 6, 8, 9}};
    static const unsigned gone_lines[] = {10, 3, 4, 4, 4};
    for (unsigned k = 0; k < COUNT(gone); k++)
        for (int which = 0; which < 2; which++) LINED(NAME("one of two functions never come to, %u, %d", k, which), CODE(MOV(6, 0), JEQ(6, 0, 1), FN(which ? 5 : 3), FN(which ? 2 : 4), MOV(0, 0), EXIT(), MOV(0, 0), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {6, SUB}, {8, OTHER}), list_lines(gone[k], gone_lines[k]));
    LINED("a function that begins with a jump to the next", CODE(FN(2), MOV(0, 0), EXIT(), JA(0), MOV(0, 0), EXIT()), LINES(0, 3));
    LINED("the same, a line after it", CODE(FN(2), MOV(0, 0), EXIT(), JA(0), MOV(0, 0), EXIT()), LINES(0, 3, 4));
    return 0;
}

/* A program whose third line reads a register never written, after a jump
   and an instruction or two of a function with lines. */
static void bad(void) {
    CODE(CALL(7), JEQ(0, 0, 1), MOV(6, 1), MOV_REG(0, 6), EXIT()), FUNC({0, MAIN}), LINES(0, 1, 2, 3, 4);
}
#define BAD(name, ...) do { base(), bad(); __VA_ARGS__; row(name); } while (0)
/* The same with a text or a name of a file of `n` bytes for the line of the
   instruction that is refused: how long the log is and, of what it says,
   the lines that are long, by their length and both ends. */
static void long_one(unsigned n, unsigned field, unsigned lines_too) {
    /* Without the time it took, whose digits would count. */
    base(), bad(), level = 1;
    for (unsigned k = lines_too ? 0 : 3; k < (lines_too ? 5u : 4u); k++) line[4 * k + field] = VERY_LONG + VERY - n;
    int fd = load();
    say("== %s of %u%s: %d, %u bytes", field == 1 ? "a file" : "a text", n, lines_too ? " everywhere" : "", fd < 0 ? fd : 0, attr[35]);
    if (fd >= 0) close(fd);
    for (char *l = log_text; *l;) {
        char *end = strchr(l, '\n');
        size_t size = end ? (size_t)(end - l) : strlen(l);
        if (size > 90) say("  %zu%s: %.12s ... %.*s", size, end ? "" : ", no end", l, 30, l + size - 30);
        if (n % 1000 == 0 && size <= 90) say("  |%.*s", (int)size, l);
        l += size + (end != 0);
    }
}
/* The line of the instruction that is refused. */
#define AT_FAULT(file, text, number, column) (lines = 3, put_line(3, file, text, number, column), lines = 5)
static int case_sources(void) {
    BAD("a refusal", (void)0);
    BAD("no names of functions", funcs = 0);
    static const unsigned levels[] = {0, 1, 4, 5};
    for (unsigned k = 0; k < COUNT(levels); k++) BAD(NAME("level %u", levels[k]), level = levels[k]);
    /* The place and the text of the line. */
    static const char *texts[] = {"", FIRST, SECOND, TABBED, MIXED, CONTROL, NEWLINE, TRAILING, SPACES, BYTES, LONG, LONG_WORDS, "}"};
    static const uint32_t columns[] = {0, 1, 2, 3, 5, 9, 17, 100, 200, 1023};
    for (unsigned t = 0; t < COUNT(texts); t++) {
        for (unsigned k = 0; k < COUNT(columns); k++) BAD(NAME("text %u, column %u", t, columns[k]), AT_FAULT(FILE_C, texts[t], 4, columns[k]));
        BAD(NAME("text %u around", t), for (unsigned k = 0; k < 5; k++) line[4 * k + 2] = str(texts[t]));
    }
    static const char *files[] = {"", FILE_C, "b.c", "dir/", LONG_FILE, "a", SPACES, NEWLINE};
    for (unsigned k = 0; k < COUNT(files); k++) {
        BAD(NAME("the file %u", k), AT_FAULT(files[k], SECOND, 4, 5));
        BAD(NAME("the file %u of all", k), for (unsigned n = 0; n < 5; n++) line[4 * n + 1] = str(files[k]));
    }
    /* The lines around it, by their numbers. */
    static const uint32_t numbers[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 98, 99, 100, 101, 999, 1000, 9998, 9999, 10000, 99999, 1048575, 4194301, 4194302, 4194303};
    for (unsigned k = 0; k < COUNT(numbers); k++) {
        BAD(NAME("line %u alone", numbers[k]), AT_FAULT(FILE_C, SECOND, numbers[k], 5));
        BAD(NAME("line %u of five", numbers[k]), for (unsigned n = 0; n < 5; n++) line[4 * n + 3] = (numbers[k] + n - 3) << 10 | 5);
        BAD(NAME("line %u of five the other way", numbers[k]), for (unsigned n = 0; n < 5; n++) line[4 * n + 3] = (numbers[k] + 3 - n) << 10 | 5);
    }
    BAD("one number, five texts", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str(texts[n + 1]), line[4 * n + 3] = 4 << 10 | 5);
    BAD("two numbers, five texts", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str(texts[n + 1]), line[4 * n + 3] = (4 + n % 2) << 10 | 5);
    BAD("two numbers, an empty text first", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str(n < 2 ? "" : texts[n + 1]), line[4 * n + 3] = (4 + n % 2) << 10 | 5);
    BAD("the line before in another file", line[4 * 2 + 1] = str("b.c"));
    BAD("the line before in a file of the same name", line[4 * 2 + 1] = str(FILE_C) + 5);
    BAD("the lines after in another file", line[4 * 4 + 1] = str("b.c"));
    /* A text of about as many columns as there is room for, by the digits
       of the number; and a mark far in. */
    static const uint32_t digits[] = {4, 40, 400, 4000, 98, 8};
    for (unsigned k = 0; k < COUNT(digits); k++)
        for (unsigned less = 0; less < 9; less++) BAD(NAME("line %u of %u columns", digits[k], 84 - less), AT_FAULT(FILE_C, SECOND, digits[k], 5), line[4 * 3 + 2] = str(EIGHTY_FOUR) + less);
    for (unsigned less = 0; less <= 100; less += 10) BAD(NAME("a text after %u blanks", 100 - less), AT_FAULT(FILE_C, SECOND, 4, 5), line[4 * 3 + 2] = str(FAR "x") + less);
    for (unsigned k = 1; k < 4; k++)
        for (unsigned less = 0; less < 32; less += 1 + less / 8) BAD(NAME("line %u after %u blanks", digits[k], 100 - less), AT_FAULT(FILE_C, SECOND, digits[k], 5), line[4 * 3 + 2] = str(FAR "x") + less);
    /* What of the caller's way a refusal in a function names. */
    static const int regs[] = {0, 1, 2, 6};
    for (unsigned k = 0; k < COUNT(regs); k++)
        for (unsigned set = 0; set < 2; set++)
            for (unsigned way = 0; way < 14; way++)
                for (unsigned deep = 0; deep < 2; deep++) {
                    int reg = regs[k];
                    static const char *const ways[] = {"read", "added to", "read after a helper", "written", "read after a branch", "copied", "read again after a helper", "added to after a branch", "added to before a branch", "read from the stack", "added to twice", "copied after a branch", "read from the stack after a branch", "invalidated after a branch"};
                    base(), level = 1, count = 0;
#define PUT(...) (insns[count++] = (struct insn)__VA_ARGS__)
                    PUT(LDX_W(7, 1, 0)), PUT(JEQ(7, 0, 1)), PUT(MOV(9, 0));
                    if (set) PUT(MOV(reg, 5));
                    PUT(FN(2)), PUT(MOV(0, 0)), PUT(EXIT());
                    func[2] = count, funcs = 2 + deep;
                    if (deep) PUT(FN(2)), PUT(MOV(0, 0)), PUT(EXIT()), func[4] = count, func[5] = func[3];
                    if (way == 1) PUT(ADD(reg, 1));
                    if (way == 2) PUT(CALL(7));
                    if (way == 3) PUT(MOV(reg, 3));
                    if (way == 4) PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0));
                    if (way > 9) PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0));
                    if (way == 10) PUT(ADD(reg, 1)), PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0)), PUT(ADD(reg, 1));
                    if (way == 5 || way == 11) PUT(MOV_REG(8, reg));
                    if (way == 6 || way == 13) PUT(MOV_REG(9, reg)), PUT(CALL(7));
                    if (way == 7) PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0)), PUT(ADD(reg, 1));
                    if (way == 8) PUT(ADD(reg, 1)), PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0));
                    if (way == 9 || way == 12) PUT(I(0x7b, 10, reg, -8, 0)), PUT(I(0x79, 8, 10, -8, 0));
                    PUT(LDX_W(3, way == 5 || way == 9 || way == 11 || way == 12 ? 8 : reg, 0)), PUT(MOV(0, 0)), PUT(EXIT());
                    row(NAME("R%d %s, %s in a function%s", reg, set ? "set" : "not set", ways[way], deep ? " of a function" : ""));
                }
    /* The same of the main program and its context. */
    for (unsigned way = 0; way < 6; way++) {
        static const char *const ways[] = {"read", "added to", "added to twice", "copied", "read from the stack", "invalidated"};
        base(), level = 1, count = 0;
        PUT(LDX_W(7, 1, 0)), PUT(JEQ(7, 0, 1)), PUT(MOV(9, 0));
        if (way == 1 || way == 2) PUT(ADD(1, 1));
        if (way == 2) PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(9, 0)), PUT(ADD(1, 1));
        if (way == 3) PUT(MOV_REG(8, 1));
        if (way == 4) PUT(I(0x7b, 10, 1, -8, 0)), PUT(I(0x79, 8, 10, -8, 0));
        if (way == 5) PUT(CALL(7));
        PUT(LDX_W(3, way == 3 || way == 4 ? 8 : 1, 1)), PUT(FN(2)), PUT(MOV(0, 0)), PUT(EXIT()), func[2] = count, PUT(MOV(0, 0)), PUT(EXIT());
        row(NAME("the context %s after a branch", ways[way]));
    }
    /* After a function that has returned, with a branch of its own. */
    for (unsigned k = 0; k < COUNT(regs); k++)
        for (unsigned way = 0; way < 2; way++) {
            base(), level = 1, count = 0, funcs = 3;
            PUT(LDX_W(7, 1, 0)), PUT(JEQ(7, 0, 1)), PUT(MOV(9, 0)), PUT(FN(4)), PUT(MOV(regs[k], 5)), PUT(FN(7)), PUT(MOV(0, 0)), PUT(EXIT());
            func[2] = count, func[4] = count + 5, func[5] = func[3];
            PUT(LDX_W(8, 10, -8)), PUT(JEQ(8, 0, 1)), PUT(MOV(regs[k], 0)), PUT(MOV(0, 0)), PUT(EXIT());
            if (way) PUT(ADD(regs[k], 1));
            PUT(LDX_W(3, regs[k], 0)), PUT(MOV(0, 0)), PUT(EXIT());
            row(NAME("R%d %s in a function after another", regs[k], way ? "added to" : "read"));
        }
    /* What a function's call leaves of its caller's registers. */
    LINED("a register before a function's call", CODE(MOV(2, 5), FN(2), MOV_REG(0, 1), EXIT(), MOV(0, 0), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    LINED("another", CODE(MOV(2, 5), FN(2), MOV_REG(0, 2), EXIT(), MOV(0, 0), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    LINED("one never written", CODE(MOV(2, 5), FN(2), MOV_REG(0, 3), EXIT(), MOV(0, 0), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    LINED("before two calls", CODE(MOV(2, 5), FN(3), FN(2), MOV_REG(0, 2), EXIT(), MOV(0, 0), EXIT()), LINES(0, 1, 2, 5), func[2] = 5);
    LINED("before a helper's in the function", CODE(MOV(2, 5), FN(2), MOV_REG(0, 2), EXIT(), CALL(7), MOV(0, 0), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    LINED("in the function called", CODE(MOV(2, 5), FN(2), MOV(0, 0), EXIT(), CALL(7), MOV_REG(0, 2), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    LINED("read in it too", CODE(MOV(2, 5), FN(2), MOV_REG(0, 2), EXIT(), MOV_REG(0, 2), EXIT()), LINES(0, 1, 2, 4), func[2] = 4);
    /* The same file by another string of the same letters. */
    uint32_t again = strings_len - 5 - (uint32_t)sizeof FILE_C;
    BAD("the line before in the same file, named again", line[4 * 2 + 1] = again);
    BAD("one line, its file named twice", for (unsigned n = 0; n < 5; n++) line[4 * n + 1] = n % 2 ? again : str(FILE_C), line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | 1);
    BAD("one line, two files of one name", for (unsigned n = 0; n < 5; n++) line[4 * n + 1] = str(FILE_C) + n % 2 * 5, line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | 1);
    BAD("one line, a file of no name", for (unsigned n = 0; n < 5; n++) line[4 * n + 1] = str(n % 2 ? "dir/" : ""), line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | 1);
    LINED("the packet read in a function, a wrong line", CODE(MOV(0, 0), FN(1), EXIT(), PACKET(0), EXIT()), funcs = 0, LINES(0, 3), line[4] = 9);
    LINED("the packet read in a function, lines", CODE(MOV(0, 0), FN(1), EXIT(), PACKET(0), EXIT()), funcs = 0, LINES(0, 3));
    LINED("a jump out of the program, a wrong line", ONE(MOV(0, 0), JEQ(0, 0, 9), EXIT()), LINES(0, 1), line[4] = 9);
    BAD("lines at the first alone", LINES(0));
    BAD("lines at the first and the one after it", LINES(0, 4));
    BAD("lines at the refused alone", LINES(0, 3));
    BAD("a line between the jump and the refused", LINES(0, 2));
    /* In a function, and what its caller and others have of the same file. */
    LINED("in a function", CODE(FN(3), MOV(0, 0), MOV(0, 0), EXIT(), MOV(0, 0), MOV_REG(0, 5), EXIT()), FUNC({0, MAIN}, {4, SUB}), LINES(0, 1, 2, 3, 4, 5, 6));
    LINED("in a function without a line for itself", CODE(FN(3), MOV(0, 0), MOV(0, 0), EXIT(), MOV(0, 0), MOV_REG(0, 5), EXIT()), FUNC({0, MAIN}, {4, SUB}), LINES(0, 1, 2, 4));
    LINED("in a function, no names", CODE(FN(3), MOV(0, 0), MOV(0, 0), EXIT(), MOV(0, 0), MOV_REG(0, 5), EXIT()), funcs = 0, LINES(0, 1, 2, 3, 4, 5, 6));
    LINED("after a function", CODE(FN(3), MOV(0, 0), MOV_REG(0, 5), EXIT(), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {4, SUB}), LINES(0, 1, 2, 3, 4, 5));
    LINED("three functions deep", CODE(FN(2), MOV(0, 0), EXIT(), FN(2), MOV(0, 0), EXIT(), MOV_REG(0, 9), EXIT()), FUNC({0, MAIN}, {3, SUB}, {6, OTHER}), LINES(0, 1, 2, 3, 4, 5, 6, 7));
    /* What the path did before it. */
    LINED("what a register got", ONE(MOV_REG(6, 1), MOV(2, 5), I(0x0f, 6, 2, 0, 0), I(0x63, 10, 2, -4, 0), LDX_W(0, 6, 0), EXIT()), LINES(0, 1, 2, 3, 4, 5));
    LINED("what a slot got", ONE(I(0x7b, 10, 1, -8, 0), I(0x72, 10, 0, -8, 0), I(0x79, 3, 10, -8, 0), LDX_W(0, 3, 0), EXIT()), LINES(0, 1, 2, 3, 4));
    LINED("what a call took", ONE(MOV(1, 0), CALL(7), MOV_REG(0, 1), EXIT()), LINES(0, 1, 2, 3));
    LINED("a line for two events", ONE(CALL(7), JEQ(0, 0, 2), JEQ(0, 1, 1), MOV(6, 1), MOV_REG(0, 6), EXIT()), LINES(0, 1, 3, 4));
    LINED("a pointer returned", ONE(MOV_REG(0, 10), EXIT()), LINES(0, 1));
    LINED("a store past the stack", ONE(I(0x7a, 10, 0, 0, 0), MOV(0, 0), EXIT()), LINES(0, 1, 2));
    LINED("a field there is not", ONE(LDX_W(0, 1, 4000), EXIT()), LINES(0, 1));
    LINED("a helper there is not", ONE(CALL(9999), EXIT()), LINES(0, 1));
    LINED("a helper's argument", ONE(MOV(1, 1), CALL(1), EXIT()), LINES(0, 1, 2));
    LINED("too much stack", CODE(I(0x7a, 10, 0, -512, 0), FN(2), MOV(0, 0), EXIT(), I(0x7a, 10, 0, -512, 0), MOV(0, 0), EXIT()), FUNC({0, MAIN}, {4, SUB}), LINES(0, 1, 2, 4, 5));
    /* The shape of the program. */
    LINED("an instruction no way comes to", ONE(MOV(0, 0), EXIT(), MOV(0, 1), EXIT()), LINES(0, 1, 2));
    LINED("an instruction no way comes to, lines before it", ONE(MOV(0, 0), EXIT(), MOV(0, 1), EXIT()), LINES(0, 1));
    LINED("a jump out of the program", ONE(MOV(0, 0), JEQ(0, 0, 9), EXIT()), LINES(0, 1, 2));
    LINED("a jump into the next function", CODE(FN(2), JA(1), EXIT(), MOV(0, 0), EXIT()));
    LINED("a function that goes on into the next", CODE(FN(2), MOV(0, 0), MOV(0, 0), MOV(0, 0), EXIT()));
    LINED("a function that calls itself", CODE(FN(2), MOV(0, 0), EXIT(), FN(-1), EXIT()));
    LINED("a function that calls itself, wrong lines", CODE(FN(2), MOV(0, 0), EXIT(), FN(-1), EXIT()), line[0] = 1);
    LINED("two functions that call each other", CODE(FN(3), FN(4), MOV(0, 0), EXIT(), FN(1), EXIT(), FN(-3), EXIT()), FUNC({0, MAIN}, {4, SUB}, {6, OTHER}), LINES(0, 1, 2, 3, 4, 5, 6, 7));
    LINED("a call past the end", insns[0].imm = 100);
    LINED("a jump into a second half", ONE(MOV(0, 0), JEQ(0, 0, 1), LD64(0, 1, 2), EXIT()), LINES(0, 1, 2, 4));
    /* When the line is told before an instruction: only when it is another. */
    BAD("one line at every instruction", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | 1);
    BAD("one line, other columns", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | n);
    BAD("one line, two files", for (unsigned n = 0; n < 5; n++) line[4 * n + 1] = str(n % 2 ? "b.c" : FILE_C), line[4 * n + 2] = str("}"), line[4 * n + 3] = 1 << 10 | 1);
    BAD("one line, two texts", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str(n % 2 ? "}" : FIRST), line[4 * n + 3] = 1 << 10 | 1);
    /* Longer than what the log is written with at a time. */
    static const unsigned sizes[] = {500, 900, 1000, 1005, 1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 1015, 1016, 1017, 1018, 1019, 1020, 1021, 1022, 1023, 1024, 1025, 1026, 1500, 2000, 2047, 2048, 3000};
    for (unsigned k = 0; k < COUNT(sizes); k++)
        for (unsigned f = 1; f <= 2; f++) long_one(sizes[k], f, 0), long_one(sizes[k], f, 1);
    BAD("one line, its text at two places", for (unsigned n = 0; n < 5; n++) line[4 * n + 2] = str(SECOND) + n % 2, line[4 * n + 3] = 1 << 10 | 1);
    return 0;
}

/* Programs of one or two functions that may read what was never written,
   and lines of a few texts, files and numbers at some instructions. */
static int case_lines_random(void) {
    static const char *files[] = {FILE_C, "b.c", "", "dir/"}, *texts[] = {FIRST, SECOND, TABBED, "}", MIXED, "", CONTROL, TRAILING, LONG_WORDS};
    for (unsigned n = 0; n < 500; n++) {
        seed = n + 5000;
        /* Without the counts, which tell what ways are not walked twice. */
        base(), level = 1;
        funcs = count = 0;
        unsigned total = 1 + draw(2), start[2] = {0};
        for (unsigned f = 0; f < total; f++) {
            unsigned length = 3 + draw(8), end = count + length;
            start[f] = count;
            put_func(count, f ? SUB : MAIN);
            while (count < end) {
                unsigned dst = 6 + draw(3), src = 6 + draw(3), left = end - count - 1;
                struct insn i = MOV(dst, (int)draw(9));
                switch (draw(12)) {
                case 0: i = (struct insn)CALL(7); break;
                case 1: i = (struct insn)JEQ(0, (int)draw(3), (int16_t)draw(left + 1)); break;
                case 2: i = (struct insn)JEQ(dst, 0, (int16_t)draw(left + 1)); break;
                case 3: i = (struct insn)MOV_REG(dst, src); break;
                case 4: i = (struct insn)I(0x7b, 10, src, -8 * (int)(1 + draw(3)), 0); break;
                case 5: i = (struct insn)I(0x79, dst, 10, -8 * (int)(1 + draw(3)), 0); break;
                case 6: i = (struct insn)I(0x3f, dst, src, 0, 0); break;
                case 7: i = (struct insn)LDX_W(dst, 1, 4 * (int)draw(5)); break;
                case 8: i = (struct insn)JA((int16_t)draw(2) && left ? 1 : 0); break;
                default: break;
                }
                insns[count++] = i;
            }
            insns[count++] = (struct insn)MOV(0, 0), insns[count++] = (struct insn)EXIT();
        }
        if (total > 1) {
            unsigned at = draw(start[1] - 2);
            insns[at] = (struct insn)FN((int)start[1] - (int)at - 1);
        }
        unsigned some = 1 + draw(3), few = 1 + draw(12), first = 1 + draw(3) * 97;
        for (unsigned at = 0; at < count; at++) {
            if (at && !(total > 1 && at == start[1]) && draw(3) >= some) continue;
            put_line(at, files[draw(6) ? 0 : draw(COUNT(files))], texts[draw(COUNT(texts))], first + draw(few), draw(12));
        }
        if (!draw(20)) line[4 * draw(lines)] = draw(count + 2);
        if (!draw(30)) line[4 * draw(lines) + 1 + draw(2)] = draw(2) ? strings_len : 9;
        row(NAME("random %u", n));
    }
    return 0;
}

static int case_information(void) {
    base(), with_lines();
    int fd = load();
    say("loaded %d", fd >= 0);
    funcs = lines = 0;
    int plain = load();
    static const struct { const char *name; uint32_t size, count; int place; } asked[] = {
        {"nothing", 0, 0, 1}, {"a size alone", 8, 0, 1}, {"one", 8, 1, 1}, {"two", 8, 2, 1}, {"more than there are", 8, 9, 1}, {"all, nowhere", 8, 9, 0},
        {"of 4 bytes", 4, 1, 1}, {"of 12 bytes", 12, 1, 1}, {"some and no size", 0, 1, 1}, {"none of 4 bytes", 4, 0, 1}, {"all, at a place that cannot be written", 8, 2, 2},
        {"none, at a place that cannot be written", 8, 0, 2}, {"4294967295", 8, 0xffffffff, 1}, {"536870912", 8, 0x20000000, 1}, {"536870913", 8, 0x20000001, 1},
    };
    /* Where the size, the place and the count of the functions' and of the
       lines' records are, and what size they have. */
    static const struct { const char *name; unsigned size, place, count, record; } kinds[] = {{"functions", 132, 136, 144, 8}, {"lines", 172, 152, 148, 16}};
    for (unsigned who = 0; who < 8; who++) {
        unsigned kind = who / 4, size_at = kinds[kind].size, place_at = kinds[kind].place, count_at = kinds[kind].count;
        pid_t child = fork();
        if (!child) {
            if (who & 1 && (setgid(65534) || setuid(65534))) _exit(9);
            for (unsigned k = 0; k < COUNT(asked); k++) {
                uint8_t info[256] = {0};
                memset(given, 0xee, sizeof given);
                U32(128) = 77, U32(size_at) = asked[k].size == 8 ? kinds[kind].record : asked[k].size, U32(count_at) = asked[k].count;
                U64(place_at) = asked[k].place == 1 ? (uintptr_t)given : (uint64_t)asked[k].place / 2;
                long r = ask(who & 2 ? plain : fd, info);
                const char *btf_id = U32(128) == 77 ? "as it was" : U32(128) ? "there" : "0";
                uint32_t told = U32(count_at), size = U32(size_at);
                int place = U64(place_at) != 0;
                say("%s, %s, %s, %s: %ld, btf %s, %u of %u, place %d", kinds[kind].name, who & 2 ? "none" : "all", who & 1 ? "nobody" : "root", asked[k].name, r, btf_id, told, size, place);
                for (unsigned n = 0; n < 9; n++) say("  %d", (int)given[n]);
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
    if (!strcmp(mode, "bpf-prog-btf-lines")) return case_lines();
    if (!strcmp(mode, "bpf-prog-btf-sources")) return case_sources();
    if (!strcmp(mode, "bpf-prog-btf-lines-random")) return case_lines_random();
    if (!strcmp(mode, "bpf-prog-btf-information")) return case_information();
    return 2;
}
