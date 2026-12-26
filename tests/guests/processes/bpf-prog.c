/* BPF programs, compared with Linux: socket filters that the verifier
   loads or refuses, from instructions written out here (no libbpf, no
   BTF).
   bpf-prog-verify: programs of registers, jumps and the stack, without
   helpers or the context's fields. For each, the result of
   BPF_PROG_LOAD (a descriptor, or the error) and the line of the log
   that says why it was refused (the last before "processed ... insns");
   for a program loaded, its fdinfo's type, tag (a hash of the
   instructions) and memory, what the descriptor is, and its flags. What
   a read of the stack gives, which a jump on it shows: zeros stored, a
   spill read from its start no wider than it, narrowed or sign-extended
   by the load, and an atomic's old value, which it knows, and reads it
   does not know the value of. Then
   the log's arguments: a buffer too small (ENOSPC), one that cannot be
   written (EFAULT), and the checks before the verifier, which log
   nothing.
   bpf-prog-maps: programs that use maps: the map and its value by
   descriptor in BPF_LD_IMM64, bpf_map_lookup_elem, bpf_map_update_elem
   and bpf_map_delete_elem with keys and values on the stack or in a
   value, the null check of a lookup's result, which an array's element of
   a key the stack holds needs none of (a 0 stored, a 32-bit spill, the
   whole of an 8-byte one, in range or not, and keys it does not know),
   a pointer that cannot be null compared with 0, a lookup's result
   compared with one (a value's, the map's), which tells where they are
   equal, a value's, the stack's or the context's pointer moved by an
   index the verifier knows only the bounds of, and the stack's passed so
   to the map helpers and bpf_skb_load_bytes, which leaves every byte it
   may write unknown and a narrower spill only where it may write over
   its own bytes; the stack's so moved given to an atomic operation,
   which is refused, and stored through over a spill, which scrubs the
   slot whole as master does; a queue's, a stack's and a bloom filter's
   push, pop and peek, and the helpers their types refuse; a lookup in a
   map of maps, whose result is a map once it is checked for null; a
   map's own struct, read where every kernel lays it out alike, past it,
   below it and written; a map and its value by index in fd_array, with
   an index of no map, no fd_array, and one that cannot be read, and
   with fd_array_cnt, binding maps no instruction names, an entry of no
   map and one that cannot be read; the bounds and access
   (BPF_F_RDONLY_PROG, BPF_F_WRONLY_PROG) of a value; and a map bound with
   BPF_PROG_BIND_MAP, its errors, and whether its ID finds it after its
   descriptor closes and after the program's does (and as nobody); and a
   program by its ID (BPF_PROG_GET_NEXT_ID, BPF_PROG_GET_FD_BY_ID), their
   errors, and whether it is found after one descriptor closes and after
   the last does (and as nobody); and a program's BPF_OBJ_GET_INFO_BY_FD,
   but for what a kernel with a JIT gives otherwise, with its maps' IDs,
   its checks and what it gives nobody; and a map only fd_array_cnt
   binds: that it is among the program's maps, and whether its ID finds
   it after its descriptor closes and after the program's does. Rows of
   refusals whose log 7.0 and master print differently give the errno
   alone.
   bpf-prog-array: a program array (BPF_MAP_TYPE_PROG_ARRAY): what it is
   made of, the programs it takes by descriptor and gives as IDs, its
   owner (the first program it meets, by its type in fdinfo), which a
   program of another attach type is not like, as a value or as a program
   that names the array, the helpers that do not take it, its deletions,
   and its lack of batch commands and of a template for a map of maps.
   Whether the owner's programs were JIT-compiled is left out: they are
   here never.
   bpf-prog-tail-call: bpf_tail_call to a program array's programs, run
   by BPF_PROG_TEST_RUN and on a socket (SO_ATTACH_BPF): a program that
   counts its runs and calls itself runs 34 times, and an empty slot, an
   index past the end and 33 calls taken go on to the next instruction;
   an index of 64 bits is its low 32. Then the verifier's arguments: R0
   is not set by the call, the context, the index, and a map of another
   type, whose line Linux ends with no newline.
   bpf-prog-excl: maps made with excl_prog_hash, which only the program
   of that SHA-256 may use: the hash's arguments as the map is made; the
   program it names, by descriptor, by value and by index in fd_array;
   another program, alone and with a map of its own, and one wrong before
   it names the map; and BPF_PROG_BIND_MAP, which compares no hash. Only
   what 7.0 and master agree on: 7.0 compares with 32 zero bytes for a
   map fd_array_cnt binds, and before it reads the instructions after the
   one that names the map.
   bpf-prog-map-hash: the SHA-256 of a map's values that
   BPF_OBJ_GET_INFO_BY_FD gives (struct bpf_map_info's hash), which only a
   frozen array has: which error comes first of the type's and the size's,
   the freeze's and that of a hash that cannot be written, and what is
   written then; values whose size is no multiple of 8, with what a
   mapping wrote between them; a hash asked for again once a program has
   written the frozen array; and the hash as a program reads it, at the
   start of the map's own struct.
   bpf-prog-context: the context, struct __sk_buff, read and written
   (cb[]) at the offsets and sizes a socket filter may use, and the
   helpers of a socket filter: bpf_skb_load_bytes and its relative form
   (with a length known, or only bounded, which leaves every byte it may
   reach unknown), the socket's cookie and owner, the network
   namespace's cookie, and those of no arguments; then helpers a socket
   filter may not call, and an instruction reached through the context
   on one path and the stack on another.
   bpf-prog-context-memory: a scalar and the context, moved or not, where
   bpf_skb_load_bytes writes and for a map's key, which master refuses
   with the context in its list of a helper's memory types; and the
   context read where it is moved by a constant and an index, which
   master names by the one offset and 7.0 by the constant.
   bpf-prog-attach: socket filters attached to AF_UNIX sockets with
   SO_ATTACH_BPF and run on what they receive: the options' errors
   (SO_ATTACH_BPF, SO_DETACH_FILTER, SO_LOCK_FILTER, SO_GET_FILTER,
   SO_BPF_EXTENSIONS); a filter that drops a message (the send still
   gives its length), keeps part of it, or reads it with
   bpf_skb_load_bytes and its relative form; one that counts messages in
   a map, which the case reads back; the results of division and
   remainder by 0 and by -1, which the bytes kept show; and where the
   filter runs among the send's checks: before the receiver's shutdown
   (EPIPE) of a datagram socket, after the sender's own shutdown of a
   SOCK_SEQPACKET pair, not at all for a stream socket, and before a
   datagram socket
   connected elsewhere refuses the sender (EPERM).
   bpf-prog-atomic: BPF_ATOMIC's read-modify-write operations (add, or,
   and, xor, each with and without BPF_FETCH, xchg and cmpxchg) in 32
   and 64 bits: programs it takes and refuses, with the order of the
   checks (the operation, its size, the registers, the context, the
   alignment on the stack and in a value, a read-only value, the register
   the old value goes to), and a filter that runs them on a map's value
   and the stack, whose results the case reads back from the map. Then,
   with BPF_F_STRICT_ALIGNMENT, plain loads through a hash lookup's result
   before its null check: misaligned, which is refused for that first, and
   aligned.
   bpf-prog-acqrel: BPF_ATOMIC's load-acquire and store-release in each
   size: programs it takes and refuses (the registers, the alignment on
   the stack and in a value, a read-only value, the context, before a
   load's access and after a store's, a spilled pointer's fill), and a
   filter that runs them on a map's value and the stack, whose results the
   case reads back from the map.
   bpf-prog-ldabs: BPF_LD_ABS and BPF_LD_IND in each size: programs it
   takes and refuses (R6 not the context, or moved, the source register,
   R1 to R5 after the load, the reserved fields, a 64-bit load), and
   filters that run them on AF_UNIX datagrams: the bytes they load,
   big-endian, at offsets from the start, the network header and a
   register, one that keeps as many bytes as it loads, and the loads past
   the message or before it, or from the MAC header, which drop it.
   bpf-prog-calls: bpf-to-bpf calls of static functions (no BTF): programs
   it takes and refuses (the call's destination, jumps that leave a
   function or fall into the next, BPF_LD_ABS and bpf_tail_call in a
   function, R0 to R5 after a call and R0 and R6 to R9 in the callee, a
   pointer to a stack returned or stored in a caller's frame, 17 frames,
   and the combined stack; master refuses recursion with another error than
   7.0, so unit tests check that), each function's stack depth in the log's
   statistics, and a filter whose functions write a map's value through
   pointers to it and to their callers' stacks, which the case reads back.
   bpf-prog-explained: what master writes after the line that says why it
   refuses a program, at log level 1: of a jump out of its function, a
   function that does not end in an exit or a jump, an instruction no path
   reaches, a jump into the second half of a 64-bit constant, a call that
   closes a circle of calls, and a helper a socket filter may not call;
   and of a path's registers and memory, with what the path did before
   that led to it: a register not readable, a number read through, a
   helper's argument of another type, a map's value read past its end, and
   a long path of changes. Master writes a map's BPF_LD_IMM64 with its
   kernel address, so the rows whose instructions around one show it (a
   map's pointer moved, a key that may be NULL) are unit tests'. 7.0 writes
   none of it.
   bpf-prog-far: what Linux 7.0 decides or words otherwise than master, so
   each row of it: a function with two faults, of which master says first
   that BPF_LD_ABS or bpf_tail_call is in it; and a value's pointer moved
   far by a constant and a number the verifier does not know, where master
   asks that the whole be near the start and 7.0 asks it of each.
   bpf-prog-arcs: what Linux 7.0 knows of a number otherwise than master,
   which keeps one interval for the unsigned and the signed values, round
   the circle they make: sums past the greatest number, what != and a low
   half tell, a sign extension that keeps a low half, and the two pieces
   7.0 keeps apart.
   bpf-prog-references: functions named by BPF_LD_IMM64 (BPF_PSEUDO_FUNC),
   as callbacks are, in programs with no BTF, which master refuses where a
   path comes to one, and how its checks before and after the walk follow
   them. Master words them otherwise than 7.0, and explains them.
   bpf-prog-long-paths, bpf-prog-long-paths-before,
   bpf-prog-long-paths-branches: explanations of paths with more events than
   master keeps, of which 7.0 has none.
   bpf-prog-statistics: the log's statistics (BPF_LOG_STATS) of programs
   with functions, taken and refused: the most stack a chain of calls
   takes, and master's line for each function, of what it processed
   itself and with its callees and of its stack, which 7.0 does not write
   (it gives each function's stack on the line of the most). The programs
   do not branch, so that no path is pruned, which each kernel does its
   own way.
   bpf-prog-steps: the step master knows the values of a number are apart,
   which 7.0 does not: of a product by a known number, a left shift and a
   sum with a known number, and how far it lets a pointer be moved.
   bpf-prog-zero-spills: a read of the stack master knows is 0, where 7.0
   does not: of bytes of a spill of 0, alone or with bytes of 0, at a fixed
   offset and at one the verifier does not know.
   bpf-prog-value-offsets: a map's value read through a pointer whose
   fixed and variable offsets master keeps in one and 7.0 apart: moved
   below the value, by an index that may be negative and a constant
   that brings the sum back to 0 or not, and written in a read-only
   value at an index, whose line names the least offset in master; and
   the stack's pointer so moved, read below the stack and passed as a key
   past the frame pointer, whose line master writes with the one offset.
   bpf-prog-null-checks: a hash's lookup compared with a register known to
   be 0, which tells master whether it is null and not 7.0, and with the
   stack's pointer, which tells 7.0 that it is not null and not master.
   bpf-prog-rewrites: the program's memory in fdinfo (memlock), which
   grows with the instructions the verifier's rewrites make: for each
   rewrite, programs that come to 500 instructions after it, which fit a
   page with the program's header, and to 501, which take two. The
   rewrites: a division or remainder by a register, of each kind, and by
   -1, BPF_LD_ABS and BPF_LD_IND, the context's fields read whole, narrower
   and sign-extended, bpf_get_smp_processor_id and a lookup of an array, a
   hash and an LRU hash inlined and of either of two arrays not, dead code
   and jumps of 0 removed, a bpf_fastcall spill and fill that stay, a
   32-bit cmpxchg's zero-extension, and with
   BPF_F_TEST_RND_HI32 the 32-bit results' upper halves. Then what
   SO_ATTACH_BPF charges the socket for a program, after its rewrites, at
   the edge of net.core.optmem_max.
   bpf-prog-udp: in a network namespace of its own, with its loopback up,
   socket filters on UDP sockets of the loopback, IPv4 and
   IPv6, and an IPv4 datagram to a dual-stack IPv6 socket: the options'
   errors, SO_LOCK_FILTER and SO_BPF_EXTENSIONS, as on an AF_UNIX socket;
   what a filter keeps
   (always the UDP header, and of the rest what it says), and what is then
   queued (FIONREAD); the fields of struct __sk_buff that it reads, of an
   unconnected socket and of a connected one with SO_PRIORITY (the hash
   only as set or 0, as both kernels draw it at random); the bytes before
   the data with bpf_skb_load_bytes_relative, from the loopback's MAC
   header and from the network header, to the linear part's end, which
   for a datagram in pages is the UDP header's (the IPv4 ID and header
   checksum, the IPv6 flow label and the ports, random, are not printed);
   classic loads of the ancillary fields and of the headers, which reach
   the bytes in pages too; and that a
   datagram takes of the receive buffer what it took as it came, however
   little of it the filter kept.
   bpf-prog-tcp: in a network namespace of its own, a listener's filter
   on the SYNs that come to it, IPv4 and IPv6: for each field of the SYN
   and its sk_buff (the TCP header and its options, the length, protocol,
   packet and device types, device, payload offset, the IP header's
   protocol and hops, the MAC header's type), a filter that keeps every
   segment but a SYN that does not have Linux's value, so that the
   connection is made only where it has it; a SYN the filter drops, sent
   again once it has gone; and the filter and its lock that the accepted
   socket takes from the listener.
   bpf-prog-testrun: in a network namespace of its own, BPF_PROG_TEST_RUN
   of socket filters on packets that start with an Ethernet header, as the
   loopback takes them in: the result, the packet that comes back (its
   Ethernet header zeroed) and its size, with room for it and with less;
   the packet's type by its destination and its protocol by its type;
   every field a filter reads, without a context and with one, and the
   context that comes back; the MAC header, and classic loads from the
   data and the headers; the helpers of the task and of the run's own
   socket (its owner, also where the network namespace's user namespace
   maps no root and once it does, and a cookie that each run has its own
   of); a queue's, a stack's and a bloom filter's push, pop and peek;
   cb[] through repeated runs and a map that counts them; a map of maps'
   lookup, and one in the map it gives; a packet in
   pages, with data_end and without; a packet and a context copied out to
   memory that ends in an unmapped page; and the checks of the call and of its
   context, in their order. Not printed: the time a run took, and what
   master and the test machines' Linux 7.0 do differently (a short IPv4
   or IPv6 header, IPX, and a packet in pages cut by data_size_out).
   bpf-prog-cfg: the shape of the jumps, which the verifier checks before
   any path: jumps to the next instruction, paths that meet, a 64-bit
   constant jumped onto or over, a function two paths call; and code no
   path reaches, a jump into a 64-bit constant or past either end, and a
   jump from a function into the main program, with the first such
   instruction the log names.
   bpf-prog-pin: a program in a file of a BPF file system (BPF_OBJ_PIN)
   and opened again (BPF_OBJ_GET): the file, the descriptor each access
   asked for gives, a map's file and a program's taken for each other,
   whether the program and the map it uses are found by ID with their
   names alone left, with a descriptor alone left and after both go, and
   once the file system is unmounted; and what nobody may open and pin.
   bpf-prog-ranges: programs whose load depends on what the verifier knows
   of a number it does not know the value of: its bounds after a narrow
   load, a 32-bit operation, an AND, a shift, an addition, a product, a
   copy or a spill, and after a comparison of 64 or 32 bits; its bits
   after an OR, a shift or a product; each in a jump that skips, or
   falls short of, a read through the number, which is refused wherever
   a path reaches it. Then programs where neither kernel knows enough to
   skip it.
   bpf-prog-copies: programs whose load depends on whether a register
   compared with itself decides a jump, and on which copies of a number
   are told what a jump tells: five at most, not counting those nothing
   reads any more, and none of a value that may not fit in it.
   bpf-prog-corpus: 400 programs from a seeded generator, near the edges
   of what the verifier takes: registers read before they are written,
   the stack and a map's value read and written at their bounds, a
   lookup's result used before and after its null check, pointers moved by
   constants, the context's fields, helpers' arguments, 32-bit and signed
   arithmetic and jumps. For each, the load's result and the log's reason,
   and for one loaded whose run depends only on its input, what it keeps of
   a datagram and leaves in its maps. The generator tracks what both
   kernels know of each register on every path, so that the emulator's
   verifier, which knows less of a number than Linux's, decides as both
   kernels do: it compares a register only where both know its value or
   neither knows anything of it, and moves a pointer only by a number both
   know. It writes no instruction with reserved fields set: master refuses
   one before it walks any path (check_alu_fields), and 7.0 only when a
   path reaches it, so the two may give another error first. The rule this
   guards is that the emulator accepts no program Linux refuses.

   Each program refused is wrong in one way only, which both kernels the
   tests know (Linux 7.0, the CI machines', and master) find first, with
   the same error. The rest of the log, a trace of each instruction that
   each kernel words its own way, its size (log_true_size), the program's
   ID, whether a JIT compiled it (prog_jited) and how many instructions
   the verifier went through (verified_insns, which depends on how it
   prunes) are not printed. The case runs as root, as the guest does:
   loading needs CAP_BPF and CAP_PERFMON. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PROG_LOAD 5
#define PROG_SOCKET_FILTER 1
#define F_SLEEPABLE (1 << 4)

/* union bpf_attr for BPF_PROG_LOAD, to keyring_id, the last field. */
struct prog_attr {
    uint32_t prog_type, insn_cnt;
    uint64_t insns, license;
    uint32_t log_level, log_size;
    uint64_t log_buf;
    uint32_t kern_version, prog_flags;
    char prog_name[16];
    uint32_t prog_ifindex, expected_attach_type, prog_btf_fd, func_info_rec_size;
    uint64_t func_info;
    uint32_t func_info_cnt, line_info_rec_size;
    uint64_t line_info;
    uint32_t line_info_cnt, attach_btf_id, attach_prog_fd, core_relo_cnt;
    uint64_t fd_array, core_relos;
    uint32_t core_relo_rec_size, log_true_size;
    int32_t prog_token_fd;
    uint32_t fd_array_cnt;
    uint64_t signature;
    uint32_t signature_size;
    int32_t keyring_id;
};
_Static_assert(sizeof(struct prog_attr) == 168, "union bpf_attr's size");

/* struct bpf_insn. */
struct insn {
    uint8_t code;
    uint8_t regs; /* dst_reg in the low 4 bits, src_reg in the high 4 */
    int16_t off;
    int32_t imm;
};
#define I(code, dst, src, off, imm) {(code), (uint8_t)((dst) | (src) << 4), (off), (imm)}
#define MOV(dst, imm) I(0xb7, dst, 0, 0, imm)           /* dst = imm */
#define MOV_REG(dst, src) I(0xbf, dst, src, 0, 0)       /* dst = src */
#define EXIT() I(0x95, 0, 0, 0, 0)
#define STX_DW(dst, src, off) I(0x7b, dst, src, off, 0) /* *(u64 *)(dst + off) = src */
#define STX_W(dst, src, off) I(0x63, dst, src, off, 0)
#define LDX_DW(dst, src, off) I(0x79, dst, src, off, 0) /* dst = *(u64 *)(src + off) */
#define LDX_W(dst, src, off) I(0x61, dst, src, off, 0)
#define LDX_B(dst, src, off) I(0x71, dst, src, off, 0)
#define ST_B(dst, off, imm) I(0x72, dst, 0, off, imm)   /* *(u8 *)(dst + off) = imm */
#define ADD(dst, imm) I(0x07, dst, 0, 0, imm)
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
/* r = the map of fd, or its value at off, in two instructions. */
#define LD_MAP(dst, fd) I(0x18, dst, 1, 0, fd), I(0, 0, 0, 0, 0)
#define LD_VALUE(dst, fd, off) I(0x18, dst, 2, 0, fd), I(0, 0, 0, 0, off)
#define CALL(id) I(0x85, 0, 0, 0, id)
#define ST_W(dst, off, imm) I(0x62, dst, 0, off, imm)
#define ST_DW(dst, off, imm) I(0x7a, dst, 0, off, imm)
#define JEQ(dst, imm, off) I(0x15, dst, 0, off, imm)
#define LOOKUP 1
#define UPDATE 2
#define DELETE 3
#define PUSH 87
#define POP 88
#define PEEK 89
#define LDX_H(dst, src, off) I(0x69, dst, src, off, 0)
#define LOAD_BYTES 26
#define LOAD_BYTES_RELATIVE 68
#define SOCKET_COOKIE 46
#define SOCKET_UID 47
#define NETNS_COOKIE 122

static char log_text[65536];

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...) {
    va_list list;
    va_start(list, format);
    vprintf(format, list);
    va_end(list);
    putchar('\n');
    fflush(stdout);
}

static long bpf(int cmd, void *attr, unsigned size) {
    long result = syscall(SYS_bpf, cmd, attr, size);
    return result < 0 ? -errno : result;
}

static struct prog_attr attr(const struct insn *insns, unsigned count) {
    struct prog_attr p;
    memset(&p, 0, sizeof p);
    p.prog_type = PROG_SOCKET_FILTER;
    p.insn_cnt = count;
    p.insns = (uintptr_t)insns;
    p.license = (uintptr_t)"GPL";
    p.log_level = 1;
    p.log_buf = (uintptr_t)log_text;
    p.log_size = sizeof log_text;
    return p;
}

/* The log's line that says why: the last before the "processed" line. */
static void reason(void) {
    const char *processed = strstr(log_text, "processed ");
    if (!processed || (processed != log_text && processed[-1] != '\n')) {
        say("  log -");
        return;
    }
    const char *end = processed == log_text ? log_text : processed - 1;
    /* Linux master explains a refusal after the line that gives its reason,
       from an empty line and this one on; 7.0 has nothing in between. */
    const char *explained = strstr(log_text, "\n\nVerification failed: ");
    if (explained && explained < processed) end = explained;
    const char *start = end;
    while (start > log_text && start[-1] != '\n') start--;
    /* A helper's memory and size that are refused: master names them in a
       line more after the reason, which is the same. */
    static const char pair[] = "R3 and R4 memory, len pair leads to invalid memory access";
    if (start > log_text && !strncmp(start, pair, sizeof pair - 1)) {
        end = --start;
        while (start > log_text && start[-1] != '\n') start--;
    }
    /* Where an access is misaligned master writes one offset and 7.0 two. */
    const char *at = strstr(start, " access off ");
    if (!strncmp(start, "misaligned ", 11) && at && at < end) end = at + 7;
    say("  log %.*s", (int)(end - start), start);
}

/* CLOCK_BOOTTIME in nanoseconds. */
static uint64_t boot_time(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_BOOTTIME, &now)) exit(81);
    return (uint64_t)now.tv_sec * 1000000000 + (uint64_t)now.tv_nsec;
}

/* The program's ID from the prog_id line of fd's fdinfo, 0 for none. */
static uint32_t prog_id(int fd) {
    char path[64], text[1024];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    int f = open(path, O_RDONLY);
    ssize_t n = f < 0 ? -1 : read(f, text, sizeof text - 1);
    if (f >= 0) close(f);
    if (n < 0) return 0;
    text[n] = 0;
    char *at = strstr(text, "prog_id:");
    return at ? (uint32_t)strtoul(at + 8, NULL, 10) : 0;
}

static void fdinfo(int fd) {
    char path[64], text[1024];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    int f = open(path, O_RDONLY);
    ssize_t n = f < 0 ? -1 : read(f, text, sizeof text - 1);
    if (f >= 0) close(f);
    if (n < 0) {
        say("  fdinfo unreadable");
        return;
    }
    text[n] = 0;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        if (!strncmp(line, "prog_type:", 10) || !strncmp(line, "prog_tag:", 9) ||
            !strncmp(line, "memlock:", 8))
            say("  %s", line);
    }
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    char link[64] = {0};
    if (readlink(path, link, sizeof link - 1) < 0) strcpy(link, "?");
    say("  link %s flags %#x fd flags %d", link, fcntl(fd, F_GETFL) & O_ACCMODE,
        fcntl(fd, F_GETFD));
    /* F_SETFL keeps O_NONBLOCK in a program's f_flags, as for any file,
       and the access mode stays; once, for the first program. */
    static int setfl_shown;
    if (!setfl_shown++) {
        int before = fcntl(fd, F_GETFL);
        int set = fcntl(fd, F_SETFL, before | O_NONBLOCK);
        int on = fcntl(fd, F_GETFL);
        fcntl(fd, F_SETFL, before);
        say("  setfl %d nonblock %d access %d cleared %d", set, (on & O_NONBLOCK) != 0, on & O_ACCMODE,
            (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0);
    }
}

static void run(const char *name, struct prog_attr p) {
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    if (fd < 0) {
        say("%s: %ld", name, fd);
        reason();
        return;
    }
    say("%s: loaded", name);
    fdinfo((int)fd);
    close((int)fd);
}

/* A refusal's errno alone, where master's log is not 7.0's. */
static void verdict(const char *name, struct prog_attr p) {
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    if (fd < 0) {
        say("%s: %ld", name, fd);
        return;
    }
    say("%s: loaded", name);
    close((int)fd);
}

/* The slot below the stack of either kernel: 7.0's is 512 bytes, and
   master's, with a JIT, 2048. */
#define BELOW (-2056)

#define LOAD(name, ...)                                         \
    do {                                                        \
        static const struct insn insns[] = {__VA_ARGS__};       \
        run(name, attr(insns, COUNT(insns)));                   \
    } while (0)

static int case_verify(void) {
    /* Programs it takes. */
    LOAD("return 0", MOV(0, 0), EXIT());
    LOAD("return the frame pointer", MOV_REG(0, 10), EXIT());
    LOAD("64-bit constant", I(0x18, 0, 0, 0, 2), I(0, 0, 0, 0, 1), EXIT());
    LOAD("pointer spilled and filled", STX_DW(10, 10, -8), LDX_DW(0, 10, -8), EXIT());
    LOAD("stack never written", LDX_DW(0, 10, -512), EXIT());
    LOAD("byte at an odd offset", ST_B(10, -3, 1), LDX_B(0, 10, -3), EXIT());
    LOAD("moved stack pointer", MOV_REG(1, 10), ADD(1, -16), MOV(2, 7), STX_DW(1, 2, 8),
         LDX_DW(0, 10, -8), EXIT());
    LOAD("known scalar plus frame pointer", MOV(1, -8), I(0x0f, 1, 10, 0, 0), MOV(0, 0),
         STX_DW(1, 0, 0), EXIT());
    LOAD("pointer less pointer", MOV_REG(0, 10), I(0x1f, 0, 1, 0, 0), EXIT());
    /* The jump is known not to be taken, so the read through R0 is never
       reached. */
    LOAD("known branch", MOV(0, 0), I(0x15, 0, 0, 1, 0), LDX_DW(1, 0, 0), EXIT());
    LOAD("unknown branch", LDX_DW(0, 10, -8), I(0x25, 0, 0, 1, 5), MOV(0, 1), EXIT());
    LOAD("arithmetic", MOV(1, 3), I(0x27, 1, 0, 0, 4), I(0x17, 1, 0, 0, 2), I(0x67, 1, 0, 0, 1),
         I(0xb4, 2, 0, 0, -1), I(0x74, 2, 0, 0, 28), I(0x3f, 1, 2, 0, 0), I(0x9f, 1, 2, 0, 0),
         I(0x87, 1, 0, 0, 0), I(0xdc, 1, 0, 0, 16), I(0xbc, 0, 1, 0, 0), EXIT());

    /* Programs it refuses. */
    LOAD("no return value", EXIT());
    LOAD("unknown opcode", I(0x8c, 0, 0, 0, 0), EXIT());
    LOAD("jump out of range", MOV(0, 0), I(0x05, 0, 0, 5, 0));
    LOAD("no exit at the end", MOV(0, 0));
    LOAD("unreachable", MOV(0, 0), EXIT(), EXIT());
    LOAD("bad second half", I(0x18, 0, 0, 0, 0), I(0, 1, 0, 0, 0), EXIT());
    /* Master takes a source of 1 (unwind_exit), which 7.0 refuses. */
    LOAD("exit with a source", MOV(0, 0), I(0x95, 0, 2, 0, 0));
    LOAD("division by zero", MOV(0, 0), I(0x37, 0, 0, 0, 0), EXIT());
    LOAD("shift by 64", MOV(0, 0), I(0x67, 0, 0, 0, 64), EXIT());
    LOAD("32-bit shift by 32", MOV(0, 0), I(0x64, 0, 0, 0, 32), EXIT());
    LOAD("write the frame pointer", MOV(10, 0), MOV(0, 0), EXIT());
    LOAD("read an unwritten register", MOV_REG(0, 3), EXIT());
    LOAD("below the stack", MOV(0, 0), STX_DW(10, 0, BELOW), EXIT());
    LOAD("at the frame pointer", LDX_DW(0, 10, 0), EXIT());
    LOAD("misaligned", MOV(0, 0), STX_DW(10, 0, -4), EXIT());
    LOAD("misaligned through a moved pointer", MOV_REG(1, 10), ADD(1, -6), LDX_W(0, 1, 0), EXIT());
    LOAD("part of a spilled pointer", STX_DW(10, 10, -8), LDX_W(0, 10, -8), EXIT());
    LOAD("pointer spilled in part", STX_W(10, 10, -8), MOV(0, 0), EXIT());
    LOAD("subtract from the stack pointer", MOV_REG(1, 10), I(0x17, 1, 0, 0, 8), MOV(0, 0), EXIT());
    /* Master makes a number of a pointer multiplied, shifted or masked, which
       7.0 refuses: unit tests check those. */
    LOAD("32-bit pointer addition", MOV_REG(1, 10), I(0x04, 1, 0, 0, 2), MOV(0, 0), EXIT());
    LOAD("pointer plus pointer", MOV_REG(1, 10), I(0x0f, 1, 10, 0, 0), MOV(0, 0), EXIT());
    LOAD("scalar less pointer", MOV(1, 8), I(0x1f, 1, 10, 0, 0), MOV(0, 0), EXIT());
    LOAD("pointer far out", MOV_REG(1, 10), ADD(1, 1 << 29), MOV(0, 0), EXIT());
    LOAD("read through a scalar", MOV(1, 0), LDX_DW(0, 1, 0), EXIT());
    LOAD("unknown branch to a bad read", LDX_DW(0, 10, -8), I(0x15, 0, 0, 1, 0), LDX_DW(1, 0, 0),
         EXIT());

    /* What a read of the stack into R0 gives: if the verifier knows it is
       `value`, the jump on it always skips the read through R0. */
#define READS(name, value, ...) \
    LOAD(name, __VA_ARGS__, I(0x15, 0, 0, 1, value), LDX_DW(1, 0, 0), EXIT())
#define WIDE MOV(1, 1), I(0x67, 1, 0, 0, 32), ADD(1, 5), STX_DW(10, 1, -8) /* 0x1_0000_0005 */
    READS("zeros read", 0, ST_W(10, -4, 0), LDX_W(0, 10, -4));
    READS("zeros read in part", 0, ST_W(10, -4, 0), LDX_H(0, 10, -2));
    READS("zeros read with a byte never written", 0, ST_B(10, -1, 0), LDX_H(0, 10, -2));
    READS("spill read narrower", 5, WIDE, LDX_W(0, 10, -8));
    READS("spill read off its start", 1, WIDE, LDX_W(0, 10, -4));
    READS("spill of 0 read off its start", 0, ST_DW(10, -8, 0), LDX_B(0, 10, -1));
    READS("narrow spill", 7, ST_W(10, -8, 7), LDX_H(0, 10, -8));
    READS("narrow spill read wider", 7, ST_W(10, -8, 7), LDX_DW(0, 10, -8));
    READS("narrow spill read off its start", 0, ST_W(10, -8, 7), LDX_H(0, 10, -6));
    READS("narrow spill zero-extended", 0xff, ST_W(10, -8, -1), LDX_B(0, 10, -8));
    READS("narrow spill sign-extended", -1, ST_W(10, -8, -1), I(0x91, 0, 10, -8, 0));
    READS("atomic's old value", 5, WIDE, MOV(2, 0), I(0xc3, 10, 2, -8, 1), MOV_REG(0, 2));
    READS("after an atomic", 5, WIDE, MOV(2, 0), I(0xc3, 10, 2, -8, 0), LDX_W(0, 10, -8));
#undef WIDE
#undef READS

    static const struct insn ret0[] = {MOV(0, 0), EXIT()};
    struct prog_attr p = attr(ret0, 2);
    p.prog_flags = F_SLEEPABLE;
    verdict("sleepable", p); /* Master words it otherwise. */
    p = attr(ret0, 2);
    memcpy(p.prog_name, "filter.1", 9);
    p.license = (uintptr_t)"MIT";
    p.expected_attach_type = 5;
    run("named, not GPL, an attach type", p);

    /* The log's arguments. */
    static const struct insn bad[] = {EXIT()};
    p = attr(bad, 1);
    p.log_size = 8;
    run("log too small for a refusal", p);
    p = attr(ret0, 2);
    p.log_size = 8;
    run("log too small for a load", p);
    p = attr(ret0, 2);
    p.log_buf = 8;
    p.log_size = 64;
    run("log at no memory", p);
    p = attr(ret0, 2);
    p.log_level = 16;
    run("log level 16", p);
    p = attr(ret0, 2);
    p.log_level = 0;
    p.log_buf = 0;
    p.log_size = 0;
    run("no log", p);
    p = attr(ret0, 2);
    p.prog_ifindex = 1;
    run("bound to a device", p);
    return 0;
}

#define LOAD_MAPS(name, ...)                                    \
    do {                                                        \
        struct insn insns[] = {__VA_ARGS__};                    \
        run(name, attr(insns, COUNT(insns)));                   \
    } while (0)
/* The same, with the errno alone (verdict). */
#define VERDICT(name, ...)                                      \
    do {                                                        \
        struct insn insns[] = {__VA_ARGS__};                    \
        verdict(name, attr(insns, COUNT(insns)));               \
    } while (0)

/* A key of 0 at fp-4, the map in R1 and R2 pointing at the key. */
#define KEY4(fd) ST_W(10, -4, 0), LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, -4)
/* The same for a hash's 8-byte key at fp-8. Linux knows that an array's
   element of a constant key is there, so its lookup needs no null check;
   a hash's does. */
#define KEY8(fd) ST_DW(10, -8, 0), LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, -8)
/* The key at fp+at, which stores before it leave. */
#define KEY_AT(fd, at) LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, at)

static int map(uint32_t type, uint32_t key, uint32_t value, uint32_t entries, uint32_t flags) {
    uint32_t a[32] = {type, key, value, entries, flags};
    return (int)bpf(0, a, sizeof a);
}

/* BPF_MAP_*_ELEM `cmd` of map `m` at index `key`, with `*value`. */
static long elem(int cmd, int m, uint32_t key, uint32_t *value, uint64_t flags) {
    uint64_t a[4] = {(uint32_t)m, (uintptr_t)&key, (uintptr_t)value, flags};
    return bpf(cmd, a, sizeof a);
}

/* The number on the line of fd's fdinfo that starts with `name`, -1 for
   no such line. */
static long fdinfo_number(int fd, const char *name) {
    char path[64], text[1024];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", fd);
    int f = open(path, O_RDONLY);
    ssize_t n = f < 0 ? -1 : read(f, text, sizeof text - 1);
    if (f >= 0) close(f);
    if (n < 0) return -1;
    text[n] = 0;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        size_t len = strlen(name);
        if (!strncmp(line, name, len) && line[len] == ':') return strtol(line + len + 1, NULL, 10);
    }
    return -1;
}

static int load(const struct insn *insns, unsigned count);

static int case_prog_array(void) {
    /* Its values are descriptors, which a program neither reads nor
       writes, and it is not mapped. */
    say("value of 8: %d", map(3, 4, 8, 2, 0));
    say("read-only for programs: %d", map(3, 4, 4, 2, 1 << 7));
    say("mappable: %d", map(3, 4, 4, 2, 1 << 10));
    int array = map(3, 4, 4, 2, 0);
    say("made %d", array > 0);
    struct insn ret0[] = {MOV(0, 0), EXIT()};
    int prog = load(ret0, COUNT(ret0));
    struct prog_attr p = attr(ret0, COUNT(ret0));
    p.expected_attach_type = 5;
    int other = (int)bpf(PROG_LOAD, &p, sizeof p);
    say("programs %d", prog > 0 && other > 0);
    /* BPF_ANY alone, an index in range, then a program's descriptor. */
    uint32_t value = (uint32_t)prog;
    say("update with BPF_NOEXIST: %ld", elem(2, array, 0, &value, 1));
    say("update past the end: %ld", elem(2, array, 2, &value, 0));
    uint32_t not_program = (uint32_t)array, nothing = 999;
    say("update with a map: %ld", elem(2, array, 0, &not_program, 0));
    say("update with no descriptor: %ld", elem(2, array, 0, &nothing, 0));
    say("owner before: %ld", fdinfo_number(array, "owner_prog_type"));
    say("update: %ld", elem(2, array, 0, &value, 0));
    say("owner: %ld", fdinfo_number(array, "owner_prog_type"));
    uint32_t found = 0;
    long r = elem(1, array, 0, &found, 0);
    say("lookup: %ld, the program's ID %d", r, found == prog_id(prog));
    say("lookup of none: %ld", elem(1, array, 1, &found, 0));
    /* Another attach type is not like the owner. */
    value = (uint32_t)other;
    say("update with another attach type: %ld", elem(2, array, 1, &value, 0));
    struct insn names[] = {LD_MAP(1, array), MOV(0, 0), EXIT()};
    p = attr(names, COUNT(names));
    p.expected_attach_type = 5;
    say("load naming it, another attach type: %ld", bpf(PROG_LOAD, &p, sizeof p));
    int naming = load(names, COUNT(names));
    say("load naming it: %d", naming > 0);
    /* A helper other than bpf_tail_call does not take it. */
    LOAD_MAPS("lookup in it", KEY4(array), CALL(LOOKUP), MOV(0, 0), EXIT());
    LOAD_MAPS("delete from it", KEY4(array), CALL(DELETE), EXIT());
    say("delete past the end: %ld", elem(3, array, 2, NULL, 0));
    say("delete of none: %ld", elem(3, array, 1, NULL, 0));
    say("delete: %ld", elem(3, array, 0, NULL, 0));
    say("lookup after: %ld", elem(1, array, 0, &found, 0));
    /* No batch commands, and no template of a map of maps. */
    uint32_t keys[2], values[2];
    uint64_t batch[7] = {0, (uintptr_t)&found, (uintptr_t)keys, (uintptr_t)values,
                         2 | (uint64_t)(uint32_t)array << 32, 0, 0};
    say("lookup batch: %ld", bpf(24, batch, sizeof batch));
    uint32_t outer[32] = {12, 4, 4, 1, 0, (uint32_t)array};
    say("as an inner map: %ld", bpf(0, outer, sizeof outer));
    return 0;
}

static int case_maps(void) {
    int array = map(2, 4, 8, 1, 0);
    int pair = map(2, 4, 8, 2, 0);
    int hash = map(1, 8, 8, 4, 0);
    int lru = map(9, 4, 8, 4, 0);
    int trie = map(11, 8, 8, 4, 1);
    int rdonly = map(2, 4, 8, 1, 1 << 7);
    int wronly = map(2, 4, 8, 1, 1 << 8);
    int queue = map(22, 0, 8, 4, 0);
    int stack = map(23, 0, 8, 4, 0);
    int bloom = map(30, 0, 4, 8, 0);
    int null = open("/dev/null", O_RDONLY);
    say("maps %d", array > 0 && pair > 0 && hash > 0 && lru > 0 && trie > 0 && rdonly > 0 &&
                       wronly > 0 && queue > 0 && stack > 0 && bloom > 0);

    /* Programs it takes. */
    LOAD_MAPS("lookup, check and read", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("lookup and write", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 2), ST_DW(0, 0, 7), MOV(0, 0),
              EXIT());
    LOAD_MAPS("update", STX_DW(10, 10, -16), KEY4(array), MOV_REG(3, 10), ADD(3, -16), MOV(4, 0),
              CALL(UPDATE), EXIT());
    LOAD_MAPS("delete from a hash", ST_DW(10, -8, 1), LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -8),
              CALL(DELETE), EXIT());
    LOAD_MAPS("lru update", ST_DW(10, -16, 2), KEY4(lru), MOV_REG(3, 10), ADD(3, -16), MOV(4, 1),
              CALL(UPDATE), EXIT());
    LOAD_MAPS("trie lookup", ST_DW(10, -8, 32), LD_MAP(1, trie), MOV_REG(2, 10), ADD(2, -8),
              CALL(LOOKUP), MOV(0, 0), EXIT());
    LOAD_MAPS("key in a value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 4), MOV_REG(2, 0), LD_MAP(1, array),
              CALL(LOOKUP), MOV(0, 0), EXIT());
    LOAD_MAPS("a value's pointer moved as far up as it likes", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 4),
              MOV_REG(6, 0), CALL(7), I(0x77, 0, 0, 0, 1), I(0x0f, 6, 0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("pointer into a value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), STX_DW(0, 10, 0),
              EXIT());
    LOAD_MAPS("direct value", LD_VALUE(1, array, 4), LDX_W(0, 1, 0), EXIT());
    LOAD_MAPS("map named twice", LD_MAP(1, array), LD_MAP(2, array), MOV(0, 0), EXIT());
    /* A queue's, a stack's and a bloom filter's helpers: push reads the
       value, and pop and peek write it, so it may be stack never written,
       which the program may read after. */
#define VALUE_AT(fd, at) LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, at)
    LOAD_MAPS("queue push", ST_DW(10, -8, 1), VALUE_AT(queue, -8), MOV(3, 0), CALL(PUSH), EXIT());
    LOAD_MAPS("queue pop and read", VALUE_AT(queue, -8), CALL(POP), LDX_DW(0, 10, -8), EXIT());
    LOAD_MAPS("stack peek", VALUE_AT(stack, -8), CALL(PEEK), EXIT());
    LOAD_MAPS("bloom push", ST_W(10, -4, 1), VALUE_AT(bloom, -4), MOV(3, 0), CALL(PUSH), EXIT());
    LOAD_MAPS("bloom peek", VALUE_AT(bloom, -4), CALL(PEEK), EXIT());
    /* An array's element of a key the stack holds, with no null check:
       zeros, a 32-bit spill, and the whole register of an 8-byte one from
       the key's slot's middle. */
    LOAD_MAPS("key of zeros", KEY4(array), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("zeros from a register", MOV(3, 0), STX_W(10, 3, -4), KEY_AT(array, -4), CALL(LOOKUP),
              LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("key spilled", ST_W(10, -8, 1), KEY_AT(pair, -8), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("key of a register", MOV(3, 1), STX_W(10, 3, -8), KEY_AT(pair, -8), CALL(LOOKUP),
              LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("high half of a spill", ST_DW(10, -8, 1), KEY_AT(pair, -4), CALL(LOOKUP), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("zeros by a narrow spill", ST_W(10, -4, 0), ST_B(10, -8, 1), KEY_AT(array, -4),
              CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    /* A pointer that cannot be null is not 0: the other side, past the
       value, is never walked, nor that of the map's pointer. */
    LOAD_MAPS("value is not 0", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 2), LDX_DW(0, 0, 0), EXIT(),
              LDX_DW(0, 0, 8), EXIT());
    LOAD_MAPS("value is not a register's 0", KEY4(array), CALL(LOOKUP), MOV(1, 0),
              I(0x1d, 1, 0, 2, 0), LDX_DW(0, 0, 0), EXIT(), LDX_DW(0, 0, 8), EXIT());
    LOAD_MAPS("value is not 0, jne", KEY4(array), CALL(LOOKUP), I(0x55, 0, 0, 2, 0), LDX_DW(0, 0, 8),
              EXIT(), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("map is not 0", LD_MAP(1, array), JEQ(1, 0, 2), MOV(0, 0), EXIT(), LDX_DW(0, 10, 8),
              EXIT());
    /* A value's pointer moved by a random index that a mask bounds: every
       place it may point to is in the value, and it is not 0. */
#define INDEXED(mask) KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), CALL(7), I(0x57, 0, 0, 0, mask), \
                      I(0x0f, 6, 0, 0, 0)
    LOAD_MAPS("read at an index", INDEXED(7), LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("write at an index", INDEXED(7), ST_B(6, 0, 1), MOV(0, 0), EXIT());
    LOAD_MAPS("index past a fixed offset", INDEXED(3), ADD(6, 4), LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("key at an index", INDEXED(4), MOV_REG(2, 6), LD_MAP(1, array), CALL(LOOKUP), MOV(0, 0),
              EXIT());
    LOAD_MAPS("indexed value is not 0", INDEXED(7), JEQ(6, 0, 2), MOV(0, 0), EXIT(), LDX_DW(0, 10, 8),
              EXIT());
    /* The stack's pointer moved so: bytes never written may be read, and
       a read of bytes that stores of 0 made, none of them a spill, is 0,
       so the jump skips the read of R9. */
#define STACK_INDEXED(fixed, mask) MOV_REG(6, 10), ADD(6, fixed), CALL(7), I(0x57, 0, 0, 0, mask), \
                                   I(0x0f, 6, 0, 0, 0)
    LOAD_MAPS("stack read at an index", STACK_INDEXED(-16, 7), LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("stack write at an index", STACK_INDEXED(-16, 7), ST_B(6, 0, 1), MOV(0, 0), EXIT());
    LOAD_MAPS("stack index that may be negative", MOV_REG(6, 10), ADD(6, -16), CALL(7), I(0x57, 0, 0, 0, 7),
              ADD(0, -4), I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("stack zeros at an index", STACK_INDEXED(-15, 3), ST_B(10, -15, 0), ST_B(10, -14, 0),
              ST_B(10, -13, 0), ST_B(10, -12, 0), LDX_B(0, 6, 0), I(0x55, 0, 0, 2, 0), MOV(0, 0), EXIT(),
              LDX_DW(0, 9, 0), EXIT());
    /* The stack's pointer moved so as a lookup's key, and as where
       bpf_skb_load_bytes writes: the zeros it may write over are bytes
       the program does not know after it (the read at fp-13 would take
       the jump to R9), the one at fp-12 is not. R7 keeps the context. */
#define STACK_LOADED(mask) MOV_REG(7, 1), ST_B(10, -15, 0), ST_B(10, -14, 0), ST_B(10, -13, 0), \
                           ST_B(10, -12, 0), STACK_INDEXED(-16, mask), MOV_REG(1, 7), MOV(2, 0), \
                           MOV_REG(3, 6), MOV(4, 1), CALL(LOAD_BYTES)
#define ZERO_AT(off) LDX_B(0, 10, off), I(0x55, 0, 0, 2, 0), MOV(0, 0), EXIT(), LDX_DW(0, 9, 0), EXIT()
    LOAD_MAPS("stack key at an index", STACK_INDEXED(-16, 7), MOV_REG(2, 6), LD_MAP(1, hash),
              CALL(LOOKUP), MOV(0, 0), EXIT());
    LOAD_MAPS("stack bytes loaded at an index", STACK_LOADED(7), MOV(0, 0), EXIT());
    /* A store at an index over a spill of the context scrubs the slot
       whole, as master does (7.0 leaves the bytes it does not reach with
       no register, and refuses a read of them): a fill of the slot, or of
       any half of it, is a scalar. One of 0 over a spill of 0 keeps it. */
    LOAD_MAPS("stack store at an index over a spill", STX_DW(10, 1, -16), STACK_INDEXED(-16, 7),
              ST_B(6, 0, 1), LDX_DW(0, 10, -16), EXIT());
    LOAD_MAPS("stack store at an index over half a spill", STX_DW(10, 1, -16), STACK_INDEXED(-16, 3),
              ST_B(6, 0, 1), LDX_W(0, 10, -16), EXIT());
    LOAD_MAPS("stack zero at an index over a spill of 0", ST_DW(10, -16, 0), STACK_INDEXED(-16, 7),
              ST_B(6, 0, 0), LDX_DW(0, 10, -16), EXIT());
    LOAD_MAPS("stack fill of a spill stored over at an index", STX_DW(10, 1, -16),
              STACK_INDEXED(-12, 3), ST_B(6, 0, 1), LDX_W(0, 10, -16), EXIT());
    LOAD_MAPS("stack read of a spill stored over at an index", STX_DW(10, 1, -16),
              STACK_INDEXED(-16, 3), ST_B(6, 0, 1), LDX_DW(0, 10, -16), EXIT());
    LOAD_MAPS("stack zero kept past bytes loaded at an index", STACK_LOADED(3), ZERO_AT(-12));
    /* The context's pointer moved so, which nothing then takes. */
#define CTX_INDEXED MOV_REG(6, 1), CALL(7), I(0x57, 0, 0, 0, 7), I(0x0f, 6, 0, 0, 0)
    LOAD_MAPS("context at an index", CTX_INDEXED, MOV(0, 0), EXIT());
    /* A hash's lookup in R6 equal to a pointer that cannot be null is not
       null either: the jump skips the read through R6 if they are not
       equal. */
#define HASHED KEY8(hash), CALL(LOOKUP), MOV_REG(6, 0)
#define NE(dst, src) I(0x5d, dst, src, 1, 0)
    LOAD_MAPS("equal to the map", HASHED, LD_MAP(1, hash), NE(6, 1), LDX_DW(0, 6, 0), EXIT());
    LOAD_MAPS("map equal to it", HASHED, LD_MAP(1, hash), NE(1, 6), LDX_DW(0, 6, 0), EXIT());
    LOAD_MAPS("equal to a value", HASHED, KEY4(array), CALL(LOOKUP), NE(6, 0), LDX_DW(0, 6, 0),
              EXIT());
    LOAD_MAPS("equal to the map, jeq", HASHED, LD_MAP(1, hash), I(0x1d, 6, 1, 1, 0), EXIT(),
              LDX_DW(0, 6, 0), EXIT());

    /* Programs it refuses. */
    LOAD_MAPS("a value's pointer moved as far up as it likes, and read", KEY4(array), CALL(LOOKUP),
              JEQ(0, 0, 5), MOV_REG(6, 0), CALL(7), I(0x77, 0, 0, 0, 1), I(0x0f, 6, 0, 0, 0),
              LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("no null check", KEY8(hash), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    /* Nor where it is not equal, for its copy, after a 32-bit
       comparison, or equal to another lookup's result. */
    LOAD_MAPS("not equal to the map", HASHED, LD_MAP(1, hash), I(0x5d, 6, 1, 1, 0), EXIT(),
              LDX_DW(0, 6, 0), EXIT());
    LOAD_MAPS("copy of one equal to the map", HASHED, MOV_REG(7, 6), LD_MAP(1, hash), NE(6, 1),
              LDX_DW(0, 7, 0), EXIT());
    LOAD_MAPS("equal to the map in 32 bits", HASHED, LD_MAP(1, hash), I(0x5e, 6, 1, 1, 0),
              LDX_DW(0, 6, 0), EXIT());
    LOAD_MAPS("equal to another lookup", HASHED, KEY8(hash), CALL(LOOKUP), NE(6, 0), LDX_DW(0, 6, 0),
              EXIT());
#undef NE
#undef HASHED
    /* An array's element of a key out of range, or one the stack does not
       hold as Linux knows it: unknown, partly overwritten, scrubbed with
       a spill, an 8-byte spill from its start, a key past its slot's
       zeros, one bpf_skb_load_bytes wrote. */
    LOAD_MAPS("key out of range", ST_W(10, -8, 2), KEY_AT(pair, -8), CALL(LOOKUP), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("negative key", ST_W(10, -8, -1), KEY_AT(pair, -8), CALL(LOOKUP), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("register too wide", I(0x18, 3, 0, 0, 0), I(0, 0, 0, 0, 1), STX_DW(10, 3, -8),
              KEY_AT(pair, -4), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("key unknown", ST_W(10, -4, 1), KEY_AT(pair, -4), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("key partly overwritten", ST_W(10, -4, 0), ST_B(10, -2, 1), KEY_AT(array, -4),
              CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("zeros scrubbed", ST_W(10, -4, 0), ST_W(10, -8, 1), ST_B(10, -6, 0), KEY_AT(array, -4),
              CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("8-byte spill", ST_DW(10, -8, 0), KEY_AT(array, -8), CALL(LOOKUP), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("key across slots", ST_DW(10, -16, 0), ST_W(10, -4, 0), KEY_AT(array, -10), CALL(LOOKUP),
              LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("key loaded over", MOV_REG(6, 1), ST_W(10, -4, 0), MOV_REG(1, 6), MOV(2, 0),
              MOV_REG(3, 10), ADD(3, -4), MOV(4, 1), CALL(26), KEY_AT(array, -4), CALL(LOOKUP),
              LDX_DW(0, 0, 0), EXIT());
    LOAD_MAPS("arithmetic before the check", KEY8(hash), CALL(LOOKUP), ADD(0, 1), EXIT());
    LOAD_MAPS("past the value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 4), EXIT());
    LOAD_MAPS("write a read-only value", KEY4(rdonly), CALL(LOOKUP), JEQ(0, 0, 1), ST_DW(0, 0, 1),
              EXIT());
    LOAD_MAPS("read a write-only value", KEY4(wronly), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 0),
              EXIT());
    LOAD_MAPS("update a read-only map", STX_DW(10, 10, -16), KEY4(rdonly), MOV_REG(3, 10), ADD(3, -16),
              MOV(4, 0), CALL(UPDATE), EXIT());
    LOAD_MAPS("key past the frame", LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), MOV(0, 0),
              EXIT());
    LOAD_MAPS("no map in R1", MOV(1, 5), MOV_REG(2, 10), ADD(2, -8), CALL(LOOKUP), EXIT());
    LOAD_MAPS("argument after the call", KEY4(array), CALL(LOOKUP), MOV_REG(0, 1), EXIT());
    LOAD_MAPS("arithmetic on the map", LD_MAP(1, array), ADD(1, 8), MOV(0, 0), EXIT());
    LOAD_MAPS("descriptor of no file", LD_MAP(1, 1000), MOV(0, 0), EXIT());
    LOAD_MAPS("descriptor of no map", LD_MAP(1, null), MOV(0, 0), EXIT());
    LOAD_MAPS("value past its end", LD_VALUE(1, array, 8), MOV(0, 0), EXIT());
    LOAD_MAPS("value of two elements", LD_VALUE(1, pair, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("value of a hash", LD_VALUE(1, hash, 0), MOV(0, 0), EXIT());
    /* An index that may take the access past the value, has no bound, or
       may be negative, and one too great to move a pointer by: refused,
       with master's log adding lines after 7.0's. */
    VERDICT("read past the value at an index", INDEXED(7), LDX_H(0, 6, 0), EXIT());
    VERDICT("index of 32 bits", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), CALL(7), I(0xbc, 0, 0, 0, 0),
            I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, 0), EXIT());
    VERDICT("index of no lower bound", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), CALL(7),
            I(0x67, 0, 0, 0, 32), I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, 0), EXIT());
    VERDICT("index that may be negative", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), CALL(7),
            I(0x57, 0, 0, 0, 7), ADD(0, -4), I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, 0), EXIT());
    VERDICT("index too great", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), CALL(7), I(0xbc, 0, 0, 0, 0),
            ADD(0, 1 << 29), I(0x0f, 6, 0, 0, 0), MOV(0, 0), EXIT());
    /* A stack index of 32 bits, or one that may reach below the stack or
       past the frame pointer, or that does not keep a word aligned, and
       an atomic operation at a stack index, whose read goes to no
       register. */
    VERDICT("stack index of 32 bits", MOV_REG(6, 10), ADD(6, -16), CALL(7), I(0xbc, 0, 0, 0, 0),
            I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, 0), EXIT());
    VERDICT("stack index below the stack", STACK_INDEXED(BELOW + 8, 7), LDX_B(0, 6, -8), EXIT());
    VERDICT("stack index past the frame pointer", STACK_INDEXED(-4, 7), ST_B(6, 0, 1), MOV(0, 0), EXIT());
    VERDICT("stack index of a word not aligned", STACK_INDEXED(-16, 7), LDX_W(0, 6, 0), EXIT());
    VERDICT("stack atomic add at an index", STACK_INDEXED(-16, 8), MOV(1, 1), I(0xdb, 6, 1, 0, 0), MOV(0, 0),
            EXIT());
    VERDICT("stack atomic fetch add at an index", STACK_INDEXED(-16, 8), MOV(1, 1), I(0xdb, 6, 1, 0, 1),
            MOV(0, 0), EXIT());
    /* A helper a map's type does not take, a queue's key, which has no
       bytes, and a spilled pointer a pop writes over, whose fill is a
       scalar. */
    VERDICT("pop of a bloom filter", VALUE_AT(bloom, -4), CALL(POP), EXIT());
    VERDICT("push to a hash", ST_DW(10, -8, 1), VALUE_AT(hash, -8), MOV(3, 0), CALL(PUSH), EXIT());
    VERDICT("lookup in a queue", ST_DW(10, -8, 0), VALUE_AT(queue, -8), CALL(LOOKUP), MOV(0, 0), EXIT());
    VERDICT("spill under a pop", STX_DW(10, 1, -8), VALUE_AT(queue, -8), CALL(POP), LDX_DW(1, 10, -8),
            LDX_W(0, 1, 0), EXIT());
    /* A zero bpf_skb_load_bytes may have written over at an index, a
       spill of the context it may have written over (the fill is a
       scalar), and a stack index past the frame pointer as a key and as
       where the helper writes. */
    VERDICT("stack zero gone under bytes loaded at an index", STACK_LOADED(3), ZERO_AT(-13));
    VERDICT("stack spill gone under bytes loaded at an index", MOV_REG(7, 1), STX_DW(10, 7, -16),
            STACK_INDEXED(-16, 7), MOV_REG(1, 7), MOV(2, 0), MOV_REG(3, 6), MOV(4, 1), CALL(LOAD_BYTES),
            LDX_DW(1, 10, -16), LDX_W(0, 1, 0), EXIT());
    /* A 4-byte spill of 0 at fp-8 stays where the helper may write only
       the other bytes of its slot, and is scrubbed where it may write
       over one of its own. */
#define NARROW_LOADED(fixed) MOV_REG(7, 1), MOV(2, 0), STX_W(10, 2, -8), STACK_INDEXED(fixed, 3), MOV_REG(1, 7), \
                             MOV(2, 0), MOV_REG(3, 6), MOV(4, 1), CALL(LOAD_BYTES), LDX_W(1, 10, -8),       \
                             MOV(0, 0), I(0x55, 1, 0, 1, 0), EXIT(), LDX_B(0, 1, 0), EXIT()
    VERDICT("stack narrow spill kept beside bytes loaded at an index", NARROW_LOADED(-4));
    VERDICT("stack narrow spill gone under bytes loaded at an index", NARROW_LOADED(-5));
#undef NARROW_LOADED
    VERDICT("stack key at an index past the frame pointer", STACK_INDEXED(-8, 7), MOV_REG(2, 6),
            LD_MAP(1, hash), CALL(LOOKUP), MOV(0, 0), EXIT());
    VERDICT("stack bytes loaded at an index past the frame pointer", MOV_REG(7, 1), STACK_INDEXED(-4, 7),
            MOV_REG(1, 7), MOV(2, 0), MOV_REG(3, 6), MOV(4, 1), CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    /* The context at an index read, passed to a helper, and loaded from
       with BPF_LD_ABS. */
    VERDICT("context read at an index", CTX_INDEXED, LDX_W(0, 6, 0), EXIT());
    VERDICT("context at an index to a helper", CTX_INDEXED, MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10),
            ADD(3, -8), MOV(4, 4), CALL(26), EXIT());
    VERDICT("context at an index for BPF_LD_ABS", CTX_INDEXED, I(0x20, 0, 0, 0, 0), EXIT());
    /* A map of maps' lookup, whose result is a map once it is checked
       for null: looked up in, and before the check read and moved (7.0
       and master name its type differently). */
    {
        int inner = map(2, 4, 8, 1, 0);
        uint32_t of[32] = {12, 4, 4, 2, 0, (uint32_t)inner};
        int outer = (int)bpf(0, of, sizeof of);
        say("map of maps %d", inner > 0 && outer > 0);
        LOAD_MAPS("lookup in a map a map of maps holds", KEY4(outer), CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(1, 0),
                  MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), LDX_DW(0, 0, 0), EXIT());
        VERDICT("map of maps result read before its null check", KEY4(outer), CALL(LOOKUP), LDX_W(0, 0, 0),
                EXIT());
        VERDICT("map of maps result moved before its null check", KEY4(outer), CALL(LOOKUP), ADD(0, 8),
                MOV(0, 0), EXIT());
        close(outer);
        close(inner);
    }
    /* A map's own struct, as the kernel's BTF describes it: the bytes of
       the SHA-256 it starts with, which every kernel lays out alike, read
       one and eight at once; read past their end, below the struct (which
       each type names) and written. */
    LOAD_MAPS("map struct sha read", LD_MAP(1, array), LDX_B(0, 1, 0), EXIT());
    LOAD_MAPS("map struct sha read 8 at once", LD_MAP(1, array), LDX_DW(0, 1, 24), EXIT());
    LOAD_MAPS("map struct read past the sha", LD_MAP(1, array), LDX_W(0, 1, 30), EXIT());
    LOAD_MAPS("map struct read below it", LD_MAP(1, array), LDX_DW(0, 1, -8), EXIT());
    LOAD_MAPS("hash struct read below it", LD_MAP(1, hash), LDX_DW(0, 1, -8), EXIT());
    LOAD_MAPS("map struct written", LD_MAP(1, array), ST_DW(1, 0, 0), MOV(0, 0), EXIT());

    /* Maps named by their index in fd_array. With no fd_array_cnt 7.0
       and master both read the descriptor as each instruction names it. */
    {
        int fds[] = {null, array, hash};
#define FDS(name, fd_array_at, ...)                             \
    do {                                                        \
        struct insn insns[] = {__VA_ARGS__};                    \
        struct prog_attr p = attr(insns, COUNT(insns));         \
        p.fd_array = (uint64_t)(uintptr_t)(fd_array_at);        \
        run(name, p);                                           \
    } while (0)
#define LD_IDX(dst, index) I(0x18, dst, 5, 0, index), I(0, 0, 0, 0, 0)
#define LD_IDX_VALUE(dst, index, off) I(0x18, dst, 6, 0, index), I(0, 0, 0, 0, off)
        FDS("lookup by index", fds, ST_W(10, -4, 0), LD_IDX(1, 1), MOV_REG(2, 10), ADD(2, -4),
            CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 0), EXIT());
        FDS("direct value by index", fds, LD_IDX_VALUE(1, 1, 4), LDX_W(0, 1, 0), EXIT());
        FDS("map by index and by descriptor", fds, LD_IDX(1, 1), LD_MAP(2, array), MOV(0, 0), EXIT());
        FDS("direct value of a hash by index", fds, LD_IDX_VALUE(1, 2, 0), MOV(0, 0), EXIT());
        FDS("index of no map", fds, LD_IDX(1, 0), MOV(0, 0), EXIT());
        FDS("index without fd_array", 0, LD_IDX(1, 1), MOV(0, 0), EXIT());
        FDS("index where fd_array cannot be read", 8, LD_IDX(1, 0), MOV(0, 0), EXIT());
        /* With fd_array_cnt every entry is bound as the load starts. Only
           rows 7.0 and master agree on: master refuses a count without an
           array, one past 4096 and an index past the count where 7.0
           reads on, and it logs no statistics for an entry it refuses. */
#define CNT(run, name, fd_array_at, cnt, ...)                   \
    do {                                                        \
        struct insn insns[] = {__VA_ARGS__};                    \
        struct prog_attr p = attr(insns, COUNT(insns));         \
        p.fd_array = (uint64_t)(uintptr_t)(fd_array_at);        \
        p.fd_array_cnt = (cnt);                                 \
        run(name, p);                                           \
    } while (0)
        CNT(run, "lookup by index with fd_array_cnt", fds + 1, 2, ST_W(10, -4, 0), LD_IDX(1, 0),
            MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 0), EXIT());
        CNT(run, "fd_array_cnt with maps no instruction names", fds + 1, 2, MOV(0, 0), EXIT());
        CNT(verdict, "fd_array_cnt with no map", fds, 2, MOV(0, 0), EXIT());
        CNT(verdict, "fd_array_cnt where fd_array cannot be read", 8, 1, MOV(0, 0), EXIT());
#undef CNT
#undef LD_IDX_VALUE
#undef LD_IDX
#undef FDS
    }
    /* BPF_PROG_BIND_MAP: a map bound to a program stays while the
       program is there, though its own descriptor is closed, and goes
       with the program. Linux lets the program go after an RCU grace
       period and its maps in a work item after that, so the last row
       waits for the map's ID to go, up to 5 s. The IDs need
       CAP_SYS_ADMIN, which nobody has (EPERM). */
    {
        struct insn insns[] = {MOV(0, 0), EXIT()};
        struct prog_attr p = attr(insns, COUNT(insns));
        p.log_level = 0;
        p.log_buf = 0;
        p.log_size = 0;
        int prog = (int)bpf(5, &p, sizeof p);
        int bound = map(2, 4, 8, 1, 0);
        uint32_t info[32] = {0};
        uint64_t get[2] = {(uint32_t)bound | (uint64_t)sizeof info << 32, (uintptr_t)info};
        say("bind program and map %d", prog > 0 && bound > 0 && bpf(15, get, sizeof get) == 0);
        uint32_t id = info[1];
        uint32_t b[3] = {(uint32_t)prog, (uint32_t)bound, 1};
        say("bind with flags: %ld", bpf(35, b, sizeof b));
        b[2] = 0;
        b[0] = (uint32_t)bound;
        say("bind to no program: %ld", bpf(35, b, sizeof b));
        b[0] = (uint32_t)prog;
        b[1] = (uint32_t)prog;
        say("bind no map: %ld", bpf(35, b, sizeof b));
        b[1] = (uint32_t)bound;
        say("bind: %ld", bpf(35, b, sizeof b));
        say("bind again: %ld", bpf(35, b, sizeof b));
        close(bound);
        uint32_t by_id[3] = {id, 0, 0};
        long found = bpf(14, by_id, sizeof by_id);
        say("bound map by ID after its descriptor closes: %s", found >= 0 ? "found" : strerror((int)-found));
        if (found >= 0) close((int)found);
        pid_t child = fork();
        if (child == 0) {
            if (setgid(65534) || setuid(65534)) _exit(1);
            uint32_t next[2] = {0, 0};
            say("next map ID as nobody: %ld", bpf(12, next, sizeof next));
            say("map by ID as nobody: %ld", bpf(14, by_id, sizeof by_id));
            _exit(0);
        }
        int status = 0;
        waitpid(child, &status, 0);
        say("nobody exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        close(prog);
        for (int i = 0; i < 500; i++) {
            found = bpf(14, by_id, sizeof by_id);
            if (found < 0) break;
            close((int)found);
            struct timespec ten = {0, 10 * 1000 * 1000};
            nanosleep(&ten, 0);
        }
        say("bound map by ID after the program closes: %s", found >= 0 ? "found" : strerror((int)-found));
    }
    /* A map fd_array_cnt binds and no instruction names is the program's
       as a named one is: among its map IDs, there while the program is,
       though its own descriptor is closed, and gone after it (within 5 s,
       as above). */
    {
        struct insn insns[] = {MOV(0, 0), EXIT()};
        struct prog_attr p = attr(insns, COUNT(insns));
        int listed = map(2, 4, 8, 1, 0);
        uint32_t info[32] = {0};
        uint64_t get[2] = {(uint32_t)listed | (uint64_t)sizeof info << 32, (uintptr_t)info};
        long got = bpf(15, get, sizeof get);
        int fds[] = {listed, listed};
        p.log_level = 0;
        p.log_buf = 0;
        p.log_size = 0;
        p.fd_array = (uintptr_t)fds;
        p.fd_array_cnt = 2;
        int prog = (int)bpf(5, &p, sizeof p);
        say("program with a map twice in fd_array alone %d", got == 0 && prog > 0);
        _Alignas(8) unsigned char about[232] = {0};
        uint32_t ids[2] = {0};
        uint32_t count = 2;
        uint64_t to = (uintptr_t)ids;
        memcpy(about + 52, &count, sizeof count);
        memcpy(about + 56, &to, sizeof to);
        get[0] = (uint32_t)prog | (uint64_t)sizeof about << 32;
        get[1] = (uintptr_t)about;
        long r = bpf(15, get, sizeof get);
        memcpy(&count, about + 52, sizeof count);
        say("  info %ld, maps %u, the first it %d, nothing past it %d", r, count, ids[0] == info[1], ids[1] == 0);
        close(listed);
        uint32_t by_id[3] = {info[1], 0, 0};
        long found = bpf(14, by_id, sizeof by_id);
        say("fd_array's map by ID after its descriptor closes: %s", found >= 0 ? "found" : strerror((int)-found));
        if (found >= 0) close((int)found);
        close(prog);
        for (int i = 0; i < 500; i++) {
            found = bpf(14, by_id, sizeof by_id);
            if (found < 0) break;
            close((int)found);
            struct timespec ten = {0, 10 * 1000 * 1000};
            nanosleep(&ten, 0);
        }
        say("fd_array's map by ID after the program closes: %s", found >= 0 ? "found" : strerror((int)-found));
    }
    /* BPF_PROG_GET_NEXT_ID and BPF_PROG_GET_FD_BY_ID: a program is found
       by the ID its fdinfo names while a descriptor has it, and not once
       the last goes. Other programs of the machine may have IDs too, so
       the rows give how the IDs compare, not the IDs. As for maps, the
       IDs need CAP_SYS_ADMIN (EPERM as nobody). */
    {
        struct insn insns[] = {MOV(0, 0), EXIT()};
        struct prog_attr p = attr(insns, COUNT(insns));
        p.log_level = 0;
        p.log_buf = 0;
        p.log_size = 0;
        int prog = (int)bpf(5, &p, sizeof p);
        uint32_t id = prog > 0 ? prog_id(prog) : 0;
        say("program and its ID %d", prog > 0 && id > 0);
        uint32_t next[2] = {id - 1, 0};
        long r = bpf(11, next, sizeof next);
        say("next program ID before it: %ld, it %d", r, next[1] == id);
        next[0] = 0x7ffffffe;
        say("next program ID past the last: %ld", bpf(11, next, sizeof next));
        next[0] = 0x7fffffff;
        say("next program ID from INT_MAX: %ld", bpf(11, next, sizeof next));
        uint32_t by_id[3] = {id, 0, 1};
        say("program by ID with open_flags: %ld", bpf(13, by_id, sizeof by_id));
        by_id[2] = 0;
        by_id[0] = 0;
        say("program by ID 0: %ld", bpf(13, by_id, sizeof by_id));
        by_id[0] = id;
        long again = bpf(13, by_id, sizeof by_id);
        say("program by ID: %s", again >= 0 ? "found" : strerror((int)-again));
        if (again >= 0) {
            say("  the same program %d, close-on-exec %d", prog_id((int)again) == id,
                fcntl((int)again, F_GETFD));
        }
        close(prog);
        long kept = bpf(13, by_id, sizeof by_id);
        say("program by ID after its first descriptor closes: %s", kept >= 0 ? "found" : strerror((int)-kept));
        if (kept >= 0) close((int)kept);
        pid_t child = fork();
        if (child == 0) {
            if (setgid(65534) || setuid(65534)) _exit(1);
            uint32_t from[2] = {0, 0};
            say("next program ID as nobody: %ld", bpf(11, from, sizeof from));
            say("program by ID as nobody: %ld", bpf(13, by_id, sizeof by_id));
            _exit(0);
        }
        int status = 0;
        waitpid(child, &status, 0);
        say("nobody exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        if (again >= 0) close((int)again);
        long gone = bpf(13, by_id, sizeof by_id);
        say("program by ID after the last descriptor closes: %s", gone >= 0 ? "found" : strerror((int)-gone));
        if (gone >= 0) close((int)gone);
    }
    /* BPF_OBJ_GET_INFO_BY_FD of a program (struct bpf_prog_info, 232
       bytes). The test machines compile programs and give the
       instructions back, which the emulator does not: the rows leave out
       jited_prog_len, xlated_prog_len and the kernel's addresses, and
       give what a single-function program has on either. */
    {
        int used = map(2, 4, 8, 1, 0);
        int bound = map(2, 4, 8, 1, 0);
        uint32_t used_info[32] = {0}, bound_info[32] = {0};
        uint64_t get_used[2] = {(uint32_t)used | (uint64_t)sizeof used_info << 32, (uintptr_t)used_info};
        uint64_t get_bound[2] = {(uint32_t)bound | (uint64_t)sizeof bound_info << 32, (uintptr_t)bound_info};
        long got = bpf(15, get_used, sizeof get_used) | bpf(15, get_bound, sizeof get_bound);
        struct insn insns[] = {LD_MAP(1, used), MOV(0, 0), EXIT()};
        struct prog_attr p = attr(insns, COUNT(insns));
        p.log_level = 0;
        p.log_buf = 0;
        p.log_size = 0;
        memcpy(p.prog_name, "named", 6);
        /* The load time is the boot-time clock's, between these two. A
           host's clock may start at 0, so it is not checked to be more. */
        uint64_t before = boot_time();
        int prog = (int)bpf(5, &p, sizeof p);
        uint64_t after = boot_time();
        uint32_t b[3] = {(uint32_t)prog, (uint32_t)bound, 0};
        say("program with two maps %d", got == 0 && prog > 0 && bpf(35, b, sizeof b) == 0);
        _Alignas(8) unsigned char info[256];
        uint32_t *u32 = (uint32_t *)info;
        uint64_t *u64 = (uint64_t *)info;
        uint32_t ids[4];
        unsigned char tags[2][8];
        /* The caller asks for the maps' IDs and the tags, and gives an
           nr_jited_ksyms with no array for it. */
#define ASK()                                                                                     \
    do {                                                                                          \
        memset(info, 0, sizeof info);                                                             \
        memset(ids, 0, sizeof ids);                                                               \
        memset(tags, 0, sizeof tags);                                                             \
        u32[52 / 4] = 4;                                                                          \
        u64[56 / 8] = (uintptr_t)ids;                                                             \
        u32[180 / 4] = 2;                                                                         \
        u64[184 / 8] = (uintptr_t)tags;                                                           \
    } while (0)
        uint64_t get[2] = {(uint32_t)prog | (uint64_t)232 << 32, (uintptr_t)info};
        ASK();
        long r = bpf(15, get, sizeof get);
        say("program info: %ld, length %u", r, (unsigned)(get[0] >> 32));
        say("  type %u, the ID its fdinfo names %d, name %s, gpl %u, created by %u", u32[0 / 4],
            u32[4 / 4] == prog_id(prog), (char *)info + 64, u32[84 / 4] & 1, u32[48 / 4]);
        say("  tag %02x%02x%02x%02x%02x%02x%02x%02x, as prog_tags %u gives it %d", info[8], info[9], info[10],
            info[11], info[12], info[13], info[14], info[15], u32[180 / 4], !memcmp(tags[0], info + 8, 8));
        say("  maps %u: the used one first %d, the bound one next %d, nothing past them %d", u32[52 / 4],
            ids[0] == used_info[1], ids[1] == bound_info[1], ids[2] == 0);
        say("  record sizes %u %u %u, verified %u, loaded between %d", u32[132 / 4], u32[172 / 4],
            u32[176 / 4], u32[216 / 4], u64[40 / 8] >= before && u64[40 / 8] <= after);
        say("  runs %llu, run time %llu, recursion misses %llu, func and line info %u %u %u",
            (unsigned long long)u64[200 / 8], (unsigned long long)u64[192 / 8],
            (unsigned long long)u64[208 / 8], u32[144 / 4], u32[148 / 4], u32[168 / 4]);
        ASK();
        u32[52 / 4] = 1;
        bpf(15, get, sizeof get);
        say("one map ID asked for: count %u, second written %d", u32[52 / 4], ids[1] != 0);
        ASK();
        get[0] = (uint32_t)prog | (uint64_t)8 << 32;
        r = bpf(15, get, sizeof get);
        say("program info of 8 bytes: %ld, length %u, map count untouched %d", r, (unsigned)(get[0] >> 32),
            u32[52 / 4] == 4);
        ASK();
        info[228] = 1;
        get[0] = (uint32_t)prog | (uint64_t)232 << 32;
        say("a byte past attach_btf_id: %ld", bpf(15, get, sizeof get));
        ASK();
        u32[132 / 4] = 4;
        say("a func_info record size of 4: %ld", bpf(15, get, sizeof get));
        pid_t child = fork();
        if (child == 0) {
            if (setgid(65534) || setuid(65534)) _exit(1);
            ASK();
            r = bpf(15, get, sizeof get);
            say("program info as nobody: %ld, ksyms %u, func lens %u, tags asked %u, written %d", r,
                u32[104 / 4], u32[108 / 4], u32[180 / 4], tags[0][0] | tags[0][1]);
            _exit(0);
        }
        int status = 0;
        waitpid(child, &status, 0);
        say("nobody exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
#undef ASK
        close(prog);
        close(bound);
        close(used);
    }
#undef VALUE_AT
#undef CTX_INDEXED
#undef ZERO_AT
#undef STACK_LOADED
#undef STACK_INDEXED
#undef INDEXED
    return 0;
}

/* An array of one value that only the program whose SHA-256 is hash, in
   hexadecimal, may use. */
static int exclusive(const char *hash) {
    unsigned char bytes[32];
    for (int i = 0; i < 32; i++) {
        const char digits[3] = {hash[2 * i], hash[2 * i + 1], 0};
        bytes[i] = (unsigned char)strtoul(digits, NULL, 16);
    }
    uint32_t a[32] = {2, 4, 8, 1};
    uint64_t at = (uintptr_t)bytes;
    memcpy(a + 20, &at, sizeof at);
    a[22] = sizeof bytes;
    return (int)bpf(0, a, sizeof a);
}

/* The SHA-256 of the programs below, of their instructions as loaded with
   each immediate of a map's descriptor (and of an offset in its value) as
   0, so no descriptor changes them; an index in fd_array counts. */
#define BY_FD "0bd0168676c7c779bf913a1998c82d13dda46d601363c5a519f463257f0a5a4b"
#define BY_FD_NEARLY "0bd0168676c7c779bf913a1998c82d13dda46d601363c5a519f463257f0a5a4a"
#define BY_VALUE "28813e616f1f93d1b15bc402f0befd62fbb717ef7d21deaa2501cf740b200ae0"
#define BY_INDEX "6de516f40cf25b2c7489a4ff5e3aa328e64cec13c0446af4d36514efd171ba7d"
#define BY_TWO "fe67cd26c64c2b8f6fe93b7a01250e33bcf4551d54dae01109abb50b441b81ed"

static int case_excl(void) {
    /* The hash's arguments. */
    {
        unsigned char hash[32] = {0};
        uint32_t a[32] = {2, 4, 8, 1};
        uint64_t at = (uintptr_t)hash;
        a[22] = 32;
        say("a hash's size without a hash: %ld", bpf(0, a, sizeof a));
        memcpy(a + 20, &at, sizeof at);
        a[22] = 31;
        say("a hash of 31 bytes: %ld", bpf(0, a, sizeof a));
        a[22] = 33;
        say("a hash of 33 bytes: %ld", bpf(0, a, sizeof a));
        at = 8;
        memcpy(a + 20, &at, sizeof at);
        a[22] = 32;
        say("a hash that cannot be read: %ld", bpf(0, a, sizeof a));
    }
    int fd = exclusive(BY_FD), again = exclusive(BY_FD), nearly = exclusive(BY_FD_NEARLY);
    int value = exclusive(BY_VALUE), index = exclusive(BY_INDEX);
    int two = exclusive(BY_TWO), other = exclusive(BY_TWO);
    int any = map(2, 4, 8, 1, 0);
    say("maps made %d", fd > 0 && again > 0 && nearly > 0 && value > 0 && index > 0 && two > 0 && other > 0 && any > 0);
#define USE(name, ...)                                  \
    do {                                                \
        struct insn insns[] = {__VA_ARGS__};            \
        run(name, attr(insns, COUNT(insns)));           \
    } while (0)
    USE("its program, by descriptor", LD_MAP(1, fd), MOV(0, 0), EXIT());
    USE("its program, with another map of the hash", LD_MAP(1, again), MOV(0, 0), EXIT());
    USE("its program, by value", LD_VALUE(1, value, 0), MOV(0, 0), EXIT());
    USE("its program, by value at an offset", LD_VALUE(1, value, 4), MOV(0, 0), EXIT());
    USE("its program, with two maps", LD_MAP(1, two), LD_MAP(2, other), MOV(0, 0), EXIT());
    USE("its program, with a map of no hash too", LD_MAP(1, two), LD_MAP(2, any), MOV(0, 0), EXIT());
    USE("a hash of one other bit", LD_MAP(1, nearly), MOV(0, 0), EXIT());
    USE("another program, of another return", LD_MAP(1, fd), MOV(0, 1), EXIT());
    USE("another program, by value", LD_VALUE(1, fd, 0), MOV(0, 0), EXIT());
    USE("another program, with its own map first", LD_MAP(1, two), LD_MAP(2, fd), MOV(0, 0), EXIT());
    USE("another program, with its own map last", LD_MAP(1, fd), LD_MAP(2, two), MOV(0, 0), EXIT());
    USE("another program, wrong before the map", I(0xff, 0, 0, 0, 0), LD_MAP(1, fd), MOV(0, 0), EXIT());
    USE("another program, with no value returned", LD_MAP(1, fd), EXIT());
#undef USE
    {
        int fds[] = {index, index};
        struct insn first[] = {I(0x18, 1, 5, 0, 0), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT()};
        struct insn second[] = {I(0x18, 1, 5, 0, 1), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT()};
        struct prog_attr p = attr(first, COUNT(first));
        p.fd_array = (uintptr_t)fds;
        run("its program, by index", p);
        p.insns = (uintptr_t)second;
        run("another program, by another index of the map", p);
    }
    {
        struct insn insns[] = {MOV(0, 0), EXIT()};
        struct prog_attr p = attr(insns, COUNT(insns));
        int prog = (int)bpf(PROG_LOAD, &p, sizeof p);
        uint32_t b[3] = {(uint32_t)prog, (uint32_t)fd, 0};
        say("another program's map bound: %ld", bpf(35, b, sizeof b));
        close(prog);
    }
    return 0;
}
#undef BY_FD
#undef BY_FD_NEARLY
#undef BY_VALUE
#undef BY_INDEX
#undef BY_TWO

static int case_context(void) {
    int array = map(2, 4, 8, 1, 0);
    int rdonly = map(2, 4, 8, 1, 1 << 7);
    say("maps %d", array > 0 && rdonly > 0);

    /* Programs it takes. R1 is the context as a program starts. */
    LOAD_MAPS("read len", LDX_W(0, 1, 0), EXIT());
    LOAD_MAPS("narrow reads", LDX_H(0, 1, 6), LDX_B(2, 1, 11), EXIT());
    LOAD_MAPS("write and read cb", ST_W(1, 48, 7), MOV(2, 1), STX_W(1, 2, 64), LDX_W(0, 1, 48), EXIT());
    LOAD_MAPS("cb as 8 bytes", MOV(2, 1), STX_DW(1, 2, 56), LDX_DW(0, 1, 56), EXIT());
    LOAD_MAPS("context spilled", STX_DW(10, 1, -8), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), EXIT());
    LOAD_MAPS("context moved and back", ADD(1, 4), ADD(1, -4), LDX_W(0, 1, 0), EXIT());
    LOAD_MAPS("load bytes to the stack", MOV(2, 0), MOV_REG(3, 10), ADD(3, -16), MOV(4, 16),
              CALL(LOAD_BYTES), LDX_DW(0, 10, -16), EXIT());
    LOAD_MAPS("load bytes into a value", MOV_REG(6, 1), KEY4(array), CALL(LOOKUP), JEQ(0, 0, 5),
              MOV_REG(3, 0), MOV_REG(1, 6), MOV(2, 0), MOV(4, 8), CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    LOAD_MAPS("load bytes relative", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 8), MOV(5, 1),
              CALL(LOAD_BYTES_RELATIVE), EXIT());
    /* A random length: R4 = random & mask, plus one if asked. */
#define RANDOM_LEN(mask, plus) MOV_REG(6, 1), CALL(7), MOV_REG(4, 0), I(0x57, 4, 0, 0, mask), ADD(4, plus), MOV_REG(1, 6)
#define LOAD_TO(off) MOV(2, 0), MOV_REG(3, 10), ADD(3, off), CALL(LOAD_BYTES)
/* A zero read back from fp + off, or a read through it if it may not be 0. */
#define ZERO_AT(off) LDX_DW(5, 10, off), JEQ(5, 0, 1), LDX_W(0, 5, 0), MOV(0, 0), EXIT()
    LOAD_MAPS("load 1 to 16 bytes", RANDOM_LEN(15, 1), LOAD_TO(-16), LDX_DW(0, 10, -16), EXIT());
    LOAD_MAPS("load 1 to 16 bytes, a zero past them", ST_DW(10, -24, 0), RANDOM_LEN(15, 1), LOAD_TO(-16),
              ZERO_AT(-24));
    LOAD_MAPS("load 1 to 8 bytes into a value", MOV_REG(6, 1), KEY4(array), CALL(LOOKUP), JEQ(0, 0, 9),
              MOV_REG(7, 0), CALL(7), MOV_REG(4, 0), I(0x57, 4, 0, 0, 7), ADD(4, 1), MOV_REG(3, 7),
              MOV_REG(1, 6), MOV(2, 0), CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    LOAD_MAPS("load 1 to 8 bytes relative", RANDOM_LEN(7, 1), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              MOV(5, 1), CALL(LOAD_BYTES_RELATIVE), EXIT());
    LOAD_MAPS("socket cookie and uid", MOV_REG(6, 1), CALL(SOCKET_COOKIE), MOV_REG(1, 6),
              CALL(SOCKET_UID), EXIT());
    LOAD_MAPS("netns cookie", CALL(NETNS_COOKIE), MOV(1, 0), CALL(NETNS_COOKIE), EXIT());
    LOAD_MAPS("helpers of no arguments", CALL(5), CALL(7), CALL(8), CALL(14), CALL(15), CALL(42),
              CALL(125), CALL(160), CALL(208), EXIT());

    /* Programs it refuses. */
    LOAD_MAPS("past the context", LDX_W(0, 1, 192), EXIT());
    LOAD_MAPS("read data", LDX_W(0, 1, 76), EXIT());
    LOAD_MAPS("8 bytes of len", LDX_DW(0, 1, 0), EXIT());
    LOAD_MAPS("misaligned field", LDX_W(0, 1, 2), EXIT());
    LOAD_MAPS("read tstamp_type", LDX_B(0, 1, 180), EXIT());
    LOAD_MAPS("read flow_keys", LDX_DW(0, 1, 144), EXIT());
    /* sk is a pointer, read whole only: Linux matches all its 8 bytes. */
    LOAD_MAPS("4 bytes of sk", LDX_W(0, 1, 168), EXIT());
    LOAD_MAPS("4 bytes inside sk", LDX_W(0, 1, 172), EXIT());
    LOAD_MAPS("write len", MOV(2, 1), STX_W(1, 2, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("write past cb", MOV(2, 1), STX_DW(1, 2, 64), MOV(0, 0), EXIT());
    LOAD_MAPS("read through a moved context", ADD(1, 4), LDX_W(0, 1, 0), EXIT());
    LOAD_MAPS("helper of another type", CALL(9), EXIT());
    LOAD_MAPS("no such helper", CALL(212), EXIT());
    /* Master calls a 0 for a pointer "Possibly NULL", where 7.0 names its
       type: the errno alone, and the unit tests check the line. */
    VERDICT("cookie of 0", MOV(1, 0), CALL(SOCKET_COOKIE), EXIT());
    LOAD_MAPS("cookie of a scalar", MOV(1, 1), CALL(SOCKET_COOKIE), EXIT());
    LOAD_MAPS("cookie of a moved context", ADD(1, 8), CALL(SOCKET_COOKIE), EXIT());
    LOAD_MAPS("load no bytes", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 0), CALL(LOAD_BYTES),
              EXIT());
    LOAD_MAPS("load bytes past the frame", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 16),
              CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("load 2^29 bytes", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 1 << 29),
              CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("load 1 to 16 bytes, a zero within them", ST_DW(10, -8, 0), RANDOM_LEN(15, 1), LOAD_TO(-16),
              ZERO_AT(-8));
    LOAD_MAPS("load 0 to 15 bytes", RANDOM_LEN(15, 0), LOAD_TO(-16), EXIT());
    LOAD_MAPS("load a random number of bytes", MOV_REG(6, 1), CALL(7), MOV_REG(4, 0), MOV_REG(1, 6),
              LOAD_TO(-16), EXIT());
    LOAD_MAPS("load 1 to 2^29 bytes", RANDOM_LEN((1 << 29) - 1, 1), LOAD_TO(-16), EXIT());
    LOAD_MAPS("load 1 to 16 bytes past the frame", RANDOM_LEN(15, 1), LOAD_TO(-8), EXIT());
    LOAD_MAPS("load 1 to 16 bytes into a value", MOV_REG(6, 1), KEY4(array), CALL(LOOKUP), JEQ(0, 0, 9),
              MOV_REG(7, 0), CALL(7), MOV_REG(4, 0), I(0x57, 4, 0, 0, 15), ADD(4, 1), MOV_REG(3, 7),
              MOV_REG(1, 6), MOV(2, 0), CALL(LOAD_BYTES), MOV(0, 0), EXIT());
#undef RANDOM_LEN
#undef LOAD_TO
#undef ZERO_AT
    VERDICT("load bytes to 0", MOV(2, 0), MOV(3, 0), MOV(4, 8), CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("size not a scalar", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 10),
              CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("load bytes into a read-only value", MOV_REG(6, 1), KEY4(rdonly), CALL(LOOKUP),
              JEQ(0, 0, 5), MOV_REG(3, 0), MOV_REG(1, 6), MOV(2, 0), MOV(4, 8), CALL(LOAD_BYTES),
              MOV(0, 0), EXIT());
    LOAD_MAPS("context and stack in one load", MOV_REG(2, 1), LDX_DW(0, 10, -8), JEQ(0, 0, 2),
              MOV_REG(2, 10), ADD(2, -16), LDX_W(0, 2, 0), EXIT());
    return 0;
}

/* What master's list of a helper's memory types, which ends with the
   context, does to a scalar there and to the context. */
static int case_context_memory(void) {
    int array = map(2, 4, 8, 1, 0);
    say("maps %d", array > 0);
    LOAD_MAPS("load bytes to a scalar", MOV(2, 0), MOV(3, 8), MOV(4, 8), CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("load bytes to the context", MOV(2, 0), MOV_REG(3, 1), MOV(4, 8), CALL(LOAD_BYTES),
              EXIT());
    LOAD_MAPS("load bytes to the context moved by 8", MOV(2, 0), MOV_REG(3, 1), ADD(3, 8), MOV(4, 8),
              CALL(LOAD_BYTES), EXIT());
    LOAD_MAPS("the context for a key", MOV_REG(6, 1), LD_MAP(1, array), MOV_REG(2, 6), CALL(LOOKUP),
              MOV(0, 0), EXIT());
    LOAD_MAPS("the context moved by 8 for a key", MOV_REG(6, 1), ADD(6, 8), LD_MAP(1, array),
              MOV_REG(2, 6), CALL(LOOKUP), MOV(0, 0), EXIT());
    /* R0 a random number of which only bit 2 may be set. Master keeps the
       context's offsets in one (022ac0750883) and refuses one it does not
       know first; 7.0 names the constant before it looks at the index. */
    LOAD_MAPS("read the context moved by 8 and an index", MOV_REG(6, 1), ADD(6, 8), CALL(7),
              I(0x57, 0, 0, 0, 4), I(0x0f, 6, 0, 0, 0), LDX_W(0, 6, 0), EXIT());
    LOAD_MAPS("read the context moved by -8 and an index", MOV_REG(6, 1), ADD(6, -8), CALL(7),
              I(0x57, 0, 0, 0, 4), I(0x0f, 6, 0, 0, 0), LDX_W(0, 6, 0), EXIT());
    return 0;
}

#ifndef SO_ATTACH_BPF
#define SO_ATTACH_BPF 50
#endif
#ifndef SO_BPF_EXTENSIONS
#define SO_BPF_EXTENSIONS 48
#endif
#ifndef SO_LOCK_FILTER
#define SO_LOCK_FILTER 44
#endif
#define LD64(dst, v) I(0x18, dst, 0, 0, (int32_t)(uint32_t)(v)), I(0, 0, 0, 0, (int32_t)((uint64_t)(v) >> 32))

/* A program's descriptor, or the error. */
static int load(const struct insn *insns, unsigned count) {
    struct prog_attr p = attr(insns, count);
    return (int)bpf(PROG_LOAD, &p, sizeof p);
}
#define PROGRAM(...)                                            \
    ({                                                          \
        struct insn insns_[] = {__VA_ARGS__};                   \
        load(insns_, COUNT(insns_));                            \
    })

static int attach(int sock, int prog) {
    return setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &prog, sizeof prog) ? -errno : 0;
}
static int option(int sock, int name, int value) {
    return setsockopt(sock, SOL_SOCKET, name, &value, sizeof value) ? -errno : 0;
}
static void get(const char *name, int sock, int option) {
    int value = -1;
    socklen_t len = sizeof value;
    if (getsockopt(sock, SOL_SOCKET, option, &value, &len))
        say("%s %d", name, -errno);
    else
        say("%s value %d len %u", name, value, len);
}

/* Sends `len` bytes (0, 1, 2, ...) from a to b, and says what b receives:
   the bytes, or that nothing came. */
static void through(const char *name, int a, int b, size_t len) {
    unsigned char out[64], in[64];
    for (size_t i = 0; i < sizeof out; i++) out[i] = (unsigned char)i;
    long sent = send(a, out, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent < 0) sent = -errno;
    long got = recv(b, in, sizeof in, MSG_DONTWAIT);
    printf("%s sent %ld", name, sent);
    if (got < 0) {
        printf(" received %d\n", -errno);
    } else {
        printf(" received %ld:", got);
        for (long i = 0; i < got; i++) printf(" %u", in[i]);
        putchar('\n');
    }
    fflush(stdout);
}

/* The filter that keeps R0 bytes, R0 the result of `op` of a and b in 64
   or 32 bits. */
static int arithmetic(uint8_t op, int16_t off, int64_t a, int64_t b) {
    return PROGRAM(LD64(0, a), LD64(2, b), I(op, 0, 2, off, 0), EXIT());
}

static int case_attach(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    int drop = PROGRAM(MOV(0, 0), EXIT());
    int keep3 = PROGRAM(MOV(0, 3), EXIT());
    int all = PROGRAM(MOV(0, -1), EXIT());
    say("loaded %d", drop >= 0 && keep3 >= 0 && all >= 0);
    int m = map(2, 4, 8, 1, 0);
    int fds[2];
    if (pipe(fds)) return 1;

    say("attach len 8 %d", setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, (uint64_t[]){(uint64_t)drop}, 8) ? -errno : 0);
    say("attach len 2 %d", setsockopt(pair[1], SOL_SOCKET, SO_ATTACH_BPF, &drop, 2) ? -errno : 0);
    say("attach no fd %d", attach(pair[1], 1000));
    say("attach -1 %d", attach(pair[1], -1));
    say("attach map %d", attach(pair[1], m));
    say("attach pipe %d", attach(pair[1], fds[0]));
    say("detach none %d", option(pair[1], SO_DETACH_FILTER, 0));
    get("get filter none", pair[1], SO_GET_FILTER);
    get("lock filter", pair[1], SO_LOCK_FILTER);
    get("bpf extensions", pair[1], SO_BPF_EXTENSIONS);

    through("no filter", pair[0], pair[1], 5);
    say("attach drop %d", attach(pair[1], drop));
    get("get filter bpf", pair[1], SO_GET_FILTER);
    through("drop", pair[0], pair[1], 5);
    through("drop empty", pair[0], pair[1], 0);
    through("other way", pair[1], pair[0], 5);
    say("attach keep 3 %d", attach(pair[1], keep3));
    through("keep 3", pair[0], pair[1], 5);
    through("keep 3 of 2", pair[0], pair[1], 2);
    say("attach all %d", attach(pair[1], all));
    through("keep all", pair[0], pair[1], 5);
    /* The descriptor may go: the socket keeps the program. */
    close(all);
    through("closed program", pair[0], pair[1], 4);

    say("lock %d", option(pair[1], SO_LOCK_FILTER, 1));
    get("lock filter locked", pair[1], SO_LOCK_FILTER);
    say("attach locked %d", attach(pair[1], drop));
    say("detach locked %d", option(pair[1], SO_DETACH_FILTER, 0));
    say("unlock locked %d", option(pair[1], SO_LOCK_FILTER, 0));
    say("lock again %d", option(pair[1], SO_LOCK_FILTER, 1));
    through("still all", pair[0], pair[1], 4);

    int b[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, b)) return 1;
    say("detach %d", (attach(b[1], keep3), option(b[1], SO_DETACH_FILTER, 0)));
    say("detach twice %d", option(b[1], SO_DETACH_FILTER, 0));
    through("detached", b[0], b[1], 5);

    /* R0 = the first byte of the message: its length kept. */
    int first = PROGRAM(MOV_REG(6, 1), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 1), CALL(LOAD_BYTES),
                        JEQ(0, 0, 2), MOV(0, 1), EXIT(), LDX_B(0, 10, -8), EXIT());
    say("attach first byte %d", attach(b[1], first));
    {
        unsigned char msg[6] = {4, 9, 8, 7, 6, 5}, in[8];
        long sent = send(b[0], msg, sizeof msg, 0);
        long got = recv(b[1], in, sizeof in, MSG_DONTWAIT);
        say("first byte sent %ld received %ld", sent, got);
    }
    /* Past the end: EFAULT, and 1 byte kept. */
    int past = PROGRAM(MOV_REG(6, 1), MOV(2, 4), MOV_REG(3, 10), ADD(3, -8), MOV(4, 4), CALL(LOAD_BYTES),
                       JEQ(0, 0, 2), MOV(0, 1), EXIT(), MOV(0, 2), EXIT());
    say("attach past %d", attach(b[1], past));
    through("past the end", b[0], b[1], 6);
    through("not past the end", b[0], b[1], 8);
    /* The relative form: from the network header, the message's start; the
       MAC header is not set, EFAULT. R0 = the byte at 2, or 1. */
    int net = PROGRAM(MOV(2, 2), MOV_REG(3, 10), ADD(3, -8), MOV(4, 1), MOV(5, 1), CALL(LOAD_BYTES_RELATIVE),
                      JEQ(0, 0, 2), MOV(0, 1), EXIT(), LDX_B(0, 10, -8), EXIT());
    int mac = PROGRAM(MOV(2, 2), MOV_REG(3, 10), ADD(3, -8), MOV(4, 1), MOV(5, 0), CALL(LOAD_BYTES_RELATIVE),
                      JEQ(0, 0, 2), MOV(0, 1), EXIT(), LDX_B(0, 10, -8), EXIT());
    say("attach net %d", attach(b[1], net));
    through("network header", b[0], b[1], 6);
    say("attach mac %d", attach(b[1], mac));
    through("mac header", b[0], b[1], 6);
    /* The context: len, and cb[0] written then read. */
    int len = PROGRAM(LDX_W(0, 1, 0), ADD(0, -1), EXIT());
    say("attach len %d", attach(b[1], len));
    through("len less 1", b[0], b[1], 6);
    int cb = PROGRAM(ST_W(1, 48, 2), LDX_W(0, 1, 48), EXIT());
    say("attach cb %d", attach(b[1], cb));
    through("cb", b[0], b[1], 6);

    /* A map counts the messages: value[0] += 1 each time; keep all. */
    int counter = map(2, 4, 8, 1, 0);
    int count = PROGRAM(KEY4(counter), CALL(LOOKUP), JEQ(0, 0, 3), LDX_DW(1, 0, 0), ADD(1, 1), STX_DW(0, 1, 0),
                        MOV(0, -1), EXIT());
    say("attach count %d", attach(b[1], count));
    for (int i = 0; i < 3; i++) through("counted", b[0], b[1], 1);
    {
        uint32_t key = 0;
        uint64_t value = 0;
        struct {
            uint32_t map_fd, pad;
            uint64_t key, value, flags;
        } a = {(uint32_t)counter, 0, (uintptr_t)&key, (uintptr_t)&value, 0};
        long r = bpf(1, &a, sizeof a);
        say("count lookup %ld value %llu", r, (unsigned long long)value);
    }

    /* Division and remainder, as the bytes kept (of 64) show. */
    struct {
        const char *name;
        uint8_t op;
        int16_t off;
        int64_t a, b;
    } ops[] = {
        {"div 0", 0x3f, 0, 7, 0},          {"mod 0", 0x9f, 0, 7, 0},
        {"div32 0", 0x3c, 0, 7, 0},        {"mod32 0", 0x9c, 0, 0x100000007, 0},
        {"sdiv -1", 0x3f, 1, -7, -1},      {"smod -1", 0x9f, 1, 7, -1},
        {"sdiv 0", 0x3f, 1, 7, 0},         {"smod 0", 0x9f, 1, 7, 0},
        {"sdiv32 -7 2", 0x3c, 1, -7, 2},   {"smod32 -7 -2", 0x9c, 1, 7, -2},
        {"sdiv32 -1", 0x3c, 1, -9, -1},    {"smod32 0", 0x9c, 1, 0x100000009, 0},
        {"div large", 0x3f, 0, -1, 0x10000000000}, {"lsh 65", 0x6f, 0, 1, 65},
    };
    for (size_t i = 0; i < COUNT(ops); i++) {
        int c[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, c)) return 1;
        int prog = arithmetic(ops[i].op, ops[i].off, ops[i].a, ops[i].b);
        if (prog < 0) {
            say("%s load %d", ops[i].name, prog);
            continue;
        }
        attach(c[1], prog);
        unsigned char out[64] = {0}, in[64];
        send(c[0], out, sizeof out, 0);
        long got = recv(c[1], in, sizeof in, MSG_DONTWAIT);
        say("%s kept %ld", ops[i].name, got < 0 ? -errno : got);
        close(prog);
        close(c[0]);
        close(c[1]);
    }

    /* SOCK_DGRAM: the filter runs before the receiver's shutdown is seen,
       so a dropped datagram is sent where one kept is EPIPE. */
    int d[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, d)) return 1;
    shutdown(d[1], SHUT_RD);
    through("datagram shut", d[0], d[1], 5);
    say("attach datagram shut keep 3 %d", attach(d[1], keep3));
    through("datagram shut kept", d[0], d[1], 5);
    say("attach datagram shut drop %d", attach(d[1], drop));
    through("datagram shut dropped", d[0], d[1], 5);
    /* A blocking read of a datagram socket that has shut reading down ends
       (0), where one that does not wait finds nothing (EAGAIN). */
    {
        char in[8];
        long got = recv(d[1], in, sizeof in, 0);
        say("datagram shut blocking read %ld", got < 0 ? -errno : got);
    }

    /* SOCK_SEQPACKET: a filter trims and drops as for datagrams; the
       receiver's shutdown of reading shuts the sender's writing too, which
       the send finds before the filter runs (EPIPE). */
    int s[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, s)) return 1;
    through("seqpacket", s[0], s[1], 5);
    say("attach seqpacket keep 3 %d", attach(s[1], keep3));
    through("seqpacket keep 3", s[0], s[1], 5);
    shutdown(s[1], SHUT_RD);
    through("seqpacket shut kept", s[0], s[1], 5);
    say("attach seqpacket drop %d", attach(s[1], drop));
    through("seqpacket shut dropped", s[0], s[1], 5);
    shutdown(s[0], SHUT_WR);
    through("seqpacket own shutdown", s[0], s[1], 5);

    /* A stream socket takes a filter, which unix_stream_sendmsg never
       runs. */
    int t[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, t)) return 1;
    say("attach stream drop %d", attach(t[1], drop));
    through("stream", t[0], t[1], 5);

    /* A datagram socket connected to another refuses a third (EPERM), but
       its filter runs first. */
    int x = socket(AF_UNIX, SOCK_DGRAM, 0), y = socket(AF_UNIX, SOCK_DGRAM, 0), z = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un ax = {.sun_family = AF_UNIX, .sun_path = "\0bpf-prog-x"},
                       ay = {.sun_family = AF_UNIX, .sun_path = "\0bpf-prog-y"};
    socklen_t lx = sizeof(sa_family_t) + 11, ly = sizeof(sa_family_t) + 11;
    bind(x, (struct sockaddr *)&ax, lx);
    bind(y, (struct sockaddr *)&ay, ly);
    connect(x, (struct sockaddr *)&ay, ly);
    say("third %ld", sendto(z, "abc", 3, MSG_DONTWAIT, (struct sockaddr *)&ax, lx) < 0 ? -errno : 3L);
    say("attach x drop %d", attach(x, drop));
    say("third dropped %ld", sendto(z, "abc", 3, MSG_DONTWAIT, (struct sockaddr *)&ax, lx) < 0 ? -errno : 3L);
    char in[8];
    say("x received %ld", recv(x, in, sizeof in, MSG_DONTWAIT) < 0 ? -errno : 0L);
    return 0;
}

/* bpf-prog-corpus: programs made by a seeded generator. */

/* What both kernels know of a register on every path to an instruction,
   as the generator tracks it. */
enum kind {
    UNINIT,   /* not written on some path */
    EXACT,    /* a value both know */
    FRESH,    /* a 64-bit value neither knows anything of, not yet compared */
    SCALAR,   /* a number Linux may know more of than the emulator */
    CTX,      /* the context, at off */
    FP,       /* the stack, at off from the frame pointer */
    VALUE,    /* a map's value, at off */
    NULLABLE, /* a lookup's result not yet checked; off is its ID */
    MAPPTR,   /* a map */
    ANY,      /* any of these */
};
struct reg {
    uint8_t kind;
    uint8_t has; /* whether off (or v) is known */
    int64_t v;   /* EXACT's value, or a pointer's offset */
};
struct gstate {
    int live;
    struct reg r[11];
    uint8_t init[512]; /* the stack's bytes written on every path, fp-512 first */
    struct reg slot[64]; /* what an 8-byte slot holds, filled as a whole */
};

#define MAXINSNS 96
#define MAXACTIONS 14
static struct gen {
    uint64_t seed;
    struct insn p[MAXINSNS];
    int n;
    int nondet; /* whether running it gives what only the kernel decides */
    int hash, array;
    int ids;
    struct gstate cur, pending[MAXACTIONS + 2];
    int start[MAXACTIONS + 2];
    struct { int at, to; } jumps[MAXACTIONS * 2];
    int njumps;
} g;

static uint32_t rnd(uint32_t n) {
    g.seed ^= g.seed << 13;
    g.seed ^= g.seed >> 7;
    g.seed ^= g.seed << 17;
    return n ? (uint32_t)(g.seed % n) : 0;
}
static int chance(int percent) { return (int)rnd(100) < percent; }

static int scalarish(const struct reg *r) { return r->kind == EXACT || r->kind == FRESH || r->kind == SCALAR; }
static int pointer(const struct reg *r) {
    return r->kind == CTX || r->kind == FP || r->kind == VALUE || r->kind == NULLABLE || r->kind == MAPPTR;
}

static struct reg mk(uint8_t kind, int has, int64_t v) { return (struct reg){kind, (uint8_t)has, v}; }

static struct reg merge_reg(struct reg a, struct reg b) {
    if (a.kind == b.kind && a.has == b.has && (!a.has || a.v == b.v)) return a;
    if (a.kind == UNINIT || b.kind == UNINIT) return mk(UNINIT, 0, 0);
    if (scalarish(&a) && scalarish(&b)) return mk(SCALAR, 0, 0);
    if (a.kind == b.kind && a.kind != NULLABLE) return mk(a.kind, 0, 0);
    return mk(ANY, 0, 0);
}

static void merge_into(struct gstate *into, const struct gstate *from) {
    if (!from->live) return;
    if (!into->live) {
        *into = *from;
        return;
    }
    for (int i = 0; i < 11; i++) into->r[i] = merge_reg(into->r[i], from->r[i]);
    for (int i = 0; i < 512; i++) into->init[i] &= from->init[i];
    for (int i = 0; i < 64; i++) into->slot[i] = merge_reg(into->slot[i], from->slot[i]);
}

#define EMIT(...) emit((struct insn)__VA_ARGS__)
static void emit(struct insn i) {
    if (g.n < MAXINSNS) g.p[g.n++] = i;
}
static void emit2(struct insn a, struct insn b) {
    EMIT(a);
    EMIT(b);
}

static int reg_pick(void) { return (int)rnd(10); }
/* A register to read: mostly one written on every path. */
static int read_pick(void) {
    int found[10], n = 0;
    for (int i = 0; i < 10; i++)
        if (g.cur.r[i].kind != UNINIT && g.cur.r[i].kind != ANY) found[n++] = i;
    return n && chance(92) ? found[rnd((uint32_t)n)] : reg_pick();
}

/* A number to compute with: mostly one in a register already, else one
   moved there first. */
static void emit(struct insn i);
static int scalar_pick(void) {
    int found[10], n = 0;
    for (int i = 0; i < 10; i++)
        if (scalarish(&g.cur.r[i])) found[n++] = i;
    if (!chance(88)) return read_pick();
    if (n && chance(80)) return found[rnd((uint32_t)n)];
    int r = (int)rnd(10);
    int32_t v = (int32_t)rnd(64) - 8;
    emit((struct insn)MOV(r, v));
    g.cur.r[r] = mk(EXACT, 1, v);
    return r;
}

/* A register of a kind, if one has it, else -1. */
static int find(uint8_t kind) {
    int found[11], n = 0;
    for (int i = 0; i < 10; i++)
        if (g.cur.r[i].kind == kind) found[n++] = i;
    return n ? found[rnd((uint32_t)n)] : -1;
}

static const int32_t edges[] = {0, 1, -1, 2, 3, 7, 8, 16, 31, 32, 63, 64, 255, 0x7fffffff,
                                INT32_MIN, -8, -512, 0x10000, 100};
static int32_t edge(void) {
    if (chance(15)) return (int32_t)(rnd(0xffffffff) - 0x80000000u);
    return edges[rnd(COUNT(edges))];
}

/* The stack's bytes [off, off + size) from the frame pointer, if all are
   in it. */
static int stack_range(int64_t off, int size, int *lo) {
    if (off < -512 || off + size > 0) return 0;
    *lo = (int)(off + 512);
    return 1;
}
static void stack_written(int64_t off, int size) {
    int lo;
    if (!stack_range(off, size, &lo)) return;
    for (int i = 0; i < size; i++) g.cur.init[lo + i] = 1;
    for (int s = lo / 8; s <= (lo + size - 1) / 8; s++) g.cur.slot[s] = mk(ANY, 0, 0);
}
static int stack_known(int64_t off, int size) {
    int lo;
    if (!stack_range(off, size, &lo)) return 1; /* refused anyway */
    for (int i = 0; i < size; i++)
        if (!g.cur.init[lo + i]) return 0;
    return 1;
}

/* The value of op on known values, as both kernels compute it, or 0 when
   the emulator does not know it (scalar_math). */
static int fold(uint8_t op, int wide, uint64_t a, uint64_t b, uint64_t *out) {
    unsigned bits = wide ? 64 : 32;
    if ((op == 0x60 || op == 0x70 || op == 0xc0) && b >= bits) return 0;
    if (!wide) {
        uint32_t x = (uint32_t)a, y = (uint32_t)b, r;
        switch (op) {
        case 0x00: r = x + y; break;
        case 0x10: r = x - y; break;
        case 0x20: r = x * y; break;
        case 0x40: r = x | y; break;
        case 0x50: r = x & y; break;
        case 0x60: r = x << y; break;
        case 0x70: r = x >> y; break;
        case 0xa0: r = x ^ y; break;
        case 0xc0: r = (uint32_t)((int32_t)x >> y); break;
        default: return 0;
        }
        *out = r;
        return 1;
    }
    switch (op) {
    case 0x00: *out = a + b; break;
    case 0x10: *out = a - b; break;
    case 0x20: *out = a * b; break;
    case 0x40: *out = a | b; break;
    case 0x50: *out = a & b; break;
    case 0x60: *out = a << b; break;
    case 0x70: *out = a >> b; break;
    case 0xa0: *out = a ^ b; break;
    case 0xc0: *out = (uint64_t)((int64_t)a >> b); break;
    default: return 0;
    }
    return 1;
}

static const uint8_t alu_ops[] = {0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
                                  0x90, 0xa0, 0xc0, 0x80, 0xd0};

/* op, or an addition where r is or may be a pointer and op would neither
   move it nor be a negation or a byte swap: master makes a number of the
   pointer, which 7.0 refuses. */
static uint8_t moves(const struct reg *r, uint8_t op) {
    if (scalarish(r) || r->kind == UNINIT) return op;
    return op == 0x10 || op == 0x80 || op == 0xd0 ? op : 0x00;
}

/* An ALU instruction with an immediate. */
static void alu_imm(void) {
    int dst = scalar_pick();
    int wide = chance(70);
    uint8_t op = moves(&g.cur.r[dst], alu_ops[rnd(COUNT(alu_ops))]);
    int32_t imm = edge();
    int16_t off = 0;
    if ((op == 0x30 || op == 0x90) && chance(30)) off = 1; /* sdiv, smod */
    if (op == 0x80) imm = 0; /* neg has none */
    if ((op == 0x60 || op == 0x70 || op == 0xc0) && chance(85)) imm = (int32_t)rnd(wide ? 64 : 32);
    if (op == 0xd0) {                                      /* bswap or to_le/to_be */
        static const int32_t widths[] = {16, 32, 64};
        imm = widths[rnd(3)];
        wide = chance(40);
    }
    uint8_t code = (uint8_t)((wide ? 0x07 : 0x04) | op);
    if (op == 0xd0 && !wide && chance(50)) code |= 0x08; /* to_be */
    EMIT(I(code, dst, 0, off, imm));
    struct reg *d = &g.cur.r[dst];
    uint64_t v;
    if (d->kind == EXACT && op != 0x80 && op != 0xd0 && fold(op, wide, (uint64_t)d->v, wide ? (uint64_t)(int64_t)imm : (uint32_t)imm, &v))
        *d = mk(EXACT, 1, (int64_t)v);
    else if (d->kind == EXACT && op == 0x80)
        *d = mk(EXACT, 1, wide ? -(int64_t)d->v : (int64_t)(uint32_t)-(uint32_t)d->v);
    else if (scalarish(d))
        *d = mk(SCALAR, 0, 0);
    else if ((d->kind == CTX || d->kind == FP || d->kind == VALUE) && wide && (op == 0x00 || op == 0x10))
        *d = mk(d->kind, d->has, d->v + (op == 0x00 ? imm : -(int64_t)imm));
    else {
        if (d->kind != UNINIT) g.nondet = 1;
        *d = mk(ANY, 0, 0);
    }
}

/* An ALU instruction of two registers, which never adds a number the
   kernels may know differently to a pointer. */
static void alu_reg(void) {
    int dst = scalar_pick(), src = chance(5) ? 10 : scalar_pick();
    int wide = chance(75);
    uint8_t op = alu_ops[rnd(COUNT(alu_ops) - 2)]; /* not neg or end */
    if (chance(20)) op = 0xb0;                      /* mov */
    struct reg *d = &g.cur.r[dst], s = g.cur.r[src];
    int16_t off = 0;
    if (op == 0xb0) {
        if (chance(15)) off = (int16_t)(8 << rnd(wide ? 3 : 2)); /* movsx 8, 16 (, 32) */
        EMIT(I((uint8_t)((wide ? 0x0f : 0x0c) | op), dst, src, off, 0));
        if (s.kind == UNINIT) {
            *d = mk(UNINIT, 0, 0);
            return;
        }
        if (wide && !off) {
            if (s.kind == FRESH) s = mk(SCALAR, 0, 0);
            if (src != 10 && g.cur.r[src].kind == FRESH) g.cur.r[src] = s;
            *d = s;
        } else if (s.kind == EXACT && !off) {
            *d = mk(EXACT, 1, (int64_t)(uint32_t)s.v);
        } else {
            if (!scalarish(&s)) g.nondet = 1;
            *d = mk(SCALAR, 0, 0);
        }
        return;
    }
    /* Two numbers, two pointers, or anything with a number both know:
       never a pointer, or what may be one, with another number. */
    int ok = (scalarish(d) && scalarish(&s)) || (pointer(d) && pointer(&s)) || d->kind == EXACT ||
             s.kind == EXACT || d->kind == UNINIT || s.kind == UNINIT;
    if (!ok) {
        alu_imm();
        return;
    }
    if (!(pointer(d) && pointer(&s))) op = moves(d, moves(&s, op));
    if ((op == 0x30 || op == 0x90) && chance(30)) off = 1;
    EMIT(I((uint8_t)((wide ? 0x0f : 0x0c) | op), dst, src, off, 0));
    uint64_t v;
    if (d->kind == UNINIT || s.kind == UNINIT) {
        *d = mk(ANY, 0, 0);
    } else if (d->kind == EXACT && s.kind == EXACT) {
        *d = fold(op, wide, (uint64_t)d->v, (uint64_t)s.v, &v) ? mk(EXACT, 1, (int64_t)v) : mk(SCALAR, 0, 0);
    } else if (scalarish(d) && scalarish(&s)) {
        *d = mk(SCALAR, 0, 0);
    } else if (wide && op == 0x00 && (s.kind == EXACT) && (d->kind == CTX || d->kind == FP || d->kind == VALUE)) {
        *d = mk(d->kind, d->has, d->v + s.v);
    } else if (wide && op == 0x00 && d->kind == EXACT && (s.kind == CTX || s.kind == FP || s.kind == VALUE)) {
        *d = mk(s.kind, s.has, s.v + d->v);
    } else if (wide && op == 0x10 && s.kind == EXACT && (d->kind == CTX || d->kind == FP || d->kind == VALUE)) {
        *d = mk(d->kind, d->has, d->v - s.v);
    } else {
        g.nondet = 1;
        *d = mk(ANY, 0, 0);
    }
}

/* The base of a load or store, and an offset near an edge of what it
   points to. */
static int base(int16_t *off, int size) {
    int b;
    switch (rnd(8)) {
    case 0: case 1: case 2:
        b = 10;
        break;
    case 3: case 4:
        b = find(VALUE);
        break;
    case 5:
        b = find(CTX);
        break;
    case 6:
        b = find(FP);
        break;
    default:
        b = read_pick();
        break;
    }
    if (b < 0) b = 10;
    struct reg r = g.cur.r[b];
    int64_t at = r.has ? r.v : 0;
    int64_t want;
    switch (r.kind) {
    case FP: {
        static const int16_t near[] = {-8, -16, -4, -1, -512, BELOW + 7, -504, 0, -2, -24};
        want = chance(85) ? -8 * (int64_t)(1 + rnd(8)) + (int64_t)rnd(8 / size) * size
                          : near[rnd(COUNT(near))];
        break;
    }
    case VALUE: {
        static const int16_t near[] = {0, 8, 15, 16, -1, 4, 12, 9};
        want = chance(80) ? (int64_t)rnd(16 / size) * size : near[rnd(COUNT(near))];
        break;
    }
    case CTX: {
        static const int16_t near[] = {0, 0, 48, 52, 64, 68, 44, 2, 1, 76, 80, 4, 8, 72, 160, 192};
        want = chance(70) ? (chance(40) ? 0 : 48 + 4 * (int64_t)rnd(5)) : near[rnd(COUNT(near))];
        break;
    }
    default:
        want = (int64_t)rnd(16) - 8;
        break;
    }
    *off = (int16_t)(want - at);
    return b;
}

static const uint8_t sizes[] = {0x18, 0x00, 0x08, 0x10}; /* dw, w, h, b */
static int size_bytes(uint8_t s) { return s == 0x18 ? 8 : s == 0x00 ? 4 : s == 0x08 ? 2 : 1; }

static void store(void) {
    uint8_t sz = sizes[rnd(4)];
    int size = size_bytes(sz);
    int16_t off;
    int b = base(&off, size);
    struct reg r = g.cur.r[b];
    int imm = chance(30), src = size == 8 ? read_pick() : scalar_pick();
    if (imm)
        EMIT(I((uint8_t)(0x62 | sz), b, 0, off, edge()));
    else
        EMIT(I((uint8_t)(0x63 | sz), b, src, off, 0));
    struct reg s = imm ? mk(EXACT, 0, 0) : g.cur.r[src];
    if (r.kind == FP && r.has) {
        int64_t at = r.v + off;
        int lo;
        int spill = !imm && size == 8 && stack_range(at, 8, &lo) && lo % 8 == 0;
        stack_written(at, size);
        if (spill) g.cur.slot[lo / 8] = s.kind == FRESH ? mk(SCALAR, 0, 0) : s;
        else if (!imm && !scalarish(&s)) g.nondet = 1;
    } else {
        if (!imm && !scalarish(&s)) g.nondet = 1;
        /* It may have written any of the stack's slots. */
        if (r.kind == FP || r.kind == ANY)
            for (int i = 0; i < 64; i++) g.cur.slot[i] = mk(ANY, 0, 0);
    }
}

static void load_mem(void) {
    uint8_t sz = sizes[rnd(4)];
    int size = size_bytes(sz);
    int16_t off;
    int b = base(&off, size);
    int dst = reg_pick();
    int sx = sz != 0x18 && chance(10);
    struct reg r = g.cur.r[b];
    EMIT(I((uint8_t)((sx ? 0x81 : 0x61) | sz), dst, b, off, 0));
    struct reg got = mk(ANY, 0, 0);
    if (r.kind == FP && r.has) {
        int64_t at = r.v + off;
        int lo;
        if (!stack_known(at, size)) g.nondet = 1;
        if (size == 8 && stack_range(at, 8, &lo) && lo % 8 == 0 && g.cur.init[lo]) got = g.cur.slot[lo / 8];
        if (got.kind == EXACT) got = mk(SCALAR, 0, 0);
    } else if (r.kind == VALUE) {
        got = mk(size == 8 && !sx ? FRESH : SCALAR, 0, 0);
    } else if (r.kind == CTX && r.has) {
        int64_t at = r.v + off;
        if (!(at == 0 && size == 4) && !(at >= 48 && at + size <= 68)) g.nondet = 1;
        got = mk(SCALAR, 0, 0);
    } else {
        g.nondet = 1;
    }
    if (got.kind == ANY || !scalarish(&got)) {
        if (!pointer(&got)) got = mk(ANY, 0, 0);
    }
    g.cur.r[dst] = got;
}

static void clobber(void) {
    for (int i = 1; i <= 5; i++) g.cur.r[i] = mk(UNINIT, 0, 0);
}

/* R2 = the frame pointer at off, or an edge in its place. */
static void stack_arg(int reg, int64_t off) {
    EMIT(MOV_REG(reg, 10));
    EMIT(ADD(reg, (int32_t)off));
}

static void call(void) {
    switch (rnd(6)) {
    case 0: { /* no arguments */
        static const int32_t ids[] = {5, 7, 8, 14, 15};
        int32_t id = ids[rnd(COUNT(ids))];
        EMIT(CALL(id));
        clobber();
        g.cur.r[0] = mk(id == 5 || id == 7 ? FRESH : SCALAR, 0, 0);
        g.nondet = 1; /* the time, a random number, the processor, the task */
        break;
    }
    case 1: case 2: { /* lookup in the hash */
        int64_t key = chance(85) ? -4 : (chance(50) ? -2 : 0);
        if (chance(80)) {
            EMIT(ST_W(10, -4, (int32_t)rnd(3)));
            stack_written(-4, 4);
        }
        if (!stack_known(key, 4)) g.nondet = 1;
        emit2((struct insn)I(0x18, 1, 1, 0, chance(95) ? g.hash : 77), (struct insn)I(0, 0, 0, 0, 0));
        stack_arg(2, key);
        EMIT(CALL(LOOKUP));
        clobber();
        g.cur.r[0] = mk(NULLABLE, 1, ++g.ids);
        break;
    }
    case 3: { /* update or delete in the hash */
        int del = chance(30);
        EMIT(ST_W(10, -4, (int32_t)rnd(3)));
        stack_written(-4, 4);
        int64_t value = chance(80) ? -24 : (chance(50) ? -8 : -20);
        int v = find(VALUE);
        if (!del && v >= 0 && chance(30)) {
            EMIT(MOV_REG(3, v));
        } else if (!del) {
            if (!stack_known(value, 16)) g.nondet = 1;
            stack_arg(3, value);
        }
        emit2((struct insn)I(0x18, 1, 1, 0, g.hash), (struct insn)I(0, 0, 0, 0, 0));
        stack_arg(2, -4);
        if (!del) EMIT(MOV(4, (int32_t)rnd(4)));
        EMIT(CALL(del ? DELETE : UPDATE));
        clobber();
        g.cur.r[0] = mk(SCALAR, 0, 0);
        break;
    }
    case 4: { /* bpf_skb_load_bytes, from the context in R6 or R1 */
        static const int32_t offs[] = {0, 1, 60, 63, 64, -1, 0x7fffffff, 8};
        static const int32_t lens[] = {1, 4, 8, 16, 0, -1, 64, 3};
        static const int16_t to[] = {-8, -16, -64, -4, -12, 0, BELOW};
        int ctx = g.cur.r[6].kind == CTX && chance(90) ? 6 : 1;
        if (ctx != 1) EMIT(MOV_REG(1, ctx));
        if (g.cur.r[1].kind != CTX && ctx == 1) g.nondet = 1;
        /* Master words the refusal of a 0, or of what may be null, for a
           pointer its own way: a number that is neither. */
        const struct reg *r1 = &g.cur.r[1];
        if (ctx == 1 && (r1->kind == NULLABLE || (scalarish(r1) && r1->has && !r1->v)))
            EMIT(MOV(1, 1));
        int32_t len = lens[rnd(COUNT(lens))];
        int16_t at = to[rnd(COUNT(to))];
        EMIT(MOV(2, offs[rnd(COUNT(offs))]));
        stack_arg(3, at);
        EMIT(MOV(4, len));
        EMIT(CALL(LOAD_BYTES));
        clobber();
        if (len > 0) stack_written(at, len);
        g.cur.r[0] = mk(SCALAR, 0, 0);
        break;
    }
    default: { /* a value of the array by its address */
        int dst = 6 + (int)rnd(4);
        int32_t off = chance(85) ? 0 : (chance(50) ? 8 : 16);
        emit2((struct insn)I(0x18, dst, 2, 0, g.array), (struct insn)I(0, 0, 0, 0, off));
        g.cur.r[dst] = mk(VALUE, 1, off);
        break;
    }
    }
}

static const uint8_t jmp_ops[] = {0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0xa0, 0xb0, 0xc0, 0xd0};

/* A jump to a later action, recorded to be aimed when it starts. */
static void jump(int action, int actions) {
    int to = action + 1 + (int)rnd((uint32_t)(actions - action));
    if (chance(3)) to = actions + 1; /* past the end */
    int wide = chance(75);
    uint8_t op = jmp_ops[rnd(COUNT(jmp_ops))];
    int a = read_pick(), b = -1;
    int32_t imm = 0;
    struct reg *ra = &g.cur.r[a];
    int nullcheck = 0;
    int n = find(NULLABLE);
    if (chance(3)) {
        op = 0x00; /* ja */
    } else if (n >= 0 && chance(60)) {
        a = n;
        ra = &g.cur.r[a];
        op = chance(50) ? 0x10 : 0x50; /* jeq, jne */
        wide = 1;
        imm = 0;
        nullcheck = 1;
    } else if (ra->kind == EXACT) {
        if (chance(50)) {
            imm = edge();
        } else {
            b = find(EXACT);
            if (b < 0) imm = edge();
        }
    } else if (ra->kind == FRESH) {
        static const int32_t safe[] = {1, 5, 100, -5};
        int f = find(FRESH);
        if (f >= 0 && f != a && chance(30)) b = f;
        else imm = safe[rnd(COUNT(safe))];
    } else if (ra->kind == UNINIT && chance(30)) {
        imm = 1; /* refused: not readable */
    } else {
        alu_imm(); /* no comparison both kernels decide alike */
        return;
    }
    int at = g.n;
    if (op == 0x00)
        EMIT(I(0x05, 0, 0, 0, 0));
    else
        EMIT(I((uint8_t)((wide ? 0x05 : 0x06) | op | (b >= 0 ? 0x08 : 0)), a, b >= 0 ? b : 0, 0, imm));
    if (g.njumps < (int)COUNT(g.jumps)) g.jumps[g.njumps++] = (typeof(g.jumps[0])){at, to};
    struct gstate other = g.cur;
    if (op != 0x00) {
        if (nullcheck) {
            int64_t id = ra->v;
            for (int i = 0; i < 10; i++) {
                if (g.cur.r[i].kind != NULLABLE || g.cur.r[i].v != id) continue;
                /* jeq: the target has it null; jne: the next instruction. */
                struct reg value = mk(VALUE, 1, 0), null = mk(SCALAR, 0, 0);
                other.r[i] = op == 0x10 ? null : value;
                g.cur.r[i] = op == 0x10 ? value : null;
            }
        } else {
            for (int i = 0; i < 2; i++) {
                int r = i ? b : a;
                if (r < 0 || g.cur.r[r].kind != FRESH) continue;
                g.cur.r[r] = mk(SCALAR, 0, 0);
                other.r[r] = mk(SCALAR, 0, 0);
            }
        }
    } else {
        g.cur.live = 0;
    }
    if (to <= actions) merge_into(&g.pending[to], &other);
}

/* One program, written to g.p. */
static void generate(void) {
    g.n = 0;
    g.nondet = 0;
    g.njumps = 0;
    g.ids = 0;
    memset(&g.cur, 0, sizeof g.cur);
    memset(g.pending, 0, sizeof g.pending);
    g.cur.live = 1;
    for (int i = 0; i < 11; i++) g.cur.r[i] = mk(UNINIT, 0, 0);
    for (int i = 0; i < 64; i++) g.cur.slot[i] = mk(ANY, 0, 0);
    g.cur.r[1] = mk(CTX, 1, 0);
    g.cur.r[10] = mk(FP, 1, 0);
    if (chance(85)) {
        EMIT(MOV_REG(6, 1));
        g.cur.r[6] = g.cur.r[1];
    }
    if (chance(60)) {
        emit2((struct insn)I(0x18, 7, 2, 0, g.array), (struct insn)I(0, 0, 0, 0, 0));
        g.cur.r[7] = mk(VALUE, 1, 0);
    }
    int actions = 1 + (int)rnd(8);
    for (int k = 0; k <= actions; k++) {
        g.start[k] = g.n;
        if (g.pending[k].live) merge_into(&g.cur, &g.pending[k]);
        if (!g.cur.live) { /* unreachable code, which both refuse */
            g.cur.live = 1;
        }
        if (k == actions) break;
        switch (rnd(12)) {
        case 0: case 1:
            alu_imm();
            break;
        case 2: case 3:
            alu_reg();
            break;
        case 4:
            EMIT(MOV(reg_pick(), edge()));
            {
                int d = g.p[g.n - 1].regs & 15;
                g.cur.r[d] = mk(EXACT, 1, g.p[g.n - 1].imm);
            }
            break;
        case 5: case 6:
            store();
            break;
        case 7: case 8:
            load_mem();
            break;
        case 9: case 10:
            call();
            break;
        default:
            jump(k, actions);
            break;
        }
    }
    /* The end: a result to keep in the array's value, R0, the exit. */
    g.start[actions + 1] = -1;
    if (g.cur.r[7].kind == VALUE && g.cur.r[7].has && g.cur.r[7].v == 0 && chance(70)) {
        int s = read_pick();
        if (!scalarish(&g.cur.r[s])) g.nondet = 1;
        EMIT(STX_DW(7, s, 8));
    }
    if (g.cur.r[0].kind == UNINIT ? chance(95) : chance(50)) {
        static const int32_t results[] = {0, 1, 3, 8, 64, -1, 17};
        EMIT(MOV(0, results[rnd(COUNT(results))]));
    } else if (!scalarish(&g.cur.r[0])) {
        g.nondet = 1;
    }
    if (chance(99)) EMIT(EXIT());
    for (int j = 0; j < g.njumps; j++) {
        int target = g.jumps[j].to <= actions ? g.start[g.jumps[j].to] : g.n;
        g.p[g.jumps[j].at].off = (int16_t)(target - g.jumps[j].at - 1);
    }
}

/* Runs a program on a datagram of 64 bytes and says what it kept and what
   it left in the maps. */
static void filter_run(int prog) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return;
    int err = attach(pair[1], prog);
    if (err) {
        say("  attach %d", err);
    } else {
        unsigned char out[64], in[64];
        for (size_t i = 0; i < sizeof out; i++) out[i] = (unsigned char)(i * 7 + 3);
        long sent = send(pair[0], out, sizeof out, MSG_DONTWAIT);
        long got = recv(pair[1], in, sizeof in, MSG_DONTWAIT);
        printf("  sent %ld received %ld", sent < 0 ? -errno : sent, got < 0 ? -errno : got);
        for (int m = 0; m < 2; m++) {
            uint32_t key = 0;
            uint8_t value[16] = {0};
            uint64_t a[16] = {(uint32_t)(m ? g.hash : g.array), (uintptr_t)&key, (uintptr_t)value};
            long r = bpf(1, a, sizeof a);
            printf(" %s", m ? "hash" : "array");
            if (r < 0) printf(" %ld", r);
            else
                for (int i = 0; i < 16; i++) printf("%s%02x", i % 8 ? "" : " ", value[i]);
        }
        putchar('\n');
        fflush(stdout);
    }
    close(pair[0]);
    close(pair[1]);
}

static int case_corpus(void) {
    g.seed = 0x9e3779b97f4a7c15ull;
    for (int k = 0; k < 400; k++) {
        g.array = map(2, 4, 16, 1, 0);
        g.hash = map(1, 4, 16, 4, 0);
        uint32_t key = 0;
        uint8_t value[16];
        for (int i = 0; i < 16; i++) value[i] = (uint8_t)(0x10 + i);
        uint64_t u[16] = {(uint32_t)g.hash, (uintptr_t)&key, (uintptr_t)value, 0};
        if (g.array < 0 || g.hash < 0 || bpf(2, u, sizeof u)) return 1;
        generate();
        memset(log_text, 0, sizeof log_text);
        struct prog_attr p = attr(g.p, (unsigned)g.n);
        long fd = bpf(PROG_LOAD, &p, sizeof p);
        if (fd < 0) {
            say("corpus %d: %ld", k, fd);
            reason();
        } else if (g.nondet) {
            say("corpus %d: loaded, not run", k);
            close((int)fd);
        } else {
            say("corpus %d: loaded", k);
            filter_run((int)fd);
            close((int)fd);
        }
        close(g.array);
        close(g.hash);
    }
    return 0;
}

/* Classic filters: struct sock_filter and struct sock_fprog. */
struct sf {
    uint16_t code;
    uint8_t jt, jf;
    uint32_t k;
};
struct fprog {
    uint16_t len;
    const struct sf *filter;
};
#define S(code, k) ((struct sf){(code), 0, 0, (uint32_t)(k)})
#define SJ(code, jt, jf, k) ((struct sf){(code), (jt), (jf), (uint32_t)(k)})
#define C_RET_K 0x06
#define C_RET_A 0x16
#define C_LD_IMM 0x00
#define C_LDX_IMM 0x01
#define C_LD_W_ABS 0x20
#define C_LD_H_ABS 0x28
#define C_LD_B_ABS 0x30
#define C_LD_W_IND 0x40
#define C_LD_H_IND 0x48
#define C_LD_B_IND 0x50
#define C_LD_MEM 0x60
#define C_LDX_MEM 0x61
#define C_LD_LEN 0x80
#define C_LDX_LEN 0x81
#define C_LDX_MSH 0xb1
#define C_ST 0x02
#define C_STX 0x03
#define C_TAX 0x07
#define C_TXA 0x87
#define C_JA 0x05
#define C_JEQ_K 0x15
#define C_JEQ_X 0x1d
#define C_JGT_K 0x25
#define C_JGT_X 0x2d
#define C_JGE_K 0x35
#define C_JSET_K 0x45
#define C_JSET_X 0x4d
#define C_ALU_K(op) (0x04 | (op))
#define C_ALU_X(op) (0x0c | (op))
#define C_ADD 0x00
#define C_SUB 0x10
#define C_MUL 0x20
#define C_DIV 0x30
#define C_OR 0x40
#define C_AND 0x50
#define C_LSH 0x60
#define C_RSH 0x70
#define C_NEG 0x84
#define C_MOD 0x90
#define C_XOR 0xa0
#define AD(n) (-0x1000 + (n))
#define NET(n) (-0x100000 + (n))
#define LL(n) (-0x200000 + (n))

static int attach_classic_len(int sock, const struct sf *filter, unsigned count, socklen_t len) {
    struct fprog p = {(uint16_t)count, filter};
    return setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER, &p, len) ? -errno : 0;
}
static int attach_classic(int sock, const struct sf *filter, unsigned count) {
    return attach_classic_len(sock, filter, count, sizeof(struct fprog));
}
#define CLASSIC(sock, ...)                                      \
    ({                                                          \
        struct sf f_[] = {__VA_ARGS__};                         \
        attach_classic((sock), f_, COUNT(f_));                  \
    })

static unsigned char pattern[300], netlink[300];
static unsigned char *large;
#define LARGE 20000

/* What b receives of msg from a: its length, or -errno. */
static long kept(int a, int b, const unsigned char *msg, size_t len) {
    static unsigned char in[LARGE];
    if (send(a, msg, len, MSG_DONTWAIT) < 0) return -1000 - errno;
    long got = recv(b, in, sizeof in, MSG_DONTWAIT);
    return got < 0 ? -errno : got;
}

/* The value `code` leaves in A, byte by byte: each run keeps one byte
   more than the byte of A it shifts down, of a message longer than 256.
   A filter that returns 0 before the end drops the message. */
static void value(const char *name, const unsigned char *msg, size_t len, const struct sf *code, unsigned n) {
    int p[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, p)) return;
    int on = 1 << 20;
    setsockopt(p[1], SOL_SOCKET, SO_RCVBUF, &on, sizeof on);
    setsockopt(p[0], SOL_SOCKET, SO_SNDBUF, &on, sizeof on);
    uint32_t v = 0;
    for (int shift = 0; shift < 32; shift += 8) {
        struct sf f[64];
        memcpy(f, code, n * sizeof *f);
        f[n] = S(C_ALU_K(C_RSH), shift);
        f[n + 1] = S(C_ALU_K(C_AND), 0xff);
        f[n + 2] = S(C_ALU_K(C_ADD), 1);
        f[n + 3] = S(C_RET_A, 0);
        int r = attach_classic(p[1], f, n + 4);
        if (r) {
            say("%s attach %d", name, r);
            goto out;
        }
        long got = kept(p[0], p[1], msg, len);
        if (got <= 0) {
            say("%s dropped %ld", name, got);
            goto out;
        }
        v |= (uint32_t)(got - 1) << shift;
    }
    say("%s = %#x", name, v);
out:
    close(p[0]);
    close(p[1]);
}
#define VALUE(name, msg, ...)                                   \
    do {                                                        \
        struct sf c_[] = {__VA_ARGS__};                         \
        value((name), (msg), sizeof(msg), c_, COUNT(c_));       \
    } while (0)
#define LARGE_VALUE(name, ...)                                  \
    do {                                                        \
        struct sf c_[] = {__VA_ARGS__};                         \
        value((name), large, LARGE, c_, COUNT(c_));             \
    } while (0)

/* What a filter of `count` copies of `one` and a return is refused with,
   or 0. */
static int many(int sock, struct sf one, unsigned count, struct sf last) {
    static struct sf f[4097];
    for (unsigned i = 0; i < count; i++) f[i] = one;
    f[count] = last;
    return attach_classic(sock, f, count + 1);
}

/* SO_GET_FILTER with *len of `len` blocks: the error, or *len and the
   instructions given. */
static void get_classic(const char *name, int sock, socklen_t len) {
    struct sf out[16];
    socklen_t asked = len;
    memset(out, 0xee, sizeof out);
    if (getsockopt(sock, SOL_SOCKET, SO_GET_FILTER, out, &len)) {
        say("%s %d", name, -errno);
        return;
    }
    printf("%s len %u:", name, len);
    for (unsigned i = 0; asked && i < len && i < 16; i++)
        printf(" %#x/%u/%u/%#x", out[i].code, out[i].jt, out[i].jf, out[i].k);
    putchar('\n');
    fflush(stdout);
}

static int case_classic(void) {
    for (size_t i = 0; i < sizeof pattern; i++) pattern[i] = (unsigned char)(i * 7 + 3);
    large = malloc(LARGE);
    if (!large) return 1;
    for (size_t i = 0; i < LARGE; i++) large[i] = (unsigned char)(i * 13 + i / 256);
    /* Netlink attributes: type 1 of 4 bytes, a nested type 2 that holds
       type 5, type 3 of 2 bytes (padded to 4), type 4 with
       NLA_F_NET_BYTEORDER, then zeros, where the search stops. */
    static const unsigned char attrs[] = {8, 0, 1, 0, 0xa, 0xb, 0xc, 0xd,
                                          12, 0, 2, 0x80, 8, 0, 5, 0, 1, 2, 3, 4,
                                          6, 0, 3, 0, 9, 9, 0, 0,
                                          8, 0, 4, 0x40, 7, 7, 7, 7};
    memcpy(netlink, attrs, sizeof attrs);

    int p[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, p)) return 1;
    struct sf ret = S(C_RET_K, 0xffff);

    /* setsockopt's checks, in Linux's order. */
    say("short len %d", attach_classic_len(p[1], &ret, 1, 2));
    say("len 8 %d", attach_classic_len(p[1], &ret, 1, 8));
    say("len 24 %d", attach_classic_len(p[1], &ret, 1, 24));
    say("bad fprog %d", setsockopt(p[1], SOL_SOCKET, SO_ATTACH_FILTER, (void *)8, 16) ? -errno : 0);
    say("null filter %d", attach_classic(p[1], NULL, 1));
    say("no insns %d", attach_classic(p[1], &ret, 0));
    say("bad filter %d", attach_classic(p[1], (void *)8, 1));
    say("4097 insns %d", many(p[1], S(C_LD_IMM, 1), 4096, ret));
    say("4096 insns %d", many(p[1], S(C_LD_IMM, 1), 4095, ret));

    /* bpf_check_classic. */
    say("unknown code %d", CLASSIC(p[1], S(0x08, 0), ret));
    say("ret x %d", CLASSIC(p[1], S(0x0e, 0), ret));
    say("seccomp load %d", CLASSIC(p[1], S(0x21, 0), ret));
    say("div 0 %d", CLASSIC(p[1], S(C_ALU_K(C_DIV), 0), ret));
    say("mod 0 %d", CLASSIC(p[1], S(C_ALU_K(C_MOD), 0), ret));
    say("lsh 32 %d", CLASSIC(p[1], S(C_ALU_K(C_LSH), 32), ret));
    say("rsh 31 %d", CLASSIC(p[1], S(C_ALU_K(C_RSH), 31), ret));
    say("mem 16 %d", CLASSIC(p[1], S(C_ST, 16), ret));
    say("ja past %d", CLASSIC(p[1], S(C_JA, 1), ret));
    say("ja last %d", CLASSIC(p[1], S(C_JA, 0), ret));
    say("jeq past %d", CLASSIC(p[1], SJ(C_JEQ_K, 0, 1, 0), ret));
    say("ancillary 64 %d", CLASSIC(p[1], S(C_LD_W_ABS, AD(64)), ret));
    say("ancillary 2 %d", CLASSIC(p[1], S(C_LD_B_ABS, AD(2)), ret));
    say("below ancillary %d", CLASSIC(p[1], S(C_LD_B_ABS, AD(-1)), ret));
    say("ind ancillary %d", CLASSIC(p[1], S(C_LD_W_IND, AD(64)), ret));
    say("msh ancillary %d", CLASSIC(p[1], S(C_LDX_MSH, AD(64)), ret));
    say("no ret %d", CLASSIC(p[1], ret, S(C_LD_IMM, 0)));
    say("unwritten %d", CLASSIC(p[1], S(C_LD_MEM, 3), ret));
    say("one path %d", CLASSIC(p[1], SJ(C_JEQ_K, 1, 0, 0), S(C_ST, 3), S(C_LDX_MEM, 3), ret));
    say("both paths %d", CLASSIC(p[1], S(C_STX, 3), SJ(C_JEQ_K, 1, 0, 0), S(C_ST, 3), S(C_LDX_MEM, 3), ret));

    /* bpf_convert_filter: ld [40000] is 16 instructions, and a jump placed
       past 32,767 or going further is too far. */
    struct sf far = S(C_LD_W_ABS, 40000);
    {
        /* A program that converts is too large to charge (ENOMEM). */
        static struct sf f[2051];
        for (int i = 0; i < 2048; i++) f[i] = far;
        f[2048] = S(C_JA, 0);
        f[2049] = ret;
        say("jump at 32775 %d", attach_classic(p[1], f, 2050));
        say("jump at 32759 %d", attach_classic(p[1], f + 1, 2049));
        f[0] = S(C_JA, 2048);
        for (int i = 1; i <= 2048; i++) f[i] = far;
        f[2049] = ret;
        say("jump of 32768 %d", attach_classic(p[1], f, 2050));
        f[1] = S(C_JA, 2047);
        say("jump of 32752 %d", attach_classic(p[1], f + 1, 2049));
    }

    /* The charge, of the converted program: 168 + 128 n bytes for n of
       them, below net.core.optmem_max (131072) up to 1,022. */
    {
        int q[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, q)) return 1;
        say("1023 far loads %d", many(q[1], far, 1023, ret));
        say("1022 far loads %d", many(q[1], far, 1022, ret));
        say("and 1 more %d", CLASSIC(q[1], ret));
        say("detach %d", option(q[1], SO_DETACH_FILTER, 0));
        say("600 far loads %d", many(q[1], far, 600, ret));
        say("600 more %d", many(q[1], far, 600, ret));
        say("replaced %d", many(q[1], far, 100, ret));
        close(q[0]);
        close(q[1]);
    }

    /* SO_GET_FILTER, SO_DETACH_FILTER and the lock. */
    {
        int q[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, q)) return 1;
        get_classic("get none", q[1], 4);
        say("attach %d", CLASSIC(q[1], SJ(C_JEQ_K, 0, 1, 0), S(C_LD_IMM, 0x1234), S(C_RET_A, 0)));
        get_classic("get len 0", q[1], 0);
        get_classic("get len 2", q[1], 2);
        get_classic("get len 3", q[1], 3);
        get_classic("get len 9", q[1], 9);
        {
            socklen_t len = 3;
            say("get to nowhere %d", getsockopt(q[1], SOL_SOCKET, SO_GET_FILTER, (void *)8, &len) ? -errno : 0);
            len = 0;
            int r = getsockopt(q[1], SOL_SOCKET, SO_GET_FILTER, (void *)8, &len) ? -errno : 0;
            say("get len 0 to nowhere %d len %u", r, len);
        }
        through("classic", q[0], q[1], 5);
        int keep2 = PROGRAM(MOV(0, 2), EXIT());
        say("attach bpf %d", attach(q[1], keep2));
        get_classic("get bpf", q[1], 4);
        through("bpf", q[0], q[1], 5);
        say("back to classic %d", CLASSIC(q[1], S(C_RET_K, 1)));
        through("classic 1", q[0], q[1], 5);
        say("detach %d", option(q[1], SO_DETACH_FILTER, 0));
        get_classic("get detached", q[1], 4);
        say("lock %d", option(q[1], SO_LOCK_FILTER, 1));
        say("locked %d", CLASSIC(q[1], ret));
        say("locked len 8 %d", attach_classic_len(q[1], &ret, 1, 8));
        say("locked null %d", attach_classic(q[1], NULL, 1));
        say("locked bad fprog %d", setsockopt(q[1], SOL_SOCKET, SO_ATTACH_FILTER, (void *)8, 16) ? -errno : 0);
        close(keep2);
        close(q[0]);
        close(q[1]);
    }

    /* What the filters compute. */
    VALUE("len", pattern, S(C_LD_LEN, 0));
    VALUE("ldx len", pattern, S(C_LDX_LEN, 0), S(C_TXA, 0));
    VALUE("ld [0]", pattern, S(C_LD_W_ABS, 0));
    VALUE("ldh [1]", pattern, S(C_LD_H_ABS, 1));
    VALUE("ldb [2]", pattern, S(C_LD_B_ABS, 2));
    VALUE("ld [296]", pattern, S(C_LD_W_ABS, 296));
    VALUE("ld [297]", pattern, S(C_LD_W_ABS, 297));
    VALUE("ldb [299]", pattern, S(C_LD_B_ABS, 299));
    VALUE("ldb [300]", pattern, S(C_LD_B_ABS, 300));
    VALUE("ldb [0x7fffffff]", pattern, S(C_LD_B_ABS, 0x7fffffff));
    VALUE("ldb [0x80000000]", pattern, S(C_LD_B_ABS, 0x80000000u));
    VALUE("ldh net 4", pattern, S(C_LD_H_ABS, NET(4)));
    VALUE("ldb net 300", pattern, S(C_LD_B_ABS, NET(300)));
    VALUE("ldb ll 0", pattern, S(C_LD_B_ABS, LL(0)));
    VALUE("ldb below ll", pattern, S(C_LD_B_ABS, LL(-1)));
    VALUE("ld [x + 4]", pattern, S(C_LDX_IMM, 10), S(C_LD_W_IND, 4));
    VALUE("ldh [x - 1]", pattern, S(C_LDX_IMM, -1), S(C_LD_H_IND, 6));
    VALUE("ldb [x + net]", pattern, S(C_LDX_IMM, 3), S(C_LD_B_IND, NET(1)));
    VALUE("ldb [x + ancillary]", pattern, S(C_LDX_IMM, 0), S(C_LD_B_IND, AD(0)));
    VALUE("ldb [x] past", pattern, S(C_LDX_IMM, 300), S(C_LD_B_IND, 0));
    VALUE("msh", pattern, S(C_LD_IMM, 9), S(C_LDX_MSH, 3), S(C_TXA, 0));
    VALUE("msh keeps a", pattern, S(C_LD_IMM, 9), S(C_LDX_MSH, 3));
    VALUE("msh past", pattern, S(C_LDX_MSH, 300), S(C_TXA, 0));
    VALUE("msh net", pattern, S(C_LDX_MSH, NET(5)), S(C_TXA, 0));
    VALUE("imm", pattern, S(C_LD_IMM, 0xdeadbeef));
    VALUE("mem", pattern, S(C_LD_IMM, 0x11223344), S(C_ST, 15), S(C_LD_IMM, 0), S(C_LDX_IMM, 5),
          S(C_STX, 0), S(C_LD_MEM, 15), S(C_LDX_MEM, 0), S(C_ALU_X(C_ADD), 0));
    VALUE("tax", pattern, S(C_LD_IMM, 77), S(C_TAX, 0), S(C_LD_IMM, 0), S(C_TXA, 0));

    static const struct {
        const char *name;
        uint8_t op;
        uint32_t a, b;
    } alu[] = {
        {"add", C_ADD, 0xfffffff0, 0x20},       {"sub", C_SUB, 5, 9},
        {"mul", C_MUL, 0x10001, 0x10001},        {"div", C_DIV, 0xffffffff, 7},
        {"mod", C_MOD, 0xffffffff, 7},           {"and", C_AND, 0xf0f0f0f0, 0x3c3c3c3c},
        {"or", C_OR, 0xf0f0f0f0, 0x3c3c3c3c},    {"xor", C_XOR, 0xf0f0f0f0, 0x3c3c3c3c},
        {"lsh", C_LSH, 0x80000001, 31},          {"rsh", C_RSH, 0x80000001, 31},
        {"div 1", C_DIV, 0x80000000, 1},         {"mod big", C_MOD, 5, 0x80000000},
    };
    for (size_t i = 0; i < COUNT(alu); i++) {
        char name[32];
        snprintf(name, sizeof name, "%s k", alu[i].name);
        VALUE(name, pattern, S(C_LD_IMM, alu[i].a), S(C_ALU_K(alu[i].op), alu[i].b));
        snprintf(name, sizeof name, "%s x", alu[i].name);
        VALUE(name, pattern, S(C_LD_IMM, alu[i].a), S(C_LDX_IMM, alu[i].b), S(C_ALU_X(alu[i].op), 0));
    }
    VALUE("neg", pattern, S(C_LD_IMM, 5), S(C_NEG, 0));
    VALUE("div x 0", pattern, S(C_LD_IMM, 5), S(C_LDX_IMM, 0), S(C_ALU_X(C_DIV), 0));
    VALUE("mod x 0", pattern, S(C_LD_IMM, 5), S(C_LDX_IMM, 0), S(C_ALU_X(C_MOD), 0));
    VALUE("lsh x 33", pattern, S(C_LD_IMM, 3), S(C_LDX_IMM, 33), S(C_ALU_X(C_LSH), 0));
    VALUE("rsh x 32", pattern, S(C_LD_IMM, 3), S(C_LDX_IMM, 32), S(C_ALU_X(C_RSH), 0));

    /* Jumps: A = 1 when taken, else 2, for each way Linux converts one. */
    static const struct {
        const char *name;
        uint16_t code;
        uint32_t a, k;
    } jumps[] = {
        {"jeq", C_JEQ_K, 5, 5},          {"jeq not", C_JEQ_K, 5, 6},
        {"jgt", C_JGT_K, 6, 5},          {"jgt equal", C_JGT_K, 5, 5},
        {"jge equal", C_JGE_K, 5, 5},    {"jge less", C_JGE_K, 4, 5},
        {"jset", C_JSET_K, 6, 4},        {"jset not", C_JSET_K, 6, 8},
        {"jgt big", C_JGT_K, 0xffffffff, 0x80000000}, {"jgt big not", C_JGT_K, 0x7fffffff, 0x80000000},
        {"jeq big", C_JEQ_K, 0xfffffffe, 0xfffffffe}, {"jge big", C_JGE_K, 1, 0xffffffff},
    };
    for (size_t i = 0; i < COUNT(jumps); i++) {
        char name[48];
        for (int form = 0; form < 3; form++) {
            /* jt 0, jf 0, and neither 0. */
            struct sf c[7];
            int n = 0;
            c[n++] = S(C_LD_IMM, jumps[i].a);
            if (form == 0) {
                c[n++] = SJ(jumps[i].code, 0, 2, jumps[i].k);
                c[n++] = S(C_LD_IMM, 1), c[n++] = S(C_JA, 1), c[n++] = S(C_LD_IMM, 2);
            } else if (form == 1) {
                c[n++] = SJ(jumps[i].code, 2, 0, jumps[i].k);
                c[n++] = S(C_LD_IMM, 2), c[n++] = S(C_JA, 1), c[n++] = S(C_LD_IMM, 1);
            } else {
                c[n++] = SJ(jumps[i].code, 1, 3, jumps[i].k);
                c[n++] = S(C_LD_IMM, 99), c[n++] = S(C_LD_IMM, 1), c[n++] = S(C_JA, 1), c[n++] = S(C_LD_IMM, 2);
            }
            snprintf(name, sizeof name, "%s form %d", jumps[i].name, form);
            value(name, pattern, sizeof pattern, c, (unsigned)n);
            /* The same with X. */
            for (int j = 0; j < n; j++)
                if (c[j].code == jumps[i].code) {
                    struct sf x[8];
                    memcpy(x + 1, c, n * sizeof *c);
                    x[0] = S(C_LDX_IMM, jumps[i].k);
                    x[j + 1].code = (uint16_t)(jumps[i].code | 0x08);
                    x[j + 1].k = 0;
                    snprintf(name, sizeof name, "%s x form %d", jumps[i].name, form);
                    value(name, pattern, sizeof pattern, x, (unsigned)n + 1);
                }
        }
    }

    /* The ancillary loads of an AF_UNIX datagram. */
    static const struct {
        const char *name;
        int k;
    } ancillary[] = {{"protocol", 0}, {"pkttype", 4}, {"mark", 20}, {"queue", 24}, {"rxhash", 32},
                     {"vlan tag", 44}, {"vlan present", 48}, {"pay offset", 52}, {"vlan tpid", 60}};
    for (size_t i = 0; i < COUNT(ancillary); i++)
        VALUE(ancillary[i].name, pattern, S(C_LD_IMM, 0x55), S(C_LD_W_ABS, AD(ancillary[i].k)));
    /* No device: the program returns A as it is, 0x99, and keeps that
       many bytes, where it would go on to drop the message. */
    {
        int q[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, q)) return 1;
        say("ifindex %d", CLASSIC(q[1], S(C_LD_IMM, 0x99), S(C_LD_W_ABS, AD(8)), S(C_RET_K, 0)));
        say("ifindex keeps %ld", kept(q[0], q[1], pattern, sizeof pattern));
        say("hatype %d", CLASSIC(q[1], S(C_LD_IMM, 0x98), S(C_LD_H_ABS, AD(28)), S(C_RET_K, 0)));
        say("hatype keeps %ld", kept(q[0], q[1], pattern, sizeof pattern));
        close(q[0]);
        close(q[1]);
    }
    VALUE("xor x", pattern, S(C_LD_IMM, 0xff00), S(C_LDX_IMM, 0x0ff0), S(C_LD_B_ABS, AD(40)));
    /* The processor and a random number differ from run to run: only
       that the filter runs. */
    VALUE("cpu", pattern, S(C_LD_W_ABS, AD(36)), S(C_LD_IMM, 1));
    VALUE("random", pattern, S(C_LD_W_ABS, AD(56)), S(C_LD_IMM, 2));

    static const struct {
        const char *name;
        uint32_t a, x;
        int nested;
    } attr[] = {
        {"nlattr 1", 0, 1, 0},        {"nlattr 2", 0, 2, 0},       {"nlattr 3", 0, 3, 0},
        {"nlattr 4", 0, 4, 0},        {"nlattr 5", 0, 5, 0},       {"nlattr 4 from 8", 8, 4, 0},
        {"nlattr from 2", 2, 3, 0},   {"nlattr at 296", 296, 0, 0}, {"nlattr at 297", 297, 0, 0},
        {"nest 5", 8, 5, 1},          {"nest 2", 8, 2, 1},         {"nest of 1", 0, 1, 1},
        {"nest at 4", 4, 0, 1},       {"nest at 297", 297, 0, 1},  {"nlattr x big", 0, 0x10001, 0},
    };
    for (size_t i = 0; i < COUNT(attr); i++)
        VALUE(attr[i].name, netlink, S(C_LD_IMM, attr[i].a), S(C_LDX_IMM, attr[i].x),
              S(C_LD_W_ABS, AD(attr[i].nested ? 16 : 12)));

    /* A datagram in pages: loads past its linear part, which nlattr does
       not search. */
    LARGE_VALUE("large len", S(C_LD_LEN, 0));
    LARGE_VALUE("large ld [0]", S(C_LD_W_ABS, 0));
    /* 15,904 bytes in the linear part: the rest in a page. */
    LARGE_VALUE("large ld [15900]", S(C_LD_W_ABS, 15900));
    LARGE_VALUE("large ld [15902]", S(C_LD_W_ABS, 15902));
    LARGE_VALUE("large ld [19996]", S(C_LD_W_ABS, 19996));
    LARGE_VALUE("large ld [19997]", S(C_LD_W_ABS, 19997));
    LARGE_VALUE("large ldb [x + 18000]", S(C_LDX_IMM, 1000), S(C_LD_B_IND, 18000));
    LARGE_VALUE("large ldh net 17000", S(C_LD_H_ABS, NET(17000)));
    LARGE_VALUE("large msh 17001", S(C_LDX_MSH, 17001), S(C_TXA, 0));
    LARGE_VALUE("large nlattr", S(C_LD_IMM, 0), S(C_LDX_IMM, 0), S(C_LD_W_ABS, AD(12)));

    /* A SOCK_SEQPACKET pair runs the filter too. */
    {
        int q[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, q)) return 1;
        say("seqpacket attach %d", CLASSIC(q[1], S(C_LD_B_ABS, 2), S(C_RET_A, 0)));
        through("seqpacket", q[0], q[1], 5);
        say("seqpacket drop %d", CLASSIC(q[1], S(C_RET_K, 0)));
        through("seqpacket drop", q[0], q[1], 5);
        close(q[0]);
        close(q[1]);
    }
    free(large);
    return 0;
}

#define ATOMIC_W(dst, src, off, op) I(0xc3, dst, src, off, op)
#define ATOMIC_DW(dst, src, off, op) I(0xdb, dst, src, off, op)
#define A_ADD 0x00
#define A_OR 0x40
#define A_AND 0x50
#define A_XOR 0xa0
#define A_FETCH 0x01
#define A_XCHG 0xe1
#define A_CMPXCHG 0xf1
#define SLOTS 24

/* The map's value, 8 bytes a slot. */
static void slots(const char *name, int m) {
    uint32_t key = 0;
    uint64_t value[SLOTS] = {0};
    uint64_t a[4] = {(uint32_t)m, (uintptr_t)&key, (uintptr_t)value, 0};
    long r = bpf(1, a, sizeof a);
    printf("%s lookup %ld:", name, r);
    for (int i = 0; i < SLOTS; i++) printf(" %llx", (unsigned long long)value[i]);
    putchar('\n');
    fflush(stdout);
}

static int case_atomic(void) {
    int value = map(2, 4, 8 * SLOTS, 1, 0);
    int rdonly = map(2, 4, 8, 1, 1 << 7);
    int hash = map(1, 8, 8, 4, 0);
    say("maps %d", value > 0 && rdonly > 0 && hash > 0);

    /* Programs it takes: fp-8 = 1 and r1 = 1, then the atomic. */
#define ON_STACK(name, ...) LOAD(name, MOV(1, 1), STX_DW(10, 1, -8), __VA_ARGS__, MOV(0, 0), EXIT())
    ON_STACK("add", ATOMIC_DW(10, 1, -8, A_ADD));
    ON_STACK("fetch add", ATOMIC_DW(10, 1, -8, A_ADD | A_FETCH));
    ON_STACK("or", ATOMIC_DW(10, 1, -8, A_OR));
    ON_STACK("fetch or", ATOMIC_DW(10, 1, -8, A_OR | A_FETCH));
    ON_STACK("and", ATOMIC_DW(10, 1, -8, A_AND));
    ON_STACK("fetch and", ATOMIC_DW(10, 1, -8, A_AND | A_FETCH));
    ON_STACK("xor", ATOMIC_DW(10, 1, -8, A_XOR));
    ON_STACK("fetch xor", ATOMIC_DW(10, 1, -8, A_XOR | A_FETCH));
    ON_STACK("xchg", ATOMIC_DW(10, 1, -8, A_XCHG));
    ON_STACK("cmpxchg", MOV(0, 1), ATOMIC_DW(10, 1, -8, A_CMPXCHG));
    ON_STACK("32-bit add", ATOMIC_W(10, 1, -4, A_ADD));
    ON_STACK("32-bit fetch xor", ATOMIC_W(10, 1, -8, A_XOR | A_FETCH));
    ON_STACK("32-bit xchg", ATOMIC_W(10, 1, -4, A_XCHG));
    ON_STACK("32-bit cmpxchg", MOV(0, 1), ATOMIC_W(10, 1, -8, A_CMPXCHG));
    ON_STACK("a pointer as the source", ATOMIC_DW(10, 10, -8, A_ADD));
    LOAD("fetch a spilled pointer", STX_DW(10, 10, -8), MOV(1, 0), ATOMIC_DW(10, 1, -8, A_ADD | A_FETCH),
         LDX_DW(0, 1, -16), EXIT());
    LOAD("never written stack", MOV(1, 1), ATOMIC_DW(10, 1, -16, A_ADD), MOV(0, 0), EXIT());
    LOAD_MAPS("into a value", LD_VALUE(6, value, 0), MOV(1, 1), ATOMIC_DW(6, 1, 8, A_ADD | A_FETCH),
              MOV(0, 0), ATOMIC_W(6, 1, 4, A_CMPXCHG), MOV(0, 0), EXIT());

    /* Programs it refuses. */
    ON_STACK("no such operation", ATOMIC_DW(10, 1, -8, 0x02));
    ON_STACK("operation -1", ATOMIC_DW(10, 1, -8, -1));
    ON_STACK("sub", ATOMIC_DW(10, 1, -8, 0x10));
    ON_STACK("8-bit fetch add", I(0xd3, 10, 1, -8, A_ADD | A_FETCH));
    ON_STACK("16-bit add", I(0xcb, 10, 1, -8, A_ADD));
    ON_STACK("16-bit, no such operation", I(0xcb, 10, 1, -8, 0x07));
    ON_STACK("unwritten source", ATOMIC_DW(10, 2, -8, A_ADD));
    ON_STACK("unwritten destination", ATOMIC_DW(3, 1, -8, A_ADD));
    LOAD("cmpxchg without R0", MOV(1, 1), STX_DW(10, 1, -8), ATOMIC_DW(10, 1, -8, A_CMPXCHG), EXIT());
    LOAD("into cb[]", MOV(2, 1), ATOMIC_W(1, 2, 48, A_ADD), MOV(0, 0), EXIT());
    ON_STACK("misaligned on the stack", ATOMIC_DW(10, 1, -12, A_ADD));
    ON_STACK("at the frame pointer", ATOMIC_DW(10, 1, 0, A_ADD));
    ON_STACK("below the stack", ATOMIC_DW(10, 1, BELOW, A_ADD));
    LOAD_MAPS("misaligned in a value", LD_VALUE(6, value, 0), MOV(1, 1), ATOMIC_W(6, 1, 2, A_ADD),
              MOV(0, 0), EXIT());
    LOAD_MAPS("past the value", LD_VALUE(6, value, 0), MOV(1, 1),
              ATOMIC_DW(6, 1, 8 * SLOTS, A_ADD), MOV(0, 0), EXIT());
    LOAD_MAPS("into a read-only value", LD_VALUE(6, rdonly, 0), MOV(1, 1), ATOMIC_DW(6, 1, 0, A_ADD),
              MOV(0, 0), EXIT());
    LOAD_MAPS("into a lookup's result unchecked", KEY8(hash), CALL(LOOKUP), MOV(1, 1),
              ATOMIC_W(0, 1, 2, A_ADD), MOV(0, 0), EXIT());
    ON_STACK("fetch into the frame pointer", ATOMIC_DW(10, 10, -8, A_ADD | A_FETCH));
    ON_STACK("fetch into its own pointer", MOV_REG(2, 10), ATOMIC_DW(2, 2, -8, A_ADD | A_FETCH));
    ON_STACK("cmpxchg through R0", MOV_REG(0, 10), ATOMIC_DW(0, 1, -8, A_CMPXCHG));
    LOAD("a pointer's slot after an atomic", STX_DW(10, 10, -8), MOV(1, 0),
         ATOMIC_DW(10, 1, -8, A_ADD | A_FETCH), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), EXIT());
    LOAD("32 bits of a spilled pointer", STX_DW(10, 10, -8), MOV(1, 0),
         ATOMIC_W(10, 1, -8, A_ADD | A_FETCH), MOV(0, 0), EXIT());
#undef ON_STACK

    /* BPF_F_STRICT_ALIGNMENT, for loads too: a lookup's result before its
       null check is checked for alignment before it is refused. */
    {
        struct insn misaligned[] = {KEY8(hash), CALL(LOOKUP), LDX_W(0, 0, 2), EXIT()};
        struct insn aligned[] = {KEY8(hash), CALL(LOOKUP), LDX_W(0, 0, 4), EXIT()};
        struct prog_attr p = attr(misaligned, COUNT(misaligned));
        p.prog_flags = 1;
        run("strict, misaligned in a lookup's result unchecked", p);
        p = attr(aligned, COUNT(aligned));
        p.prog_flags = 1;
        run("strict, aligned in a lookup's result unchecked", p);
        run("not strict, misaligned in a lookup's result unchecked",
            attr(misaligned, COUNT(misaligned)));
    }

    /* A filter that runs them on the map's value and the stack, and keeps
       what each gave in the value. */
    uint64_t start[SLOTS];
    for (int i = 0; i < SLOTS; i++) start[i] = 0x0123456789abcdefULL ^ (0x1010101010101010ULL * (uint64_t)i);
    uint32_t key = 0;
    uint64_t u[4] = {(uint32_t)value, (uintptr_t)&key, (uintptr_t)start, 0};
    say("update %ld", bpf(2, u, sizeof u));
    int filter = PROGRAM(
        LD_VALUE(6, value, 0),
        MOV(1, 1), ATOMIC_DW(6, 1, 0, A_ADD),
        MOV(1, 0xf00), ATOMIC_DW(6, 1, 8, A_OR),
        MOV(2, 0xff), ATOMIC_DW(6, 2, 16, A_AND | A_FETCH), STX_DW(6, 2, 96),
        MOV(3, -1), ATOMIC_DW(6, 3, 24, A_XOR | A_FETCH), STX_DW(6, 3, 104),
        MOV(4, 5), ATOMIC_DW(6, 4, 32, A_XCHG), STX_DW(6, 4, 112),
        /* Equal to what is there, then not. */
        LDX_DW(0, 6, 40), MOV(1, 7), ATOMIC_DW(6, 1, 40, A_CMPXCHG), STX_DW(6, 0, 120),
        MOV(0, 1), ATOMIC_DW(6, 1, 48, A_CMPXCHG), STX_DW(6, 0, 128),
        /* 32 bits: the source's lower half, the old value zero-extended,
           and R0's lower half compared. */
        LD64(5, 0x710000001ULL), ATOMIC_W(6, 5, 56, A_ADD | A_FETCH), STX_DW(6, 5, 136),
        LD64(5, 0x900000005ULL), ATOMIC_W(6, 5, 64, A_XCHG), STX_DW(6, 5, 144),
        LDX_W(0, 6, 72), LD64(1, 0x300000000ULL), I(0x4f, 0, 1, 0, 0), MOV(1, 9),
        ATOMIC_W(6, 1, 72, A_CMPXCHG), STX_DW(6, 0, 152),
        /* The upper half of a slot, by its own address. */
        LD64(1, 0xf000000f0ULL), ATOMIC_W(6, 1, 84, A_OR | A_FETCH), STX_DW(6, 1, 160),
        /* The stack. */
        LDX_DW(1, 6, 88), STX_DW(10, 1, -8), MOV(7, 2), ATOMIC_DW(10, 7, -8, A_ADD | A_FETCH),
        LDX_DW(1, 10, -8), STX_DW(6, 1, 168), STX_DW(6, 7, 176),
        MOV(0, 0), EXIT());
    say("filter loaded %d", filter >= 0);
    if (filter < 0) {
        LOAD_MAPS("why", LD_VALUE(6, value, 0), MOV(0, 0), EXIT());
        return 1;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    say("attach %d", attach(pair[1], filter));
    slots("before", value);
    through("first", pair[0], pair[1], 4);
    slots("after one", value);
    through("second", pair[0], pair[1], 4);
    slots("after two", value);
    return 0;
}

#define LOAD_ACQ(size, dst, src, off) I(0xc3 | (size), dst, src, off, 0x100)
#define STORE_REL(size, dst, src, off) I(0xc3 | (size), dst, src, off, 0x110)
#define S_B 0x10
#define S_H 0x08
#define S_W 0x00
#define S_DW 0x18

static int case_acqrel(void) {
    int value = map(2, 4, 8 * SLOTS, 1, 0);
    int rdonly = map(2, 4, 8, 1, 1 << 7);
    int hash = map(1, 8, 8, 4, 0);
    say("maps %d", value > 0 && rdonly > 0 && hash > 0);

    /* Programs it takes: r1 = 1, then the instructions. */
#define WITH_R1(name, ...) LOAD(name, MOV(1, 1), __VA_ARGS__, MOV(0, 0), EXIT())
#define MAPS_R1(name, ...) LOAD_MAPS(name, MOV(1, 1), __VA_ARGS__, MOV(0, 0), EXIT())
    WITH_R1("8-bit", STORE_REL(S_B, 10, 1, -1), LOAD_ACQ(S_B, 2, 10, -1));
    WITH_R1("16-bit", STORE_REL(S_H, 10, 1, -4), LOAD_ACQ(S_H, 2, 10, -4));
    WITH_R1("32-bit", STORE_REL(S_W, 10, 1, -8), LOAD_ACQ(S_W, 2, 10, -8));
    WITH_R1("64-bit", STORE_REL(S_DW, 10, 1, -8), LOAD_ACQ(S_DW, 2, 10, -8));
    WITH_R1("load of never written stack", LOAD_ACQ(S_DW, 2, 10, -16));
    LOAD_MAPS("in a value", LD_VALUE(6, value, 0), MOV(1, 1), STORE_REL(S_DW, 6, 1, 8),
              LOAD_ACQ(S_W, 2, 6, 12), MOV(0, 0), EXIT());
    LOAD_MAPS("load from a read-only value", LD_VALUE(6, rdonly, 0), LOAD_ACQ(S_DW, 2, 6, 0),
              MOV(0, 0), EXIT());
    LOAD("a pointer stored and loaded", STORE_REL(S_DW, 10, 10, -8), LOAD_ACQ(S_DW, 2, 10, -8),
         LDX_DW(0, 2, -16), EXIT());
    MAPS_R1("store of a pointer into a value", LD_VALUE(6, value, 0), STORE_REL(S_DW, 6, 10, 0));

    /* Programs it refuses. */
    WITH_R1("load from an unwritten register", LOAD_ACQ(S_DW, 2, 3, -8));
    WITH_R1("load into the frame pointer", LOAD_ACQ(S_DW, 10, 10, -8));
    WITH_R1("store of an unwritten register", STORE_REL(S_DW, 10, 3, -8));
    WITH_R1("store through an unwritten register", STORE_REL(S_DW, 3, 1, -8));
    WITH_R1("load misaligned on the stack", LOAD_ACQ(S_DW, 2, 10, -12));
    WITH_R1("store misaligned on the stack", STORE_REL(S_W, 10, 1, -6));
    MAPS_R1("load misaligned in a value", LD_VALUE(6, value, 0), LOAD_ACQ(S_W, 2, 6, 2));
    MAPS_R1("store misaligned in a value", LD_VALUE(6, value, 0), STORE_REL(S_H, 6, 1, 1));
    MAPS_R1("load past the value", LD_VALUE(6, value, 0), LOAD_ACQ(S_DW, 2, 6, 8 * SLOTS));
    WITH_R1("store below the stack", STORE_REL(S_DW, 10, 1, BELOW));
    MAPS_R1("store into a read-only value", LD_VALUE(6, rdonly, 0), STORE_REL(S_DW, 6, 1, 0));
    LOAD_MAPS("load from a lookup's result unchecked", KEY8(hash), CALL(LOOKUP),
              LOAD_ACQ(S_W, 2, 0, 2), MOV(0, 0), EXIT());
    LOAD("load from the context", LOAD_ACQ(S_W, 2, 1, 0), MOV(0, 0), EXIT());
    LOAD("load misaligned in the context", LOAD_ACQ(S_W, 2, 1, 2), MOV(0, 0), EXIT());
    LOAD("load from the context into its own register", LOAD_ACQ(S_W, 1, 1, 0), MOV(0, 0), EXIT());
    LOAD("store into cb[]", MOV(2, 1), STORE_REL(S_W, 1, 2, 48), MOV(0, 0), EXIT());
    LOAD("store into len", MOV(2, 1), STORE_REL(S_W, 1, 2, 0), MOV(0, 0), EXIT());
    LOAD("32 bits of a stored pointer", STORE_REL(S_DW, 10, 10, -8), LOAD_ACQ(S_W, 2, 10, -8),
         MOV(0, 0), EXIT());
#undef MAPS_R1
#undef WITH_R1

    /* A filter that runs them on the map's value and the stack, and keeps
       what each gave in the value. */
    uint64_t start[SLOTS];
    for (int i = 0; i < SLOTS; i++) start[i] = 0x0123456789abcdefULL ^ (0x1010101010101010ULL * (uint64_t)i);
    uint32_t key = 0;
    uint64_t u[4] = {(uint32_t)value, (uintptr_t)&key, (uintptr_t)start, 0};
    say("update %ld", bpf(2, u, sizeof u));
    int filter = PROGRAM(
        LD_VALUE(6, value, 0),
        /* Stores of each size change only their own bytes. */
        LD64(1, 0xfedcba9876543210ULL),
        STORE_REL(S_B, 6, 1, 0), STORE_REL(S_H, 6, 1, 10), STORE_REL(S_W, 6, 1, 20),
        STORE_REL(S_DW, 6, 1, 24),
        /* Loads of each size, zero-extended into all ones. */
        MOV(2, -1), LOAD_ACQ(S_B, 2, 6, 33), STX_DW(6, 2, 64),
        MOV(2, -1), LOAD_ACQ(S_H, 2, 6, 34), STX_DW(6, 2, 72),
        MOV(2, -1), LOAD_ACQ(S_W, 2, 6, 36), STX_DW(6, 2, 80),
        MOV(2, -1), LOAD_ACQ(S_DW, 2, 6, 40), STX_DW(6, 2, 88),
        /* A load into the register it loads from. */
        MOV_REG(3, 6), LOAD_ACQ(S_DW, 3, 3, 48), STX_DW(6, 3, 96),
        /* The stack: a store, then loads of its parts. */
        LDX_DW(1, 6, 56), STORE_REL(S_DW, 10, 1, -8), LOAD_ACQ(S_H, 2, 10, -6), STX_DW(6, 2, 104),
        MOV(1, 0x5a), STORE_REL(S_B, 10, 1, -7), LOAD_ACQ(S_DW, 2, 10, -8), STX_DW(6, 2, 112),
        /* Count the messages. */
        LOAD_ACQ(S_DW, 1, 6, 120), ADD(1, 1), STORE_REL(S_DW, 6, 1, 120),
        MOV(0, 0), EXIT());
    say("filter loaded %d", filter >= 0);
    if (filter < 0) {
        LOAD_MAPS("why", LD_VALUE(6, value, 0), MOV(0, 0), EXIT());
        return 1;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    say("attach %d", attach(pair[1], filter));
    slots("before", value);
    through("first", pair[0], pair[1], 4);
    slots("after one", value);
    through("second", pair[0], pair[1], 4);
    slots("after two", value);
    return 0;
}

#define ABS(size, imm) I(0x20 | (size), 0, 0, 0, imm)
#define IND(size, src, imm) I(0x40 | (size), 0, src, 0, imm)

/* Sends 64 bytes (0, 1, 2, ...) through a filter of `insns`, after R6 =
   the context. */
static void ldabs_through(const char *name, const struct insn *insns, unsigned count) {
    struct insn p[16] = {MOV_REG(6, 1)};
    memcpy(p + 1, insns, count * sizeof *insns);
    int prog = load(p, count + 1);
    int pair[2];
    if (prog < 0 || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) {
        say("%s: %d", name, prog);
        return;
    }
    int r = attach(pair[1], prog);
    if (r) say("%s attach %d", name, r);
    through(name, pair[0], pair[1], 64);
    close(pair[0]);
    close(pair[1]);
    close(prog);
}
#define LDABS_THROUGH(name, ...)                                \
    do {                                                        \
        struct insn i_[] = {__VA_ARGS__};                       \
        ldabs_through((name), i_, COUNT(i_));                   \
    } while (0)

static int case_ldabs(void) {
    /* Programs it takes: R6 = the context, then the instructions. */
#define CTX(name, ...) LOAD(name, MOV_REG(6, 1), __VA_ARGS__, EXIT())
    CTX("abs 32-bit", ABS(S_W, 0));
    CTX("abs 16-bit", ABS(S_H, 1));
    CTX("abs 8-bit", ABS(S_B, 2));
    CTX("ind of each size", MOV(7, 1), IND(S_W, 7, 0), IND(S_H, 7, -1), IND(S_B, 7, 2));
    CTX("ind from the frame pointer", IND(S_B, 10, 0));
    CTX("ind from the context", IND(S_B, 6, 0));
    CTX("from the network and MAC headers", ABS(S_H, NET(0)), ABS(S_B, LL(0)));
    CTX("past the end and before the start", ABS(S_W, 0x7fffffff), ABS(S_B, -1));
    CTX("R6 to R9 kept", MOV(7, 7), MOV(8, 8), MOV(9, 9), ABS(S_B, 0), ADD(0, 1), MOV_REG(0, 9),
        MOV_REG(0, 8), MOV_REG(0, 7), LDX_W(0, 6, 0));
    CTX("R0 a number", ABS(S_B, 0), ADD(0, 1));

    /* Programs it refuses. */
    LOAD("R6 unwritten", ABS(S_B, 0), EXIT());
    LOAD("R6 a number", MOV(6, 0), ABS(S_B, 0), EXIT());
    LOAD("R6 the frame pointer", MOV_REG(6, 10), ABS(S_B, 0), EXIT());
    LOAD("R6 the context moved", MOV_REG(6, 1), ADD(6, 4), ABS(S_B, 0), EXIT());
    LOAD("R6 a number, the source unwritten", MOV(6, 0), IND(S_B, 7, 0), EXIT());
    CTX("the source unwritten", IND(S_B, 7, 0));
    LOAD("the context moved, the source unwritten", MOV_REG(6, 1), ADD(6, 4), IND(S_B, 7, 0), EXIT());
    CTX("R1 after the load", ABS(S_B, 0), MOV_REG(0, 1));
    CTX("R5 after the load", MOV(5, 5), ABS(S_B, 0), MOV_REG(0, 5));
    CTX("a destination", I(0x30, 1, 0, 0, 0));
    CTX("an offset", I(0x30, 0, 0, 1, 0));
    CTX("abs with a source", I(0x30, 0, 1, 0, 0));
    CTX("ind with an offset", I(0x50, 0, 1, 2, 0));
    CTX("abs 64-bit", I(0x38, 0, 0, 0, 0));
    CTX("ind 64-bit", I(0x58, 0, 1, 0, 0));
#undef CTX

    /* What they load, kept in a value of 8 slots. */
    int value = map(2, 4, 8 * SLOTS, 1, 0);
    say("map %d", value > 0);
    int filter = PROGRAM(
        MOV_REG(6, 1), LD_VALUE(8, value, 0), MOV(7, 5),
        ABS(S_W, 0), STX_DW(8, 0, 0),
        ABS(S_H, 1), STX_DW(8, 0, 8),
        ABS(S_B, 63), STX_DW(8, 0, 16),
        ABS(S_W, 60), STX_DW(8, 0, 24),
        IND(S_W, 7, 1), STX_DW(8, 0, 32),
        IND(S_H, 7, -5), STX_DW(8, 0, 40),
        ABS(S_H, NET(2)), STX_DW(8, 0, 48),
        IND(S_B, 7, NET(0)), STX_DW(8, 0, 56),
        /* The offset is an int: the upper half of R7 goes. */
        LD64(7, 0x100000003ULL), IND(S_W, 7, 1), STX_DW(8, 0, 64),
        LD64(7, -0x200000LL), IND(S_B, 7, 0x100009), STX_DW(8, 0, 72),
        MOV(0, 64), EXIT());
    say("filter loaded %d", filter >= 0);
    if (filter < 0) return 1;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    say("attach %d", attach(pair[1], filter));
    through("loads", pair[0], pair[1], 64);
    slots("loaded", value);
    close(pair[0]);
    close(pair[1]);

    /* What they keep: R0 as loaded, or nothing where the load fails. */
    LDABS_THROUGH("keep byte 10", ABS(S_B, 10), EXIT());
    LDABS_THROUGH("keep 16 bits at 9", ABS(S_H, 9), EXIT());
    LDABS_THROUGH("keep from the network header", ABS(S_B, NET(20)), EXIT());
    LDABS_THROUGH("keep through R7", MOV(7, 30), IND(S_B, 7, 3), EXIT());
    LDABS_THROUGH("32 bits at 61", ABS(S_W, 61), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits at 64", ABS(S_B, 64), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits at -1", ABS(S_B, -1), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits at INT_MAX", ABS(S_B, 0x7fffffff), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits at INT_MIN", ABS(S_B, INT32_MIN), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits from the network header at 64", ABS(S_B, NET(64)), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits below the network header", ABS(S_B, NET(-1)), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits from the MAC header", ABS(S_B, LL(0)), MOV(0, 3), EXIT());
    LDABS_THROUGH("8 bits below the MAC header", ABS(S_B, LL(-1)), MOV(0, 3), EXIT());
    LDABS_THROUGH("ind at -1", MOV(7, -1), IND(S_B, 7, 0), MOV(0, 3), EXIT());
    LDABS_THROUGH("ind past the end", MOV(7, 62), IND(S_H, 7, 1), MOV(0, 3), EXIT());
    LDABS_THROUGH("ind at the end", MOV(7, 62), IND(S_H, 7, 0), MOV(0, 3), EXIT());
    return 0;
}

#define CALLF(by) I(0x85, 0, 1, 0, by) /* call the function `by` instructions on */

/* The most a chain of calls takes, from the log's "stack depth" line with
   BPF_LOG_STATS: 7.0 writes each function's before it, master after it on
   lines of their own. NULL if there is none. */
static const char *depth_max(const char **end) {
    const char *line = strstr(log_text, "stack depth ");
    *end = line ? strchr(line, '\n') : NULL;
    const char *max = *end ? strstr(line, "max ") : NULL;
    return max && max < *end ? max : NULL;
}

/* That of a program taken. */
static void depths(const char *name, const struct insn *insns, unsigned count) {
    struct prog_attr p = attr(insns, count);
    p.log_level = 4;
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    const char *end, *max = depth_max(&end);
    if (fd < 0 || !max) {
        say("%s: %ld", name, fd);
        return;
    }
    say("%s: stack depth %.*s", name, (int)(end - max), max);
    close((int)fd);
}
#define DEPTHS(name, ...)                                       \
    do {                                                        \
        static const struct insn insns[] = {__VA_ARGS__};       \
        depths(name, insns, COUNT(insns));                      \
    } while (0)

/* A chain of functions, each writing a byte `bytes` below its frame pointer
   and calling the next; the last returns 0. */
static struct prog_attr chained(int functions, int16_t bytes) {
    static struct insn p[4 * 17];
    unsigned n = 0;
    for (int f = 0; f < functions; f++) {
        p[n++] = (struct insn)ST_B(10, -bytes, 0);
        if (f + 1 < functions) p[n++] = (struct insn)CALLF(2);
        p[n++] = (struct insn)MOV(0, 0);
        p[n++] = (struct insn)EXIT();
    }
    return attr(p, n);
}

/* A program refused, and what the log has from master's explanation of
   it on, up to the statistics. */
static void explanation(void) {
    const char *line = strstr(log_text, "\nVerification failed: ");
    if (!line) return;
    for (line++; *line && strncmp(line, "processed ", 10);) {
        const char *end = strchr(line, '\n');
        int n = end ? (int)(end - line) : (int)strlen(line);
        say("  |%.*s", n, line);
        line += n + (end != NULL);
    }
}
static void explained(const char *name, const struct insn *insns, unsigned count) {
    struct prog_attr p = attr(insns, count);
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld", name, fd < 0 ? fd : 0);
    if (fd >= 0) close((int)fd);
    explanation();
}
#define EXPLAINED(name, ...)                                    \
    do {                                                        \
        static const struct insn insns[] = {__VA_ARGS__};       \
        explained(name, insns, COUNT(insns));                   \
    } while (0)

/* The same, of instructions that name a map, which are made when it is. */
#define EXPLAINED_MAPS(name, ...)                               \
    do {                                                        \
        struct insn insns[] = {__VA_ARGS__};                    \
        explained(name, insns, COUNT(insns));                   \
    } while (0)

/* Every row here needs Linux master: the case is `latest`. */
static int case_explained(void) {
    int array = map(2, 4, 8, 1, 0);
    EXPLAINED("a jump out of its function", I(0x05, 0, 0, 5, 0), MOV(0, 0), EXIT());
    EXPLAINED("no exit at the end", MOV(0, 0), MOV(0, 0));
    EXPLAINED("an unreachable instruction", MOV(0, 0), EXIT(), EXIT());
    EXPLAINED("a jump into a 64-bit constant", I(0x15, 1, 0, 1, 0), I(0x18, 0, 0, 0, 7),
              I(0, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper of another type", CALL(9), MOV(0, 0), EXIT());
    /* The circle is closed at 6: the main program's call at 1 is met first. */
    EXPLAINED("a circle of calls", I(0x85, 0, 1, 0, 5), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
              I(0x85, 0, 1, 0, 1), EXIT(), I(0x85, 0, 1, 0, -3), EXIT());
    /* A path's registers and memory, with what it did before. */
    EXPLAINED("a register never written", MOV_REG(0, 2), EXIT());
    EXPLAINED("R0 at the exit", EXIT());
    EXPLAINED("a register a call clobbers", MOV(2, 1), CALL(7), MOV_REG(0, 2), EXIT());
    EXPLAINED("a register written on one way only", CALL(7), JEQ(0, 0, 1), MOV(3, 1), MOV_REG(0, 3),
              EXIT());
    EXPLAINED("a number for the context", MOV(1, 1), CALL(46), EXIT());
    EXPLAINED("a number read through", MOV(1, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("a number copied, moved and read through", CALL(7), MOV_REG(1, 0), ADD(1, 8),
              LDX_W(0, 1, 0), EXIT());
    EXPLAINED_MAPS("past the value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 8), EXIT());
    EXPLAINED_MAPS("past the value moved", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 2), ADD(0, 4),
                   LDX_DW(0, 0, 0), EXIT());
    EXPLAINED_MAPS("the value at an index", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(6, 0), CALL(7),
                   I(0x57, 0, 0, 0, 15), I(0x0f, 6, 0, 0, 0), LDX_DW(0, 6, 0), EXIT());
    /* An AND of -1 or 0 is a change on the way with -1, and none on the way
       with 0. */
    EXPLAINED("-1 or 0 anded, on with -1", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x57, 6, 0, 0, 8),
              JEQ(6, 0, 1), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    EXPLAINED("-1 or 0 anded, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
              I(0x57, 6, 0, 0, 64), I(0x45, 6, 0, 1, 64), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    /* Seventy changes of a register: master writes the first 32 and the
       last 32, and how many it leaves out between them. */
    static struct insn adds[73];
    adds[0] = (struct insn)MOV(1, 0);
    for (int n = 1; n <= 70; n++) adds[n] = (struct insn)ADD(1, 1);
    adds[71] = (struct insn)LDX_W(0, 1, 0);
    adds[72] = (struct insn)EXIT();
    explained("seventy changes", adds, COUNT(adds));
    /* A check of a lookup's result that cannot be null is listed, also
       while R6 is walked. */
    EXPLAINED_MAPS("a value checked, then a number read through", KEY4(array), CALL(LOOKUP), MOV(6, 0),
                   JEQ(0, 0, 1), MOV(9, 0), LDX_W(0, 6, 0), EXIT());
    /* Functions: a return is an update of its caller's R0, whose walk goes
       on in the function; the branches of a function called are listed,
       and what it did to its own registers is not. */
#define FN(off) I(0x85, 0, 1, 0, off)
    EXPLAINED("a function's result added to", FN(3), ADD(0, 1), LDX_W(0, 0, 0), EXIT(), MOV(0, 3), EXIT());
    EXPLAINED("a function that sets no R0", FN(2), LDX_W(0, 0, 0), EXIT(), EXIT());
    EXPLAINED("a branch in a function", MOV(6, 0), FN(3), ADD(6, 1), LDX_W(0, 6, 0), EXIT(), LDX_W(2, 1, 0),
              JEQ(2, 0, 1), MOV(0, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function's own R6", MOV(6, 1), FN(3), ADD(6, 1), LDX_W(0, 6, 0), EXIT(), MOV(6, 7), MOV(0, 0),
              EXIT());
    EXPLAINED("a number passed, added to", MOV(1, 5), FN(2), MOV(0, 0), EXIT(), ADD(1, 1), LDX_W(0, 1, 0), EXIT());
    /* A move, a load and a call's result are listed even where the register
       held the same. The value before is an uninitialized one where nothing
       would read the register again, from a point where ways may meet: a
       function's start, after a call, a conditional jump, a jump's landing. */
    EXPLAINED("the same number moved twice", MOV(6, 1), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("the same number moved after a helper", MOV(6, 1), CALL(7), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a second helper's result", CALL(7), CALL(7), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a number learned at a branch, written over", LDX_W(6, 1, 0), I(0x55, 6, 0, 1, 5), MOV(6, 0),
              LDX_W(0, 6, 0), EXIT());
    EXPLAINED("learned after a helper, written over", LDX_W(6, 1, 0), CALL(7), I(0x55, 6, 0, 1, 5), MOV(6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("learned after a helper, added to", LDX_W(6, 1, 0), CALL(7), I(0x55, 6, 0, 1, 5), ADD(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("learned after a helper, read", LDX_W(6, 1, 0), CALL(7), I(0x55, 6, 0, 1, 5), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("learned in a function, written over", LDX_W(1, 1, 0), FN(2), MOV(0, 0), EXIT(), I(0x55, 1, 0, 1, 5), MOV(1, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("learned in a function, read", LDX_W(1, 1, 0), FN(2), MOV(0, 0), EXIT(), I(0x55, 1, 0, 1, 5), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("0 added", MOV(6, 5), ADD(6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("0 added after a helper", MOV(6, 5), CALL(7), ADD(6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("0 added, then written over", MOV(6, 5), CALL(7), ADD(6, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("0 added to an argument", MOV(1, 5), FN(2), MOV(0, 0), EXIT(), ADD(1, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("unknown and all ones", LDX_W(6, 1, 0), I(0x57, 6, 0, 0, -1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("1 added to an unknown value", CALL(7), ADD(0, 1), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a register moved to itself", MOV(6, 5), I(0xbf, 6, 6, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("its low half moved to itself", MOV(6, 5), I(0xbc, 6, 6, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("0 added to its low half", MOV(6, 5), I(0x04, 6, 0, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a packet load", MOV_REG(6, 1), MOV(0, 5), I(0x20, 0, 0, 0, 0), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a packet load twice", MOV_REG(6, 1), I(0x20, 0, 0, 0, 0), I(0x20, 0, 0, 0, 0), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a packet load, then R2", MOV_REG(6, 1), MOV(2, 5), I(0x20, 0, 0, 0, 0), LDX_W(0, 2, 0), EXIT());
    EXPLAINED("a packet load, then R7 moved", MOV_REG(6, 1), MOV(7, 5), I(0x20, 0, 0, 0, 0), MOV(7, 6), LDX_W(0, 7, 0), EXIT());
    EXPLAINED("read by a move", MOV(6, 5), CALL(7), MOV_REG(7, 6), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read by a store", MOV(6, 5), CALL(7), STX_DW(10, 6, -8), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read by an add", MOV(6, 5), CALL(7), MOV(7, 1), I(0x0f, 7, 6, 0, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read as a pointer", MOV_REG(6, 1), CALL(7), LDX_W(2, 6, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read by a packet load", MOV_REG(6, 1), CALL(7), I(0x20, 0, 0, 0, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read by an atomic add", I(0x7a, 10, 0, -8, 0), MOV(6, 5), CALL(7), I(0xdb, 10, 6, -8, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("written by a fetching add", I(0x7a, 10, 0, -8, 0), MOV(6, 5), CALL(7), I(0xdb, 10, 6, -8, 1), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("compared, nothing learned", LDX_W(6, 1, 0), CALL(7), JEQ(6, 7, 1), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("compared as a 64-bit one, nothing learned", CALL(7), MOV_REG(6, 0), CALL(7), JEQ(6, 7, 1), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("tested for a bit", LDX_W(6, 1, 0), CALL(7), I(0x45, 6, 0, 1, 1), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("compared with a register", LDX_W(6, 1, 0), LDX_W(7, 1, 0), CALL(7), I(0x5d, 6, 7, 1, 0), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("the register compared with", LDX_W(6, 1, 0), LDX_W(7, 1, 0), CALL(7), I(0x5d, 7, 6, 1, 0), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a copy of it compared", LDX_W(6, 1, 0), MOV_REG(7, 6), CALL(7), I(0x55, 7, 0, 1, 5), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("another register compared", LDX_W(6, 1, 0), LDX_W(7, 1, 0), CALL(7), I(0x55, 7, 0, 1, 5), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a range learned", LDX_W(6, 1, 0), CALL(7), I(0x25, 6, 0, 1, 10), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("the way taken learned", LDX_W(6, 1, 0), CALL(7), JEQ(6, 5, 2), MOV(0, 0), EXIT(), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("half of it learned", LDX_W(6, 1, 0), CALL(7), I(0x56, 6, 0, 1, 5), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("anded, the same", LDX_W(6, 1, 0), CALL(7), I(0x57, 6, 0, 0, -1), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("sign-extended", MOV(6, 5), CALL(7), I(0xbf, 6, 6, 8, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a helper's result learned", CALL(7), I(0x55, 0, 0, 1, 5), MOV(0, 1), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a function's result learned", LDX_W(1, 1, 0), FN(4), I(0x55, 0, 0, 1, 5), MOV(0, 1), LDX_W(0, 0, 0), EXIT(), MOV_REG(0, 1), EXIT());
    EXPLAINED("a packet load after a helper", MOV_REG(6, 1), CALL(7), I(0x20, 0, 0, 0, 0), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a packet load after a function", MOV_REG(6, 1), FN(3), I(0x20, 0, 0, 0, 0), LDX_W(0, 0, 0), EXIT(), MOV(0, 1), EXIT());
    EXPLAINED("a packet load's result moved over", MOV_REG(6, 1), I(0x20, 0, 0, 0, 0), MOV(0, 1), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("R1 after a packet load", MOV_REG(6, 1), MOV(1, 4), I(0x20, 0, 0, 0, 0), MOV(1, 1), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("a sign-extending move", MOV(7, 5), I(0xbf, 6, 7, 8, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a 32-bit sign-extending move", MOV(7, -5), I(0xbc, 6, 7, 8, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("dead at a jump itself", LDX_W(7, 1, 0), MOV(6, 5), JEQ(7, 3, 2), MOV(6, 1), LDX_W(0, 6, 0), MOV(6, 2), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read where the jump goes", LDX_W(7, 1, 0), MOV(6, 5), JEQ(7, 3, 2), MOV(6, 1), LDX_W(0, 6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("dead at a goto's target", LDX_W(7, 1, 0), MOV(6, 5), JEQ(7, 3, 2), MOV(9, 0), I(0x05, 0, 0, 1, 0), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("dead at a jump always known", MOV(7, 5), MOV(6, 5), I(0x55, 7, 0, 1, 5), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("dead at a known jump, both ways", MOV(7, 5), MOV(6, 5), I(0x55, 7, 0, 2, 5), MOV(6, 1), LDX_W(0, 6, 0), MOV(6, 2), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read only where a known jump never goes", MOV(7, 5), MOV(6, 5), CALL(7), MOV(7, 5), I(0x55, 7, 0, 2, 5), MOV(6, 1), LDX_W(0, 6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("read only where a jump known on the walk never goes", MOV(6, 5), CALL(7), JEQ(10, 0, 2), MOV(6, 1), LDX_W(0, 6, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a target of a known jump never taken", MOV(7, 5), MOV(6, 5), I(0x55, 7, 0, 1, 5), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a target of a known jump always taken", MOV(7, 5), MOV(6, 5), I(0x15, 7, 0, 1, 5), MOV(9, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("R2 dead at a target, then a helper of no argument", LDX_W(7, 1, 0), MOV(2, 5), JEQ(7, 3, 1), MOV(9, 0), CALL(7), LDX_W(0, 2, 0), EXIT());
    EXPLAINED("R1 dead at a target, then a helper of no argument", LDX_W(7, 1, 0), MOV(1, 5), JEQ(7, 3, 1), MOV(9, 0), CALL(7), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("R5 dead at a target, then a helper of four", MOV_REG(6, 1), ST_DW(10, -8, 0), LDX_W(7, 1, 0), MOV(5, 5), MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 4), JEQ(7, 3, 1), MOV(9, 0), CALL(26), LDX_W(0, 5, 0), EXIT());
    EXPLAINED("R4 passed at a target to a helper of four", MOV_REG(6, 1), ST_DW(10, -8, 0), LDX_W(7, 1, 0), MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 4), JEQ(7, 3, 1), MOV(9, 0), CALL(26), LDX_W(0, 4, 0), EXIT());
    EXPLAINED("R0 dead at a target, then a helper", LDX_W(7, 1, 0), MOV(0, 5), JEQ(7, 3, 1), MOV(9, 0), CALL(7), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("R7 before a packet load at a target", MOV_REG(6, 1), LDX_W(8, 1, 0), MOV(7, 5), JEQ(8, 3, 1), MOV(9, 0), I(0x20, 0, 0, 0, 0), MOV(7, 6), LDX_W(0, 7, 0), EXIT());
    EXPLAINED("R2 before a packet load at a target", MOV_REG(6, 1), LDX_W(8, 1, 0), MOV(2, 5), JEQ(8, 3, 1), MOV(9, 0), I(0x20, 0, 0, 0, 0), LDX_W(0, 2, 0), EXIT());
    EXPLAINED("R6 of the caller, dead while the function runs", MOV(6, 5), FN(3), MOV(6, 1), LDX_W(0, 6, 0), EXIT(), LDX_W(2, 1, 0), JEQ(2, 0, 1), MOV(0, 0), MOV(0, 0), EXIT());
    EXPLAINED("xored with itself", MOV(6, 5), CALL(7), I(0xaf, 6, 6, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a constant of 64 bits after a helper", MOV(6, 5), CALL(7), I(0x18, 6, 0, 0, 3), I(0, 0, 0, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("a constant of 64 bits over a number", MOV(6, 5), I(0x18, 6, 0, 0, 3), I(0, 0, 0, 0, 0), LDX_W(0, 6, 0), EXIT());
    EXPLAINED("the way taken, to its target", LDX_W(6, 1, 0), JEQ(6, 5, 2), MOV(0, 0), EXIT(), ADD(6, 0), MOV(6, 1), LDX_W(0, 6, 0), EXIT());
    /* A fetch names any value as the one before. */
    EXPLAINED_MAPS("a fetch from a value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 3), MOV(2, 5), I(0xdb, 0, 2, 0, 1),
                   LDX_W(0, 2, 0), EXIT());
    EXPLAINED_MAPS("a load-acquire from a value", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 3), MOV(2, 5),
                   I(0xdb, 2, 0, 0, 0x100), LDX_W(0, 2, 0), EXIT());
#undef FN
    /* A register of the wrong type: which pointer, and which register is
       walked where the pointer is the operation's source. */
    int hash = map(1, 4, 8, 1, 0);
    uint32_t of[32] = {12, 4, 4, 2, 0, (uint32_t)array};
    int outer = (int)bpf(0, of, sizeof of);
    EXPLAINED_MAPS("null value read", KEY4(hash), CALL(LOOKUP), LDX_DW(0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value copied and read", KEY4(hash), CALL(LOOKUP), MOV_REG(6, 0), LDX_DW(0, 6, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value written", KEY4(hash), CALL(LOOKUP), ST_DW(0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value moved", KEY4(hash), CALL(LOOKUP), ADD(0, 4), MOV(0, 0), EXIT());
    EXPLAINED("32-bit add to a pointer", I(0x04, 1, 0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED("number minus pointer", MOV(2, 1), I(0x1f, 2, 1, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("stack pointer minus", MOV_REG(1, 10), I(0x17, 1, 0, 0, 8), MOV(0, 0), EXIT());
    EXPLAINED("far add", ADD(1, 0x20000000), MOV(0, 0), EXIT());
    EXPLAINED("add of any number", MOV_REG(6, 1), CALL(7), I(0x67, 0, 0, 0, 32), I(0x0f, 6, 0, 0, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("add of a far range", MOV_REG(6, 1), CALL(7), I(0x67, 0, 0, 0, 32), I(0xc7, 0, 0, 0, 1),
              I(0x0f, 6, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("two adds to a far one", ADD(1, 0x1fffffff), ADD(1, 0x1fffffff), MOV(0, 0), EXIT());
    EXPLAINED("context moved", ADD(1, 4), LDX_W(0, 1, 0), EXIT());
    EXPLAINED_MAPS("null map read", KEY4(outer), CALL(LOOKUP), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null map written", KEY4(outer), CALL(LOOKUP), ST_W(0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null map moved", KEY4(outer), CALL(LOOKUP), ADD(0, 8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null map passed for the map", KEY4(outer), CALL(LOOKUP), MOV_REG(1, 0), MOV_REG(2, 10),
                   ADD(2, -4), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value, 32-bit add", KEY4(hash), CALL(LOOKUP), I(0x04, 0, 0, 0, 1), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("null value added to a number", KEY4(hash), CALL(LOOKUP), MOV(6, 1), I(0x0f, 6, 0, 0, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value, 32-bit add to a number", KEY4(hash), CALL(LOOKUP), MOV(6, 1),
                   I(0x0c, 6, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value less a number", KEY4(hash), CALL(LOOKUP), I(0x17, 0, 0, 0, 4), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("number less null value", KEY4(hash), CALL(LOOKUP), MOV(6, 1), I(0x1f, 6, 0, 0, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value multiplied", KEY4(hash), CALL(LOOKUP), I(0x27, 0, 0, 0, 2), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value plus 0", KEY4(hash), CALL(LOOKUP), ADD(0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("atomic through null value", KEY4(hash), CALL(LOOKUP), MOV(2, 1), I(0xdb, 0, 2, 0, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value read past its first bytes", KEY4(hash), CALL(LOOKUP), LDX_W(0, 0, 4),
                   MOV(0, 0), EXIT());
    EXPLAINED("stack, 32-bit add", MOV_REG(1, 10), I(0x04, 1, 0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value, 32-bit add", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1), I(0x04, 0, 0, 0, 1),
                   MOV(0, 0), EXIT());
    EXPLAINED("number, 32-bit add of the context", MOV(2, 1), I(0x0c, 2, 1, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("number less the stack", MOV(2, 1), I(0x1f, 2, 10, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("number less a value", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1), MOV(6, 1),
                   I(0x1f, 6, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("stack less a register", MOV_REG(1, 10), MOV(2, 8), I(0x1f, 1, 2, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("stack, far add", MOV_REG(1, 10), ADD(1, 0x20000000), MOV(0, 0), EXIT());
    EXPLAINED("context, far add of a register", MOV(2, 0x20000000), I(0x0f, 1, 2, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("far number plus the context", MOV(2, 0x20000000), I(0x0f, 2, 1, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("far number less the context", MOV(2, 0x20000000), I(0x1f, 2, 1, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("any number plus the context", MOV_REG(6, 1), CALL(7), I(0x0f, 0, 6, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("far range plus the context", MOV_REG(6, 1), CALL(7), I(0x67, 0, 0, 0, 32),
              I(0xc7, 0, 0, 0, 1), I(0x0f, 0, 6, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value plus any number", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1), MOV_REG(6, 0), CALL(7),
                   I(0x0f, 6, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("stack, two adds to a far one", MOV_REG(1, 10), ADD(1, 0x1fffffff), ADD(1, 0x1fffffff),
              MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value, two adds to a far one", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1),
                   ADD(0, 0x1fffffff), ADD(0, 0x1fffffff), MOV(0, 0), EXIT());
    EXPLAINED("number plus a far context", ADD(1, 0x1fffffff), MOV(2, 0x1fffffff), I(0x0f, 2, 1, 0, 0),
              MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value, a far subtract", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1),
                   I(0x17, 0, 0, 0, 0x20000000), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value, two subtracts to a far one", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1),
                   I(0x17, 0, 0, 0, 0x1fffffff), I(0x17, 0, 0, 0, 0x1fffffff), MOV(0, 0), EXIT());
    EXPLAINED("context moved, written", ADD(1, 4), ST_W(1, 48, 1), MOV(0, 0), EXIT());
    EXPLAINED("context moved, copied and read", ADD(1, 4), MOV_REG(6, 1), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    EXPLAINED("context moved for BPF_LD_ABS", MOV_REG(6, 1), ADD(6, 4), I(0x30, 0, 0, 0, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("context moved below, passed", ADD(1, -4), CALL(46), MOV(0, 0), EXIT());
    EXPLAINED("context at an index, passed", MOV_REG(6, 1), CALL(7), I(0x57, 0, 0, 0, 4),
              I(0x0f, 6, 0, 0, 0), MOV_REG(1, 6), CALL(46), MOV(0, 0), EXIT());
    /* An access that may be out of bounds, and a value kept on the stack:
       followed into its slot and to the register stored there, however the
       slot was written, broken, read or forgotten. */
    EXPLAINED_MAPS("value below", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, -8), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("value written past", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), ST_DW(0, 8, 1), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("value at a number that may be negative", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 6),
                   MOV_REG(6, 0), CALL(7), I(0x57, 0, 0, 0, 15), I(0x17, 0, 0, 0, 8), I(0x0f, 6, 0, 0, 0),
                   LDX_DW(0, 6, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value at any 32-bit number", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(6, 0),
                   CALL(7), I(0xbc, 0, 0, 0, 0), I(0x0f, 6, 0, 0, 0), LDX_DW(0, 6, 0), MOV(0, 0), EXIT());
    EXPLAINED("context spilled and filled", STX_DW(10, 1, -8), LDX_DW(2, 10, -8), ADD(2, 4), LDX_W(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("stack pointer spilled and filled", STX_DW(10, 10, -8), LDX_DW(2, 10, -8), I(0x17, 2, 0, 0, 8),
              MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value spilled and filled", KEY4(hash), CALL(LOOKUP), STX_DW(10, 0, -16),
                   LDX_DW(2, 10, -16), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value checked, spilled and filled", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 3),
                   STX_DW(10, 0, -16), LDX_DW(2, 10, -16), LDX_DW(0, 2, 8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("null value spilled, checked and filled", KEY4(hash), CALL(LOOKUP), STX_DW(10, 0, -16),
                   JEQ(0, 0, 2), LDX_DW(2, 10, -16), LDX_DW(0, 2, 8), MOV(0, 0), EXIT());
    EXPLAINED("any number spilled and filled", CALL(7), STX_DW(10, 0, -8), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("any number, its low half spilled", CALL(7), I(0x63, 10, 0, -8, 0), I(0x61, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a number, its low half spilled", MOV(6, 5), I(0x63, 10, 6, -8, 0), I(0x61, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a number, one byte spilled", MOV(6, 5), I(0x73, 10, 6, -8, 0), I(0x71, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a byte of any number stored", CALL(7), I(0x73, 10, 0, -8, 0), I(0x71, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a half in the upper part of a slot", ST_W(10, -4, 5), I(0x61, 2, 10, -4, 0), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a register in the upper part of a slot", MOV(6, 5), I(0x63, 10, 6, -4, 0),
              I(0x61, 2, 10, -4, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("both halves, the lower read", ST_W(10, -8, 5), ST_W(10, -4, 6), I(0x61, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("both halves, the upper read", ST_W(10, -8, 5), ST_W(10, -4, 6), I(0x61, 2, 10, -4, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("both halves, all read", ST_W(10, -8, 5), ST_W(10, -4, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a spill, its upper half read", ST_DW(10, -8, 5), I(0x61, 2, 10, -4, 0), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a half of 0", ST_W(10, -8, 0), I(0x61, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot never written", LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("another slot written", ST_DW(10, -16, 5), ST_DW(10, -8, 5), LDX_DW(2, 10, -16),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("the same number stored twice", ST_DW(10, -8, 5), ST_DW(10, -8, 5), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("two numbers stored", ST_DW(10, -8, 5), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("the context over a number", ST_DW(10, -8, 5), STX_DW(10, 1, -8), LDX_DW(2, 10, -8), ADD(2, 4),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a byte over the context", STX_DW(10, 1, -8), I(0x72, 10, 0, -8, 1), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a register's byte over a number", MOV(6, 7), ST_DW(10, -8, 5), I(0x73, 10, 6, -4, 0),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a half over a number, the half read", ST_DW(10, -8, 5), ST_W(10, -8, 6),
              I(0x61, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a number over a byte", I(0x72, 10, 0, -8, 1), ST_DW(10, -8, 5), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a byte over a byte", I(0x72, 10, 0, -8, 1), I(0x72, 10, 0, -8, 2), I(0x71, 2, 10, -8, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a copied register spilled", MOV(6, 5), MOV_REG(7, 6), STX_DW(10, 7, -8), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a filled register spilled again", ST_DW(10, -8, 5), LDX_DW(6, 10, -8), STX_DW(10, 6, -16),
              LDX_DW(2, 10, -16), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a filled register changed", ST_DW(10, -8, 5), LDX_DW(2, 10, -8), ADD(2, 1), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a filled register copied", ST_DW(10, -8, 5), LDX_DW(6, 10, -8), MOV_REG(2, 6),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot written after the fill", ST_DW(10, -8, 5), LDX_DW(2, 10, -8), ST_DW(10, -8, 6),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot through a copied pointer", MOV_REG(6, 10), ADD(6, -8), ST_DW(6, 0, 5), LDX_DW(2, 6, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("an atomic add to the slot", ST_DW(10, -8, 5), MOV(6, 1), I(0xdb, 10, 6, -8, 0),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a 32-bit atomic add to the slot", ST_DW(10, -8, 5), MOV(6, 1), I(0xc3, 10, 6, -8, 0),
              I(0x61, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a fetching add, the slot read", ST_DW(10, -8, 5), MOV(6, 1), I(0xdb, 10, 6, -8, 1),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a store-release to the slot", MOV(6, 5), I(0xdb, 10, 6, -8, 0x110), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a compare and exchange, the slot read", ST_DW(10, -8, 5), MOV(0, 5), MOV(6, 1),
              I(0xdb, 10, 6, -8, 0xf1), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot and a branch", ST_DW(10, -8, 5), CALL(7), JEQ(0, 0, 0), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot written on one way", CALL(7), ST_DW(10, -8, 5), JEQ(0, 0, 1), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot not read again, a branch, written", ST_DW(10, -8, 5), CALL(7), JEQ(0, 0, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a slot not read again, a helper, written", ST_DW(10, -8, 5), CALL(7), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a number learned after its spill", CALL(7), STX_DW(10, 0, -8), I(0x55, 0, 0, 2, 5),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes the slot", ST_DW(10, -8, 5), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 8),
              CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes half of the slot", ST_DW(10, -8, 5), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              MOV(4, 4), CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes a slot not written", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 8),
              CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a store at an index", ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10),
              ADD(6, -16), I(0x0f, 6, 0, 0, 0), ST_DW(6, 0, 1), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a load at an index", ST_DW(10, -8, 5), ST_DW(10, -16, 5), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), LDX_DW(2, 6, 0), LDX_DW(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("a function writes the caller's slot", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), ST_DW(1, 0, 6),
              MOV(0, 0), EXIT());
    EXPLAINED("a function writes the caller's slot, a register", ST_DW(10, -8, 5), MOV_REG(1, 10),
              ADD(1, -8), I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(),
              MOV(3, 6), STX_DW(1, 3, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function writes its own slot", ST_DW(10, -8, 5), I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), ST_DW(10, -8, 6), MOV(0, 0), EXIT());
    EXPLAINED("a function reads the caller's slot", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), LDX_DW(2, 1, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function returns the caller's slot", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 4), MOV_REG(2, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), LDX_DW(0, 1, 0),
              EXIT());
    EXPLAINED("a function returns its own slot", I(0x85, 0, 1, 0, 4), MOV_REG(2, 0), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT(), ST_DW(10, -8, 5), LDX_DW(0, 10, -8), EXIT());
    EXPLAINED("a slot across a function", ST_DW(10, -8, 5), I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    EXPLAINED("signed load of a byte", ST_DW(10, -8, 5), I(0x91, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("a constant spilled in 64 bits", ST_DW(10, -8, -1), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a context unreadable after its fill", STX_DW(10, 1, -8), LDX_DW(1, 10, -8), CALL(7),
              LDX_W(0, 1, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value at a negative number, written", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 6),
                   MOV_REG(6, 0), CALL(7), I(0x57, 0, 0, 0, 15), I(0x17, 0, 0, 0, 8), I(0x0f, 6, 0, 0, 0),
                   ST_DW(6, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED("upper half read, then written", ST_DW(10, -8, 5), CALL(7), I(0x61, 7, 10, -4, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("lower half read, then written", ST_DW(10, -8, 5), CALL(7), I(0x61, 7, 10, -8, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("lower half written, then read", ST_DW(10, -8, 5), CALL(7), ST_W(10, -8, 6),
              I(0x61, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("lower half written, then all read", ST_DW(10, -8, 5), CALL(7), ST_W(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("both halves written, then all read", ST_DW(10, -8, 5), CALL(7), ST_W(10, -8, 6),
              ST_W(10, -4, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a byte written, then read", ST_DW(10, -8, 5), CALL(7), I(0x72, 10, 0, -8, 6),
              I(0x71, 2, 10, -8, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("forgotten, its upper half written, that read", ST_DW(10, -8, 5), CALL(7), ST_W(10, -4, 6),
              I(0x61, 2, 10, -4, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("forgotten, an upper byte written, all read", ST_DW(10, -8, 5), CALL(7), I(0x72, 10, 0, -4, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("forgotten, a helper writes it", MOV_REG(9, 1), ST_DW(10, -8, 5), CALL(7), MOV_REG(1, 9),
              MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 8), CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("forgotten, a helper writes half", MOV_REG(9, 1), ST_DW(10, -8, 5), CALL(7), MOV_REG(1, 9),
              MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 4), CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a helper writes at an index", MOV_REG(9, 1), ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), MOV_REG(1, 9), MOV(2, 0), MOV_REG(3, 6),
              MOV(4, 8), CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a store at an index, no spill", CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10), ADD(6, -16),
              I(0x0f, 6, 0, 0, 0), ST_DW(6, 0, 1), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a store at an index elsewhere", ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(6, 10), ADD(6, -32), I(0x0f, 6, 0, 0, 0), ST_DW(6, 0, 1), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a store at an index, then a number", ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), ST_DW(6, 0, 1), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a byte at an index", ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10),
              ADD(6, -16), I(0x0f, 6, 0, 0, 0), I(0x72, 6, 0, 0, 1), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("0 at an index over 0", ST_DW(10, -8, 0), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10),
              ADD(6, -16), I(0x0f, 6, 0, 0, 0), ST_DW(6, 0, 0), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a branch, a load at an index", ST_DW(10, -8, 5), ST_DW(10, -16, 5), CALL(7), JEQ(0, 3, 1),
              MOV(7, 1), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0),
              LDX_DW(2, 6, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a known jump on to the next", MOV(6, 1), JEQ(6, 1, 0), MOV(2, 1), LDX_DW(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED_MAPS("a null check on to the next", KEY4(array), CALL(LOOKUP), I(0x55, 0, 0, 0, 0), LDX_DW(0, 0, 8),
                   EXIT());
    EXPLAINED("a jump on to the next, a number learned", MOV(2, 1), CALL(7), JEQ(0, 7, 0), MOV_REG(2, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function writes, then reads", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), ST_DW(1, 0, 6), LDX_DW(2, 1, 0), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a function reads, writes, reads", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), LDX_DW(3, 1, 0), ST_DW(1, 0, 6), LDX_DW(2, 1, 0),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function reads, calls, writes, reads", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(6, 1), LDX_DW(3, 6, 0), CALL(7),
              ST_DW(6, 0, 6), LDX_DW(2, 6, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function calls, writes; the caller reads", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(6, 1),
              CALL(7), ST_DW(6, 0, 6), MOV(0, 0), EXIT());
    EXPLAINED("a function calls, reads", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8), I(0x85, 0, 1, 0, 2),
              MOV(0, 0), EXIT(), MOV_REG(6, 1), CALL(7), LDX_DW(2, 6, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function writes the slot above", ST_DW(10, -8, 5), ST_DW(10, -16, 7), MOV_REG(1, 10),
              ADD(1, -16), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), LDX_DW(3, 1, 0), ST_DW(1, 8, 6),
              LDX_DW(2, 1, 8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function in a function writes", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8),
              I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV(3, 6), STX_DW(1, 3, 0), MOV(0, 0), EXIT());
    EXPLAINED("the pointer kept on the stack", ST_DW(10, -8, 5), MOV_REG(6, 10), ADD(6, -8),
              STX_DW(10, 6, -16), CALL(7), LDX_DW(6, 10, -16), LDX_DW(7, 6, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a load at an index, then written", ST_DW(10, -8, 5), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), LDX_DW(7, 6, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a load at an index elsewhere, then written", ST_DW(10, -8, 5), ST_DW(10, -24, 1),
              ST_DW(10, -32, 1), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(6, 10), ADD(6, -32),
              I(0x0f, 6, 0, 0, 0), LDX_DW(7, 6, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("the pointer moved by a register", ST_DW(10, -8, 5), CALL(7), MOV_REG(6, 10), MOV(3, -8),
              I(0x0f, 6, 3, 0, 0), LDX_DW(7, 6, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("the pointer moved by a register elsewhere", ST_DW(10, -8, 5), ST_DW(10, -16, 1), CALL(7),
              MOV_REG(6, 10), MOV(3, -16), I(0x0f, 6, 3, 0, 0), LDX_DW(7, 6, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("the pointer of two ways", ST_DW(10, -8, 5), ST_DW(10, -16, 1), CALL(7), MOV_REG(6, 10),
              ADD(6, -8), JEQ(0, 0, 1), ADD(6, -8), LDX_DW(7, 6, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8),
              LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("the pointer of two ways elsewhere", ST_DW(10, -8, 5), ST_DW(10, -16, 1), ST_DW(10, -24, 1),
              CALL(7), MOV_REG(6, 10), ADD(6, -16), JEQ(0, 0, 1), ADD(6, -8), LDX_DW(7, 6, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("forgotten at a jump's landing", ST_DW(10, -8, 5), I(0x05, 0, 0, 0, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("an atomic add between", ST_DW(10, -8, 5), CALL(7), MOV(6, 1), I(0xdb, 10, 6, -8, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a fetching add between", ST_DW(10, -8, 5), CALL(7), MOV(6, 1), I(0xdb, 10, 6, -8, 1),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a number fetched from a slot", ST_DW(10, -8, 0), MOV(1, 1), MOV(1, 2), I(0xdb, 10, 1, -8, 1),
              LDX_W(0, 1, 0), EXIT());
    EXPLAINED("a number exchanged with a slot", ST_DW(10, -8, 5), MOV(1, 2), I(0xdb, 10, 1, -8, 0xe1),
              LDX_W(0, 1, 0), EXIT());
    EXPLAINED("a number a compare and exchange found", ST_DW(10, -8, 5), MOV(0, 4), MOV(1, 2),
              I(0xdb, 10, 1, -8, 0xf1), LDX_W(0, 0, 0), EXIT());
    EXPLAINED("a load-acquire of a slot", ST_DW(10, -8, 5), I(0xdb, 1, 10, -8, 0x100), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("forgotten twice", ST_DW(10, -8, 5), CALL(7), ST_DW(10, -8, 6), CALL(7), ST_DW(10, -8, 5),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer of 3 places elsewhere", ST_DW(10, -8, 5), CALL(7), MOV_REG(6, 10), ADD(6, -16),
              JEQ(0, 1, 1), ADD(6, -8), JEQ(0, 2, 1), ADD(6, -8), LDX_DW(7, 6, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer of 4 places elsewhere", ST_DW(10, -8, 5), CALL(7), MOV_REG(6, 10), ADD(6, -16),
              JEQ(0, 1, 1), ADD(6, -8), JEQ(0, 2, 1), ADD(6, -8), JEQ(0, 3, 1), ADD(6, -8), LDX_DW(7, 6, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer of 5 places elsewhere", ST_DW(10, -8, 5), CALL(7), MOV_REG(6, 10), ADD(6, -16),
              JEQ(0, 1, 1), ADD(6, -8), JEQ(0, 2, 1), ADD(6, -8), JEQ(0, 3, 1), ADD(6, -8), JEQ(0, 4, 1),
              ADD(6, -8), LDX_DW(7, 6, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("a pointer elsewhere kept on the stack", ST_DW(10, -8, 5), MOV_REG(6, 10), ADD(6, -24),
              STX_DW(10, 6, -16), CALL(7), LDX_DW(6, 10, -16), LDX_DW(7, 6, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes at an index, nothing forgotten", ST_DW(10, -8, 5), LDX_W(0, 1, 0),
              I(0x57, 0, 0, 0, 8), MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), MOV(2, 0),
              MOV_REG(3, 6), MOV(4, 8), CALL(26), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes at an index, then a number", ST_DW(10, -8, 5), LDX_W(0, 1, 0),
              I(0x57, 0, 0, 0, 8), MOV_REG(6, 10), ADD(6, -16), I(0x0f, 6, 0, 0, 0), MOV(2, 0),
              MOV_REG(3, 6), MOV(4, 8), CALL(26), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a function stores at an index", ST_DW(10, -8, 5), MOV_REG(2, 10), ADD(2, -16),
              I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), LDX_W(0, 1, 0),
              I(0x57, 0, 0, 0, 8), I(0x0f, 2, 0, 0, 0), ST_DW(2, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED("a function loads at an index, then writes", ST_DW(10, -8, 5), MOV_REG(2, 10), ADD(2, -16),
              I(0x85, 0, 1, 0, 4), LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT(), LDX_W(0, 1, 0),
              I(0x57, 0, 0, 0, 8), MOV_REG(3, 2), I(0x0f, 3, 0, 0, 0), LDX_DW(4, 3, 0), MOV(5, 6),
              STX_DW(2, 5, 8), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes with a size of a register", MOV_REG(9, 1), ST_DW(10, -8, 5), CALL(7),
              MOV_REG(1, 9), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(5, 8), MOV_REG(4, 5), CALL(26),
              LDX_DW(2, 10, -8), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer kept by a store, back by a load-acquire", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(3, 10), ADD(3, -32), STX_DW(10, 3, -16), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              I(0xdb, 4, 10, -16, 0x100), LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer kept by a store-release, back by a load", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(3, 10), ADD(3, -32), I(0xdb, 10, 3, -16, 0x110), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              LDX_DW(4, 10, -16), LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a load-acquire through a pointer", ST_DW(10, -32, 1), ST_DW(10, -8, 5), MOV_REG(3, 10),
              ADD(3, -32), STX_DW(10, 3, -16), CALL(7), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 10, -16),
              I(0xdb, 5, 4, 0, 0x100), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("an unused pointer in R5 of a helper", ST_DW(10, -32, 1), ST_DW(10, -8, 5), MOV_REG(3, 10),
              ADD(3, -32), STX_DW(10, 3, -16), MOV_REG(5, 10), ADD(5, -64), CALL(7), JEQ(0, 3, 1),
              MOV(8, 0), LDX_DW(4, 10, -16), LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a helper writes beside the kept pointer", MOV_REG(6, 1), ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -32), STX_DW(10, 3, -16), MOV_REG(1, 6),
              MOV(2, 0), MOV_REG(3, 10), ADD(3, -64), MOV(4, 8), CALL(26), JEQ(0, 3, 1), MOV(8, 0),
              LDX_DW(4, 10, -16), LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0),
              MOV(0, 0), EXIT());
    EXPLAINED("a function given a pointer beside it", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(3, 10), ADD(3, -32), STX_DW(10, 3, -16), ST_DW(10, -64, 1), MOV_REG(1, 10),
              ADD(1, -64), I(0x85, 0, 1, 0, 9), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 10, -16),
              LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(),
              LDX_DW(0, 1, 0), EXIT());
    EXPLAINED("a length copied in 32 bits", MOV_REG(6, 1), ST_DW(10, -8, 5), MOV(7, 8), CALL(7),
              JEQ(0, 3, 1), MOV(8, 0), MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              I(0xbc, 4, 7, 0, 0), CALL(26), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a length copied with its sign, 8 bits", MOV_REG(6, 1), ST_DW(10, -8, 5), MOV(7, 8),
              CALL(7), JEQ(0, 3, 1), MOV(8, 0), MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              I(0xbf, 4, 7, 8, 0), CALL(26), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a length added to", MOV_REG(6, 1), ST_DW(10, -8, 5), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 5), ADD(4, 3), CALL(26),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a length multiplied", MOV_REG(6, 1), ST_DW(10, -8, 5), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 4), I(0x27, 4, 0, 0, 2),
              CALL(26), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a length of 64 bits", MOV_REG(6, 1), ST_DW(10, -8, 5), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), I(0x18, 4, 0, 0, 8),
              I(0, 0, 0, 0, 0), CALL(26), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a length given to a function", MOV(2, 8), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
              MOV_REG(6, 1), MOV_REG(7, 2), ST_DW(10, -8, 5), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 7), CALL(26),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function reads the kept slot", ST_DW(10, -32, 1), ST_DW(10, -8, 5), MOV_REG(3, 10),
              ADD(3, -32), STX_DW(10, 3, -16), MOV_REG(1, 10), ADD(1, -16), I(0x85, 0, 1, 0, 10),
              CALL(7), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 10, -16), LDX_DW(5, 4, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), LDX_DW(0, 1, 0), MOV(0, 7), EXIT());
    EXPLAINED("a length anded by a register", MOV_REG(6, 1), ST_DW(10, -8, 5), MOV(7, 8), CALL(7),
              JEQ(0, 3, 1), MOV(8, 0), MOV_REG(1, 6), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 15),
              I(0x5f, 4, 7, 0, 0), CALL(26), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a map's value put over a kept pointer by a function", MOV_REG(8, 1),
                   ST_DW(10, -40, 0), I(0x18, 1, 1, 0, array), I(0, 0, 0, 0, 0), MOV_REG(2, 10),
                   ADD(2, -40), CALL(1), I(0x55, 0, 0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(9, 0),
                   ST_DW(10, -32, 1), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16),
                   MOV_REG(1, 10), ADD(1, -16), MOV_REG(2, 9), I(0x85, 0, 1, 0, 11), CALL(7),
                   JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(5, 10, -8),
                   ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(),
                   STX_DW(1, 2, 0), MOV(0, 7), EXIT());
    EXPLAINED_MAPS("a map's value beside a kept pointer", MOV_REG(8, 1), ST_DW(10, -40, 0),
                   I(0x18, 1, 1, 0, array), I(0, 0, 0, 0, 0), MOV_REG(2, 10), ADD(2, -40), CALL(1),
                   I(0x55, 0, 0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(9, 0), ST_DW(10, -32, 1),
                   ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), STX_DW(10, 9, -24),
                   CALL(7), JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -24), LDX_DW(5, 4, 0),
                   ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("written through the kept pointer", ST_DW(10, -32, 1), ST_DW(10, -8, 5), MOV_REG(3, 10),
              ADD(3, -8), STX_DW(10, 3, -16), CALL(7), JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16),
              ST_DW(4, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept on one way only, fp-8, written", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              ST_DW(10, -16, 1), MOV_REG(3, 10), ADD(3, -8), MOV_REG(6, 3), CALL(7), JEQ(0, 9, 1),
              STX_DW(10, 6, -16), CALL(7), JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16), ST_DW(4, 0, 9),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept on one way only, fp-32, read", ST_DW(10, -32, 1), ST_DW(10, -8, 5), ST_DW(10, -16, 1),
              MOV_REG(3, 10), ADD(3, -32), MOV_REG(6, 3), CALL(7), JEQ(0, 9, 1), STX_DW(10, 6, -16),
              CALL(7), JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16), LDX_DW(5, 4, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: in a register on one way, a number on the other, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(6, 10), ADD(6, -8), CALL(7), JEQ(0, 9, 1), I(0x05, 0, 0, 1, 0),
              MOV(6, 9), CALL(7), JEQ(0, 3, 1), MOV(7, 0), MOV_REG(4, 6), ST_DW(4, 0, 9),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: in a register on one way, a number on the other, fp-32, read", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(6, 10), ADD(6, -32), CALL(7), JEQ(0, 9, 1), I(0x05, 0, 0, 1, 0),
              MOV(6, 9), CALL(7), JEQ(0, 3, 1), MOV(7, 0), MOV_REG(4, 6), LDX_DW(5, 4, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: loaded from one of two places, fp-8, read", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), STX_DW(10, 3, -24), CALL(7), MOV_REG(6, 10),
              ADD(6, -24), JEQ(0, 9, 1), ADD(6, 8), CALL(7), JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 6, 0),
              LDX_DW(5, 4, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("another pointer put at one of two places, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), ST_DW(10, -24, 1), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16),
              MOV_REG(7, 10), ADD(7, -8), CALL(7), MOV_REG(5, 10), ADD(5, -16), JEQ(0, 3, 1), ADD(5, -8),
              I(0x05, 0, 0, 0, 0), ST_DW(10, -48, 0), STX_DW(5, 7, 0), CALL(7), JEQ(0, 3, 1), MOV(7, 0),
              LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a pointer first put at one of two places, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), ST_DW(10, -24, 1), ST_DW(10, -16, 1), MOV_REG(7, 10), ADD(7, -8), CALL(7),
              MOV_REG(5, 10), ADD(5, -24), JEQ(0, 3, 1), ADD(5, 8), STX_DW(5, 7, 0), CALL(7),
              JEQ(0, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: in a function, its caller's pointer, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8), MOV_REG(2, 10), ADD(2, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(6, 1), MOV_REG(7, 2), CALL(7), JEQ(0, 3, 1),
              MOV(8, 0), MOV_REG(4, 6), ST_DW(4, 0, 9), LDX_DW(2, 7, 0), LDX_W(0, 2, 0), MOV(0, 0),
              EXIT());
    EXPLAINED("a function that does nothing, fp-8, written", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), I(0x85, 0, 1, 0, 9), CALL(7), JEQ(0, 3, 1),
              MOV(7, 0), LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0),
              EXIT(), MOV(0, 7), EXIT());
    EXPLAINED("a function called after the paths meet, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), CALL(7), JEQ(0, 3, 1),
              MOV(7, 0), I(0x85, 0, 1, 0, 6), LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 7), EXIT());
    EXPLAINED("kept: in a register over a function, fp-8, written", ST_DW(10, -32, 1), ST_DW(10, -8, 5),
              MOV_REG(6, 10), ADD(6, -8), I(0x85, 0, 1, 0, 9), CALL(7), JEQ(0, 3, 1), MOV(7, 0),
              MOV_REG(4, 6), ST_DW(4, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(),
              MOV(0, 7), EXIT());
    EXPLAINED("kept: in a function given a pointer beside, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), ST_DW(10, -24, 1), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16),
              MOV_REG(1, 10), ADD(1, -24), MOV_REG(2, 10), ADD(2, -8), I(0x85, 0, 1, 0, 2), MOV(0, 0),
              EXIT(), MOV_REG(6, 1), MOV_REG(7, 2), CALL(7), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 6, 8),
              ST_DW(4, 0, 9), LDX_DW(2, 7, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: in a function given a pointer beside, fp-32, read", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), ST_DW(10, -24, 1), MOV_REG(3, 10), ADD(3, -32), STX_DW(10, 3, -16),
              MOV_REG(1, 10), ADD(1, -24), MOV_REG(2, 10), ADD(2, -8), I(0x85, 0, 1, 0, 2), MOV(0, 0),
              EXIT(), MOV_REG(6, 1), MOV_REG(7, 2), CALL(7), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 6, 8),
              LDX_DW(5, 4, 0), ST_DW(7, 0, 6), LDX_DW(2, 7, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function that keeps a pointer over a call, fp-8, written", ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8), MOV_REG(2, 10), ADD(2, -8),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(7, 2), STX_DW(10, 1, -16),
              I(0x85, 0, 1, 0, 9), CALL(7), JEQ(0, 3, 1), MOV(8, 0), LDX_DW(4, 10, -16), ST_DW(4, 0, 9),
              LDX_DW(2, 7, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 7), EXIT());
    EXPLAINED("kept: call, kept again, a jump that meets, load", LDX_W(6, 1, 0), ST_DW(10, -32, 1),
              ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), I(0x85, 0, 1, 0, 11),
              MOV_REG(3, 10), ADD(3, -8), STX_DW(10, 3, -16), JEQ(6, 3, 1), MOV(7, 0), LDX_DW(4, 10, -16),
              ST_DW(4, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 7), EXIT());
    EXPLAINED("a function's own pointer to itself, call, a jump that meets, load", LDX_W(6, 1, 0),
              ST_DW(10, -32, 1), ST_DW(10, -8, 5), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
              ST_DW(10, -8, 5), MOV_REG(7, 10), ADD(7, -8), MOV_REG(3, 10), ADD(3, -8),
              STX_DW(10, 3, -16), I(0x85, 0, 1, 0, 9), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
              LDX_DW(4, 10, -16), ST_DW(4, 0, 9), LDX_DW(2, 7, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(),
              MOV(0, 7), EXIT());
    EXPLAINED("kept: put at one of 5 places, fp-8, read", LDX_W(6, 1, 0), ST_DW(10, -72, 1),
              ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 10),
              ADD(4, -48), JEQ(6, 1, 7), ADD(4, 8), JEQ(6, 2, 5), ADD(4, 8), JEQ(6, 3, 3), ADD(4, 8),
              JEQ(6, 4, 1), ADD(4, 8), STX_DW(4, 3, 0), LDX_DW(5, 10, -16), LDX_DW(0, 5, 0),
              ST_DW(10, -8, 6), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: put over one kept, at one of 5 places, fp-8, read", LDX_W(6, 1, 0),
              ST_DW(10, -72, 1), ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -72),
              STX_DW(10, 3, -16), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 10), ADD(4, -48), JEQ(6, 1, 7),
              ADD(4, 8), JEQ(6, 2, 5), ADD(4, 8), JEQ(6, 3, 3), ADD(4, 8), JEQ(6, 4, 1), ADD(4, 8),
              STX_DW(4, 3, 0), LDX_DW(5, 10, -16), LDX_DW(0, 5, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: the same kept there before, at one of 5 places, fp-8, written", LDX_W(6, 1, 0),
              ST_DW(10, -72, 1), ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8),
              STX_DW(10, 3, -16), MOV_REG(4, 10), ADD(4, -48), JEQ(6, 1, 7), ADD(4, 8), JEQ(6, 2, 5),
              ADD(4, 8), JEQ(6, 3, 3), ADD(4, 8), JEQ(6, 4, 1), ADD(4, 8), STX_DW(4, 3, 0),
              LDX_DW(5, 10, -16), ST_DW(5, 0, 9), LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: put at one of 5 places, loaded beside them, fp-8, read", LDX_W(6, 1, 0),
              ST_DW(10, -72, 1), ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -72),
              STX_DW(10, 3, -64), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 10), ADD(4, -48), JEQ(6, 1, 7),
              ADD(4, 8), JEQ(6, 2, 5), ADD(4, 8), JEQ(6, 3, 3), ADD(4, 8), JEQ(6, 4, 1), ADD(4, 8),
              STX_DW(4, 3, 0), LDX_DW(5, 10, -64), LDX_DW(0, 5, 0), ST_DW(10, -8, 6), LDX_DW(2, 10, -8),
              LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: put at one of 5 places, a number put there after, fp-8, read", LDX_W(6, 1, 0),
              ST_DW(10, -72, 1), ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -8),
              MOV_REG(4, 10), ADD(4, -48), JEQ(6, 1, 7), ADD(4, 8), JEQ(6, 2, 5), ADD(4, 8), JEQ(6, 3, 3),
              ADD(4, 8), JEQ(6, 4, 1), ADD(4, 8), STX_DW(4, 3, 0), MOV_REG(3, 10), ADD(3, -72),
              STX_DW(10, 3, -16), LDX_DW(5, 10, -16), LDX_DW(0, 5, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED("kept: loaded from one of 5 places, fp-72, read", LDX_W(6, 1, 0), ST_DW(10, -72, 1),
              ST_DW(10, -16, 0), ST_DW(10, -8, 5), MOV_REG(3, 10), ADD(3, -72), STX_DW(10, 3, -16),
              MOV_REG(4, 10), ADD(4, -48), JEQ(6, 1, 7), ADD(4, 8), JEQ(6, 2, 5), ADD(4, 8), JEQ(6, 3, 3),
              ADD(4, 8), JEQ(6, 4, 1), ADD(4, 8), LDX_DW(5, 4, 0), LDX_DW(0, 5, 0), ST_DW(10, -8, 6),
              LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    /* A helper's argument of each kind, and each thing wrong with one. */
    int queue = map(22, 0, 8, 1, 0), progs = map(3, 4, 4, 1, 0);
    int readonly = map(1, 4, 8, 1, 0x80), readqueue = map(22, 0, 8, 1, 0x80); /* BPF_F_RDONLY_PROG */
    EXPLAINED("stack for the map", MOV_REG(1, 10), MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), MOV(0, 0),
              EXIT());
    EXPLAINED("0 for the map", MOV(1, 0), MOV_REG(2, 10), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED("size of 0", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 0), CALL(LOAD_BYTES), MOV(0, 0),
              EXIT());
    EXPLAINED("size below 0", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, -1), CALL(LOAD_BYTES), MOV(0, 0),
              EXIT());
    EXPLAINED("size of any number", MOV_REG(6, 1), CALL(7), MOV_REG(4, 0), MOV_REG(1, 6), MOV(2, 0),
              MOV_REG(3, 10), ADD(3, -8), CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    EXPLAINED("size past the stack", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 16), CALL(LOAD_BYTES),
              MOV(0, 0), EXIT());
    EXPLAINED("pointer for the size", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 10),
              CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    EXPLAINED("context for the buffer", MOV(2, 0), MOV_REG(3, 1), MOV(4, 4), CALL(LOAD_BYTES), MOV(0, 0),
              EXIT());
    EXPLAINED("key from a slot, number for the map", ST_DW(10, -8, 5), LDX_DW(1, 10, -8), MOV_REG(2, 10),
              ADD(2, -8), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED("push, number for the map", MOV(1, 5), CALL(87), MOV(0, 0), EXIT());
    EXPLAINED("tail call, number for the map", MOV(2, 5), MOV(3, 0), CALL(12), MOV(0, 0), EXIT());
    EXPLAINED("tail call, context for the map", MOV_REG(2, 1), MOV(3, 0), CALL(12), MOV(0, 0), EXIT());
    EXPLAINED("tail call, 0 for the map", MOV(2, 0), MOV(3, 0), CALL(12), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("value for the map", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 4), MOV_REG(1, 0),
                   MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("update, number for the value", KEY4(hash), MOV(3, 5), MOV(4, 0), CALL(UPDATE), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("update, 0 for the value", KEY4(hash), MOV(3, 0), MOV(4, 0), CALL(UPDATE), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("update, unread flags", KEY4(hash), MOV_REG(3, 10), ADD(3, -8), CALL(UPDATE), MOV(0, 0),
                   EXIT());
    EXPLAINED("number for the buffer", MOV(2, 0), MOV(3, 5), MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("0 for the buffer", MOV(2, 0), MOV(3, 0), MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("context moved for the buffer", MOV(2, 0), MOV_REG(3, 1), ADD(3, 4), MOV(4, 8), CALL(26),
              MOV(0, 0), EXIT());
    EXPLAINED_MAPS("buffer that may be null", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), MOV_REG(3, 0),
                   MOV_REG(1, 9), MOV(2, 0), MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("buffer past a value", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 6),
                   MOV_REG(3, 0), ADD(3, 4), MOV_REG(1, 9), MOV(2, 0), MOV(4, 8), CALL(26), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("buffer below a value", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 6),
                   MOV_REG(3, 0), ADD(3, -4), MOV_REG(1, 9), MOV(2, 0), MOV(4, 8), CALL(26), MOV(0, 0),
                   EXIT());
    EXPLAINED("buffer below the stack", MOV(2, 0), MOV_REG(3, 10), ADD(3, -2056), MOV(4, 8), CALL(26),
              MOV(0, 0), EXIT());
    EXPLAINED("buffer at an index past the stack", MOV_REG(9, 1), CALL(7), I(0x57, 0, 0, 0, 8),
              MOV_REG(3, 10), ADD(3, -8), I(0x0f, 3, 0, 0, 0), MOV_REG(1, 9), MOV(2, 0), MOV(4, 8), CALL(26),
              MOV(0, 0), EXIT());
    EXPLAINED("buffer at any index", MOV_REG(9, 1), CALL(7), MOV_REG(3, 10), ADD(3, -8), I(0x0f, 3, 0, 0, 0),
              MOV_REG(1, 9), MOV(2, 0), MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("unread size", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("unread offset", MOV_REG(3, 10), ADD(3, -8), MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("size that may be 0", MOV_REG(9, 1), CALL(7), I(0x57, 0, 0, 0, 7), MOV_REG(4, 0),
              MOV_REG(1, 9), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("size that may be past the stack", MOV_REG(9, 1), CALL(7), I(0x57, 0, 0, 0, 15), ADD(0, 1),
              MOV_REG(4, 0), MOV_REG(1, 9), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), CALL(26), MOV(0, 0),
              EXIT());
    EXPLAINED("size too large", MOV_REG(9, 1), CALL(7), I(0x57, 0, 0, 0, 0x7fffffff), ADD(0, 1),
              MOV_REG(4, 0), MOV_REG(1, 9), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), CALL(26), MOV(0, 0),
              EXIT());
    EXPLAINED("size of a large number", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 0x7fffffff), CALL(26),
              MOV(0, 0), EXIT());
    EXPLAINED("context for the size", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV_REG(4, 1), CALL(26),
              MOV(0, 0), EXIT());
    EXPLAINED("size of 0, relative", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 0), MOV(5, 0), CALL(68),
              MOV(0, 0), EXIT());
    EXPLAINED("size past the stack, relative", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 16), MOV(5, 0),
              CALL(68), MOV(0, 0), EXIT());
    EXPLAINED("unread header, relative", MOV(2, 0), MOV_REG(3, 10), ADD(3, -8), MOV(4, 8), CALL(68),
              MOV(0, 0), EXIT());
    EXPLAINED_MAPS("size past a value", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(3, 0),
                   MOV_REG(1, 9), MOV(2, 0), MOV(4, 16), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("size from the stack", ST_DW(10, -16, 16), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              LDX_DW(4, 10, -16), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("0 for the context", MOV(1, 0), CALL(46), MOV(0, 0), EXIT());
    EXPLAINED("stack for the context", MOV_REG(1, 10), CALL(46), MOV(0, 0), EXIT());
    EXPLAINED("load bytes, number for the context", MOV(1, 5), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
              MOV(4, 8), CALL(26), MOV(0, 0), EXIT());
    EXPLAINED("cookie, stack for the context", MOV_REG(1, 10), CALL(122), MOV(0, 0), EXIT());
    EXPLAINED("BPF_LD_ABS, unread context", I(0x30, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("BPF_LD_IND, unread index", MOV_REG(6, 1), I(0x50, 0, 2, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED("a function, its caller's stack past the end", MOV_REG(2, 1), MOV_REG(1, 10),
              I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(3, 1), MOV_REG(1, 2), MOV(2, 0), MOV(4, 8),
              CALL(26), MOV(0, 0), EXIT());
    /* What master refuses with a line and no explanation. */
    EXPLAINED_MAPS("tail call, hash for the map", LD_MAP(2, hash), MOV(3, 0), CALL(12), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("lookup in a program array", KEY4(progs), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pop from a hash", LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -8), CALL(88), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("delete from a read-only map", KEY4(readonly), CALL(DELETE), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a slot popped into, the map given to the function", LD_MAP(1, queue), I(0x85, 0, 1, 0, 2),
                   MOV(0, 0), EXIT(), MOV_REG(7, 1), ST_DW(10, -8, 5), CALL(7), JEQ(0, 3, 1), MOV(8, 0),
                   MOV_REG(2, 10), ADD(2, -8), MOV_REG(1, 7), CALL(88), LDX_DW(2, 10, -8), LDX_W(0, 2, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pop from a read-only map", LD_MAP(1, readqueue), MOV_REG(2, 10), ADD(2, -8), CALL(88),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("context for the key", MOV_REG(2, 1), LD_MAP(1, hash), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("key past the stack", LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -2), CALL(LOOKUP),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("key at the frame pointer", LD_MAP(1, hash), MOV_REG(2, 10), CALL(LOOKUP), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("key below the stack", LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -2052), CALL(LOOKUP),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("key at an index past the stack", CALL(7), I(0x57, 0, 0, 0, 8), LD_MAP(1, hash),
                   MOV_REG(2, 10), ADD(2, -8), I(0x0f, 2, 0, 0, 0), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("key of a queue", LD_MAP(1, queue), MOV_REG(2, 10), ADD(2, -8), CALL(LOOKUP), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("update, value past the stack", KEY4(hash), MOV_REG(3, 10), ADD(3, -4), MOV(4, 0),
                   CALL(UPDATE), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("push, value past the stack", LD_MAP(1, queue), MOV_REG(2, 10), ADD(2, -4), MOV(3, 0),
                   CALL(87), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pop, context for the value", MOV_REG(2, 1), LD_MAP(1, queue), CALL(88), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("pop, value past the stack", LD_MAP(1, queue), MOV_REG(2, 10), ADD(2, -4), CALL(88),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("peek, value past the stack", LD_MAP(1, queue), MOV_REG(2, 10), ADD(2, -4), CALL(89),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("BPF_LD_ABS, number for the context", MOV(6, 5), I(0x30, 0, 0, 0, 0), MOV(0, 0), EXIT());
    int writeonly = map(1, 4, 8, 1, 0x100); /* BPF_F_WRONLY_PROG */
    EXPLAINED_MAPS("atomic on the context", MOV(2, 1), I(0xdb, 1, 2, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("load-acquire of the context", I(0xdb, 2, 1, 0, 0x100), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pointer plus pointer", I(0x0f, 1, 10, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pointer times pointer", I(0x2f, 1, 10, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("frame pointer written", MOV(10, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("frame pointer added to", ADD(10, 8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("BPF_LD_ABS without the context", MOV(6, 0), I(0x30, 0, 0, 0, 0), EXIT());
    EXPLAINED_MAPS("stack pointer returned", I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(0, 10), EXIT());
    EXPLAINED_MAPS("map read below", LD_MAP(1, array), LDX_W(0, 1, -4), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("map written", LD_MAP(1, array), ST_W(1, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("stack write below", ST_DW(10, -520, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("stack write above", ST_DW(10, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("stack write across the top", ST_DW(10, -4, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("stack read below", LDX_DW(0, 10, -520), EXIT());
    EXPLAINED_MAPS("stack read above", LDX_DW(0, 10, 8), EXIT());
    EXPLAINED_MAPS("stack read through a copy", MOV_REG(2, 10), ADD(2, 8), LDX_DW(0, 2, 0), EXIT());
    EXPLAINED_MAPS("stack read at an index", CALL(7), I(0x57, 0, 0, 0, 15), MOV_REG(2, 10),
                   I(0x0f, 2, 0, 0, 0), LDX_DW(0, 2, 0), EXIT());
    EXPLAINED_MAPS("stack write at an index", CALL(7), I(0x57, 0, 0, 0, 15), MOV_REG(2, 10),
                   I(0x0f, 2, 0, 0, 0), ST_DW(2, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("stack read at an unbounded index", CALL(7), I(0xbc, 0, 0, 0, 0), MOV_REG(2, 10),
                   I(0x0f, 2, 0, 0, 0), LDX_DW(0, 2, 0), EXIT());
    EXPLAINED_MAPS("pointer spilled in part", STX_W(10, 1, -8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pointer filled in part", STX_DW(10, 1, -8), LDX_W(0, 10, -8), EXIT());
    EXPLAINED_MAPS("pointer filled across", STX_DW(10, 1, -8), ST_DW(10, -16, 0), LDX_DW(0, 10, -12), EXIT());
    EXPLAINED_MAPS("stack pointer into the caller", MOV_REG(1, 10), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
                   STX_DW(1, 10, -8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("context written", ST_W(1, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("context past its end", LDX_W(0, 1, 4096), EXIT());
    EXPLAINED_MAPS("context below", LDX_W(0, 1, -4), EXIT());
    EXPLAINED_MAPS("context moved below", ADD(1, -4), LDX_W(0, 1, 0), EXIT());
    EXPLAINED_MAPS("context at an index", MOV_REG(6, 1), CALL(7), I(0x57, 0, 0, 0, 4), I(0x0f, 6, 0, 0, 0),
                   LDX_W(0, 6, 0), EXIT());
    EXPLAINED_MAPS("value past the stack", ST_W(10, -4, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -4),
                   MOV_REG(3, 10), ADD(3, -4), MOV(4, 0), CALL(UPDATE), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("array popped", LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(POP), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("division by 0", MOV(0, 1), I(0x37, 0, 0, 0, 0), EXIT());
    EXPLAINED_MAPS("shift past 64", MOV(0, 1), I(0x67, 0, 0, 0, 64), EXIT());
    EXPLAINED_MAPS("a register past R10", MOV(11, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an unknown opcode", I(0xff, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a reserved field", I(0xb7, 0, 0, 1, 0), EXIT());
    EXPLAINED_MAPS("calls with too much stack", ST_DW(10, -512, 0), I(0x85, 0, 1, 0, 1), EXIT(),
                   ST_DW(10, -512, 0), I(0x85, 0, 1, 0, 1), EXIT(), ST_DW(10, -512, 0), I(0x85, 0, 1, 0, 1),
                   EXIT(), ST_DW(10, -512, 0), I(0x85, 0, 1, 0, 1), EXIT(), ST_DW(10, -512, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("a call out of the program", I(0x85, 0, 1, 0, 100), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("half a 64-bit constant", I(0x18, 0, 0, 0, 1), MOV(0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a 64-bit constant with an offset", I(0x18, 0, 0, 1, 1), I(0, 0, 0, 0, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("a 64-bit constant of an unknown kind", I(0x18, 0, 9, 0, 1), I(0, 0, 0, 0, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("a map of a bad descriptor", I(0x18, 1, 1, 0, 9999), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a value of a hash", I(0x18, 1, 2, 0, hash), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a value past the array", I(0x18, 1, 2, 0, array), I(0, 0, 0, 0, 100), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an address space cast", MOV_REG(2, 10), I(0xbf, 2, 2, 1, 5), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an address space cast without an arena", MOV_REG(2, 10), I(0xbf, 2, 2, 1, 1), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("may_goto with a number", I(0xe5, 0, 0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an unknown atomic operation", MOV(1, 1), ST_DW(10, -8, 1), I(0xdb, 10, 1, -8, 0x22),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an atomic operation on a byte", MOV(1, 1), ST_DW(10, -8, 1), I(0xd3, 10, 1, -8, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("an unknown helper", CALL(9999), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a tail call in a function", I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), LD_MAP(2, progs),
                   MOV(3, 0), CALL(12), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("BPF_LD_ABS in a function", MOV_REG(6, 1), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
                   MOV_REG(6, 1), I(0x30, 0, 0, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("too many frames", I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0),
                   EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
                   I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
                   I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(),
                   I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a byte off the stack's alignment", MOV(1, 1), I(0x7b, 10, 1, -7, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a program array read", LD_MAP(1, progs), LDX_W(0, 1, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a read-only value written", MOV_REG(9, 1), KEY4(readonly), CALL(LOOKUP), JEQ(0, 0, 1),
                   ST_DW(0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a write-only value read", MOV_REG(9, 1), KEY4(writeonly), CALL(LOOKUP), JEQ(0, 0, 1),
                   LDX_DW(0, 0, 0), MOV(0, 0), EXIT());
    /* Master explains the pair of a pointer and its size whatever is wrong
       with the memory, here a size that fits. */
    /* An array's element at a key in range is there, and a hash's may be null. */
    int readonly_array = map(2, 4, 8, 1, 0x80);
    EXPLAINED_MAPS("8 bytes loaded into a read-only value", MOV_REG(6, 1), KEY4(readonly_array),
                   CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(3, 0), MOV_REG(1, 6), MOV(2, 0), MOV(4, 8),
                   CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("8 bytes loaded into a hash's read-only value", MOV_REG(6, 1), KEY4(readonly),
                   CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(3, 0), MOV_REG(1, 6), MOV(2, 0), MOV(4, 8),
                   CALL(LOAD_BYTES), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("pop into a read-only value", KEY4(readonly), CALL(LOOKUP), JEQ(0, 0, 4), MOV_REG(2, 0),
                   LD_MAP(1, queue), CALL(POP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("push from a write-only value", KEY4(writeonly), CALL(LOOKUP), JEQ(0, 0, 5),
                   MOV_REG(2, 0), LD_MAP(1, queue), MOV(3, 0), CALL(PUSH), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("lookup by a key in a write-only value", KEY4(writeonly), CALL(LOOKUP), JEQ(0, 0, 4),
                   MOV_REG(2, 0), LD_MAP(1, array), CALL(LOOKUP), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer stored in a value", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 1),
                   STX_DW(0, 10, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer added to a value atomically", MOV_REG(9, 1), KEY4(hash), CALL(LOOKUP),
                   JEQ(0, 0, 1), I(0xdb, 0, 10, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("one load, two kinds of pointer", MOV_REG(6, 1), CALL(7), MOV_REG(2, 6), JEQ(0, 0, 2),
                   ST_DW(10, -8, 1), MOV_REG(2, 10), LDX_W(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("one load, the context and a value's stack", ST_DW(10, -8, 1), MOV_REG(6, 1), CALL(7),
                   MOV_REG(2, 6), JEQ(0, 0, 2), MOV_REG(2, 10), ADD(2, -8), LDX_W(0, 2, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("the stack at a far index", CALL(7), I(0x57, 0, 0, 0, 0x1ffffff8), MOV_REG(2, 10),
                   I(0x0f, 2, 0, 0, 0), I(0x0f, 2, 0, 0, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("the stack written at a far index", CALL(7), I(0x57, 0, 0, 0, 0x1ffffff8), MOV_REG(2, 10),
                   I(0x0f, 2, 0, 0, 0), ST_DW(2, -8, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("the stack read at an index past it", ST_DW(10, -8, 1), CALL(7), I(0x57, 0, 0, 0, 8),
                   MOV_REG(2, 10), ADD(2, -8), I(0x0f, 2, 0, 0, 0), LDX_DW(0, 2, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("the stack below its end, read", LDX_DW(0, 10, -2056), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("the stack below its end, written", ST_DW(10, -2056, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer negated", I(0x87, 1, 0, 0, 0), MOV(0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer shifted", I(0x67, 1, 0, 0, 1), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer's bytes swapped", I(0xdc, 1, 0, 0, 16), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer anded", MOV_REG(2, 10), I(0x57, 2, 0, 0, -8), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer compared with a pointer", MOV_REG(2, 10), I(0x1d, 1, 2, 0, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("a pointer taken from another", MOV_REG(2, 10), I(0x1f, 2, 1, 0, 0), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a pointer taken from one of its kind", MOV_REG(2, 10), I(0x1f, 2, 10, 0, 0), MOV(0, 0),
                   EXIT());
    EXPLAINED_MAPS("a pointer returned", MOV_REG(0, 1), EXIT());
    EXPLAINED_MAPS("a map returned", LD_MAP(0, hash), EXIT());
    EXPLAINED_MAPS("a pointer in the socket's mark", STX_DW(1, 10, 48), MOV(0, 0), EXIT());
    EXPLAINED_MAPS("the context stored through", MOV(2, 1), I(0x63, 1, 2, 48, 0), I(0x63, 1, 10, 48, 0),
                   MOV(0, 0), EXIT());
    EXPLAINED_MAPS("a write over a 0 whose high half was read", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV(7, 7), STX_DW(10, 7, -8), LDX_DW(5, 10, -8), LDX_W(0, 5, 0), EXIT());
    EXPLAINED_MAPS("a write over a 5 whose high half was read", MOV(6, 5), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV(7, 7), STX_DW(10, 7, -8), LDX_DW(5, 10, -8), LDX_W(0, 5, 0), EXIT());
    EXPLAINED_MAPS("a write over a 0 not read once ways met", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), CALL(7), JEQ(0, 1, 1), MOV(3, 1), MOV(7, 7), STX_DW(10, 7, -8), LDX_DW(5, 10, -8), LDX_W(0, 5, 0), EXIT());
    EXPLAINED_MAPS("a write over 4 bytes of 0, the other half read", I(0x62, 10, 0, -8, 0), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV(7, 7), I(0x63, 10, 7, -8, 0), LDX_W(5, 10, -8), LDX_W(0, 5, 0), EXIT());
    return 0;
}

/* A program's verdict at every step of the log that does not differ from
   one load to the next: the trace, the reason and what explains it, the
   stack and each function's share. */
static void referring(const char *name, const struct insn *insns, unsigned count, unsigned level) {
    struct prog_attr p = attr(insns, count);
    p.log_level = level;
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld", name, fd < 0 ? fd : 0);
    if (fd >= 0) close((int)fd);
    for (const char *line = log_text; *line;) {
        const char *end = strchr(line, '\n');
        int n = end ? (int)(end - line) : (int)strlen(line);
        /* The last line: what is after it was left by the trace of a program
           taken, and where it begins goes by the digits of the time. */
        if (!strncmp(line, "processed ", 10)) break;
        if (strncmp(line, "verification time ", 18))
            say("  |%.*s", n, line);
        line += n + (end != NULL);
    }
}
#define REFERRING(name, ...)                                    \
    do {                                                        \
        static const struct insn insns[] = {__VA_ARGS__};       \
        referring(name, insns, COUNT(insns), 1 | 4);            \
    } while (0)
#define FN(off) I(0x85, 0, 1, 0, off)
#define REF(dst, off) I(0x18, dst, 4, 0, off), I(0, 0, 0, 0, 0)

/* A program refused as it is rewritten: a jump of 32767 no longer reaches
   past a division that grows. Its function is called, or never come to,
   which leaves it out of the statistics. */
static void rewrite_refused(const char *name, struct insn known) {
    static struct insn insns[32800];
    const struct insn start[] = {MOV_REG(7, 1), MOV(6, 0), known, FN(32772), MOV_REG(1, 7),
                                 LDX_W(2, 1, 0), MOV(0, 1), I(0x15, 2, 0, 32767, 0),
                                 I(0x3f, 0, 2, 0, 0)};
    unsigned n = COUNT(start);
    memcpy(insns, start, sizeof start);
    while (n < 8 + 32767) insns[n++] = (struct insn)MOV(0, 1);
    insns[n++] = (struct insn)EXIT();
    insns[n++] = (struct insn)MOV(0, 0);
    insns[n++] = (struct insn)EXIT();
    referring(name, insns, n, 4);
}

/* Every row here must differ on an older kernel: the case is `latest`. */
static int case_references(void) {
    REFERRING("never used", REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("given to bpf_loop", MOV(1, 1), REF(2, 5), MOV(3, 0), MOV(4, 0), CALL(181), EXIT(), MOV(0, 0), EXIT());
    REFERRING("to the main program", REF(2, -1), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("to before the program", REF(2, -2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("to its own second half", REF(2, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("to past the end", REF(2, 5), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("its offset set", I(24, 2, 4, 1, 3), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("its second half's imm set", I(24, 2, 4, 0, 3), I(0, 0, 0, 0, 1), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("its second half's src set", I(24, 2, 4, 0, 3), I(0, 0, 1, 0, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("in R10", REF(10, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("on a way known never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("on a way known never taken, to the main program", MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT());
    REFERRING("on a way known never taken, called too", FN(6), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("on a way only the walk knows is not taken", CALL(7), MOV_REG(6, 0), I(0x5f, 6, 0, 0, 0), MOV(6, 0), MOV_REG(7, 10), JEQ(7, 0, 1), I(5, 0, 0, 2, 0), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a function that reads R9, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV_REG(0, 9), EXIT());
    REFERRING("a function that has an instruction no way comes to, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT(), EXIT());
    REFERRING("a function that falls through, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0));
    REFERRING("a function that jumps out of it, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), I(5, 0, 0, -3, 0), EXIT());
    REFERRING("a function that reads the packet, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), I(0x30, 0, 0, 0, 0), EXIT());
    REFERRING("a function that calls itself, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), FN(-1), EXIT());
    REFERRING("a function that refers to itself", REF(2, 3), MOV(0, 0), EXIT(), REF(2, -1), MOV(0, 0), EXIT());
    REFERRING("a function that refers to itself, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), REF(2, -1), MOV(0, 0), EXIT());
    REFERRING("a function that calls the main program, never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), FN(-7), EXIT());
    REFERRING("in a function called", FN(1), EXIT(), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("in a function called, never taken", FN(1), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("after a register never written", MOV_REG(3, 9), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("before a register never written", REF(2, 4), MOV_REG(3, 9), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("on the first way", CALL(7), JEQ(0, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("after a call past the end", FN(100), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("before an unknown opcode", REF(2, 4), I(0xff, 0, 0, 0, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a jump into its second half", CALL(7), JEQ(0, 0, 1), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a chain of references never taken, 4 functions of 512 bytes called, 0 in the main program", FN(5), FN(11), FN(17), FN(23), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a chain of references never taken, 4 functions of 512 bytes called, 8 in the main program", ST_DW(10, -8, 0), FN(5), FN(11), FN(17), FN(23), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a chain of references never taken, 16 frames", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a chain of references never taken, 17 frames", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("two functions in a circle of references never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -9), MOV(0, 0), EXIT());
    REFERRING("a chain of calls never taken, 4 functions of 512 bytes called, 0 in the main program", FN(5), FN(10), FN(15), FN(20), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a chain of calls never taken, 4 functions of 512 bytes called, 8 in the main program", ST_DW(10, -8, 0), FN(5), FN(10), FN(15), FN(20), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a chain of calls never taken, 16 frames", MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a chain of calls never taken, 17 frames", MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("two functions in a circle of calls never taken", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(-8), MOV(0, 0), EXIT());
    REFERRING("a circle of a reference and a call", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(-9), MOV(0, 0), EXIT());
    REFERRING("a circle of a call and a reference", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 1), FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -8), MOV(0, 0), EXIT());
    REFERRING("a circle come to by a call", FN(2), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -9), MOV(0, 0), EXIT());
    REFERRING("a circle come to from its second function", MOV(6, 0), JEQ(6, 0, 4), REF(2, 11), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -9), MOV(0, 0), EXIT());
    REFERRING("a circle that does not have the function come to first", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -9), MOV(0, 0), EXIT());
    REFERRING("two circles", MOV(6, 0), JEQ(6, 0, 4), REF(2, 5), REF(2, 9), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT());
    REFERRING("two circles, the later function's first", MOV(6, 0), JEQ(6, 0, 4), REF(2, 11), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT());
    REFERRING("a function that refers to itself after another", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 4), REF(2, 5), REF(2, -5), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a function that refers to itself, then to the main program", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 4), REF(2, -3), REF(2, -11), MOV(0, 0), EXIT());
    REFERRING("a chain too large, then a circle", ST_DW(10, -16, 0), FN(18), FN(24), FN(30), FN(36), FN(42), MOV(6, 0), JEQ(6, 0, 4), REF(2, 11), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a circle, then a chain too large", ST_DW(10, -16, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 8), FN(12), FN(18), FN(24), FN(30), FN(36), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a chain that is a circle past the stack's size", ST_DW(10, -16, 0), FN(4), FN(10), FN(16), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, -18), MOV(0, 0), EXIT());
    REFERRING("a function referred to twice", MOV(6, 0), JEQ(6, 0, 4), REF(2, 5), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("two ways to one function", MOV(6, 0), JEQ(6, 0, 4), REF(2, 5), REF(2, 9), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 9), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a function both called and referred to, 512 bytes each", ST_DW(10, -512, 0), FN(6), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("a function called that refers to one of 512 bytes called", FN(3), FN(9), MOV(0, 0), EXIT(), ST_DW(10, -256, 0), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), ST_DW(10, -512, 0), MOV(0, 0), EXIT());
    REFERRING("given to bpf_loop and called too", FN(8), MOV(1, 1), REF(2, 6), MOV(3, 0), MOV(4, 0), CALL(181), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a jump on what a way only the walk skips would set, 3", MOV(2, 3), CALL(7), MOV_REG(7, 10), JEQ(7, 0, 1), I(5, 0, 0, 2, 0), REF(2, 5), JEQ(2, 3, 1), MOV(4, 4), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a jump on what a way only the walk skips would set, 4", MOV(2, 4), CALL(7), MOV_REG(7, 10), JEQ(7, 0, 1), I(5, 0, 0, 2, 0), REF(2, 5), JEQ(2, 4, 1), MOV(4, 4), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("16 frames, the last referring to itself", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT());
    REFERRING("16 frames, the last referring to the main program", MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -93), MOV(0, 0), EXIT());
    REFERRING("a chain too long, then a circle", MOV(6, 0), JEQ(6, 0, 4), REF(2, 11), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a circle, then a chain too long", MOV(6, 0), JEQ(6, 0, 4), REF(2, 5), REF(2, 9), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, -3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(6, 0), JEQ(6, 0, 2), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("its offset set, to past the end", I(24, 2, 4, 1, 5), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("its offset set, to a function that falls through", I(24, 2, 4, 1, 3), I(0, 0, 0, 0, 0), MOV(0, 0), EXIT(), MOV(0, 0));
    REFERRING("where two ways meet, with a number nothing reads", MOV(3, 5), CALL(7), MOV(6, 5), I(0x15, 0, 0, 0, 0), REF(2, 3), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    REFERRING("a function called that calls itself, never taken", FN(2), MOV(0, 0), EXIT(), MOV(6, 0), I(0x15, 6, 0, 1, 0), FN(-3), MOV(0, 0), EXIT());
    REFERRING("a function called that calls itself, after a jump known", FN(2), MOV(0, 0), EXIT(), MOV(6, 0), I(0x15, 6, 0, 1, 0), MOV(6, 1), FN(-4), MOV(0, 0), EXIT());
    REFERRING("a function that calls itself, never called", MOV(6, 0), I(0x15, 6, 0, 1, 0), FN(2), MOV(0, 0), EXIT(), FN(-1), MOV(0, 0), EXIT());
    rewrite_refused("a rewrite refused, its function never come to", (struct insn)I(0x15, 6, 0, 1, 0));
    rewrite_refused("a rewrite refused, its function called", (struct insn)I(0x15, 6, 0, 0, 0));
    return 0;
}
#undef FN
#undef REF

/* `adds` additions to R0 between the instructions `before` and `after`, of
   a program refused in `after`. The log is shorter than the trace and keeps
   its end, which is the explanation. */
static void long_path(const char *name, unsigned adds, const struct insn *before, unsigned first,
                      const struct insn *after, unsigned last) {
    static struct insn insns[441600];
    memcpy(insns, before, first * sizeof *insns);
    for (unsigned k = 0; k < adds; k++) insns[first + k] = (struct insn)ADD(0, 1);
    memcpy(insns + first + adds, after, last * sizeof *insns);
    struct prog_attr p = attr(insns, first + adds + last);
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld, true size %u", name, fd < 0 ? fd : 0, p.log_true_size);
    if (fd >= 0) close((int)fd);
    explanation();
}
#define LONG_PATH(name, adds, first, ...)                                        \
    do {                                                                         \
        static const struct insn before[] = {first, MOV(0, 0)};                  \
        static const struct insn after[] = {__VA_ARGS__, EXIT()};                \
        long_path(name, adds, before, COUNT(before), after, COUNT(after));       \
    } while (0)
#define SET_AND_TAKEN MOV(3, 0), CALL(7)
/* Every row here must differ on an older kernel: the cases are `latest`. */
static int case_long_paths(void) {
    LONG_PATH("one event more than are kept", 441505, MOV(6, 0), LDX_W(0, 0, 0));
    LONG_PATH("a register never written", 441515, MOV(6, 0), MOV_REG(3, 9));
    LONG_PATH("a register a call took after them", 441515, MOV(3, 0), CALL(7), MOV_REG(2, 3));
    return 0;
}
static int case_long_paths_before(void) {
    LONG_PATH("a register a call took before them", 441515, SET_AND_TAKEN, MOV_REG(2, 3));
    LONG_PATH("a register never written, in a function called after them", 441515, MOV(6, 0),
              I(0x85, 0, 1, 0, 1), EXIT(), MOV_REG(3, 9));
    LONG_PATH("the same after 9 events", 9, MOV(6, 0), I(0x85, 0, 1, 0, 1), EXIT(), MOV_REG(3, 9));
    /* The call that took R3 is the caller's. */
    LONG_PATH("a register a call took, in a function called after 9 events", 9, MOV(3, 0), CALL(7),
              I(0x85, 0, 1, 0, 1), EXIT(), MOV_REG(2, 3));
    LONG_PATH("a register a call took after them, in a function called then", 441515, MOV(3, 0),
              CALL(7), I(0x85, 0, 1, 0, 1), EXIT(), MOV_REG(2, 3));
    return 0;
}
/* A branch after a change that is not kept, or that is. Three of the long
   ones, as the kernel takes seconds for each. */
static int case_long_paths_branches(void) {
#define UNKNOWN_BRANCH CALL(7), JEQ(0, 5, 1), MOV(7, 0)
#define CHANGED_BEFORE(name, adds)                                                               \
    LONG_PATH("a register changed before " name ", a branch", adds, MOV(6, 0), UNKNOWN_BRANCH,   \
              LDX_W(0, 6, 0));                                                                   \
    LONG_PATH("a register changed before " name ", a branch and a change", adds, MOV(6, 0),      \
              UNKNOWN_BRANCH, ADD(6, 1), LDX_W(0, 6, 0));                                        \
    LONG_PATH("a register changed before " name ", a change between branches", adds, MOV(6, 0),  \
              UNKNOWN_BRANCH, ADD(6, 1), UNKNOWN_BRANCH, LDX_W(0, 6, 0))
    CHANGED_BEFORE("9 events", 9);
    LONG_PATH("a register changed before 9 events, a branch and another value", 9, MOV(6, 0),
              UNKNOWN_BRANCH, MOV(6, 1), LDX_W(0, 6, 0));
    CHANGED_BEFORE("441515 events", 441515);
#undef CHANGED_BEFORE
#undef UNKNOWN_BRANCH
    return 0;
}
#undef LONG_PATH
#undef SET_AND_TAKEN

/* What the log has at level 1 before the explanation: each instruction of
   the refused path, and what the registers and slots hold after it. Of a
   program taken, the length it says. */
static void trace_of(const char *name, const struct insn *insns, unsigned count) {
    struct prog_attr p = attr(insns, count);
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld", name, fd < 0 ? fd : 0);
    if (fd >= 0) {
        close((int)fd);
        say("  true size %u", p.log_true_size);
        return;
    }
    const char *to = strstr(log_text, "\nVerification failed: ");
    for (const char *line = log_text; *line && (!to || line < to);) {
        const char *end = strchr(line, '\n');
        int n = end ? (int)(end - line) : (int)strlen(line);
        /* The counts of states are not compared. */
        if (!strncmp(line, "processed ", 10)) break;
        const char *address = strstr(line, " = 0x"), *held = strstr(line, "=map_");
        /* A map's instruction shows its address in the kernel, and the
           spaces after it make up its length. */
        if (strstr(line, ": (18) ") && address && held && held < line + n && address < held) {
            int before = (int)(address - line), rest = before + 3 + (int)strcspn(address + 3, ";");
            say("  %.*s = a map %.*s", before, line, n - rest, line + rest);
        } else {
            say("  %.*s", n, line);
        }
        line += n + (end != NULL);
    }
}
#define TRACE(name, ...)                     \
    do {                                     \
        struct insn insns[] = {__VA_ARGS__}; \
        trace_of(name, insns, COUNT(insns)); \
    } while (0)
/* The end of the trace of a program past a limit of the walk, whose start
   a log of this size has lost. */
static void trace_end(const char *name, const struct insn *insns, unsigned count) {
    static char end[512];
    struct prog_attr p = attr(insns, count);
    memset(end, 0, sizeof end);
    p.log_buf = (unsigned long)end;
    p.log_size = sizeof end;
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld", name, fd < 0 ? fd : 0);
    if (fd >= 0) close((int)fd);
    char *line = strchr(end, '\n');
    while (line && *++line) {
        char *next = strchr(line, '\n');
        int n = next ? (int)(next - line) : (int)strlen(line);
        /* The counts of states are not compared. */
        if (!strncmp(line, "processed ", 10)) break;
        say("  %.*s", n, line);
        line = next;
    }
}
/* The limit of instructions, met right after one that ended its line. Which
   one that is depends on the states kept, so it is one of many alike. */
static int case_limit(void) {
    static struct insn insns[400];
    unsigned n = 0;
    insns[n++] = (struct insn)CALL(7);
    insns[n++] = (struct insn)MOV_REG(8, 0);
    insns[n++] = (struct insn)MOV(6, 0);
    for (unsigned bit = 0; bit < 20; bit++) {
        insns[n++] = (struct insn)I(0x45, 8, 0, 1, 1 << bit);
        insns[n++] = (struct insn)I(0x47, 6, 0, 0, 1 << bit);
        for (unsigned k = 0; k < 16; k++) insns[n++] = (struct insn)I(0x05, 0, 0, 0, 0);
    }
    insns[n++] = (struct insn)I(0x25, 6, 0, 0, 0x7fffffff);
    insns[n++] = (struct insn)MOV(0, 0);
    insns[n++] = (struct insn)EXIT();
    static char end[512];
    struct prog_attr p = attr(insns, n);
    p.log_buf = (unsigned long)end;
    p.log_size = sizeof end;
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("too many instructions: %ld", fd < 0 ? fd : 0);
    if (fd >= 0) close((int)fd);
    char *reason = strstr(end, "BPF program");
    char *line = reason;
    /* The line before it, without the instruction's number. */
    while (line && line > end && strncmp(line, ": (", 3)) line--;
    say("%.*s", line ? (int)strcspn(reason, "\n") + (int)(reason - line) : 0, line ? line : "");
    return 0;
}
#define FN(off) I(0x85, 0, 1, 0, off)
static int case_trace(void) {
    int array = map(2, 4, 8, 1, 0), hash = map(1, 4, 8, 1, 0);
    TRACE("two numbers copied", CALL(7), MOV_REG(6, 0), CALL(7), MOV_REG(7, 0), MOV_REG(1, 6),
          MOV_REG(2, 7), STX_DW(10, 1, -8), STX_DW(10, 2, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("two numbers copied, a call between", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), CALL(7),
          MOV_REG(8, 0), STX_DW(10, 8, -8), JEQ(6, 3, 1), MOV(1, 1), ADD(7, 0), ADD(8, 0), ADD(6, 0),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy written over", CALL(7), MOV_REG(6, 0), MOV(6, 1), MOV_REG(7, 0), MOV_REG(8, 7),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the number copied written over", CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV_REG(7, 6),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to", CALL(7), MOV_REG(6, 0), ADD(6, 1), MOV_REG(7, 6), ADD(0, 2), MOV_REG(8, 0),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to twice", CALL(7), MOV_REG(6, 0), ADD(6, 1), ADD(6, 1), I(0x25, 0, 0, 1, 10),
          MOV_REG(7, 6), MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy taken from", CALL(7), MOV_REG(6, 0), ADD(6, -4), I(0x25, 0, 0, 1, 10), MOV_REG(7, 6),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy of 32 bits", CALL(7), I(0xbc, 6, 0, 0, 0), I(0xbc, 7, 6, 0, 0), I(0x04, 7, 0, 0, 1),
          MOV_REG(8, 7), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy of a small number", CALL(7), I(0x57, 0, 0, 0, 255), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies learned of", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), I(0x25, 6, 0, 1, 10), MOV(1, 1),
          MOV_REG(1, 7), MOV_REG(2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies known at once", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), JEQ(6, 5, 1), EXIT(),
          MOV_REG(1, 7), MOV_REG(2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies on the second way", CALL(7), MOV_REG(6, 0), JEQ(0, 5, 3), CALL(7), MOV_REG(7, 0), EXIT(),
          CALL(7), MOV_REG(8, 0), ADD(6, 1), ADD(8, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies in slots", CALL(7), STX_DW(10, 0, -8), LDX_DW(6, 10, -8), CALL(7), STX_DW(10, 0, -16),
          LDX_DW(7, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a small number in a slot", CALL(7), I(0x57, 0, 0, 0, 255), STX_DW(10, 0, -8), LDX_DW(6, 10, -8),
          LDX_W(7, 10, -8), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("numbers in half slots", CALL(7), STX_W(10, 0, -8), STX_W(10, 0, -4), LDX_W(6, 10, -8),
          LDX_W(7, 10, -4), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("small numbers in half slots", CALL(7), I(0x57, 0, 0, 0, 255), STX_W(10, 0, -8),
          STX_W(10, 0, -4), LDX_W(6, 10, -8), LDX_W(7, 10, -4), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number of 16 bits in a slot", CALL(7), I(0x57, 0, 0, 0, 255), I(0x6b, 10, 0, -8, 0),
          I(0x69, 6, 10, -8, 0), LDX_B(7, 10, -8), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a register extended", CALL(7), I(0xbf, 6, 0, 8, 0), I(0xbf, 7, 0, 16, 0), I(0xbf, 8, 0, 32, 0),
          I(0xbc, 1, 0, 8, 0), I(0xbc, 2, 0, 16, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a small register extended", CALL(7), I(0x57, 0, 0, 0, 63), I(0xbf, 6, 0, 8, 0),
          I(0xbc, 7, 0, 8, 0), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number of the context copied", LDX_W(6, 1, 0), MOV_REG(7, 6), LDX_W(8, 1, 8), MOV_REG(2, 8),
          MOV_REG(3, 7), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("two unknown compared", CALL(7), MOV_REG(6, 0), CALL(7), I(0x1d, 0, 6, 1, 0), MOV(1, 1),
          MOV_REG(7, 0), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a small one compared with another", CALL(7), MOV_REG(6, 0), I(0x57, 6, 0, 0, 15), CALL(7),
          I(0x2d, 6, 0, 1, 0), MOV(1, 1), MOV_REG(7, 0), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("two numbers added", CALL(7), MOV_REG(6, 0), CALL(7), MOV_REG(7, 0), I(0x0f, 6, 7, 0, 0),
          MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("two lookups", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), KEY4(array), CALL(LOOKUP),
          MOV_REG(7, 0), JEQ(6, 0, 3), JEQ(7, 0, 2), MOV_REG(1, 6), MOV_REG(2, 7), ADD(6, 0), ADD(7, 0),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup's copies", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), STX_DW(10, 0, -16), JEQ(6, 0, 3),
          MOV_REG(1, 0), LDX_DW(2, 10, -16), LDX_DW(3, 1, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number and a lookup", CALL(7), MOV_REG(7, 0), MOV_REG(8, 0), KEY4(array), CALL(LOOKUP),
          MOV_REG(6, 0), JEQ(0, 0, 2), ADD(7, 0), MOV_REG(1, 0), ADD(8, 0), LDX_W(0, 9, 0), MOV(0, 0),
          EXIT());
    TRACE("a lookup of a hash", KEY4(hash), CALL(LOOKUP), JEQ(0, 0, 2), MOV_REG(6, 0), LDX_DW(7, 6, 0),
          MOV_REG(8, 7), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a value at an index", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 5), MOV_REG(6, 0), CALL(7),
          I(0x57, 0, 0, 0, 4), I(0x0f, 6, 0, 0, 0), LDX_W(7, 6, 0), MOV_REG(8, 6), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("a value moved", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 2), ADD(0, 4), LDX_W(7, 0, 0),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a null value on the second way", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), I(0x55, 0, 0, 2, 0),
          MOV(7, 1), EXIT(), MOV_REG(1, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a map's value by its address", I(0x18, 6, 2, 0, array), I(0, 0, 0, 0, 4), LDX_W(7, 6, 0),
          MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("8 bits of the stack or the context", ST_DW(10, -8, 1), MOV_REG(6, 1), CALL(7), MOV_REG(2, 6),
          JEQ(0, 0, 2), MOV_REG(2, 10), ADD(2, -8), LDX_B(0, 2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("16 bits of the stack or the context", ST_DW(10, -8, 1), MOV_REG(6, 1), CALL(7), MOV_REG(2, 6),
          JEQ(0, 0, 2), MOV_REG(2, 10), ADD(2, -8), LDX_H(0, 2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("32 bits of the stack or the context", ST_DW(10, -8, 1), MOV_REG(6, 1), CALL(7), MOV_REG(2, 6),
          JEQ(0, 0, 2), MOV_REG(2, 10), ADD(2, -8), LDX_W(0, 2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("32 bits of one of two slots", ST_DW(10, -8, 1), ST_DW(10, -16, 2), MOV_REG(2, 10), ADD(2, -8),
          CALL(7), JEQ(0, 0, 1), MOV(3, 1), MOV_REG(2, 10), ADD(2, -8), JEQ(0, 1, 2), MOV_REG(2, 10),
          ADD(2, -16), LDX_W(3, 2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("32 bits of one of two slots, by R6", ST_DW(10, -8, 1), ST_DW(10, -16, 2), MOV_REG(6, 10),
          ADD(6, -8), CALL(7), JEQ(0, 0, 2), MOV_REG(6, 10), ADD(6, -16), LDX_W(3, 6, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("32 bits of a slot or of a value", ST_DW(10, -16, 1), KEY4(array), CALL(LOOKUP), JEQ(0, 0, 5),
          MOV_REG(6, 0), CALL(7), JEQ(0, 0, 2), MOV_REG(6, 10), ADD(6, -16), LDX_W(3, 6, 0),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("zeros in a slot", ST_W(10, -8, 0), ST_B(10, -3, 0), ST_B(10, -1, 7), LDX_W(6, 10, -8),
          LDX_B(7, 10, -3), LDX_B(8, 10, -1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("halves of a slot written", ST_W(10, -8, 5), ST_W(10, -4, 6), LDX_DW(6, 10, -8),
          LDX_W(7, 10, -8), LDX_W(8, 10, -4), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a pointer in a slot, partly written over", STX_DW(10, 1, -8), ST_B(10, -8, 1), LDX_B(6, 10, -8),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number in a slot, partly written over", ST_DW(10, -8, 5), ST_B(10, -8, 1), LDX_DW(6, 10, -8),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a large number in a slot", ST_DW(10, -8, -1), ST_W(10, -16, -1), ST_B(10, -24, -1),
          LDX_DW(6, 10, -8), LDX_W(7, 10, -16), LDX_B(8, 10, -24), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the frame pointer in a slot", STX_DW(10, 10, -8), LDX_DW(6, 10, -8), MOV_REG(7, 6), ADD(7, -16),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a helper writes a slot", MOV_REG(6, 1), ST_DW(10, -8, 5), MOV(2, 0), MOV_REG(3, 10), ADD(3, -8),
          MOV(4, 4), CALL(26), LDX_W(7, 10, -8), LDX_W(8, 10, -4), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a helper writes two slots", MOV_REG(6, 1), MOV(2, 0), MOV_REG(3, 10), ADD(3, -16), MOV(4, 16),
          CALL(26), LDX_DW(7, 10, -8), LDX_DW(8, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a helper reads a part of a slot", ST_DW(10, -8, 0), LD_MAP(1, array), MOV_REG(2, 10),
          ADD(2, -8), CALL(LOOKUP), MOV(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an atomic add to a slot", ST_DW(10, -8, 5), MOV(6, 1), I(0xdb, 10, 6, -8, 0),
          I(0xdb, 10, 6, -8, 1), LDX_DW(7, 10, -8), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an exchange with a slot", ST_DW(10, -8, 5), MOV(6, 1), I(0xdb, 10, 6, -8, 0xe1), MOV(0, 1),
          I(0xdb, 10, 6, -8, 0xf1), I(0xc3, 10, 6, -8, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a load-acquire and a store-release", ST_DW(10, -8, 5), I(0xdb, 6, 10, -8, 0x100),
          I(0xdb, 10, 6, -16, 0x110), LDX_DW(7, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a value added to", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 3), MOV(6, 1), I(0xdb, 0, 6, 0, 0),
          I(0xdb, 0, 6, 0, 1), MOV_REG(7, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("bytes swapped", CALL(7), MOV_REG(6, 0), I(0xdc, 6, 0, 0, 16), MOV_REG(7, 0),
          I(0xd4, 7, 0, 0, 32), I(0xd7, 0, 0, 0, 64), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("numbers known", MOV(1, -1), I(0xb4, 2, 0, 0, -1), MOV(3, 0x7fffffff), LD64(4, 0x123456789),
          LD64(5, -2147483649), MOV(6, 65535), MOV(7, 65536), LD64(8, 0x7fffffffffffffff), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("numbers known, their halves", MOV(1, -1), I(0x04, 1, 0, 0, 0), LD64(2, 0x100000001),
          I(0xbc, 3, 2, 0, 0), I(0x84, 2, 0, 0, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a function given a number's copies", CALL(7), MOV_REG(6, 0), MOV_REG(1, 0), MOV_REG(2, 6),
          FN(3), LDX_W(0, 9, 0), MOV(0, 0), EXIT(), MOV_REG(3, 1), MOV_REG(4, 2), MOV_REG(0, 3), EXIT());
    TRACE("a function in a function", MOV(6, 1), MOV(1, 2), FN(3), LDX_W(0, 9, 0), MOV(0, 0), EXIT(),
          MOV(6, 3), ADD(1, 1), FN(3), I(0x0f, 0, 6, 0, 0), EXIT(), MOV(0, 0), MOV_REG(0, 1), ADD(0, 1),
          EXIT());
    TRACE("a function called twice", MOV(1, 2), FN(5), MOV_REG(6, 0), MOV(1, 3), FN(2), LDX_W(0, 9, 0),
          EXIT(), MOV_REG(0, 1), EXIT());
    TRACE("a function given a slot of each frame", ST_DW(10, -8, 5), MOV_REG(1, 10), ADD(1, -8), FN(3),
          LDX_DW(6, 10, -8), LDX_W(0, 9, 0), EXIT(), ST_DW(10, -8, 6), MOV_REG(2, 10), ADD(2, -8), FN(1),
          EXIT(), LDX_DW(3, 1, 0), LDX_DW(4, 2, 0), ST_DW(1, 0, 7), ST_DW(2, 0, 8), MOV(0, 0), EXIT());
    TRACE("a function that branches, the second way", MOV(6, 1), FN(3), LDX_W(0, 9, 0), MOV(0, 0), EXIT(),
          CALL(7), MOV_REG(7, 0), JEQ(0, 0, 2), MOV(0, 1), EXIT(), MOV(0, 2), LDX_W(0, 9, 0), EXIT());
    TRACE("a function returns a number of two", FN(3), MOV_REG(6, 0), LDX_W(0, 9, 0), EXIT(), CALL(7),
          I(0x57, 0, 0, 0, 3), MOV_REG(6, 0), EXIT());
    TRACE("a function given a lookup", KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), MOV_REG(1, 0), FN(3),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT(), JEQ(1, 0, 1), LDX_DW(2, 1, 0), MOV(0, 0), EXIT());
    TRACE("a function given what it does not read", MOV(1, 1), MOV(2, 2), MOV(3, 3), MOV(6, 6), MOV(7, 7),
          FN(4), MOV_REG(0, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT(), MOV_REG(0, 2), EXIT());
    TRACE("packet loads", MOV_REG(6, 1), MOV(7, 1), I(0x20, 0, 0, 0, 0), MOV_REG(8, 0),
          I(0x30, 0, 0, 0, 0), I(0x48, 0, 7, 0, 0), MOV_REG(1, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("taken, two ways that never meet", CALL(7), JEQ(0, 0, 3), MOV(0, 1), MOV(0, 2), EXIT(),
          MOV(0, 0), EXIT());
    TRACE("taken, three ways", CALL(7), MOV_REG(6, 0), JEQ(0, 0, 4), JEQ(6, 1, 1), EXIT(), MOV(0, 0),
          EXIT(), MOV(0, 3), ADD(0, 1), EXIT());
    TRACE("taken, a function", MOV(1, 2), FN(2), ADD(0, 1), EXIT(), MOV_REG(0, 1), EXIT());
    TRACE("taken, a lookup", KEY4(array), CALL(LOOKUP), JEQ(0, 0, 1), LDX_DW(0, 0, 0), MOV(0, 0), EXIT());
    TRACE("taken, one way walked again", CALL(7), MOV(6, 1), JEQ(0, 0, 1), MOV(6, 1), MOV_REG(0, 6),
          ADD(0, 1), ADD(0, 1), EXIT());
    TRACE("a copy of 32 bits compared with its number", I(0xbf, 6, 1, 0, 0), I(0xb7, 0, 0, 0, 0),
          I(0x79, 2, 10, -8, 0), I(0xbc, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0xb7, 5, 0, 0, 50),
          I(0x2d, 3, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x76, 4, 0, 1, -1), I(0x5, 0, 0, 1, 0),
          I(0x95, 0, 0, 0, 0), I(0x15, 2, 0, 1, 99), I(0x95, 0, 0, 0, 0), I(0x71, 3, 2, 0, 0),
          I(0x95, 0, 0, 0, 0));
    TRACE("a copy of 32 bits taken from, compared", I(0xbf, 6, 1, 0, 0), I(0xb7, 0, 0, 0, 0),
          I(0x79, 2, 10, -8, 0), I(0xbc, 3, 2, 0, 0), I(0x14, 3, 0, 0, 100), I(0xbc, 4, 3, 0, 0),
          I(0x17, 4, 0, 0, 100), I(0x17, 4, 0, 0, 1), I(0xbf, 5, 2, 0, 0), I(0x65, 5, 0, 1, 0),
          I(0x5, 0, 0, 1, 0), I(0x95, 0, 0, 0, 0), I(0xad, 2, 3, 1, 0), I(0x95, 0, 0, 0, 0),
          I(0x25, 5, 0, 1, 101), I(0x95, 0, 0, 0, 0), I(0x71, 3, 5, 0, 0), I(0x95, 0, 0, 0, 0));
    TRACE("an ID alone, no jump before", MOV_REG(8, 1), LDX_W(0, 1, 0), MOV_REG(6, 0), MOV(0, 1),
          MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), LDX_W(3, 8, 0), JEQ(3, 5, 1), MOV(2, 1),
          MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, one jump before", MOV_REG(8, 1), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), LDX_W(3, 8, 0), JEQ(3, 5, 1), MOV(2, 1),
          MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, two jumps before", MOV_REG(8, 1), CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1),
          MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), LDX_W(3, 8, 0), JEQ(3, 5, 1), MOV(2, 1),
          MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, three jumps before", MOV_REG(8, 1), CALL(7), CALL(7), CALL(7), MOV_REG(6, 0),
          MOV(0, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), LDX_W(3, 8, 0), JEQ(3, 5, 1),
          MOV(2, 1), MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, 2 instructions between", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), JEQ(6, 5, 0),
          MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, 3 instructions between", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          JEQ(6, 5, 0), MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, 4 instructions between", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          MOV(2, 1), JEQ(6, 5, 0), MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, 5 instructions between", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          MOV(2, 1), MOV(2, 1), JEQ(6, 5, 0), MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, then two states kept", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), JEQ(6, 5, 1), MOV(2, 1), MOV_REG(7, 6), CALL(7),
          MOV_REG(8, 7), MOV(7, 1), MOV(6, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1),
          JEQ(8, 5, 1), MOV(2, 1), ADD(8, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("an ID alone, a call where it is kept", CALL(7), CALL(7), MOV_REG(6, 0), MOV(0, 1), MOV(2, 1),
          MOV(2, 1), MOV(2, 1), MOV(2, 1), MOV(2, 1), CALL(7), MOV_REG(7, 6), ADD(6, 1), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("a store to a slot or the context, the second way", ST_DW(10, -8, 1), MOV_REG(6, 1), CALL(7),
          MOV_REG(2, 6), JEQ(0, 0, 2), MOV_REG(2, 10), ADD(2, -8), ST_DW(2, 0, 2), LDX_DW(3, 10, -8),
          MOV(0, 0), EXIT());
    TRACE("a store to one of two slots, the second way", ST_DW(10, -8, 1), ST_DW(10, -16, 2),
          MOV_REG(2, 10), ADD(2, -8), MOV_REG(6, 2), CALL(7), MOV_REG(2, 6), JEQ(0, 0, 2), MOV_REG(2, 10),
          ADD(2, -16), JEQ(0, 0, 2), MOV(0, 0), EXIT(), ST_DW(2, 0, 2), LDX_DW(3, 10, -8),
          LDX_DW(4, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a store to a slot or a value, the second way", ST_DW(10, -16, 1), KEY4(array), CALL(LOOKUP),
          JEQ(0, 0, 9), MOV_REG(6, 0), CALL(7), JEQ(0, 0, 3), MOV_REG(6, 10), ADD(6, -16), JEQ(0, 1, 2),
          ST_DW(6, 0, 2), LDX_DW(3, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a low half ored high", CALL(7), I(0x44, 0, 0, 0, -268435456), MOV_REG(6, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("a number ored high", CALL(7), I(0x47, 0, 0, 0, -268435456), MOV_REG(6, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("a low half at least far below 0", CALL(7), I(0xc6, 0, 0, 1, -100000), I(0x66, 0, 0, 1, -40000),
          MOV_REG(6, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number far below 0", CALL(7), I(0xc5, 0, 0, 1, -100000), I(0x65, 0, 0, 1, -40000),
          MOV_REG(6, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies, one of 32 bits", CALL(7), MOV_REG(6, 0), I(0xbc, 7, 0, 0, 0), MOV_REG(8, 7),
          MOV_REG(1, 0), I(0xbf, 2, 0, 8, 0), MOV_REG(3, 2), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies, one in a half slot", CALL(7), MOV_REG(6, 0), STX_W(10, 0, -8), LDX_W(7, 10, -8),
          MOV_REG(8, 7), LDX_B(1, 10, -8), MOV_REG(2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to, then 32 bits of it", CALL(7), MOV_REG(6, 0), ADD(6, 1), I(0xbc, 7, 6, 0, 0),
          MOV_REG(8, 7), MOV_REG(1, 6), MOV_REG(2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to, then its half in a slot", CALL(7), MOV_REG(6, 0), ADD(6, 1), STX_W(10, 6, -8),
          LDX_W(7, 10, -8), MOV_REG(1, 6), MOV_REG(2, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to in 32 bits", CALL(7), MOV_REG(6, 0), I(0x04, 6, 0, 0, 1), MOV_REG(7, 6),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a small copy added to in 32 bits", CALL(7), I(0x57, 0, 0, 0, 255), MOV_REG(6, 0),
          I(0x04, 6, 0, 0, 1), I(0x25, 0, 0, 1, 10), MOV_REG(7, 6), MOV_REG(8, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("a copy added to itself", CALL(7), MOV_REG(6, 0), I(0x0f, 6, 6, 0, 0), MOV_REG(7, 6),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to by a number", CALL(7), MOV_REG(6, 0), CALL(7), I(0x0f, 6, 0, 0, 0),
          MOV_REG(7, 6), MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy added to and in a slot", CALL(7), MOV_REG(6, 0), ADD(6, 1), STX_DW(10, 6, -8),
          LDX_DW(7, 10, -8), MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a copy taken less, in 32 bits", CALL(7), I(0x57, 0, 0, 0, 255), MOV_REG(6, 0),
          I(0x14, 6, 0, 0, 1), I(0x25, 0, 0, 1, 10), MOV_REG(7, 6), MOV_REG(8, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("five copies learned of", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0), MOV_REG(4, 0),
          I(0x25, 0, 0, 1, 10), MOV_REG(9, 1), MOV_REG(9, 2), MOV_REG(9, 3), MOV_REG(9, 4), MOV(9, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("seven copies learned of", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0), MOV_REG(4, 0),
          MOV_REG(5, 0), MOV_REG(6, 0), I(0x25, 0, 0, 1, 10), MOV_REG(9, 1), MOV_REG(9, 2), MOV_REG(9, 3),
          MOV_REG(9, 4), MOV_REG(9, 5), MOV_REG(9, 6), MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("seven copies, the last compared", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0),
          MOV_REG(4, 0), MOV_REG(5, 0), MOV_REG(6, 0), I(0x25, 6, 0, 1, 10), MOV_REG(9, 1), MOV_REG(9, 2),
          MOV_REG(9, 3), MOV_REG(9, 4), MOV_REG(9, 5), MOV_REG(9, 6), MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0),
          EXIT());
    TRACE("three copies compared with three", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), LDX_DW(1, 10, -8),
          MOV_REG(2, 1), MOV_REG(3, 1), I(0x2d, 1, 0, 1, 0), MOV_REG(9, 1), MOV_REG(9, 2), MOV_REG(9, 3),
          MOV_REG(9, 6), MOV_REG(9, 7), MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("copies compared with each other", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), I(0x2d, 6, 7, 1, 0),
          MOV(1, 1), MOV_REG(1, 6), MOV_REG(2, 7), MOV_REG(3, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("four copies compared with each other", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0),
          MOV_REG(4, 0), I(0x2d, 1, 2, 1, 0), MOV_REG(9, 1), MOV_REG(9, 2), MOV_REG(9, 3), MOV_REG(9, 4),
          MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT());

    /* A jump on a number, or on its low half, and the way taken. */
    static const struct {
        const char *is;
        unsigned char code;
    } jumps[] = {{"above", 0x25},          {"at least", 0x35},          {"below", 0xa5},
                 {"at most", 0xb5},        {"above, signed", 0x65},     {"at least, signed", 0x75},
                 {"below, signed", 0xc5},  {"at most, signed", 0xd5},   {"with bits of", 0x45},
                 {"other than", 0x55}};
    char name[80];
    for (unsigned i = 0; i < COUNT(jumps); i++) {
        unsigned char code = jumps[i].code;
        snprintf(name, sizeof name, "a number %s 10", jumps[i].is);
        TRACE(name, CALL(7), MOV_REG(6, 0), I(code, 6, 0, 1, 10), MOV(1, 1), MOV_REG(7, 6), LDX_W(0, 9, 0),
              MOV(0, 0), EXIT());
        snprintf(name, sizeof name, "a number %s 10, the way on", jumps[i].is);
        TRACE(name, CALL(7), MOV_REG(6, 0), I(code, 6, 0, 1, 10), EXIT(), MOV_REG(7, 6), LDX_W(0, 9, 0),
              MOV(0, 0), EXIT());
        snprintf(name, sizeof name, "a number %s -3", jumps[i].is);
        TRACE(name, CALL(7), MOV_REG(6, 0), I(code, 6, 0, 1, -3), EXIT(), MOV_REG(7, 6), LDX_W(0, 9, 0),
              MOV(0, 0), EXIT());
        snprintf(name, sizeof name, "a low half %s -3", jumps[i].is);
        TRACE(name, CALL(7), MOV_REG(6, 0), I(code + 1, 6, 0, 1, -3), EXIT(), MOV_REG(7, 6),
              LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    }

    /* Arithmetic on a small number, on any, and on a low half. */
    static const struct {
        const char *is;
        unsigned char code;
        int imm;
    } sums[] = {{"anded", 0x57, -16},     {"ored", 0x47, 3},          {"shifted left", 0x67, 3},
                {"shifted right", 0x77, 3}, {"shifted right, signed", 0xc7, 3}, {"negated", 0x87, 0},
                {"multiplied", 0x27, 3},  {"divided", 0x37, 3},       {"its rest", 0x97, 3},
                {"xored", 0xa7, 5},       {"subtracted from", 0x17, 3}};
    for (unsigned i = 0; i < COUNT(sums); i++) {
        unsigned char code = sums[i].code;
        int imm = sums[i].imm;
        snprintf(name, sizeof name, "a small number %s", sums[i].is);
        TRACE(name, CALL(7), I(0x57, 0, 0, 0, 63), I(code, 0, 0, 0, imm), MOV_REG(6, 0), LDX_W(0, 9, 0),
              MOV(0, 0), EXIT());
        snprintf(name, sizeof name, "a number %s", sums[i].is);
        TRACE(name, CALL(7), I(code, 0, 0, 0, imm), MOV_REG(6, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
        snprintf(name, sizeof name, "a low half %s", sums[i].is);
        TRACE(name, CALL(7), I(code - 3, 0, 0, 0, imm), MOV_REG(6, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    }
    TRACE("zeros read at an index", ST_W(10, -4, 0), ST_DW(10, -16, 0), CALL(7), I(0x57, 0, 0, 0, 7),
          ADD(0, 7), MOV_REG(2, 10), ADD(2, -16), I(0x0f, 2, 0, 0, 0), LDX_B(3, 2, 0), LDX_W(4, 10, -4),
          LDX_DW(5, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("zeros all through read at an index", ST_DW(10, -8, 0), ST_DW(10, -16, 0), CALL(7),
          I(0x57, 0, 0, 0, 8), MOV_REG(2, 10), ADD(2, -16), I(0x0f, 2, 0, 0, 0), LDX_B(3, 2, 0),
          LDX_DW(4, 10, -8), LDX_DW(5, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("zeros of bytes read at an index", ST_B(10, -1, 0), ST_B(10, -2, 0), ST_B(10, -9, 0),
          ST_B(10, -10, 7), CALL(7), I(0x57, 0, 0, 0, 8), MOV_REG(2, 10), ADD(2, -16), I(0x0f, 2, 0, 0, 0),
          LDX_B(3, 2, 6), LDX_B(4, 10, -2), LDX_B(5, 10, -10), LDX_B(6, 10, -1), LDX_W(0, 9, 0), MOV(0, 0),
          EXIT());
    TRACE("numbers read at an index", ST_DW(10, -8, 5), ST_DW(10, -16, 6), CALL(7), I(0x57, 0, 0, 0, 8),
          MOV_REG(2, 10), ADD(2, -16), I(0x0f, 2, 0, 0, 0), LDX_DW(3, 2, 0), LDX_DW(4, 10, -8),
          LDX_DW(5, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a slot of zeros, one of nothing, read at an index", ST_DW(10, -16, 0), CALL(7),
          I(0x57, 0, 0, 0, 8), MOV_REG(2, 10), ADD(2, -16), I(0x0f, 2, 0, 0, 0), LDX_DW(3, 2, 0),
          LDX_DW(4, 10, -16), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a caller's copies, two read after", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), MOV_REG(8, 0),
          MOV_REG(9, 0), MOV_REG(1, 0), MOV_REG(2, 0), FN(6), MOV_REG(1, 6), MOV_REG(2, 7), MOV(9, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT(), MOV_REG(3, 1), I(0x25, 2, 0, 1, 10), MOV(5, 1), MOV_REG(4, 1),
          MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("a caller's copies, all read after", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), MOV_REG(8, 0),
          MOV_REG(9, 0), MOV_REG(1, 0), MOV_REG(2, 0), FN(8), MOV_REG(1, 6), MOV_REG(2, 7), MOV_REG(3, 8),
          MOV_REG(4, 9), MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT(), MOV_REG(3, 1), I(0x25, 2, 0, 1, 10),
          MOV(5, 1), MOV_REG(4, 1), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("a caller's copies in slots, none read after", CALL(7), STX_DW(10, 0, -8), STX_DW(10, 0, -16),
          STX_DW(10, 0, -24), MOV_REG(6, 0), MOV_REG(7, 0), MOV_REG(8, 0), MOV_REG(9, 0), MOV_REG(1, 0),
          MOV_REG(2, 0), FN(6), MOV_REG(1, 6), MOV_REG(2, 7), MOV(9, 1), LDX_W(0, 9, 0), MOV(0, 0), EXIT(),
          MOV_REG(3, 1), I(0x25, 2, 0, 1, 10), MOV(5, 1), MOV_REG(4, 1), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("the context equal to itself", MOV_REG(6, 1), I(0x1d, 1, 1, 1, 0), MOV(7, 1), MOV(8, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup equal to itself", KEY4(array), CALL(LOOKUP), I(0x1d, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number equal to itself, its low half", CALL(7), MOV_REG(6, 0), I(0x1e, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the context other than itself", MOV_REG(6, 1), I(0x5d, 1, 1, 1, 0), MOV(7, 1), MOV(8, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup other than itself", KEY4(array), CALL(LOOKUP), I(0x5d, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number other than itself, its low half", CALL(7), MOV_REG(6, 0), I(0x5e, 0, 0, 1, 0),
          MOV(7, 1), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the context above itself", MOV_REG(6, 1), I(0x2d, 1, 1, 1, 0), MOV(7, 1), MOV(8, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup above itself", KEY4(array), CALL(LOOKUP), I(0x2d, 0, 0, 1, 0), MOV(7, 1), MOV_REG(8, 0),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number above itself, its low half", CALL(7), MOV_REG(6, 0), I(0x2e, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the context at most itself", MOV_REG(6, 1), I(0xbd, 1, 1, 1, 0), MOV(7, 1), MOV(8, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup at most itself", KEY4(array), CALL(LOOKUP), I(0xbd, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number at most itself, its low half", CALL(7), MOV_REG(6, 0), I(0xbe, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("the context with bits of itself", MOV_REG(6, 1), I(0x4d, 1, 1, 1, 0), MOV(7, 1), MOV(8, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a lookup with bits of itself", KEY4(array), CALL(LOOKUP), I(0x4d, 0, 0, 1, 0), MOV(7, 1),
          MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number with bits of itself, its low half", CALL(7), MOV_REG(6, 0), I(0x4e, 0, 0, 1, 0),
          MOV(7, 1), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number not 0 with bits of itself", CALL(7), I(0x47, 0, 0, 0, 1), MOV_REG(6, 0),
          I(0x4d, 0, 0, 1, 0), MOV(7, 1), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number below 0 with bits of itself", CALL(7), I(0x47, 0, 0, 0, -8), MOV_REG(6, 0),
          I(0x4e, 0, 0, 1, 0), MOV(7, 1), MOV_REG(8, 6), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a number other than 0 with bits of itself", CALL(7), I(0x15, 0, 0, 1, 0), I(0x4d, 0, 0, 1, 0),
          MOV(7, 1), MOV_REG(8, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("six copies, one compared with itself", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0),
          MOV_REG(4, 0), MOV_REG(5, 0), MOV_REG(6, 0), I(0xbd, 1, 1, 1, 0), MOV(7, 1), MOV_REG(9, 1),
          MOV_REG(9, 2), MOV_REG(9, 3), MOV_REG(9, 4), MOV_REG(9, 5), MOV_REG(9, 6), MOV(9, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("six copies, one with bits of itself", CALL(7), MOV_REG(1, 0), MOV_REG(2, 0), MOV_REG(3, 0),
          MOV_REG(4, 0), MOV_REG(5, 0), MOV_REG(6, 0), I(0x4d, 1, 1, 1, 0), MOV(7, 1), MOV_REG(9, 1),
          MOV_REG(9, 2), MOV_REG(9, 3), MOV_REG(9, 4), MOV_REG(9, 5), MOV_REG(9, 6), MOV(9, 1),
          LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("three copies, one with bits of itself", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0),
          I(0x4d, 6, 6, 1, 0), MOV(1, 1), MOV_REG(1, 6), MOV_REG(2, 7), MOV_REG(3, 0), LDX_W(0, 9, 0),
          MOV(0, 0), EXIT());
    TRACE("three copies, one with some bits", CALL(7), MOV_REG(6, 0), MOV_REG(7, 0), I(0x45, 6, 0, 1, 95),
          MOV(1, 1), MOV_REG(1, 6), MOV_REG(2, 7), MOV_REG(3, 0), LDX_W(0, 9, 0), MOV(0, 0), EXIT());
    TRACE("a pointer added to a slot", MOV_REG(6, 1), ST_DW(10, -8, 1), ST_DW(10, -16, 0), MOV_REG(9, 10),
          MOV_REG(7, 10), MOV_REG(0, 10), I(0xc3, 9, 7, -8, 1), I(0x25, 7, 0, 1, -1), LDX_B(3, 7, 0),
          MOV(0, 0), EXIT());
    TRACE("a pointer anded with a slot", MOV_REG(6, 1), ST_DW(10, -8, 1), ST_DW(10, -16, 0), MOV_REG(9, 10),
          MOV_REG(7, 9), MOV_REG(0, 10), I(0xc3, 9, 7, -12, 81), I(0x55, 7, 0, 1, 1), LDX_B(3, 7, 0),
          MOV(0, 0), EXIT());
    TRACE("a slot loaded by an atomic", MOV_REG(6, 1), ST_DW(10, -8, 1), ST_DW(10, -16, 0), MOV_REG(9, 10),
          MOV_REG(7, 6), MOV_REG(0, 10), I(0xdb, 7, 9, -16, 256), LDX_DW(8, 10, -8), I(0x15, 8, 0, 1, 1),
          LDX_B(3, 7, 0), MOV(0, 0), EXIT());
    TRACE("a slot below 512 bytes exchanged", MOV_REG(6, 1), ST_DW(10, -8, 1), ST_DW(10, -16, 0),
          MOV_REG(9, 10), MOV(7, 3), MOV_REG(0, 10), I(0xdb, 9, 7, -520, 225), LDX_DW(8, 10, -8),
          I(0x15, 8, 0, 1, 1), LDX_B(3, 7, 0), MOV(0, 0), EXIT());
    TRACE("a slot below 512 bytes, 8 bytes of it changed", MOV_REG(6, 1), ST_DW(10, -8, 1),
          ST_DW(10, -16, 0), MOV_REG(9, 10), MOV(7, 63), MOV_REG(0, 10), I(0xdb, 9, 7, -520, 161),
          I(0x56, 7, 0, 1, 1), LDX_B(3, 7, 0), MOV(0, 0), EXIT());
    TRACE("a slot below 512 bytes, 4 bytes of it changed", MOV_REG(6, 1), ST_DW(10, -8, 1),
          ST_DW(10, -16, 0), MOV_REG(9, 10), MOV(7, -1), I(0xc3, 9, 7, -520, 1), I(0x56, 7, 0, 1, 1),
          LDX_B(3, 7, 0), MOV(0, 0), EXIT());
    TRACE("an atomic whose address gets the value", MOV_REG(6, 1), ST_DW(10, -8, 1), ST_DW(10, -16, 0),
          LDX_W(8, 6, 0), I(0x57, 8, 0, 0, 24), MOV_REG(9, 10), ADD(9, -64), I(0xf, 9, 8, 0, 0), MOV(7, 8),
          MOV(0, 3), I(0xdb, 9, 9, 0, 65), I(0x25, 9, 0, 1, -1), LDX_B(3, 9, 0), MOV(0, 0), EXIT());
    TRACE("a jump decided, and where it would land", MOV(0, 0), I(0xb4, 2, 0, 0, 65535), MOV(3, 31),
          MOV(4, 15), I(0xb4, 5, 0, 0, 7), I(0xb6, 4, 0, 1, 64), I(0x5f, 4, 5, 0, 0), I(0x47, 4, 0, 0, -8),
          I(0xc6, 2, 0, 1, 256), MOV_REG(0, 4), I(0x54, 3, 0, 0, 0), LDX_W(0, 9, 0), EXIT());
    TRACE("numbers of 16 bits past the signed ones", MOV(0, 0), LDX_W(2, 1, 48), MOV(3, 8),
          I(0xb4, 4, 0, 0, 255), I(0xb4, 5, 0, 0, 65535), MOV_REG(0, 3), STX_DW(10, 5, -8),
          LDX_DW(4, 10, -8), I(0x27, 2, 0, 0, 15), I(0x17, 4, 0, 0, 15), I(0xd5, 4, 0, 3, 15),
          STX_DW(10, 2, -8), LDX_W(2, 10, -8), STX_DW(10, 5, -8), LDX_DW(3, 10, -8), I(0x1c, 4, 5, 0, 0),
          I(0xa7, 5, 0, 0, 15), I(0x15, 4, 0, 0, 2), LDX_W(0, 9, 0), EXIT());
    TRACE("a rest of 65535", MOV(0, 0), MOV(2, -8), LDX_W(3, 1, 0), MOV(4, -2147483648),
          I(0xb4, 5, 0, 0, 8), I(0x97, 2, 0, 0, 65535), LDX_B(0, 3, 0), MOV_REG(0, 4), LDX_W(0, 9, 0),
          EXIT());
    TRACE("a key in half a slot, ways meet before it is looked up", CALL(7), I(0xbc, 6, 0, 0, 0),
          I(0x63, 10, 6, -8, 0), I(0x55, 6, 0, 12, 0), CALL(7), JEQ(0, 1, 1), MOV(3, 1), CALL(7),
          JEQ(0, 1, 1), MOV(3, 1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0),
          MOV(0, 0), EXIT());
    TRACE("a longer way second", CALL(7), JEQ(0, 0, 2), MOV(0, 0), I(0x05, 0, 0, 3, 0), MOV(0, 0), MOV(0, 0),
          MOV(0, 0), MOV(0, 0), EXIT());
#define EIGHT MOV(0, 0), MOV(0, 0), MOV(0, 0), MOV(0, 0), MOV(0, 0), MOV(0, 0), MOV(0, 0), MOV(0, 0)
    TRACE("a longer way second, after eight", EIGHT, CALL(7), JEQ(0, 0, 2), MOV(0, 0), I(0x05, 0, 0, 12, 0),
          EIGHT, EIGHT, EXIT());
#undef EIGHT
    /* A jump more than may be left to come back to. */
    static struct insn many[8195] = {CALL(7), [8194] = EXIT()};
    for (unsigned k = 1; k < 8194; k++) many[k] = (struct insn)I(0x4d, 0, 0, 0, 0);
    trace_end("a jump more than may be left", many, COUNT(many));
    /* An AND or an OR of a value that is -1 or 0 goes two ways. */
    TRACE("-1 or 0 anded by 8", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x57, 6, 0, 0, 8),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 ored by 8", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x47, 6, 0, 0, 8),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 xored by 8", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0xa7, 6, 0, 0, 8),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 anded by 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x57, 6, 0, 0, 0),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 anded by an unknown", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), CALL(7),
          I(0x5f, 6, 0, 0, 0), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("a known register anded by -1 or 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), MOV(7, 8),
          I(0x5f, 7, 6, 0, 0), MOV_REG(8, 7), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-2 to 1 anded", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 62), I(0x57, 6, 0, 0, 8),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("a low -1 or 0 anded by 8", CALL(7), I(0xbc, 6, 0, 0, 0), I(0xc4, 6, 0, 0, 31),
          I(0x57, 6, 0, 0, 8), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 with a copy, anded", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), MOV_REG(7, 6),
          I(0x57, 6, 0, 0, 8), MOV_REG(8, 7), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("two of -1 or 0, each anded", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), CALL(7),
          MOV_REG(7, 0), I(0xc7, 7, 0, 0, 63), I(0x57, 6, 0, 0, 8), I(0x57, 7, 0, 0, 4), MOV_REG(8, 7),
          MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 anded, then below 8", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
          I(0x57, 6, 0, 0, 8), I(0x15, 6, 0, 2, 0), I(0x15, 6, 0, 1, 8), LDX_W(0, 6, 0), MOV_REG(9, 6),
          MOV(0, 0), EXIT());
    TRACE("-1 or 0 ored, then not", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x47, 6, 0, 0, 8),
          I(0x15, 6, 0, 2, 8), I(0x15, 6, 0, 1, -1), LDX_W(0, 6, 0), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("a low -1 or 0 anded by 64 bits, then below 8", CALL(7), I(0xbc, 6, 0, 0, 0),
          I(0xc4, 6, 0, 0, 31), I(0x57, 6, 0, 0, 8), I(0x15, 6, 0, 2, 0), I(0x15, 6, 0, 1, 8),
          LDX_W(0, 6, 0), MOV_REG(9, 6), MOV(0, 0), EXIT());
    TRACE("-1 or 0 & 8, 64 bits, on with -1", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
          I(0x57, 6, 0, 0, 8), I(0x15, 6, 0, 1, 0), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    TRACE("low by jumps | 8, 64 bits, on with -1", CALL(7), MOV_REG(6, 0), I(0x66, 6, 0, 5, 0),
          I(0xc6, 6, 0, 4, -1), I(0x47, 6, 0, 0, 8), I(0x16, 6, 0, 2, 8), LDX_W(0, 6, 0), EXIT(),
          MOV(0, 0), EXIT());
    TRACE("& by a register known in 32 bits, 32 bits, on with -1", CALL(7), MOV_REG(7, 0),
          I(0x56, 7, 0, 9, 8), CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x5c, 6, 7, 0, 0),
          I(0x15, 6, 0, 3, 0), LDX_W(0, 6, 0), MOV(0, 0), EXIT(), MOV(0, 0), EXIT());
    TRACE("& of a value kept on the stack, on with -1", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
          STX_DW(10, 6, -8), I(0x57, 6, 0, 0, 8), I(0x15, 6, 0, 1, 0), LDX_W(0, 6, 0), LDX_DW(0, 10, -8),
          MOV(0, 0), EXIT());
    TRACE("| as an index, on with -1", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x47, 6, 0, 0, 8),
          MOV_REG(7, 10), I(0x0f, 7, 6, 0, 0), ST_DW(7, -16, 1), MOV(0, 0), EXIT());
    TRACE("-1 or 0 & 64, 64 bits, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
          I(0x57, 6, 0, 0, 64), I(0x45, 6, 0, 1, 0x40), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    TRACE("low by jumps & -8, 64 bits, then with 0", CALL(7), MOV_REG(6, 0), I(0x66, 6, 0, 5, 0),
          I(0xc6, 6, 0, 4, -1), I(0x57, 6, 0, 0, -8), I(0x16, 6, 0, 2, -8), LDX_W(0, 6, 0), EXIT(),
          MOV(0, 0), EXIT());
    TRACE("low by jumps | 8, 64 bits, then with 0", CALL(7), MOV_REG(6, 0), I(0x66, 6, 0, 5, 0),
          I(0xc6, 6, 0, 4, -1), I(0x47, 6, 0, 0, 8), I(0x16, 6, 0, 2, -1), LDX_W(0, 6, 0), EXIT(),
          MOV(0, 0), EXIT());
    TRACE("& with a copy read, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), MOV_REG(7, 6),
          I(0x57, 6, 0, 0, 0x40), I(0x45, 6, 0, 1, 0x40), LDX_W(0, 7, 0), MOV(0, 0), EXIT());
    TRACE("& of two, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), CALL(7), MOV_REG(7, 0),
          I(0xc7, 7, 0, 0, 63), I(0x57, 6, 0, 0, 0x40), I(0x57, 7, 0, 0, 0x40), I(0x4f, 6, 7, 0, 0),
          I(0x45, 6, 0, 1, 0x40), LDX_W(0, 6, 0), MOV(0, 0), EXIT());
    TRACE("& in a function, then with 0", FN(4), I(0x45, 0, 0, 1, 0x40), LDX_W(0, 0, 0), MOV(0, 0),
          EXIT(), CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), I(0x57, 6, 0, 0, 0x40), MOV_REG(0, 6),
          EXIT());
    TRACE("& of a value kept on the stack, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63),
          STX_DW(10, 6, -8), I(0x57, 6, 0, 0, 0x40), I(0x45, 6, 0, 2, 0x40), LDX_DW(7, 10, -8),
          LDX_W(0, 7, 0), MOV(0, 0), EXIT());
    TRACE("& where ways meet, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), MOV(8, 0),
          CALL(7), I(0x15, 0, 0, 1, 0), MOV(8, 1), I(0x57, 6, 0, 0, 0x40), I(0x45, 6, 0, 1, 0x40),
          LDX_W(0, 8, 0), MOV(0, 0), EXIT());
    TRACE("ten in a row, then with 0", CALL(7), MOV_REG(6, 0), I(0xc7, 6, 0, 0, 63), MOV(8, 0),
          MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6),
          I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40),
          I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6),
          I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40),
          I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6),
          I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40),
          I(0x4f, 8, 7, 0, 0), MOV_REG(7, 6), I(0x57, 7, 0, 0, 0x40), I(0x4f, 8, 7, 0, 0),
          I(0x45, 8, 0, 1, 0x40), LDX_W(0, 8, 0), MOV(0, 0), EXIT());
    /* A call of a function reads what the function does of its arguments. */
    TRACE("a function that reads none", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 7), EXIT());
    TRACE("a function that reads R1", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 1), EXIT());
    TRACE("a function that reads R2", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 2), EXIT());
    TRACE("a function that reads R3", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 3), EXIT());
    TRACE("a function that reads R4", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 4), EXIT());
    TRACE("a function that reads R5", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 5), EXIT());
    TRACE("a function that reads R2 and R4", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 2), I(0x0f, 0, 4, 0, 0), EXIT());
    TRACE("a function that writes R2, reads it", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2),
          MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4),
          MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(2, 1), MOV_REG(0, 2), EXIT());
    TRACE("a function that writes R2 on one way, reads it", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 0), JEQ(1, 3, 1),
          MOV(2, 1), MOV_REG(0, 2), EXIT());
    TRACE("a function that reads R4 on one way", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2),
          MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4),
          MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 0), JEQ(1, 3, 1), MOV_REG(0, 4), EXIT());
    TRACE("a function that reads R4 on a way never taken", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(0, 0), JEQ(0, 0, 1),
          MOV_REG(0, 4), EXIT());
    TRACE("a function that keeps R3 in a slot, not read", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2),
          MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4),
          MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), STX_DW(10, 3, -8), MOV(0, 0), EXIT());
    TRACE("a function that gives them to a function reading R3", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 1), EXIT(),
          MOV_REG(0, 3), EXIT());
    TRACE("a function that gives them to one before it reading R3", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 6), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 3), EXIT(),
          I(0x85, 0, 1, 0, -3), EXIT());
    TRACE("a copy told to be 0, read by a function before the one called", CALL(7), I(0xbc, 6, 0, 0, 0),
          MOV_REG(3, 6), I(0x55, 6, 0, 3, 0), I(0x85, 0, 1, 0, 8), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0),
          EXIT(), JEQ(3, 0, 1), MOV_REG(0, 9), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, -5), EXIT());
    TRACE("a function that gives them to a function reading none", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 1), EXIT(),
          MOV(0, 7), EXIT());
    TRACE("a function that writes R3, gives them to a function reading R3", LDX_W(6, 1, 0), MOV(7, 7),
          MOV(1, 1), MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(3, 0),
          I(0x85, 0, 1, 0, 1), EXIT(), MOV_REG(0, 3), EXIT());
    TRACE("a function that calls a helper of no arguments", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), CALL(7), EXIT());
    TRACE("a function that gives R2 to a lookup", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2),
          MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 4),
          MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), STX_DW(10, 2, -8), I(0x18, 1, 1, 0, array),
          I(0, 0, 0, 0, 0), MOV_REG(2, 10), ADD(2, -8), CALL(1), MOV(0, 0), EXIT());
    TRACE("a function that calls a helper, reads R1 before", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(8, 1), CALL(7),
          MOV_REG(0, 8), EXIT());
    TRACE("a function that writes R7, which its caller reads", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1),
          MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV_REG(2, 7), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(7, 1), MOV(0, 0),
          EXIT());
    TRACE("a function that writes R7, which its caller does not read", LDX_W(6, 1, 0), MOV(7, 7),
          MOV(1, 1), MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(),
          I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV(7, 1), MOV(0, 0),
          EXIT());
    TRACE("called twice, reads R1", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3), MOV(4, 4),
          MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 6), MOV(1, 0), I(0x85, 0, 1, 0, 4),
          MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 1), EXIT());
    TRACE("two functions, reading R1 and R5", LDX_W(6, 1, 0), MOV(7, 7), MOV(1, 1), MOV(2, 2), MOV(3, 3),
          MOV(4, 4), MOV(5, 5), JEQ(6, 3, 2), MOV(0, 0), EXIT(), JEQ(6, 4, 2), I(0x85, 0, 1, 0, 6),
          I(0x05, 0, 0, 1, 0), I(0x85, 0, 1, 0, 6), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0), EXIT(),
          MOV_REG(0, 1), EXIT(), MOV_REG(0, 5), EXIT());
    TRACE("a pointer in R3, a meeting, a function reading R3", LDX_W(6, 1, 0), MOV_REG(3, 10), ADD(3, -8),
          ST_DW(10, -8, 5), STX_DW(10, 3, -16), JEQ(6, 3, 1), MOV(7, 0), I(0x85, 0, 1, 0, 4),
          LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), LDX_DW(0, 3, 0), EXIT());
    TRACE("a pointer in R3, a meeting, a function reading R1", LDX_W(6, 1, 0), MOV_REG(3, 10), ADD(3, -8),
          ST_DW(10, -8, 5), STX_DW(10, 3, -16), MOV(1, 1), JEQ(6, 3, 1), MOV(7, 0), I(0x85, 0, 1, 0, 4),
          LDX_DW(2, 10, -8), LDX_W(0, 2, 0), MOV(0, 0), EXIT(), MOV_REG(0, 1), EXIT());
    TRACE("a function's own R3, a meeting, a function reading none", I(0x85, 0, 1, 0, 4), MOV(2, 0),
          LDX_W(0, 2, 0), MOV(0, 0), EXIT(), LDX_W(6, 1, 0), MOV_REG(3, 10), ADD(3, -8), ST_DW(10, -8, 5),
          STX_DW(10, 3, -16), JEQ(6, 3, 1), MOV(7, 0), I(0x85, 0, 1, 0, 1), EXIT(), MOV(0, 7), EXIT());
    TRACE("the context given on, read two calls down", I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0),
          MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 1), EXIT(), LDX_W(0, 1, 0), EXIT());
    TRACE("the context given on, read by none", I(0x85, 0, 1, 0, 4), MOV(2, 0), LDX_W(0, 2, 0), MOV(0, 0),
          EXIT(), I(0x85, 0, 1, 0, 1), EXIT(), MOV(0, 7), EXIT());
    /* Buffers the text of a program taken does not fit, or that end at a
       page not mapped: what it is refused with, and what is left there. */
    static const struct {
        unsigned level, size, mapped;
    } buffers[] = {{1, 112, 112}, {9, 112, 112}, {1, 4096, 180}, {9, 4096, 180}, {1, 229, 229}};
    const struct insn ways[] = {CALL(7), JEQ(0, 0, 1), MOV(3, 1), MOV(0, 0), EXIT()};
    char *page = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || munmap(page + 4096, 4096)) return 1;
    for (unsigned k = 0; k < COUNT(buffers); k++) {
        struct prog_attr p = attr(ways, COUNT(ways));
        unsigned mapped = buffers[k].mapped;
        char *log = page + 4096 - mapped;
        memset(log, 0, mapped);
        p.log_level = buffers[k].level;
        p.log_size = buffers[k].size;
        p.log_buf = (unsigned long)log;
        long fd = bpf(PROG_LOAD, &p, sizeof p);
        say("log at level %u of %u, %u mapped: %ld, true size %u", p.log_level, p.log_size, mapped,
            fd < 0 ? fd : 0, p.log_true_size);
        if (fd >= 0) close((int)fd);
        for (unsigned n = 0; n < mapped; n++)
            if (!log[n]) log[n] = '@';
        say("  %.*s", (int)mapped, log);
    }
    TRACE("0, its high half read", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("5, its high half read", MOV(6, 5), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("5, its low half read", MOV(6, 5), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -8), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("4 bytes of 0, the other half read", I(0x62, 10, 0, -8, 0), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("4 bytes of 5, the other half read", I(0x62, 10, 0, -8, 5), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("a number of 32 bits, its low half read", CALL(7), I(0xbc, 6, 0, 0, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -8), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("0 with a byte written, its high half read", ST_DW(10, -8, 0), I(0x72, 10, 0, -8, 5), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), MOV_REG(4, 3), MOV(0, 0), EXIT());
    TRACE("0, its high half gone through", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(5, 10, -4), LDX_W(0, 5, 0), EXIT());
    return 0;
}
#undef FN

/* The end of each row of case_known_jumps: a jump over the read through
   R1, a number, which is refused. */
#define OVER(reg, imm) JEQ(reg, imm, 1), MOV(9, 0), LDX_W(0, 1, 0), EXIT()
#define LOCAL_CALL(off) I(0x85, 0, 1, 0, off)
#define ZERO_FP8 I(0x7a, 10, 0, -8, 0)
#define AT(op, dst, src) I(0xdb, dst, src, -8, op)

/* Master writes the conditional jumps it can decide from the numbers in
   registers as plain ones before the walk: the explanation lists them as
   goto, and they are no branch. Each row's jump on line OVER is listed as
   one, or as the comparison it was. Every row needs Linux master: the
   case is `latest`. A loop is left out, as master takes a bounded one
   and the refusal here is the emulator's own: when bounded loops are
   added, put back the row "after a loop", MOV(1, 0), MOV(2, 0),
   ADD(2, 1), I(0x55, 2, 0, -2, 3), OVER(2, 3), whose jumps master
   leaves as they are. */
static int case_known_jumps(void) {
    /* What makes a register known. */
    EXPLAINED("an add", MOV(1, 0), MOV(2, 1), ADD(2, 2), OVER(2, 3));
    EXPLAINED("a subtraction", MOV(1, 0), MOV(2, 5), I(0x17, 2, 0, 0, 2), OVER(2, 3));
    EXPLAINED("a 32-bit subtraction", MOV(1, 0), MOV(2, 5), I(0x14, 2, 0, 0, 2), OVER(2, 3));
    EXPLAINED("an and of registers", MOV(1, 0), MOV(2, 7), MOV(3, 3), I(0x5f, 2, 3, 0, 0), OVER(2, 3));
    EXPLAINED("a copy", MOV(1, 0), MOV(3, 6), MOV_REG(2, 3), OVER(2, 6));
    EXPLAINED("a copy with its sign", MOV(1, 0), MOV(3, 261), I(0xbf, 2, 3, 8, 0), OVER(2, 5));
    EXPLAINED("a 32-bit copy with its sign", MOV(1, 0), MOV(3, 255), I(0xbc, 2, 3, 8, 0), OVER(2, 0));
    EXPLAINED("a 32-bit -1", MOV(1, 0), I(0xb4, 2, 0, 0, -1), OVER(2, -1));
    EXPLAINED("a 32-bit add that wraps", MOV(1, 0), I(0xb4, 2, 0, 0, -1), I(0x04, 2, 0, 0, 1), OVER(2, 0));
    EXPLAINED("a 64-bit constant", MOV(1, 0), LD64(2, 9), OVER(2, 9));
    EXPLAINED("-5 plus 10", MOV(1, 0), MOV(2, -5), ADD(2, 10), OVER(2, 5));
    EXPLAINED("an and of an unknown with 0", CALL(7), MOV(1, 0), MOV_REG(2, 0), I(0x57, 2, 0, 0, 0),
              OVER(2, 0));
    EXPLAINED("an and of an unknown with a register of 0", CALL(7), MOV(1, 0), MOV(3, 0),
              MOV_REG(2, 0), I(0x5f, 2, 3, 0, 0), OVER(2, 0));
    EXPLAINED("two registers compared", MOV(1, 0), MOV(2, 5), MOV(3, 5), I(0x1d, 2, 3, 1, 0), MOV(9, 0),
              LDX_W(0, 1, 0), EXIT());
    /* What does not. */
    EXPLAINED("an or", MOV(1, 0), MOV(2, 4), I(0x47, 2, 0, 0, 1), OVER(2, 5));
    EXPLAINED("a left shift", MOV(1, 0), MOV(2, 1), I(0x67, 2, 0, 0, 4), OVER(2, 16));
    EXPLAINED("a product", MOV(1, 0), MOV(2, 3), I(0x27, 2, 0, 0, 4), OVER(2, 12));
    EXPLAINED("an add of registers", MOV(1, 0), MOV(2, 1), MOV(3, 2), I(0x0f, 2, 3, 0, 0), OVER(2, 3));
    EXPLAINED("a subtraction of registers", MOV(1, 0), MOV(2, 10), MOV(3, 4), I(0x1f, 2, 3, 0, 0),
              OVER(2, 6));
    EXPLAINED("through the stack", MOV(1, 0), MOV(2, 1), I(0x7b, 10, 2, -8, 0), I(0x79, 2, 10, -8, 0),
              OVER(2, 1));
    EXPLAINED("learned at a branch", CALL(7), MOV(1, 0), MOV_REG(2, 0), I(0x55, 2, 0, 2, 5), OVER(2, 5));
    EXPLAINED("set on one way only", CALL(7), MOV(1, 0), MOV(2, 1), JEQ(0, 0, 1), MOV(2, 2), OVER(2, 1));
    EXPLAINED("the same on both ways", CALL(7), MOV(1, 0), MOV(2, 1), JEQ(0, 0, 1), MOV(2, 1),
              OVER(2, 1));
    EXPLAINED("set on a way never taken", MOV(1, 0), MOV(2, 1), MOV(3, 0), JEQ(3, 0, 1), MOV(2, 2),
              OVER(2, 1));
    EXPLAINED("a pointer against 0", MOV(1, 0), MOV_REG(2, 10), OVER(2, 0));
    /* The upper 32 bits. */
    EXPLAINED("0x7fffffff plus 1", MOV(1, 0), MOV(2, 0x7fffffff), ADD(2, 1), OVER(2, 0));
    EXPLAINED("0xffffffff plus 1", MOV(1, 0), I(0xb4, 2, 0, 0, -1), ADD(2, 1), OVER(2, 0));
    EXPLAINED("0xffffffff minus 1", MOV(1, 0), I(0xb4, 2, 0, 0, -1), I(0x17, 2, 0, 0, 1), OVER(2, 0));
    EXPLAINED("0xffffffff copied", MOV(1, 0), I(0xb4, 3, 0, 0, -1), MOV_REG(2, 3), OVER(2, 0));
    EXPLAINED("a 64-bit -1", MOV(1, 0), MOV(2, -1), OVER(2, -1));
    EXPLAINED("a 64-bit constant past 32 bits", MOV(1, 0), LD64(2, 0x100000000), OVER(2, 0));
    EXPLAINED("its low half", MOV(1, 0), LD64(2, 0x100000005), I(0x16, 2, 0, 1, 5), MOV(9, 0),
              LDX_W(0, 1, 0), EXIT());
    /* Calls. */
    EXPLAINED("a helper call over R2", MOV(2, 1), CALL(7), MOV(1, 0), OVER(2, 1));
    EXPLAINED("R6 over a helper call", MOV(6, 1), CALL(7), MOV(1, 0), OVER(6, 1));
    EXPLAINED("R6 over a function", MOV(6, 1), LOCAL_CALL(5), MOV(1, 0), OVER(6, 1), MOV(6, 2), MOV(0, 0),
              EXIT());
    EXPLAINED("a function's result", LOCAL_CALL(5), MOV(1, 0), OVER(0, 7), MOV(0, 7), EXIT());
    EXPLAINED("inside a function", MOV(6, 1), LOCAL_CALL(2), MOV(0, 0), EXIT(), MOV(1, 0), MOV(2, 4), OVER(2, 4));
    EXPLAINED("an argument", MOV(3, 4), LOCAL_CALL(2), MOV(0, 0), EXIT(), MOV(1, 0), OVER(3, 4));
    /* Atomics, on fp-8 = 0: each writes at most one register. */
    EXPLAINED("an atomic add, its source", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0x00, 10, 2), OVER(2, 1));
    EXPLAINED("an atomic add, R0", MOV(1, 0), ZERO_FP8, MOV(0, 7), MOV(2, 1), AT(0x00, 10, 2), OVER(0, 7));
    EXPLAINED("a 32-bit atomic add", MOV(1, 0), ZERO_FP8, MOV(2, 1), I(0xc3, 10, 2, -8, 0x00), OVER(2, 1));
    EXPLAINED("an atomic or", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0x40, 10, 2), OVER(2, 1));
    EXPLAINED("a fetching add, its source", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0x01, 10, 2), OVER(2, 1));
    EXPLAINED("a fetching add, another register", MOV(1, 0), ZERO_FP8, MOV(3, 5), MOV(2, 1),
              AT(0x01, 10, 2), OVER(3, 5));
    EXPLAINED("a fetching add, R0", MOV(1, 0), ZERO_FP8, MOV(0, 7), MOV(2, 1), AT(0x01, 10, 2), OVER(0, 7));
    EXPLAINED("an exchange", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0xe1, 10, 2), OVER(2, 1));
    EXPLAINED("a compare-and-exchange, R0", MOV(1, 0), ZERO_FP8, MOV(0, 1), MOV(2, 1), AT(0xf1, 10, 2),
              OVER(0, 1));
    EXPLAINED("a compare-and-exchange, its source", MOV(1, 0), ZERO_FP8, MOV(0, 1), MOV(2, 1),
              AT(0xf1, 10, 2), OVER(2, 1));
    EXPLAINED("a load-acquire, its destination", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0x100, 2, 10), OVER(2, 1));
    EXPLAINED("a load-acquire, another register", MOV(1, 0), ZERO_FP8, MOV(3, 5), AT(0x100, 2, 10),
              OVER(3, 5));
    EXPLAINED("a store-release, its source", MOV(1, 0), ZERO_FP8, MOV(2, 1), AT(0x110, 10, 2), OVER(2, 1));
    EXPLAINED("a store-release, R0", MOV(1, 0), ZERO_FP8, MOV(0, 7), MOV(2, 1), AT(0x110, 10, 2),
              OVER(0, 7));
    /* The kinds of jump, on R2 = 5. */
    EXPLAINED("greater", MOV(1, 0), MOV(2, 5), I(0x25, 2, 0, 1, 3), MOV(9, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("signed at least", MOV(1, 0), MOV(2, 5), I(0x75, 2, 0, 1, 7), MOV(9, 0), LDX_W(0, 1, 0),
              EXIT());
    EXPLAINED("bits set", MOV(1, 0), MOV(2, 5), I(0x45, 2, 0, 1, 4), MOV(9, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("32-bit less", MOV(1, 0), MOV(2, 5), I(0xa6, 2, 0, 1, 9), MOV(9, 0), LDX_W(0, 1, 0), EXIT());
    EXPLAINED("not equal", MOV(1, 0), MOV(2, 5), I(0x55, 2, 0, 1, 5), MOV(9, 0), LDX_W(0, 1, 0), EXIT());
    return 0;
}
#undef OVER
#undef LOCAL_CALL
#undef ZERO_FP8
#undef AT
#undef EXPLAINED_MAPS

/* Every row here needs Linux master: the case is `latest`. */
static int case_far(void) {
    int array = map(2, 4, 8, 1, 0);
    LOAD("BPF_LD_ABS in a function that jumps out", CALLF(1), EXIT(), I(0x30, 0, 0, 0, 0),
         I(0x05, 0, 0, -4, 0), EXIT());
    LOAD("bpf_tail_call in a function that falls off the end", CALLF(1), EXIT(), CALL(12));
/* R6 is the value's pointer moved by `fixed`, and R1 a number of 64 bits. */
#define VALUE_AND_NUMBER(fixed) \
    KEY4(array), CALL(LOOKUP), MOV_REG(6, 0), ADD(6, fixed), CALL(7), MOV_REG(1, 0)
#define MASK(dst, mask) I(0x57, dst, 0, 0, mask)
#define HALF(dst) I(0x77, dst, 0, 0, 1)
#define PLUS(dst, src) I(0x0f, dst, src, 0, 0)
#define FAR ((1 << 29) - 1)
    LOAD_MAPS("far by both together", VALUE_AND_NUMBER(FAR - 7), MASK(1, 7), ADD(1, 8), PLUS(6, 1),
              MOV(0, 0), EXIT());
    LOAD_MAPS("far by each, near by both", VALUE_AND_NUMBER(0), MASK(1, 1), ADD(1, -FAR), PLUS(6, 1),
              ADD(6, FAR), PLUS(6, 1), ADD(6, FAR), LDX_B(0, 6, 0), EXIT());
    LOAD_MAPS("past the greatest number", VALUE_AND_NUMBER(8), HALF(1), PLUS(6, 1), MOV(0, 0), EXIT());
    LOAD_MAPS("far below the start", VALUE_AND_NUMBER(0), HALF(1), I(0x1f, 6, 1, 0, 0), MOV(0, 0),
              EXIT());
    return 0;
}

static int case_calls(void) {
    /* Programs it takes. */
    LOAD("a call", MOV(1, 3), CALLF(1), EXIT(), MOV_REG(0, 1), EXIT());
    LOAD("R6 to R9 kept", MOV(6, 6), MOV(9, 9), CALLF(3), MOV_REG(0, 6), ADD(0, 9), EXIT(),
         MOV(6, 0), MOV(0, 0), EXIT());
    LOAD("R1 to R5 in", MOV(1, 1), MOV(2, 2), MOV(3, 3), MOV(4, 4), MOV(5, 5), CALLF(1), EXIT(),
         MOV_REG(0, 1), I(0x0f, 0, 2, 0, 0), I(0x0f, 0, 3, 0, 0), I(0x0f, 0, 4, 0, 0),
         I(0x0f, 0, 5, 0, 0), EXIT());
    LOAD("the caller's stack through R1", ST_DW(10, -8, 1), MOV_REG(1, 10), ADD(1, -8), CALLF(2),
         LDX_DW(0, 10, -8), EXIT(), ST_DW(1, 0, 7), MOV(0, 0), EXIT());
    LOAD("a pointer to the caller's own stack in its stack", MOV_REG(1, 10), ADD(1, -8), CALLF(3),
         LDX_DW(0, 10, -16), MOV(0, 0), EXIT(), STX_DW(10, 1, -8), MOV(0, 0), EXIT());
    LOAD("the context to the callee", CALLF(2), MOV(0, 0), EXIT(), LDX_W(0, 1, 0), EXIT());
    LOAD("a function called twice", CALLF(3), CALLF(2), MOV(0, 0), EXIT(), MOV(0, 1), EXIT());
    LOAD("two functions", CALLF(3), CALLF(4), MOV(0, 0), EXIT(), MOV(0, 1), EXIT(), MOV(0, 2),
         EXIT());
    LOAD("a function the walk never enters", MOV(0, 0), JEQ(0, 0, 1), CALLF(2), MOV(0, 0), EXIT(),
         ST_B(10, -512, 0), MOV(0, 0), EXIT());
    run("8 frames", chained(8, 8));
    run("8 frames of 64 bytes", chained(8, 64));
    run("4 frames of 100 bytes", chained(4, 100));

    /* Programs it refuses. */
    LOAD("call past the end", CALLF(1), EXIT());
    LOAD("call before the start", CALLF(-2), EXIT());
    LOAD("jump into the function", CALLF(2), MOV(0, 0), I(0x05, 0, 0, 1, 0), EXIT(), EXIT());
    LOAD("fall into the function", CALLF(2), MOV(0, 0), MOV(1, 0), EXIT());
    LOAD("the function falls off the end", CALLF(1), EXIT(), MOV(0, 0));
    LOAD("BPF_LD_ABS in a function", CALLF(1), EXIT(), MOV_REG(6, 1), I(0x30, 0, 0, 0, 0), EXIT());
    LOAD("bpf_tail_call in a function", CALLF(1), EXIT(), CALL(12), EXIT());
    LOAD("R0 after a call to an exit", CALLF(1), EXIT(), EXIT());
    LOAD("R1 after the call", MOV(1, 1), CALLF(2), MOV_REG(0, 1), EXIT(), MOV(0, 0), EXIT());
    LOAD("R5 after the call", MOV(5, 1), CALLF(2), MOV_REG(0, 5), EXIT(), MOV(0, 0), EXIT());
    LOAD("R0 in the callee", MOV(0, 1), CALLF(1), EXIT(), ADD(0, 1), EXIT());
    LOAD("R6 in the callee", MOV(6, 1), CALLF(1), EXIT(), MOV_REG(0, 6), EXIT());
    LOAD("an argument not written", MOV(1, 1), CALLF(1), EXIT(), MOV_REG(0, 2), EXIT());
    LOAD("the callee's frame pointer back", CALLF(2), MOV(0, 0), EXIT(), MOV_REG(0, 10), EXIT());
    LOAD("the caller's stack pointer back", MOV_REG(1, 10), CALLF(2), MOV(0, 0), EXIT(),
         MOV_REG(0, 1), EXIT());
    LOAD("the callee's frame pointer into the caller's stack", MOV_REG(1, 10), ADD(1, -8), CALLF(2),
         MOV(0, 0), EXIT(), STX_DW(1, 10, 0), MOV(0, 0), EXIT());
    /* Past the limits of both kernels, 8 frames and 512 bytes in 7.0 and 16
       and 2048 in master, whose lines name the frame that goes past. */
    verdict("17 frames", chained(17, 8));
    verdict("8 frames of 300 bytes", chained(8, 300));

    /* The most a chain of calls takes. */
    DEPTHS("depths of one", ST_B(10, -3, 0), MOV(0, 0), EXIT());
    DEPTHS("depths of two", ST_DW(10, -8, 0), MOV_REG(1, 10), CALLF(2), MOV(0, 0), EXIT(),
           ST_B(1, -40, 0), ST_B(10, -3, 0), MOV(0, 0), EXIT());
    DEPTHS("depths of three", CALLF(3), CALLF(5), MOV(0, 0), EXIT(), ST_B(10, -100, 0), MOV(0, 0),
           EXIT(), MOV(0, 0), EXIT());

    /* A filter whose functions write the map's value. */
    int value = map(2, 4, 8 * SLOTS, 1, 0);
    say("map %d", value > 0);
    int filter = PROGRAM(
        LD_VALUE(6, value, 0),
        /* f(value, 5) writes 15 at value[0] and returns 6. */
        MOV_REG(1, 6), MOV(2, 5), CALLF(17), STX_DW(6, 0, 8),
        /* g(fp - 8) adds 1 to the caller's slot, and its own slot is its own. */
        ST_DW(10, -8, 41), ST_DW(10, -16, 1000), MOV_REG(1, 10), ADD(1, -8), CALLF(17),
        LDX_DW(1, 10, -8), STX_DW(6, 1, 16), LDX_DW(1, 10, -16), STX_DW(6, 1, 24), STX_DW(6, 0, 32),
        /* h(value) calls f(value + 40, 7) and keeps R6. */
        MOV(7, 77), MOV_REG(1, 6), CALLF(16), STX_DW(6, 7, 56),
        MOV(0, 64), EXIT(),
        /* f: *(R1) = R2 * 3; R0 = R2 + 1. */
        MOV_REG(3, 2), I(0x27, 3, 0, 0, 3), STX_DW(1, 3, 0), MOV_REG(0, 2), ADD(0, 1), EXIT(),
        /* g: *(R1) += 1; its own fp - 8 and fp - 16; R0 = its fp - 16. */
        ST_DW(10, -8, 5), ST_DW(10, -16, 9), LDX_DW(2, 1, 0), ADD(2, 1), STX_DW(1, 2, 0),
        LDX_DW(0, 10, -16), EXIT(),
        /* h: R6 = R1 + 40, f(R6, 7), then value[6] = R0, R7 its own. */
        MOV_REG(6, 1), ADD(1, 40), MOV(2, 7), MOV(7, 1), CALLF(-18), STX_DW(6, 0, 48), MOV(0, 0),
        EXIT());
    say("filter loaded %d", filter >= 0);
    if (filter < 0) {
        LOAD_MAPS("why", LD_VALUE(6, value, 0), MOV(0, 0), EXIT());
        return 1;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    say("attach %d", attach(pair[1], filter));
    through("calls", pair[0], pair[1], 64);
    slots("after", value);
    return 0;
}

/* A program of `count` instructions as loaded: the prologue, `n` copies of
   the block, moves of 0 and the exit. Its memory in fdinfo, in pages of
   the instructions after the verifier's rewrites, and the log's stack
   depth. */
static struct insn grown[600];
static void grow(const char *name, const struct insn *pro, unsigned npro,
                 const struct insn *block, unsigned nblock, unsigned n, unsigned count,
                 uint32_t flags) {
    unsigned at = 0;
    for (unsigned i = 0; i < npro; i++) grown[at++] = pro[i];
    for (unsigned k = 0; k < n; k++)
        for (unsigned i = 0; i < nblock; i++) grown[at++] = block[i];
    while (at < count - 1) grown[at++] = (struct insn)MOV(0, 0);
    grown[at++] = (struct insn)EXIT();
    struct prog_attr p = attr(grown, at);
    p.prog_flags = flags;
    p.log_level = 4;
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s, %u: %s", name, at, fd < 0 ? "refused" : "loaded");
    if (fd < 0) {
        say("  %ld", fd);
        return;
    }
    fdinfo((int)fd);
    const char *end, *max = depth_max(&end);
    if (max) say("  stack depth %.*s", (int)(end - max), max);
    close((int)fd);
}

/* The block's `d` more instructions after the rewrites, at 500 of them in
   all and at 501: 500 fit the first page with the program's header, 501
   take a second. */
#define REWRITE(name, d, n, flags, pro, ...)                                      \
    do {                                                                          \
        static const struct insn prologue[] = pro;                                \
        const struct insn block[] = {__VA_ARGS__};                                \
        unsigned at = 500 - (unsigned)((d) * (n));                                \
        grow(name, prologue, COUNT(prologue), block, COUNT(block), n, at, flags); \
        grow(name, prologue, COUNT(prologue), block, COUNT(block), n, at + 1, flags); \
    } while (0)
#define PRO(...) {__VA_ARGS__}
#define TEST_RND_HI32 (1 << 2)

static int case_rewrites(void) {
    int array = map(2, 4, 8, 1, 0);
    int other = map(2, 4, 8, 1, 0);
    int hash = map(1, 4, 8, 4, 0);
    int lru = map(9, 4, 8, 4, 0);
    say("maps %d", array > 0 && other > 0 && hash > 0 && lru > 0);
    /* R6 the context, R2 3, R0 1, R7 0 and fp-8 0. */
#define BASE PRO(MOV_REG(6, 1), MOV(2, 3), MOV(0, 1), MOV(7, 0), ST_DW(10, -8, 0))
    REWRITE("no rewrite", 0, 10, 0, BASE, MOV(3, 1));
    /* do_misc_fixups: a division or remainder by a register. */
    REWRITE("unsigned 64-bit division", 3, 10, 0, BASE, I(0x3f, 0, 2, 0, 0));
    REWRITE("signed 64-bit division", 7, 10, 0, BASE, I(0x3f, 0, 2, 1, 0));
    REWRITE("signed 32-bit division", 7, 10, 0, BASE, I(0x3c, 0, 2, 1, 0));
    REWRITE("unsigned 64-bit remainder", 1, 10, 0, BASE, I(0x9f, 0, 2, 0, 0));
    REWRITE("unsigned 32-bit remainder", 3, 10, 0, BASE, I(0x9c, 0, 2, 0, 0));
    REWRITE("signed 64-bit remainder", 6, 10, 0, BASE, I(0x9f, 0, 2, 1, 0));
    REWRITE("signed 32-bit remainder", 8, 10, 0, BASE, I(0x9c, 0, 2, 1, 0));
    REWRITE("signed division by -1", 0, 10, 0, BASE, I(0x37, 0, 0, 1, -1));
    REWRITE("division by a constant", 0, 10, 0, BASE, I(0x37, 0, 0, 0, 3));
    /* BPF_LD_ABS and BPF_LD_IND, with an offset and without. */
    REWRITE("BPF_LD_ABS", 5, 10, 0, BASE, I(0x30, 0, 0, 0, 1));
    REWRITE("BPF_LD_IND with an offset", 6, 10, 0, BASE, I(0x50, 0, 7, 0, 2));
    REWRITE("BPF_LD_IND", 5, 10, 0, BASE, I(0x48, 0, 7, 0, 0));
    /* convert_ctx_accesses: the fields of struct __sk_buff. */
    REWRITE("len", 0, 10, 0, BASE, LDX_W(0, 6, 0));
    REWRITE("len's second byte", 2, 10, 0, BASE, LDX_B(0, 6, 1));
    REWRITE("len's low half", 1, 10, 0, BASE, LDX_H(0, 6, 0));
    REWRITE("pkt_type", 1, 10, 0, BASE, LDX_W(0, 6, 4));
    REWRITE("queue_mapping", 0, 10, 0, BASE, LDX_W(0, 6, 12));
    REWRITE("protocol's second byte", 2, 10, 0, BASE, LDX_B(0, 6, 17));
    REWRITE("protocol's half", 0, 10, 0, BASE, LDX_H(0, 6, 16));
    REWRITE("vlan_present", 2, 10, 0, BASE, LDX_W(0, 6, 20));
    REWRITE("ifindex", 2, 10, 0, BASE, LDX_W(0, 6, 40));
    REWRITE("cb written and read", 0, 10, 0, BASE, STX_W(6, 0, 48), LDX_W(0, 6, 52));
    REWRITE("napi_id", 2, 10, 0, BASE, LDX_W(0, 6, 84));
    REWRITE("gso_segs", 3, 10, 0, BASE, LDX_W(0, 6, 164));
    REWRITE("gso_size", 3, 10, 0, BASE, LDX_W(0, 6, 176));
    REWRITE("len's byte sign-extended", 2, 10, 0, BASE, I(0x91, 0, 6, 0, 0));
    /* Helpers inlined: the processor, and a lookup of one map. */
    REWRITE("bpf_get_smp_processor_id", 2, 10, 0, BASE, CALL(8));
#define LOOKUP_OF(fd) LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, -8), CALL(LOOKUP)
    REWRITE("array lookup", 6, 10, 0, BASE, LOOKUP_OF(array));
    REWRITE("hash lookup", 2, 10, 0, BASE, LOOKUP_OF(hash));
    REWRITE("LRU hash lookup", 5, 10, 0, BASE, LOOKUP_OF(lru));
    REWRITE("lookup of either of two arrays", 0, 4, 0,
            PRO(MOV_REG(6, 1), MOV(2, 3), MOV(0, 1), LDX_W(7, 6, 0), ST_DW(10, -8, 0)),
            LD_MAP(1, array), JEQ(7, 0, 2), LD_MAP(1, other), MOV_REG(2, 10), ADD(2, -8),
            CALL(LOOKUP));
    /* Dead code, and jumps of 0, which go first. */
    REWRITE("dead code before a division", 1, 10, 0, BASE, MOV(3, 0), JEQ(3, 0, 1), MOV(0, 2),
            I(0x3f, 0, 2, 0, 0));
    REWRITE("jump of 0 before a division", 2, 10, 0, BASE, I(0x05, 0, 0, 0, 0),
            I(0x3f, 0, 2, 0, 0));
    REWRITE("jump over a jump of 0", 2, 10, 0, BASE, I(0x05, 0, 0, 1, 0), I(0x05, 0, 0, 0, 0),
            I(0x3f, 0, 2, 0, 0));
    /* bpf_fastcall: a socket filter's bpf_get_smp_processor_id has none
       (bpf_get_raw_smp_processor_id_proto), so the spill and fill around
       it stay, and their stack, and only the call is inlined. */
    REWRITE("spill and fill around the processor", 2, 10, 0, PRO(MOV_REG(6, 1), MOV(0, 1)),
            STX_DW(10, 1, -8), CALL(8), LDX_DW(1, 10, -8));
    REWRITE("spill and fill around the processor, the stack read", 2, 10, 0,
            PRO(MOV_REG(6, 1), MOV(0, 1), LDX_DW(3, 10, -8)), STX_DW(10, 1, -8), CALL(8),
            LDX_DW(1, 10, -8));
    REWRITE("spill and fill around a hash lookup", 2, 10, 0, PRO(MOV_REG(6, 1), MOV(0, 1)),
            ST_W(10, -4, 0), LD_MAP(1, hash), MOV_REG(2, 10), ADD(2, -4), MOV(3, 5),
            STX_DW(10, 3, -16), CALL(LOOKUP), LDX_DW(3, 10, -16));
    /* opt_subreg_zext_lo32_rnd_hi32: a 32-bit compare-and-exchange's R0
       read as 64 bits, and with BPF_F_TEST_RND_HI32 32-bit results read
       as no more. */
    REWRITE("32-bit cmpxchg read as 64 bits", 1, 10, 0, BASE, I(0xc3, 10, 7, -8, 0xf1),
            MOV_REG(3, 0));
    REWRITE("32-bit cmpxchg read as 32", 0, 10, 0, BASE, I(0xc3, 10, 7, -8, 0xf1),
            I(0xbc, 3, 0, 0, 0));
    REWRITE("64-bit cmpxchg", 0, 10, 0, BASE, I(0xdb, 10, 7, -8, 0xf1), MOV_REG(3, 0));
    REWRITE("32-bit results never read", 3, 10, TEST_RND_HI32, BASE, I(0xb4, 3, 0, 0, 1));
    REWRITE("32-bit results read as 64 bits", 0, 10, TEST_RND_HI32, BASE, I(0xb4, 3, 0, 0, 1),
            MOV_REG(4, 3));
    REWRITE("32-bit loads never read", 3, 10, TEST_RND_HI32, BASE, LDX_W(3, 10, -8));
    REWRITE("32-bit context loads never read", 0, 10, TEST_RND_HI32, BASE, LDX_W(3, 6, 0));
#undef BASE

    /* The socket is charged the program after the rewrites (96 bytes and
       8 for each instruction), below net.core.optmem_max (131072): up to
       16,371 of them, here with 100 signed divisions of 8 each. */
    static struct insn big[16372 - 700];
    for (unsigned count = 16371 - 700; count <= 16372 - 700; count++) {
        unsigned at = 0;
        big[at++] = (struct insn)MOV(0, 1);
        big[at++] = (struct insn)MOV(2, 3);
        for (int k = 0; k < 100; k++) big[at++] = (struct insn)I(0x3f, 0, 2, 1, 0);
        while (at < count - 1) big[at++] = (struct insn)MOV(0, 1);
        big[at++] = (struct insn)EXIT();
        /* Without a log: Linux's at level 1 traces each instruction, more
           than log_text holds (ENOSPC). */
        struct prog_attr p = attr(big, at);
        p.log_level = 0;
        p.log_buf = 0;
        p.log_size = 0;
        long fd = bpf(PROG_LOAD, &p, sizeof p);
        int q[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, q)) return 1;
        say("%u instructions, %u after the rewrites: loaded %d, attached %d", at, at + 700,
            fd >= 0, fd < 0 ? 0 : attach(q[1], (int)fd));
        if (fd >= 0) close((int)fd);
        close(q[0]);
        close(q[1]);
    }
    return 0;
}

/* bpf-prog-udp: filters on UDP sockets of the loopback. */
#define UDP_PAYLOAD 40000
static unsigned char udp_out[UDP_PAYLOAD], udp_in[UDP_PAYLOAD];

/* A UDP socket of `family` bound to the loopback (or, `any`, to every
   address) at a port of its own, whose address goes to `to`. */
static int udp_bound(int family, int any, struct sockaddr_storage *to, socklen_t *len) {
    int s = socket(family, SOCK_DGRAM, 0);
    memset(to, 0, sizeof *to);
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)to;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(any ? INADDR_ANY : INADDR_LOOPBACK);
        *len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)to;
        a->sin6_family = AF_INET6;
        a->sin6_addr = any ? in6addr_any : in6addr_loopback;
        *len = sizeof *a;
    }
    if (s < 0 || bind(s, (struct sockaddr *)to, *len) || getsockname(s, (struct sockaddr *)to, len)) return -1;
    return s;
}

/* Sends `len` bytes from s to `to` and receives them on r: the send's
   result, and the count received (or -errno) with its first bytes. */
static void udp_through(const char *name, int s, int r, const struct sockaddr_storage *to, socklen_t tolen,
                        size_t len) {
    long sent = sendto(s, udp_out, len, 0, (const struct sockaddr *)to, tolen);
    if (sent < 0) sent = -errno;
    long got = recv(r, udp_in, sizeof udp_in, MSG_DONTWAIT);
    printf("%s sent %ld received %ld", name, sent, got < 0 ? -errno : got);
    for (long i = 0; i < got && i < 4; i++) printf(" %u", udp_in[i]);
    putchar('\n');
    fflush(stdout);
}

/* The array map's value at key 0, `size` bytes of it, into `out`. */
static long value0(int fd, void *out) {
    uint32_t key = 0;
    struct {
        uint32_t map_fd, pad;
        uint64_t key, value, flags;
    } a = {(uint32_t)fd, 0, (uintptr_t)&key, (uintptr_t)out, 0};
    return bpf(1, &a, sizeof a);
}

/* A filter that copies struct __sk_buff's fields into the map's value,
   one u32 each, and keeps the datagram. */
#define FIELD(i, off) LDX_W(1, 6, off), STX_W(0, 1, 4 * (i))
static const char *const field_names[] = {"len", "pkt_type", "mark", "queue_mapping", "protocol",
                                          "vlan_present", "vlan_tci", "vlan_proto", "priority",
                                          "ingress_ifindex", "ifindex", "tc_index", "hash", "napi_id",
                                          "gso_segs", "gso_size"};
static int fields_filter(int m) {
    return PROGRAM(MOV_REG(6, 1), KEY4(m), CALL(LOOKUP), JEQ(0, 0, 32), FIELD(0, 0), FIELD(1, 4), FIELD(2, 8),
                   FIELD(3, 12), FIELD(4, 16), FIELD(5, 20), FIELD(6, 24), FIELD(7, 28), FIELD(8, 32),
                   FIELD(9, 36), FIELD(10, 40), FIELD(11, 44), FIELD(12, 68), FIELD(13, 84), FIELD(14, 164),
                   FIELD(15, 176), MOV(0, -1), EXIT());
}
static void say_fields(const char *name, int m) {
    uint32_t v[16] = {0};
    long r = value0(m, v);
    printf("%s lookup %ld:", name, r);
    /* The hash is random, or 0. */
    for (int i = 0; i < 16; i++)
        if (i == 12)
            printf(" %s %s", field_names[i], v[i] ? "set" : "0");
        else
            printf(" %s %u", field_names[i], v[i]);
    putchar('\n');
    fflush(stdout);
}

/* A filter that copies `len` bytes from the MAC header (start 0) or the
   network header (1) into the map's value, the helper's result after
   them at 64, and keeps the datagram. */
static int headers_filter(int m, int start, int len) {
    return PROGRAM(MOV_REG(6, 1), KEY4(m), CALL(LOOKUP), JEQ(0, 0, 8), MOV_REG(7, 0), MOV_REG(1, 6), MOV(2, 0),
                   MOV_REG(3, 7), MOV(4, len), MOV(5, start), CALL(LOAD_BYTES_RELATIVE), STX_W(7, 0, 64), MOV(0, -1),
                   EXIT());
}
/* The bytes the filter copied, with those that are random in both
   kernels (the IPv4 ID and header checksum, the IPv6 flow label, and the
   ports) as "..". */
static void say_headers(const char *name, int m, int len, int mac, int v6) {
    unsigned char v[72] = {0};
    long r = value0(m, v);
    int32_t result;
    memcpy(&result, v + 64, 4);
    printf("%s lookup %ld result %d:", name, r, result);
    int ip = mac ? 14 : 0, udp = ip + (v6 ? 40 : 20);
    for (int i = 0; i < len; i++) {
        int masked = (!v6 && (i == ip + 4 || i == ip + 5 || i == ip + 10 || i == ip + 11)) ||
                     (v6 && i >= ip + 1 && i <= ip + 3) || (i >= udp && i < udp + 4);
        if (masked)
            printf(" ..");
        else
            printf(" %02x", v[i]);
    }
    putchar('\n');
    fflush(stdout);
}

/* A classic filter that keeps A + `add` bytes after loading A with
   `load`: the received count shows A + `add` - 8 (up to what was sent),
   and a load that fails drops the datagram. */
static void classic_load(const char *name, int s, int r, const struct sockaddr_storage *to, socklen_t tolen,
                         size_t len, struct sf load, int add) {
    struct sf f[] = {load, S(C_ALU_K(C_ADD), add), S(C_RET_A, 0)};
    int a = attach_classic(r, f, COUNT(f));
    long sent = sendto(s, udp_out, len, 0, (const struct sockaddr *)to, tolen);
    long got = recv(r, udp_in, sizeof udp_in, MSG_DONTWAIT);
    say("%s attach %d sent %ld A %ld", name, a, sent < 0 ? -errno : sent, got < 0 ? -errno : got);
}

static void udp_family(int family) {
    const char *f = family == AF_INET ? "v4" : "v6";
    int v6 = family == AF_INET6;
    char name[96];
    struct sockaddr_storage to;
    socklen_t tolen;
    int r = udp_bound(family, 0, &to, &tolen);
    int s = socket(family, SOCK_DGRAM, 0);
    say("%s sockets %d", f, r >= 0 && s >= 0);

    /* The options, as on any socket. */
    int drop = PROGRAM(MOV(0, 0), EXIT());
    say("%s attach len 2 %d", f, setsockopt(r, SOL_SOCKET, SO_ATTACH_BPF, &drop, 2) ? -errno : 0);
    say("%s attach no fd %d", f, attach(r, 1000));
    say("%s detach none %d", f, option(r, SO_DETACH_FILTER, 0));
    snprintf(name, sizeof name, "%s get filter none", f);
    get(name, r, SO_GET_FILTER);
    snprintf(name, sizeof name, "%s lock filter", f);
    get(name, r, SO_LOCK_FILTER);
    snprintf(name, sizeof name, "%s bpf extensions", f);
    get(name, r, SO_BPF_EXTENSIONS);

    /* What a filter keeps: the UDP header always, of what it says. */
    snprintf(name, sizeof name, "%s no filter", f);
    udp_through(name, s, r, &to, tolen, 20);
    say("%s attach drop %d", f, attach(r, drop));
    snprintf(name, sizeof name, "%s get filter bpf", f);
    get(name, r, SO_GET_FILTER);
    snprintf(name, sizeof name, "%s drop", f);
    udp_through(name, s, r, &to, tolen, 20);
    int keeps[] = {1, 8, 11, 28, -1};
    for (unsigned i = 0; i < COUNT(keeps); i++) {
        int keep = PROGRAM(MOV(0, keeps[i]), EXIT());
        say("%s attach keep %d %d", f, keeps[i], attach(r, keep));
        snprintf(name, sizeof name, "%s keep %d", f, keeps[i]);
        udp_through(name, s, r, &to, tolen, 20);
        close(keep);
    }
    /* What is queued is what was kept (FIONREAD). */
    int keep11 = PROGRAM(MOV(0, 11), EXIT());
    attach(r, keep11);
    sendto(s, udp_out, 20, 0, (struct sockaddr *)&to, tolen);
    int queued = -1;
    int asked = ioctl(r, FIONREAD, &queued) ? -errno : 0;
    say("%s queued after keep 11 %d %d", f, asked, queued);
    recv(r, udp_in, sizeof udp_in, MSG_DONTWAIT);

    /* The fields of struct __sk_buff: unconnected, and connected. */
    int fm = map(2, 4, 64, 1, 0);
    int fields = fields_filter(fm);
    say("%s attach fields %d", f, attach(r, fields));
    snprintf(name, sizeof name, "%s fields", f);
    udp_through(name, s, r, &to, tolen, 20);
    say_fields(name, fm);
    int c = socket(family, SOCK_DGRAM, 0);
    int priority = 3;
    setsockopt(c, SOL_SOCKET, SO_PRIORITY, &priority, sizeof priority);
    say("%s connect %d", f, connect(c, (struct sockaddr *)&to, tolen) ? -errno : 0);
    snprintf(name, sizeof name, "%s connected fields", f);
    udp_through(name, c, r, &to, tolen, 300);
    say_fields(name, fm);

    /* The headers, from the MAC header (the loopback's, of zeros) and
       the network header, to the linear part's end. */
    int hm = map(2, 4, 72, 1, 0);
    int all = v6 ? 62 : 42;
    int mac = headers_filter(hm, 0, all);
    say("%s attach mac %d", f, attach(r, mac));
    snprintf(name, sizeof name, "%s mac", f);
    udp_through(name, s, r, &to, tolen, 20);
    say_headers(name, hm, all, 1, v6);
    int net = headers_filter(hm, 1, all - 14);
    say("%s attach net %d", f, attach(r, net));
    snprintf(name, sizeof name, "%s net", f);
    udp_through(name, s, r, &to, tolen, 20);
    say_headers(name, hm, all - 14, 0, v6);
    int past = headers_filter(hm, 1, all - 14 + 20 + 1);
    say("%s attach past %d", f, attach(r, past));
    snprintf(name, sizeof name, "%s past the end", f);
    udp_through(name, s, r, &to, tolen, 20);
    say_headers(name, hm, 0, 0, v6);
    /* A datagram whose bytes go in pages: the headers alone are linear. */
    int linear = headers_filter(hm, 1, all - 14);
    attach(r, linear);
    snprintf(name, sizeof name, "%s paged", f);
    udp_through(name, s, r, &to, tolen, 20000);
    say_headers(name, hm, all - 14, 0, v6);
    int beyond = headers_filter(hm, 1, all - 14 + 1);
    attach(r, beyond);
    snprintf(name, sizeof name, "%s paged past the headers", f);
    udp_through(name, s, r, &to, tolen, 20000);
    say_headers(name, hm, 0, 0, v6);

    /* Classic loads: the ancillary fields, and the headers. */
    int ip = v6 ? 40 : 20;
    struct {
        const char *name;
        size_t len;
        struct sf load;
        int add;
    } loads[] = {
        {"protocol", UDP_PAYLOAD, S(C_LD_W_ABS, AD(0)), 8},
        {"pkttype", UDP_PAYLOAD, S(C_LD_W_ABS, AD(4)), 8},
        {"ifindex", UDP_PAYLOAD, S(C_LD_W_ABS, AD(8)), 8},
        {"mark", UDP_PAYLOAD, S(C_LD_W_ABS, AD(20)), 8},
        {"queue", UDP_PAYLOAD, S(C_LD_W_ABS, AD(24)), 8},
        {"hatype", UDP_PAYLOAD, S(C_LD_W_ABS, AD(28)), 8},
        {"vlan tag present", UDP_PAYLOAD, S(C_LD_W_ABS, AD(48)), 8},
        {"payload offset", UDP_PAYLOAD, S(C_LD_W_ABS, AD(52)), 8},
        /* 308, the UDP header and 300 bytes, less 290. */
        {"len", 300, S(C_LD_LEN, 0), -290},
        {"udp length", 300, S(C_LD_H_ABS, 4), -290},
        {"next header", 300, S(C_LD_B_ABS, NET(v6 ? 6 : 9)), 8},
        {"ethertype", UDP_PAYLOAD, S(C_LD_H_ABS, LL(12)), 8},
        {"destination mac", 300, S(C_LD_W_ABS, LL(0)), 8},
        {"before the mac header", 300, S(C_LD_B_ABS, LL(-1)), 8},
        {"payload byte", 300, S(C_LD_B_ABS, NET(ip + 8)), 8},
        {"paged byte", 20000, S(C_LD_B_ABS, 10000), 8},
        {"paged last header byte", 20000, S(C_LD_B_ABS, NET(ip + 7)), 8},
        {"paged payload by net", 20000, S(C_LD_B_ABS, NET(ip + 8)), 8},
    };
    for (unsigned i = 0; i < COUNT(loads); i++) {
        snprintf(name, sizeof name, "%s classic %s", f, loads[i].name);
        classic_load(name, s, r, &to, tolen, loads[i].len, loads[i].load, loads[i].add);
    }
    snprintf(name, sizeof name, "%s get filter classic", f);
    get_classic(name, r, 3);

    /* SO_LOCK_FILTER keeps the filter. */
    say("%s lock %d", f, option(r, SO_LOCK_FILTER, 1));
    say("%s attach locked %d", f, attach(r, drop));
    say("%s detach locked %d", f, option(r, SO_DETACH_FILTER, 0));
    say("%s unlock locked %d", f, option(r, SO_LOCK_FILTER, 0));

    /* A datagram takes of the receive buffer what it took as it came,
       however much the filter kept: the second of these does not fit. */
    struct sockaddr_storage small_to;
    socklen_t small_len;
    int small = udp_bound(family, 0, &small_to, &small_len);
    int one = 1;
    setsockopt(small, SOL_SOCKET, SO_RCVBUF, &one, sizeof one);
    int keep8 = PROGRAM(MOV(0, 8), EXIT());
    say("%s small attach %d", f, attach(small, keep8));
    for (int i = 0; i < 3; i++) sendto(s, udp_out, 3000, 0, (struct sockaddr *)&small_to, small_len);
    int n = 0;
    long got;
    while ((got = recv(small, udp_in, sizeof udp_in, MSG_DONTWAIT)) >= 0) n++;
    say("%s small received %d then %d", f, n, -errno);

    int fds[] = {r, s, c, small, drop, keep11, fields, fm, mac, net, past, linear, beyond, hm, keep8};
    for (unsigned i = 0; i < COUNT(fds); i++) close(fds[i]);
}

/* A network namespace of its own, whose loopback it brings up: the
   emulator gives internet sockets to a guest without a network only
   there. */
static void own_network(void) {
    say("unshare %d", unshare(CLONE_NEWNET) ? -errno : 0);
    {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof ifr);
        strcpy(ifr.ifr_name, "lo");
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        int r = ioctl(u, SIOCGIFFLAGS, &ifr) ? -errno : 0;
        ifr.ifr_flags |= IFF_UP;
        say("lo %d up %d", r, ioctl(u, SIOCSIFFLAGS, &ifr) ? -errno : 0);
        close(u);
    }
}

static int case_udp(void) {
    for (size_t i = 0; i < sizeof udp_out; i++) udp_out[i] = (unsigned char)(i * 7 + 3);
    own_network();
    udp_family(AF_INET);
    udp_family(AF_INET6);
    /* An IPv4 datagram to a dual-stack IPv6 socket is IPv4's. */
    struct sockaddr_storage any;
    socklen_t anylen;
    int r = udp_bound(AF_INET6, 1, &any, &anylen);
    int fm = map(2, 4, 64, 1, 0);
    say("dual attach %d", attach(r, fields_filter(fm)));
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = ((struct sockaddr_in6 *)&any)->sin6_port,
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    udp_through("dual", s, r, (struct sockaddr_storage *)&to, sizeof to, 20);
    say_fields("dual fields", fm);
    return 0;
}


/* bpf-prog-tcp: a listener's filter on the SYNs that come to it. */
static int tcp_listener(int family, struct sockaddr_storage *at, socklen_t *len) {
    int s = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    memset(at, 0, sizeof *at);
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)at;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        *len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)at;
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        *len = sizeof *a;
    }
    if (s < 0 || bind(s, (struct sockaddr *)at, *len) || getsockname(s, (struct sockaddr *)at, len) ||
        listen(s, 8))
        return -1;
    return s;
}
/* The connection that comes to the listener `l`. It is waited for: the
   client is woken as the SYN-ACK comes, before the acknowledgement that
   puts the connection in the listener's queue is sent. It is not waited for
   if the client was not woken (`made` 0), so that one that comes only later
   is not taken for one made in time. */
static int tcp_accept(int l, int made) {
    struct pollfd ready = {.fd = l, .events = POLLIN};
    if (made) poll(&ready, 1, 2000);
    return accept(l, NULL, NULL);
}
/* A connection to the listener `l` at `at`: whether it is made within
   `ms` (connect's result after it, 1 for made, 0 for still waiting), and
   whether the listener has it to accept; `keep` keeps the client open. */
static int tcp_try(const char *name, int family, int l, const struct sockaddr_storage *at, socklen_t len, int ms,
                   int keep) {
    int c = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int r = connect(c, (const struct sockaddr *)at, len) ? -errno : 1;
    if (r == -EINPROGRESS) {
        struct pollfd ready = {.fd = c, .events = POLLOUT};
        r = 0;
        if (poll(&ready, 1, ms) > 0) {
            int error = 0;
            socklen_t elen = sizeof error;
            getsockopt(c, SOL_SOCKET, SO_ERROR, &error, &elen);
            r = error ? -error : 1;
        }
    }
    int a = r == 1 ? tcp_accept(l, 1) : -1;
    say("%s connect %d accept %d", name, r, a >= 0 ? 1 : -errno);
    if (a >= 0) close(a);
    if (!keep) close(c);
    return keep ? c : -1;
}
/* The filter on the listener: every segment but a SYN is kept, and a SYN
   only where `load` gives `value`. */
static void syn_check(const char *name, int family, int l, const struct sockaddr_storage *at, socklen_t len,
                      struct sf load, uint32_t value) {
    struct sf f[] = {
        S(C_LD_B_ABS, 13), SJ(C_JSET_K, 0, 3, 0x02), load, SJ(C_JEQ_K, 1, 0, value), S(C_RET_K, 0),
        S(C_RET_K, 0xffffffff),
    };
    int r = attach_classic(l, f, COUNT(f));
    if (r) say("%s attach %d", name, r);
    tcp_try(name, family, l, at, len, 300, 0);
}

static void tcp_family(int family) {
    const char *f = family == AF_INET ? "v4" : "v6";
    int v6 = family == AF_INET6;
    char name[96];
    struct sockaddr_storage at;
    socklen_t len;
    int l = tcp_listener(family, &at, &len);
    say("%s listener %d", f, l >= 0);
    uint32_t mss = v6 ? 65476 : 65495;
    struct {
        const char *name;
        struct sf load;
        uint32_t value;
    } checks[] = {
        {"header length", S(C_LD_B_ABS, 12), 0xa0},
        {"acknowledgement", S(C_LD_W_ABS, 8), 0},
        {"window", S(C_LD_H_ABS, 14), mss},
        {"urgent pointer", S(C_LD_H_ABS, 18), 0},
        {"mss option", S(C_LD_H_ABS, 20), 0x0204},
        {"mss", S(C_LD_H_ABS, 22), mss},
        {"sack and timestamps", S(C_LD_W_ABS, 24), 0x0402080a},
        {"timestamp echo", S(C_LD_W_ABS, 32), 0},
        {"window scale", S(C_LD_W_ABS, 36), 0x0103030a},
        {"len", S(C_LD_LEN, 0), 40},
        {"protocol", S(C_LD_W_ABS, AD(0)), v6 ? 0x86dd : 0x800},
        {"pkttype", S(C_LD_W_ABS, AD(4)), 0},
        {"ifindex", S(C_LD_W_ABS, AD(8)), 1},
        {"hatype", S(C_LD_W_ABS, AD(28)), 772},
        {"payload offset", S(C_LD_W_ABS, AD(52)), 40},
        {"ip protocol", S(C_LD_B_ABS, NET(v6 ? 6 : 9)), 6},
        {"hops", S(C_LD_B_ABS, NET(v6 ? 7 : 8)), 64},
        {"ethertype", S(C_LD_H_ABS, LL(12)), v6 ? 0x86dd : 0x800},
        {"a window it does not have", S(C_LD_H_ABS, 14), 1},
    };
    for (unsigned i = 0; i < COUNT(checks); i++) {
        snprintf(name, sizeof name, "%s %s", f, checks[i].name);
        syn_check(name, family, l, &at, len, checks[i].load, checks[i].value);
    }

    /* A SYN the filter drops is sent again, and comes once the filter has
       gone. */
    struct sf none[] = {S(C_RET_K, 0)};
    say("%s attach drop %d", f, attach_classic(l, none, COUNT(none)));
    int c = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int r = connect(c, (struct sockaddr *)&at, len) ? -errno : 0;
    struct pollfd ready = {.fd = c, .events = POLLOUT};
    say("%s dropped connect %d ready %d", f, r, poll(&ready, 1, 300));
    say("%s detach %d", f, option(l, SO_DETACH_FILTER, 0));
    int made = poll(&ready, 1, 3000);
    int error = 0;
    socklen_t elen = sizeof error;
    getsockopt(c, SOL_SOCKET, SO_ERROR, &error, &elen);
    int a = tcp_accept(l, made);
    say("%s sent again ready %d error %d accept %d", f, made, error, a >= 0 ? 1 : -errno);
    if (a >= 0) close(a);
    close(c);

    /* The accepted socket has the listener's filter, and its lock. */
    struct sf all[] = {S(C_LD_IMM, 7), S(C_RET_K, 0xffffffff)};
    say("%s attach all %d", f, attach_classic(l, all, COUNT(all)));
    say("%s lock %d", f, option(l, SO_LOCK_FILTER, 1));
    c = socket(family, SOCK_STREAM | SOCK_NONBLOCK, 0);
    connect(c, (struct sockaddr *)&at, len);
    ready.fd = c;
    a = tcp_accept(l, poll(&ready, 1, 2000));
    say("%s accepted %d", f, a >= 0);
    snprintf(name, sizeof name, "%s accepted's filter", f);
    get_classic(name, a, 2);
    snprintf(name, sizeof name, "%s accepted's lock", f);
    get(name, a, SO_LOCK_FILTER);
    say("%s accepted's detach %d", f, option(a, SO_DETACH_FILTER, 0));
    close(a);
    close(c);
    close(l);
}

static int case_tcp(void) {
    own_network();
    tcp_family(AF_INET);
    tcp_family(AF_INET6);
    return 0;
}

/* bpf-prog-segments: a connected socket's filter on the segments that come
   to it. Nothing printed depends on when: what comes is waited for, and
   what must not come is looked for once the client's tcp_info says that its
   segment went again, so that the first was dropped. */
#define SEG_WATCHDOG 10000
static unsigned char seg_out[60000], seg_in[60000];
/* A connection to the listener `l`: its two sides. */
static void seg_pair(int family, int l, const struct sockaddr_storage *at, socklen_t len, int *c, int *s) {
    *c = socket(family, SOCK_STREAM, 0);
    if (connect(*c, (const struct sockaddr *)at, len)) say("pair connect %d", -errno);
    struct pollfd ready = {.fd = l, .events = POLLIN};
    poll(&ready, 1, 2000);
    *s = accept(l, NULL, NULL);
    if (*s < 0) say("pair accept %d", -errno);
}
/* The first `want` bytes that come to `s`, or what there is at its end. */
static long seg_read(int s, long want) {
    long all = 0, n = 0;
    while (all < want) {
        struct pollfd ready = {.fd = s, .events = POLLIN};
        if (poll(&ready, 1, SEG_WATCHDOG) <= 0) return -ETIMEDOUT;
        n = recv(s, seg_in + all, sizeof seg_in - all, MSG_DONTWAIT);
        if (n <= 0) break;
        all += n;
    }
    return n < 0 ? -errno : all;
}
/* Waits until `fd`'s tcp_info has `value` at `at`, or more. */
static void seg_wait(const char *name, int fd, int at, uint32_t value) {
    for (int i = 0; i < SEG_WATCHDOG / 5; i++) {
        uint32_t info[70];
        socklen_t len = sizeof info;
        memset(info, 0, sizeof info);
        getsockopt(fd, IPPROTO_TCP, 11, info, &len);
        if (value ? info[at / 4] >= value : !info[at / 4]) return;
        struct timespec little = {0, 5000000};
        nanosleep(&little, NULL);
    }
    say("%s: %d never %u", name, at, value);
}
#define SEG_UNACKED 24
#define SEG_RETRANS 100
/* A filter on the server's side that keeps as many bytes of a segment's
   data as `load` gives, and `add`; what comes of 300 bytes. Only the first
   segment's data starts as it does, so what is sent again is dropped. */
static void seg_load(const char *name, int family, int l, const struct sockaddr_storage *at, socklen_t len,
                     struct sf load, int add) {
    int c, s;
    seg_pair(family, l, at, len, &c, &s);
    struct sf f[] = {
        S(C_LD_B_ABS, 12), S(C_ALU_K(C_RSH), 2), S(C_ALU_K(C_AND), 0x3c), S(C_TAX, 0), S(C_LD_LEN, 0),
        S(C_ALU_X(C_SUB), 0), SJ(C_JEQ_K, 6, 0, 0), S(C_LD_B_IND, 0), SJ(C_JEQ_K, 0, 5, 0xff),
        load, S(C_ALU_K(C_ADD), add), S(C_ALU_X(C_ADD), 0), S(C_RET_A, 0), S(C_RET_K, 0xffffffff),
        S(C_RET_K, 0),
    };
    int r = attach_classic(s, f, COUNT(f));
    if (r) say("%s attach %d", name, r);
    unsigned char marked[300];
    memcpy(marked, seg_out, sizeof marked);
    marked[0] = 0xff;
    send(c, marked, sizeof marked, 0);
    say("%s kept %ld", name, seg_read(s, 1));
    close(s);
    close(c);
}
/* A filter on the server's side that keeps a segment with the flag `flag`
   only where `load` gives `value`, and every other; whether the client's
   end or urgent byte comes. */
static void seg_check(const char *name, int family, int l, const struct sockaddr_storage *at, socklen_t len, int flag,
                      struct sf load, uint32_t value, int kept) {
    int c, s;
    seg_pair(family, l, at, len, &c, &s);
    struct sf f[] = {
        S(C_LD_B_ABS, 13), SJ(C_JSET_K, 0, 3, flag), load, SJ(C_JEQ_K, 1, 0, value), S(C_RET_K, 0),
        S(C_RET_K, 0xffffffff),
    };
    int r = attach_classic(s, f, COUNT(f));
    if (r) say("%s attach %d", name, r);
    if (flag == 0x20)
        send(c, seg_out, 5, MSG_OOB);
    else
        shutdown(c, SHUT_WR);
    if (kept) {
        say("%s came %ld", name, seg_read(s, 1));
    } else {
        seg_wait(name, c, SEG_RETRANS, 1);
        long n = recv(s, seg_in, sizeof seg_in, MSG_DONTWAIT);
        say("%s came %ld", name, n < 0 ? -errno : n);
    }
    close(s);
    close(c);
}
static void seg_family(int family) {
    const char *f = family == AF_INET ? "v4" : "v6";
    int v6 = family == AF_INET6, ip = v6 ? 40 : 20;
    char name[96];
    struct sockaddr_storage at;
    socklen_t len;
    int l = tcp_listener(family, &at, &len), c, s;
    say("%s listener %d", f, l >= 0);
    struct {
        const char *name;
        struct sf load;
        int add;
    } loads[] = {
        /* 0x80, 32 bytes; PSH and ACK; the window, scaled. */
        {"header length", S(C_LD_B_ABS, 12), 0},
        {"flags", S(C_LD_B_ABS, 13), 0},
        {"window", S(C_LD_H_ABS, 14), 0},
        {"urgent pointer", S(C_LD_H_ABS, 18), 8},
        {"timestamps", S(C_LD_H_ABS, 20), 0},
        {"timestamps' length", S(C_LD_H_ABS, 22), -2000},
        {"len", S(C_LD_LEN, 0), -290},
        {"first byte", S(C_LD_B_ABS, 32), 1},
        {"a byte", S(C_LD_B_ABS, 35), 1},
        {"protocol", S(C_LD_W_ABS, AD(0)), v6 ? -0x86d0 : -0x7f0},
        {"pkttype", S(C_LD_W_ABS, AD(4)), 8},
        {"ifindex", S(C_LD_W_ABS, AD(8)), 8},
        {"mark", S(C_LD_W_ABS, AD(20)), 8},
        {"hatype", S(C_LD_W_ABS, AD(28)), -700},
        {"payload offset", S(C_LD_W_ABS, AD(52)), 0},
        {"ip length", S(C_LD_H_ABS, NET(v6 ? 4 : 2)), -300},
        {"ip protocol", S(C_LD_B_ABS, NET(v6 ? 6 : 9)), 0},
        {"hops", S(C_LD_B_ABS, NET(v6 ? 7 : 8)), 0},
        {"version or fragment", S(C_LD_B_ABS, NET(v6 ? 0 : 6)), 0},
        {"a byte from the network header", S(C_LD_B_ABS, NET(ip + 32 + 3)), 1},
        {"ethertype", S(C_LD_H_ABS, LL(12)), v6 ? -0x86d0 : -0x7f0},
    };
    for (unsigned i = 0; i < COUNT(loads); i++) {
        snprintf(name, sizeof name, "%s %s", f, loads[i].name);
        seg_load(name, family, l, &at, len, loads[i].load, loads[i].add);
    }
    struct {
        const char *name;
        int flag;
        struct sf load;
        uint32_t value;
        int kept;
    } checks[] = {
        {"end's flags", 1, S(C_LD_B_ABS, 13), 0x11, 1},
        {"end's length", 1, S(C_LD_LEN, 0), 32, 1},
        {"end's other length", 1, S(C_LD_LEN, 0), 31, 0},
        {"urgent flags", 0x20, S(C_LD_B_ABS, 13), 0x38, 1},
        {"urgent pointer set", 0x20, S(C_LD_H_ABS, 18), 5, 1},
        {"urgent length", 0x20, S(C_LD_LEN, 0), 37, 1},
    };
    for (unsigned i = 0; i < COUNT(checks); i++) {
        snprintf(name, sizeof name, "%s %s", f, checks[i].name);
        seg_check(name, family, l, &at, len, checks[i].flag, checks[i].load, checks[i].value,
                  checks[i].kept);
    }

    /* The context's fields, of a small segment and of one of many. */
    static const int lengths[] = {300, 60000};
    for (unsigned i = 0; i < COUNT(lengths); i++) {
        seg_pair(family, l, &at, len, &c, &s);
        int m = map(2, 4, 64, 1, 0);
        snprintf(name, sizeof name, "%s fields of %d", f, lengths[i]);
        say("%s attach %d", name, attach(s, fields_filter(m)));
        int priority = 3;
        setsockopt(c, SOL_SOCKET, SO_PRIORITY, &priority, sizeof priority);
        send(c, seg_out, lengths[i], 0);
        say("%s read %ld", name, seg_read(s, lengths[i]));
        say_fields(name, m);
        close(m);
        close(s);
        close(c);
    }
    /* An acknowledgement's, at the other side, and a reset's. */
    for (int reset = 0; reset < 2; reset++) {
        seg_pair(family, l, &at, len, &c, &s);
        int m = map(2, 4, 64, 1, 0);
        snprintf(name, sizeof name, "%s fields of %s", f, reset ? "a reset" : "an acknowledgement");
        say("%s attach %d", name, attach(c, fields_filter(m)));
        if (reset) {
            struct linger now = {1, 0};
            setsockopt(s, SOL_SOCKET, SO_LINGER, &now, sizeof now);
            close(s);
            say("%s read %ld", name, seg_read(c, 1));
        } else {
            send(c, seg_out, 300, 0);
            say("%s read %ld", name, seg_read(s, 300));
            seg_wait(name, c, SEG_UNACKED, 0);
            close(s);
        }
        say_fields(name, m);
        close(m);
        close(c);
    }
    /* A SYN-ACK goes with its listener's type of service, or traffic
       class, and priority (tcp_v4_send_synack, tcp_v6_send_synack), and
       gso_segs 0, as tcp_make_synack makes it apart from
       __tcp_transmit_skb: once connected, what the client's filter saw
       last is the SYN-ACK. */
    struct sockaddr_storage kat;
    socklen_t klen;
    int k = tcp_listener(family, &kat, &klen);
    int tos = 0xb0, priority = 5;
    /* The type of service first: it sets the priority too. */
    int set_tos = setsockopt(k, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? 67 : 1, &tos, sizeof tos) ? -errno : 0;
    int set_priority = setsockopt(k, SOL_SOCKET, SO_PRIORITY, &priority, sizeof priority) ? -errno : 0;
    say("%s SYN-ACK listener %d %d", f, set_tos, set_priority);
    for (int headers = 0; headers < 2; headers++) {
        int m = map(2, 4, headers ? 72 : 64, 1, 0);
        snprintf(name, sizeof name, "%s %s of a SYN-ACK", f, headers ? "headers" : "fields");
        c = socket(family, SOCK_STREAM, 0);
        say("%s attach %d", name, attach(c, headers ? headers_filter(m, 1, 2) : fields_filter(m)));
        say("%s connect %d", name, connect(c, (struct sockaddr *)&kat, klen) ? -errno : 0);
        if (headers)
            say_headers(name, m, 2, 0, v6);
        else
            say_fields(name, m);
        s = accept(k, NULL, NULL);
        close(s);
        close(c);
        close(m);
    }
    /* The task the client's filter sees the SYN-ACK in: the connecting
       one, which runs the softirq its SYN raises, as nobody here. The
       filter keeps what bpf_get_current_uid_gid gave the first segment. */
    int m = map(2, 4, 16, 1, 0);
    int first = PROGRAM(KEY4(m), CALL(LOOKUP), JEQ(0, 0, 7), MOV_REG(7, 0), LDX_W(1, 7, 8), JEQ(1, 0, 1),
                        I(0x05, 0, 0, 3, 0), CALL(15), STX_DW(7, 0, 0), ST_W(7, 8, 1), MOV(0, -1), EXIT());
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        c = socket(family, SOCK_STREAM, 0);
        if (attach(c, first) || connect(c, (struct sockaddr *)&kat, klen)) _exit(2);
        _exit(0);
    }
    int status = 0;
    say("%s uid_gid child %d", f, waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    uint32_t ids[4] = {0};
    long found = value0(m, ids);
    say("%s uid_gid of a SYN-ACK lookup %ld: %u %u %u", f, found, ids[0], ids[1], ids[2]);
    s = accept(k, NULL, NULL);
    close(s);
    close(first);
    close(m);
    close(k);
    /* The task, not the socket's owner: a client made as root connects
       and writes as nobody. The listener's filter sees the SYN, the
       handshake's last acknowledgement and the first data in that task,
       and the client's the SYN-ACK. The filter keeps
       bpf_get_current_uid_gid of the first three segments at 8, 16 and
       24, and their count at 0. */
    k = tcp_listener(family, &kat, &klen);
    int ml = map(2, 4, 32, 1, 0), mc = map(2, 4, 32, 1, 0);
    int three[2];
    for (int i = 0; i < 2; i++)
        three[i] = PROGRAM(KEY4(i ? mc : ml), CALL(LOOKUP), JEQ(0, 0, 14), MOV_REG(7, 0), CALL(15),
                           LDX_W(1, 7, 0), JEQ(1, 0, 3), JEQ(1, 1, 4), JEQ(1, 2, 5), I(0x05, 0, 0, 7, 0),
                           STX_DW(7, 0, 8), I(0x05, 0, 0, 3, 0), STX_DW(7, 0, 16), I(0x05, 0, 0, 1, 0),
                           STX_DW(7, 0, 24), ADD(1, 1), STX_W(7, 1, 0), MOV(0, -1), EXIT());
    say("%s owner's attach %d", f, attach(k, three[0]));
    child = fork();
    if (child == 0) {
        c = socket(family, SOCK_STREAM, 0);
        if (attach(c, three[1])) _exit(1);
        if (setgid(65534) || setuid(65534)) _exit(2);
        if (connect(c, (struct sockaddr *)&kat, klen) || write(c, "x", 1) != 1) _exit(3);
        _exit(0);
    }
    say("%s owner's child %d", f, waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    uint32_t seen[8] = {0};
    found = value0(ml, seen);
    say("%s owner's listener lookup %ld: count %u SYN %u %u last ACK %u %u data %u %u", f, found, seen[0], seen[2],
        seen[3], seen[4], seen[5], seen[6], seen[7]);
    memset(seen, 0, sizeof seen);
    found = value0(mc, seen);
    say("%s owner's client lookup %ld: SYN-ACK %u %u", f, found, seen[2], seen[3]);
    s = accept(k, NULL, NULL);
    close(s);
    close(three[0]);
    close(three[1]);
    close(ml);
    close(mc);
    close(k);
    /* The socket a filter runs for: the listener's filter sees the SYN
       and, while the connection is a request, its last acknowledgement
       as the listener; the data after it as the connection, which has the
       listener's filter and a cookie of its own. The filter keeps
       bpf_get_socket_cookie of the first three segments at 8, 16 and 24,
       and their count at 0. Cookies differ from boot to boot, so only how
       they compare is printed. */
    k = tcp_listener(family, &kat, &klen);
    ml = map(2, 4, 32, 1, 0);
    three[0] = PROGRAM(MOV_REG(6, 1), KEY4(ml), CALL(LOOKUP), JEQ(0, 0, 15), MOV_REG(7, 0), MOV_REG(1, 6),
                       CALL(46), LDX_W(1, 7, 0), JEQ(1, 0, 3), JEQ(1, 1, 4), JEQ(1, 2, 5), I(0x05, 0, 0, 7, 0),
                       STX_DW(7, 0, 8), I(0x05, 0, 0, 3, 0), STX_DW(7, 0, 16), I(0x05, 0, 0, 1, 0),
                       STX_DW(7, 0, 24), ADD(1, 1), STX_W(7, 1, 0), MOV(0, -1), EXIT());
    say("%s cookie attach %d", f, attach(k, three[0]));
    child = fork();
    if (child == 0) {
        c = socket(family, SOCK_STREAM, 0);
        if (connect(c, (struct sockaddr *)&kat, klen) || write(c, "x", 1) != 1) _exit(1);
        _exit(0);
    }
    say("%s cookie child %d", f, waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    s = accept(k, NULL, NULL);
    uint64_t cookies[4] = {0};
    found = value0(ml, cookies);
    say("%s cookie lookup %ld: count %u SYN and last ACK the same %d data another %d zero %d", f, found,
        (uint32_t)cookies[0], cookies[1] == cookies[2], cookies[3] != cookies[1],
        !cookies[1] || !cookies[2] || !cookies[3]);
    close(s);
    close(three[0]);
    close(ml);
    close(k);
    /* A locked filter, and what comes whole. */
    seg_pair(family, l, &at, len, &c, &s);
    int lock = 1;
    struct sf all[] = {S(C_RET_K, 0xffffffff)};
    say("%s attach all %d", f, attach_classic(s, all, COUNT(all)));
    say("%s lock %d", f, setsockopt(s, SOL_SOCKET, SO_LOCK_FILTER, &lock, sizeof lock) ? -errno : 0);
    send(c, seg_out, 300, 0);
    say("%s read %ld", f, seg_read(s, 300));
    say("%s bytes %d", f, memcmp(seg_in, seg_out, 300));
    close(c);
    close(s);
    close(l);
}
static int case_segments(void) {
    for (size_t i = 0; i < sizeof seg_out; i++) seg_out[i] = (unsigned char)(i * 7 + 3);
    own_network();
    seg_family(AF_INET);
    seg_family(AF_INET6);
    return 0;
}

/* BPF_PROG_TEST_RUN's attr->test. */
struct test_attr {
    uint32_t prog_fd, retval, data_size_in, data_size_out;
    uint64_t data_in, data_out;
    uint32_t repeat, duration, ctx_size_in, ctx_size_out;
    uint64_t ctx_in, ctx_out;
    uint32_t flags, cpu, batch_size, pad;
};
#define PROG_TEST_RUN 10
static unsigned char run_in[3712 + 17 * 4096 + 1], run_out[8192];
static uint32_t ctx_in[50], ctx_out[48];

/* A packet of `size` bytes to `dest`, of Ethernet type `type`, whose byte
   n past the Ethernet header is n * 3 + 1. */
static void frame(const unsigned char dest[6], unsigned type, size_t size) {
    static const unsigned char source[6] = {0x02, 0, 0, 0, 0, 1};
    memcpy(run_in, dest, 6);
    memcpy(run_in + 6, source, 6);
    run_in[12] = (unsigned char)(type >> 8);
    run_in[13] = (unsigned char)type;
    for (size_t n = 14; n < size; n++) run_in[n] = (unsigned char)((n - 14) * 3 + 1);
}
static struct test_attr run_of(int fd, uint32_t size) {
    struct test_attr t;
    memset(&t, 0, sizeof t);
    t.prog_fd = (uint32_t)fd;
    t.data_size_in = size;
    t.data_in = (uintptr_t)run_in;
    t.data_out = (uintptr_t)run_out;
    t.data_size_out = sizeof run_out;
    return t;
}
static struct test_attr with_context(struct test_attr t) {
    t.ctx_in = (uintptr_t)ctx_in;
    t.ctx_size_in = 192;
    t.ctx_out = (uintptr_t)ctx_out;
    t.ctx_size_out = 192;
    return t;
}
/* The run's result, retval and sizes out; not its duration, which is the
   time a run took. */
static long test_run(const char *name, struct test_attr *t) {
    memset(run_out, 0xee, sizeof run_out);
    memset(ctx_out, 0xee, sizeof ctx_out);
    long r = bpf(PROG_TEST_RUN, t, sizeof *t);
    say("%s %ld retval %u size out %u ctx size out %u", name, r, t->retval, t->data_size_out, t->ctx_size_out);
    return r;
}
/* Whether what came back is the packet with its Ethernet header zeroed,
   up to `size` bytes, and nothing past it. */
static void say_out(const char *name, size_t size) {
    static const unsigned char zeros[14];
    say("%s header zeroed %d rest same %d untouched after %d", name, !memcmp(run_out, zeros, 14),
        !memcmp(run_out + 14, run_in + 14, size - 14), size < sizeof run_out ? run_out[size] == 0xee : -1);
}
#define RUN_FIELD(off) PROGRAM(LDX_W(0, 1, off), EXIT())

static int case_testrun(void) {
    static const unsigned char zero[6], all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
                                   group[6] = {0x01, 0, 0x5e, 0, 0, 1}, other[6] = {0x02, 0, 0, 0, 0, 2};
    /* Only the loopback is in the namespace. */
    own_network();
    int len = RUN_FIELD(0);
    say("len filter %d", len >= 0);
    frame(zero, 0x0800, 64);
    struct test_attr t = run_of(len, 64);
    test_run("ipv4 64", &t);
    say_out("ipv4 64", 64);
    /* No room needed: data_size_out 0 copies it all. */
    t = run_of(len, 64);
    t.data_size_out = 0;
    test_run("no size out", &t);
    say_out("no size out", 64);
    t = run_of(len, 64);
    t.data_out = 0;
    test_run("no data out", &t);
    t = run_of(len, 64);
    t.data_size_out = 20;
    test_run("20 out", &t);
    say("20 out header zeroed %d rest same %d untouched after %d", run_out[0] == 0 && run_out[13] == 0,
        !memcmp(run_out + 14, run_in + 14, 6), run_out[20] == 0xee);
    /* A data_out or ctx_out that runs into an unmapped page: the copy
       writes up to that page and the run is EFAULT, its sizes and result
       not written. Once in the linear part, and once in the pages: 4000
       bytes reach past the linear part's 3712 + 14. */
    unsigned char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (pages != MAP_FAILED && munmap(pages + 4096, 4096) == 0) {
        static const struct {
            const char *name;
            uint32_t size, room;
        } cuts[] = {{"cut linear", 64, 10}, {"cut pages", 5000, 4000}};
        for (size_t c = 0; c < sizeof cuts / sizeof cuts[0]; c++) {
            frame(zero, 0x0800, cuts[c].size);
            memset(pages, 0xee, 4096);
            t = run_of(len, cuts[c].size);
            t.data_out = (uintptr_t)(pages + 4096 - cuts[c].room);
            t.data_size_out = 0;
            t.retval = 7;
            long r = bpf(PROG_TEST_RUN, &t, sizeof t);
            unsigned char *at = pages + 4096 - cuts[c].room;
            size_t same = 14 <= cuts[c].room ? !memcmp(at + 14, run_in + 14, cuts[c].room - 14) : 1;
            say("%s %ld retval %u size out %u header zeroed %d rest same %d before untouched %d", cuts[c].name, r,
                t.retval, t.data_size_out, at[0] == 0 && at[cuts[c].room < 14 ? cuts[c].room - 1 : 13] == 0,
                (int)same, at[-1] == 0xee);
        }
        frame(zero, 0x0800, 64);
        memset(pages, 0xee, 4096);
        memset(ctx_in, 0, sizeof ctx_in);
        t = with_context(run_of(len, 64));
        t.ctx_out = (uintptr_t)(pages + 4096 - 100);
        long r = bpf(PROG_TEST_RUN, &t, sizeof t);
        uint32_t ifindex;
        memcpy(&ifindex, pages + 4096 - 100 + 40, 4);
        say("cut context %ld retval %u ctx size out %u ifindex %u", r, t.retval, t.ctx_size_out, ifindex);
        munmap(pages, 4096);
    }
    /* An Ethernet header alone, of a type with no header of its own to
       check (master refuses a short IPv4 or IPv6 one, 7.0 does not). */
    frame(zero, 0x0806, 14);
    t = run_of(len, 14);
    test_run("header alone", &t);

    /* The packet's type by its destination, on the loopback, whose address
       and broadcast address are zeros. */
    int pkt_type = RUN_FIELD(4);
    const unsigned char *dests[] = {zero, all, group, other};
    const char *dest_names[] = {"zero", "broadcast", "group", "other"};
    for (int i = 0; i < 4; i++) {
        char name[48];
        frame(dests[i], 0x0800, 64);
        t = run_of(pkt_type, 64);
        snprintf(name, sizeof name, "pkt_type to %s", dest_names[i]);
        test_run(name, &t);
    }
    /* The protocol, in network order: the type, or 802.2's for a length. */
    int protocol = RUN_FIELD(16);
    const unsigned types[] = {0x0800, 0x86dd, 0x0806, 0x88cc, 0x0600, 0x05ff, 0x0000, 0x0100};
    for (int i = 0; i < 8; i++) {
        char name[48];
        frame(zero, types[i], 64);
        t = run_of(protocol, 64);
        snprintf(name, sizeof name, "protocol of %04x", types[i]);
        test_run(name, &t);
    }

    /* Every field a socket filter reads, without a context and with one. */
    int fm = map(2, 4, 64, 1, 0);
    int fields = fields_filter(fm);
    say("fields filter %d", fields >= 0);
    frame(zero, 0x86dd, 100);
    t = run_of(fields, 100);
    test_run("fields", &t);
    say_fields("fields", fm);
    memset(ctx_in, 0, sizeof ctx_in);
    ctx_in[2] = 7;      /* mark */
    ctx_in[8] = 3;      /* priority */
    ctx_in[9] = 4;      /* ingress_ifindex */
    ctx_in[41] = 2;     /* gso_segs */
    ctx_in[44] = 1400;  /* gso_size */
    t = with_context(run_of(fields, 100));
    test_run("fields with context", &t);
    say_fields("fields with context", fm);
    say("context out mark %u priority %u ingress %u ifindex %u wire_len %u gso_segs %u gso_size %u", ctx_out[2],
        ctx_out[8], ctx_out[9], ctx_out[10], ctx_out[40], ctx_out[41], ctx_out[44]);

    /* The headers: the MAC header as it came, then the network header. */
    int hm = map(2, 4, 72, 1, 0);
    frame(other, 0x0800, 64);
    t = run_of(headers_filter(hm, 0, 20), 64);
    test_run("mac header", &t);
    {
        unsigned char v[72] = {0};
        long r = value0(hm, v);
        int32_t result;
        memcpy(&result, v + 64, 4);
        printf("mac header lookup %ld result %d:", r, result);
        for (int i = 0; i < 20; i++) printf(" %02x", v[i]);
        putchar('\n');
        fflush(stdout);
    }
    /* Classic loads: from the start of the data, the network header and
       the MAC header, and past the end. */
#define RUN_LOAD(name, ...)                                         \
    do {                                                            \
        t = run_of(PROGRAM(MOV_REG(6, 1), __VA_ARGS__, EXIT()), 64); \
        test_run(name, &t);                                         \
    } while (0)
    RUN_LOAD("abs 32 at 0", ABS(S_W, 0));
    RUN_LOAD("abs 8 from the network header", ABS(S_B, NET(9)));
    RUN_LOAD("abs 8 from the MAC header", ABS(S_B, LL(11)));
    RUN_LOAD("abs 16 at the type", ABS(S_H, LL(12)));
    RUN_LOAD("abs 8 at 50", ABS(S_B, 49), MOV(0, 2), ABS(S_B, 50));
    RUN_LOAD("ind 16 at 48", MOV(7, 40), IND(S_H, 7, 8));

    /* The helpers: the task's, and the socket's own owner. */
    int pid = PROGRAM(CALL(14), EXIT()); /* bpf_get_current_pid_tgid */
    t = run_of(pid, 64);
    memset(run_out, 0, 1);
    long r = bpf(PROG_TEST_RUN, &t, sizeof t);
    say("pid_tgid %ld is the thread %d", r, t.retval == (uint32_t)syscall(SYS_gettid));
    t = run_of(PROGRAM(CALL(15), EXIT()), 64); /* bpf_get_current_uid_gid */
    test_run("uid_gid", &t);
    int socket_uid = PROGRAM(CALL(SOCKET_UID), EXIT());
    t = run_of(socket_uid, 64);
    test_run("socket uid", &t);
    /* That owner is root of the user namespace that owns the network
       namespace, as that namespace sees it: the overflow ID while it maps
       no root, then 0. */
    {
        unsigned outer = (unsigned)geteuid();
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            say("unshare user and net %d", unshare(CLONE_NEWUSER | CLONE_NEWNET) ? -errno : 0);
            t = run_of(socket_uid, 64);
            test_run("socket uid, no root mapped", &t);
            char line[32];
            int n = snprintf(line, sizeof line, "0 %u 1\n", outer);
            int fd = open("/proc/self/uid_map", O_WRONLY);
            say("uid_map %ld", fd < 0 ? -errno : (long)(write(fd, line, (size_t)n) == n ? 0 : -errno));
            if (fd >= 0) close(fd);
            t = run_of(socket_uid, 64);
            test_run("socket uid, root mapped", &t);
            _exit(0);
        }
        int status = 0;
        say("socket uid child %d", child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status));
    }
    /* Each run's socket has a cookie of its own, the same in each repeat. */
    int cm = map(2, 4, 16, 1, 0);
    int cookie = PROGRAM(MOV_REG(6, 1), KEY4(cm), CALL(LOOKUP), JEQ(0, 0, 7), MOV_REG(7, 0), MOV_REG(1, 6),
                         CALL(SOCKET_COOKIE), LDX_DW(1, 7, 0), STX_DW(7, 0, 0), STX_DW(7, 1, 8), MOV(0, 1), EXIT());
    say("cookie filter %d", cookie >= 0);
    uint64_t cookies[2][2];
    for (int i = 0; i < 2; i++) {
        t = run_of(cookie, 64);
        t.repeat = 2;
        test_run("cookie", &t);
        value0(cm, cookies[i]);
    }
    say("cookie set %d same in a repeat %d differs in the next run %d", cookies[0][0] != 0,
        cookies[0][0] == cookies[0][1], cookies[1][0] != cookies[0][0]);
    /* A queue gives back what was pushed, then none (ENOENT); a stack
       the last pushed; a bloom filter holds what was pushed. */
    {
        int q = map(22, 0, 8, 4, 0), st = map(23, 0, 8, 4, 0), bl = map(30, 0, 4, 8, 0);
#define PUSHED(fd, value) ST_DW(10, -8, value), LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, -8), MOV(3, 0), CALL(PUSH)
#define TAKEN(fd, id) LD_MAP(1, fd), MOV_REG(2, 10), ADD(2, -16), CALL(id)
        t = run_of(PROGRAM(PUSHED(q, 7), TAKEN(q, POP), LDX_DW(0, 10, -16), EXIT()), 64);
        test_run("queue push and pop", &t);
        t = run_of(PROGRAM(TAKEN(q, POP), EXIT()), 64);
        test_run("pop of an empty queue", &t);
        t = run_of(PROGRAM(PUSHED(st, 1), PUSHED(st, 2), TAKEN(st, PEEK), LDX_DW(0, 10, -16), EXIT()), 64);
        test_run("stack peek", &t);
        t = run_of(PROGRAM(ST_W(10, -4, 5), LD_MAP(1, bl), MOV_REG(2, 10), ADD(2, -4), MOV(3, 0), CALL(PUSH),
                           LD_MAP(1, bl), MOV_REG(2, 10), ADD(2, -4), CALL(PEEK), EXIT()),
                   64);
        test_run("bloom push and peek", &t);
#undef TAKEN
#undef PUSHED
        close(q);
        close(st);
        close(bl);
    }

    /* cb[] goes in, and the program changes it for the next run and for
       what comes back. */
    int cb = PROGRAM(LDX_W(2, 1, 48), ADD(2, 1), STX_W(1, 2, 48), LDX_W(3, 1, 64), ADD(3, 10), STX_W(1, 3, 64),
                     MOV_REG(0, 2), EXIT());
    memset(ctx_in, 0, sizeof ctx_in);
    ctx_in[12] = 5;   /* cb[0] */
    ctx_in[16] = 100; /* cb[4] */
    ctx_in[38] = 11;  /* tstamp */
    ctx_in[46] = 12;  /* hwtstamp */
    frame(zero, 0x0800, 64);
    t = with_context(run_of(cb, 64));
    t.repeat = 4;
    test_run("cb repeat 4", &t);
    say("cb out %u %u %u %u %u tstamp %u hwtstamp %u", ctx_out[12], ctx_out[13], ctx_out[14], ctx_out[15],
        ctx_out[16], ctx_out[38], ctx_out[46]);
    t = with_context(run_of(cb, 64));
    t.ctx_in = 0;
    t.ctx_size_in = 0;
    test_run("cb out alone", &t);
    say("cb out alone %u %u ifindex %u wire_len %u", ctx_out[12], ctx_out[16], ctx_out[10], ctx_out[40]);
    /* A map's value counts the runs of a repeat. */
    int rm = map(2, 4, 8, 1, 0);
    int count = PROGRAM(KEY4(rm), CALL(LOOKUP), JEQ(0, 0, 3), LDX_DW(1, 0, 0), ADD(1, 1), STX_DW(0, 1, 0),
                        MOV(0, 0), EXIT());
    t = run_of(count, 64);
    t.repeat = 5;
    test_run("count repeat 5", &t);
    t = run_of(count, 64);
    t.repeat = 0;
    test_run("count repeat 0", &t);
    uint64_t runs = 0;
    r = value0(rm, &runs);
    say("runs lookup %ld %llu", r, (unsigned long long)runs);
    /* A map of maps gives the map at a key, whose value the program then
       writes, and null at a key with none. */
    {
        int inner = map(2, 4, 8, 1, 0);
        uint32_t of[32] = {12, 4, 4, 2, 0, (uint32_t)inner};
        int outer = (int)bpf(0, of, sizeof of);
        uint32_t key = 0, held = (uint32_t)inner;
        uint64_t u[4] = {(uint32_t)outer, (uintptr_t)&key, (uintptr_t)&held, 0};
        say("map of maps %d update %ld", inner > 0 && outer > 0, bpf(2, u, sizeof u));
#define WRITE_INNER(k)                                                                                  \
    ST_W(10, -4, k), LD_MAP(1, outer), MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP), JEQ(0, 0, 8), MOV_REG(1, 0), \
        ST_W(10, -8, 0), MOV_REG(2, 10), ADD(2, -8), CALL(LOOKUP), ST_DW(0, 0, 41), MOV(0, 1), EXIT(),   \
        MOV(0, 7), EXIT()
        t = run_of(PROGRAM(WRITE_INNER(0)), 64);
        test_run("map of maps write", &t);
        uint64_t written = 0;
        r = value0(inner, &written);
        say("map of maps value %ld %llu", r, (unsigned long long)written);
        t = run_of(PROGRAM(WRITE_INNER(1)), 64);
        test_run("map of maps key with none", &t);
#undef WRITE_INNER
        close(outer);
        close(inner);
    }

    /* A packet in pages past its linear part, a page less the headroom and
       tailroom Linux keeps. */
    frame(zero, 0x0800, 5000);
    t = run_of(len, 5000);
    test_run("5000 bytes", &t);
    say_out("5000 bytes", 5000);
    /* data_end sets the linear part; what comes back is the same. */
    memset(ctx_in, 0, sizeof ctx_in);
    ctx_in[20] = 40; /* data_end */
    frame(zero, 0x0800, 3000);
    t = with_context(run_of(len, 3000));
    test_run("data_end 40", &t);
    say_out("data_end 40", 3000);
    say("data_end 40 context out data_end %u", ctx_out[20]);
    /* Nothing comes back of these: 7.0 copies no part of a packet in
       pages that data_size_out cuts, and master the part that fits. */
    t = run_of(len, 3712 + 17 * 4096);
    t.data_out = 0;
    t.data_size_out = 0;
    test_run("most pages", &t);
    t = run_of(len, 3712 + 17 * 4096 + 1);
    test_run("one page too many", &t);

    /* The checks, in their order. */
    frame(zero, 0x0800, 64);
    struct test_attr ok = run_of(len, 64), bad;
#define BAD(name, field, value) \
    bad = ok;                   \
    bad.field = value;          \
    test_run(name, &bad)
    BAD("ctx size in alone", ctx_size_in, 4);
    BAD("ctx in alone", ctx_in, (uintptr_t)ctx_in);
    BAD("ctx size out alone", ctx_size_out, 4);
    BAD("ctx out alone", ctx_out, (uintptr_t)ctx_out);
    BAD("no descriptor", prog_fd, 999);
    BAD("a map", prog_fd, (uint32_t)rm);
    BAD("flag on cpu", flags, 1);
    BAD("flag live frames", flags, 2);
    BAD("flag checksum complete", flags, 4);
    BAD("flag 8", flags, 8);
    BAD("cpu 1", cpu, 1);
    BAD("batch size 1", batch_size, 1);
    BAD("pad", pad, 1);
    BAD("13 bytes", data_size_in, 13);
    BAD("data in unreadable", data_in, 8);
    BAD("data out unwritable", data_out, 8);
    {
        long big = bpf(PROG_TEST_RUN, &ok, 4097);
        say("attr size 4097 %ld", big);
    }
    /* The context: past struct __sk_buff only zeros, of its fields only
       those Linux takes, wire_len and gso_segs within their bounds, a
       device there is. */
#define CTX_RUN(name, i, value, size)            \
    memset(ctx_in, 0, sizeof ctx_in);           \
    ctx_in[i] = value;                          \
    bad = with_context(ok);                     \
    bad.ctx_size_in = size;                     \
    test_run(name, &bad)
    CTX_RUN("ctx tail set", 49, 1, 200);
    CTX_RUN("ctx tail zero", 49, 0, 200);
    CTX_RUN("ctx short", 2, 9, 12);
    CTX_RUN("ctx size page", 0, 0, 4097);
    const struct {
        const char *name;
        int i;
        uint32_t value;
    } fields_in[] = {
        {"len", 0, 1},          {"pkt_type", 1, 1},   {"queue_mapping", 3, 1}, {"protocol", 4, 8},
        {"vlan_present", 5, 1}, {"tc_index", 11, 1},  {"hash", 17, 1},         {"tc_classid", 18, 1},
        {"data", 19, 1},        {"data_end 65", 20, 65}, {"napi_id", 21, 1},   {"family", 22, 2},
        {"remote_ip4", 23, 1},  {"local_port", 34, 1}, {"data_meta", 35, 1},   {"flow_keys", 36, 1},
        {"sk", 42, 1},          {"tstamp_type", 45, 1}, {"wire_len 49", 40, 49}, {"wire_len 50", 40, 50},
        {"wire_len 65536", 40, 65536}, {"wire_len 65537", 40, 65537}, {"gso_segs 65535", 41, 65535},
        {"gso_segs 65536", 41, 65536}, {"ifindex 1", 10, 1}, {"ifindex 99", 10, 99},
    };
    for (size_t i = 0; i < COUNT(fields_in); i++) {
        char name[48];
        snprintf(name, sizeof name, "ctx %s", fields_in[i].name);
        CTX_RUN(name, fields_in[i].i, fields_in[i].value, 192);
    }
    memset(ctx_in, 0, sizeof ctx_in);
    bad = with_context(ok);
    bad.ctx_size_out = 100;
    test_run("ctx size out 100", &bad);
    bad = with_context(ok);
    bad.ctx_out = 8;
    test_run("ctx out unwritable", &bad);
    bad = with_context(ok);
    bad.ctx_in = 8;
    test_run("ctx in unreadable", &bad);
    return 0;
}

/* struct bpf_map_info to hash_size and the padding after it. */
struct hash_info {
    uint32_t words[22];
    uint64_t hash;
    uint32_t hash_size, pad;
};
_Static_assert(sizeof(struct hash_info) == 104, "struct bpf_map_info's size");

static struct hash_info hash_info;
static unsigned char sha[32];

/* The map's info, with a hash of `size` bytes asked for at `to`. */
static long ask_hash(int m, void *to, uint32_t size) {
    memset(&hash_info, 0, sizeof hash_info);
    hash_info.hash = (uintptr_t)to;
    hash_info.hash_size = size;
    uint64_t get[2] = {(uint32_t)m | (uint64_t)sizeof hash_info << 32, (uintptr_t)&hash_info};
    return bpf(15, get, sizeof get);
}
static void say_hash(const char *name, int m) {
    memset(sha, 0, sizeof sha);
    long r = ask_hash(m, sha, 32);
    char text[65];
    for (int i = 0; i < 32; i++) sprintf(text + 2 * i, "%02x", sha[i]);
    say("%s: %ld %s", name, r, text);
}
/* The same for an error: whether the rest of the info was written. */
static void say_ask(const char *name, int m, void *to, uint32_t size) {
    long r = ask_hash(m, to, size);
    say("%s: %ld, info written %d", name, r, hash_info.words[0] != 0);
}
static long freeze(int m) {
    uint32_t a[1] = {(uint32_t)m};
    return bpf(22, a, sizeof a);
}
/* The `index`th value from `bytes`, as BPF_MAP_UPDATE_ELEM writes it. */
static long put_value(int m, uint32_t index, const void *bytes) {
    uint64_t a[4] = {(uint32_t)m, (uintptr_t)&index, (uintptr_t)bytes, 0};
    return bpf(2, a, sizeof a);
}
/* A run of the program on a packet of no interest: its result, and R0. */
static long run_once(int prog, uint32_t *r0) {
    static const unsigned char zero[6];
    frame(zero, 0x0806, 64);
    struct test_attr t = run_of(prog, 64);
    long r = bpf(PROG_TEST_RUN, &t, sizeof t);
    if (r0) *r0 = t.retval;
    return r;
}
/* Whether a program reads `want` at the start of the map's own struct. */
static int program_reads(int m, const unsigned char *want) {
    int same = 1;
    for (int16_t at = 0; at < 32; at += 4) {
        int prog = PROGRAM(LD_MAP(1, m), LDX_W(0, 1, at), EXIT());
        uint32_t word, r0 = 0;
        memcpy(&word, want + at, 4);
        if (prog < 0 || run_once(prog, &r0) || r0 != word) same = 0;
        if (prog >= 0) close(prog);
    }
    return same;
}

static int case_map_hash(void) {
    static const unsigned char none[32];
    unsigned char bytes[5000];
    for (size_t i = 0; i < sizeof bytes; i++) bytes[i] = (unsigned char)(i * 7 + 3);
    void *const bad = (void *)8;
    own_network();

    /* Which error comes first. */
    int array = map(2, 4, 8, 3, 0);
    put_value(array, 1, bytes);
    for (int frozen = 0; frozen < 2; frozen++) {
        if (frozen) say("freeze %ld", freeze(array));
        say_ask("no hash", array, NULL, 0);
        say_ask("a size alone", array, NULL, 32);
        say_ask("size 0", array, sha, 0);
        say_ask("size 31", array, sha, 31);
        say_ask("size 33", array, sha, 33);
        say_ask("size 31, hash not writable", array, bad, 31);
        /* The last hash of a frozen array that is asked for is the one a
           program reads, though it could not be written. */
        say("a program reads zeros %d", program_reads(array, none));
        say_ask("hash not writable", array, bad, 32);
        say("a program reads zeros %d", program_reads(array, none));
        if (!frozen) say_ask("hash", array, sha, 32);
    }
    say_hash("frozen", array);
    say("  type %u, entries %u, hash there %d, hash size %u", hash_info.words[0], hash_info.words[4],
        hash_info.hash == (uintptr_t)sha, hash_info.hash_size);
    say("  a program reads it %d", program_reads(array, sha));
    unsigned char *page = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED || munmap(page + 4096, 4096)) return 1;
    memset(page, 0xee, 4096);
    long r = ask_hash(array, page + 4096 - 16, 32);
    say("hash cut by a page's end: %ld, first 16 bytes %d, before them %d, info written %d", r,
        !memcmp(page + 4096 - 16, sha, 16), page[4096 - 17] == 0xee, hash_info.words[0] != 0);
    munmap(page, 4096);
    close(array);

    /* The types that have no hash, frozen. */
    {
        int inner = map(2, 4, 4, 1, 0);
        uint32_t outer[32] = {12, 4, 4, 2, 0, (uint32_t)inner};
        static const struct {
            const char *name;
            uint32_t type, key, value, flags;
        } types[] = {{"hash", 1, 4, 8, 0}, {"LRU hash", 9, 4, 8, 0},    {"trie", 11, 8, 8, 1},
                     {"queue", 22, 0, 8, 0}, {"stack", 23, 0, 8, 0}, {"bloom filter", 30, 0, 8, 0}};
        for (size_t i = 0; i < COUNT(types); i++) {
            int m = map(types[i].type, types[i].key, types[i].value, 4, types[i].flags);
            long before = ask_hash(m, sha, 32);
            long frozen = freeze(m);
            say("%s: made %d, hash %ld, freeze %ld, hash %ld", types[i].name, m >= 0, before, frozen,
                ask_hash(m, sha, 32));
            close(m);
        }
        for (int i = 0; i < 2; i++) {
            outer[0] = 12 + (uint32_t)i;
            int m = (int)bpf(0, outer, sizeof outer);
            long frozen = freeze(m);
            say("%s of maps: made %d, freeze %ld, hash %ld", i ? "hash" : "array", m >= 0, frozen,
                ask_hash(m, sha, 32));
            close(m);
        }
        close(inner);
    }

    /* Values take a multiple of 8 bytes, whatever their size, and all
       count, written or not. */
    static const uint32_t sizes[] = {1, 4, 5, 7, 8, 12, 16, 4095, 5000};
    for (size_t i = 0; i < COUNT(sizes); i++) {
        for (int written = 0; written < 2; written++) {
            int m = map(2, 4, sizes[i], 3, 0);
            if (written && (put_value(m, 0, bytes) || put_value(m, 2, bytes))) say("not written");
            freeze(m);
            char name[64];
            snprintf(name, sizeof name, "3 values of %u bytes, %s", sizes[i], written ? "2 written" : "none written");
            say_hash(name, m);
            close(m);
        }
    }
    {
        int m = map(2, 4, 8, 1, 1 << 7);
        put_value(m, 0, bytes);
        freeze(m);
        say_hash("values programs only read", m);
        close(m);
        m = map(2, 4, 8, 3, 1 << 12);
        put_value(m, 1, bytes);
        freeze(m);
        say_hash("an array with BPF_F_INNER_MAP", m);
        close(m);
    }

    /* A mappable array: a mapping that writes holds the freeze off. What it
       wrote in the room a value takes past its size counts, and what it
       wrote past the last value, on the same page, does not. */
    for (int past = 0; past < 3; past++) {
        int m = map(2, 4, 5, 700, 1 << 10);
        unsigned char *at = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
        if (at == MAP_FAILED) return 1;
        memcpy(at + 8, "value", 5);
        memcpy(at + 699 * 8, "last!", 5);
        if (past) at[past == 1 ? 13 : 700 * 8] = 1;
        say("mapped: freeze %ld", freeze(m));
        say_ask("mapped: hash", m, sha, 32);
        munmap(at, 8192);
        const unsigned char *seen = mmap(NULL, 8192, PROT_READ, MAP_SHARED, m, 0);
        say("mapped to read: freeze %ld", freeze(m));
        say_hash(past == 0   ? "mappable"
                 : past == 1 ? "mappable, a byte past a value"
                             : "mappable, a byte past the last value",
                 m);
        if (past == 1) {
            int prog = PROGRAM(ST_W(10, -4, 1), LD_MAP(1, m), MOV_REG(2, 10), ADD(2, -4), CALL(LOOKUP),
                               JEQ(0, 0, 1), ST_B(0, 0, 'V'), MOV(0, 0), EXIT());
            say("a program writes it %ld, seen %.5s", prog < 0 ? prog : run_once(prog, NULL), seen + 8);
            say_hash("mappable, written once frozen", m);
            close(prog);
        }
        munmap((void *)seen, 8192);
        close(m);
    }

    /* A frozen array a program still writes: each hash is of the values as
       they are then, and the program reads the last one asked for. */
    {
        int m = map(2, 4, 8, 1, 0);
        put_value(m, 0, bytes);
        freeze(m);
        say("frozen: update %ld", put_value(m, 0, bytes));
        say_hash("before the program", m);
        unsigned char first[32];
        memcpy(first, sha, 32);
        int prog = PROGRAM(LD_VALUE(1, m, 0), LDX_W(2, 1, 0), ADD(2, 1), STX_W(1, 2, 0), MOV(0, 0), EXIT());
        say("a program writes the value %ld", prog < 0 ? prog : run_once(prog, NULL));
        say("  a program reads the hash from before %d", program_reads(m, first));
        say_hash("after the program", m);
        say("  another %d", memcmp(first, sha, 32) != 0);
        say("  a program reads it %d", program_reads(m, sha));
        close(prog);
        prog = PROGRAM(ST_W(10, -4, 0), ST_DW(10, -16, 77), LD_MAP(1, m), MOV_REG(2, 10), ADD(2, -4),
                       MOV_REG(3, 10), ADD(3, -16), MOV(4, 0), CALL(UPDATE), EXIT());
        uint32_t r0 = 1;
        r = prog < 0 ? prog : run_once(prog, &r0);
        say("a program updates the value %ld, R0 %u", r, r0);
        say_hash("after its update", m);
        close(prog);

        /* A descriptor only for writing asks as well as any. */
        uint32_t by_id[3] = {hash_info.words[1], 0, 1 << 4};
        int wo = (int)bpf(14, by_id, sizeof by_id);
        say_hash("by a write-only descriptor", wo);
        close(wo);
        close(m);
    }
    return 0;
}

/* bpf-prog-cfg. Not here: a loop, which Linux takes from a loader with
   CAP_BPF as a bounded loop and the verifier here refuses. The one jump
   back here lands in the second half of a 64-bit constant, which both
   refuse, with a line that tells which check found it. */
#define JA(off) I(0x05, 0, 0, off, 0)
#define JEQ32(dst, imm, off) I(0x16, dst, 0, off, imm)
#define CONST64(dst, v) I(0x18, dst, 0, 0, v), I(0, 0, 0, 0, 0)
static int case_cfg(void) {
    /* Programs it takes. */
    LOAD("a jump to the next insn", MOV(0, 0), JA(0), EXIT());
    LOAD("both ways to the next insn", MOV(0, 0), JEQ(0, 0, 0), EXIT());
    LOAD("a 32-bit jump both ways to the next insn", MOV(0, 0), JEQ32(0, 0, 0), EXIT());
    LOAD("two paths that meet", MOV(0, 0), JEQ(0, 0, 2), MOV(0, 1), JA(1), MOV(0, 2), EXIT());
    LOAD("two exits", MOV(0, 0), JEQ(0, 0, 1), EXIT(), MOV(0, 1), EXIT());
    LOAD("a jump onto a 64-bit constant", MOV(0, 0), JEQ(0, 0, 1), MOV(0, 1), CONST64(1, 5),
         EXIT());
    LOAD("a jump over a 64-bit constant both paths reach", MOV(0, 0), JEQ(0, 0, 2), CONST64(1, 5),
         EXIT());
    LOAD("chained jumps", MOV(0, 0), JA(1), EXIT(), JA(-2));
    LOAD("a function two paths call", MOV(0, 0), JEQ(0, 0, 2), CALLF(3), JA(1), CALLF(1), EXIT(),
         MOV(0, 1), EXIT());

    /* Programs it refuses. */
    LOAD("a jump over an insn", MOV(0, 0), JA(1), MOV(0, 1), EXIT());
    LOAD("two places no path reaches", MOV(0, 0), JA(1), MOV(0, 1), EXIT(), EXIT());
    LOAD("a jump into a 64-bit constant", MOV(0, 0), JEQ(0, 0, 1), CONST64(1, 5), EXIT());
    LOAD("a jump into a 64-bit constant no path reaches", MOV(0, 0), JA(1), CONST64(1, 5),
         EXIT());
    LOAD("a 32-bit jump into a 64-bit constant", MOV(0, 0), JEQ32(0, 0, 1), CONST64(1, 5), EXIT());
    LOAD("a call into a 64-bit constant", CALLF(2), EXIT(), CONST64(0, 5), EXIT());
    LOAD("a jump back into a 64-bit constant", MOV(0, 0), CONST64(1, 0), JA(-2));
    LOAD("code in a function no path reaches", CALLF(1), EXIT(), MOV(0, 0), JA(1), MOV(0, 1),
         EXIT());
    LOAD("a jump just past the end", MOV(0, 0), JA(1), EXIT());
    LOAD("a jump before the start", MOV(0, 0), JEQ(0, 0, -3), EXIT());
    LOAD("a jump from a function into the main program", CALLF(2), MOV(0, 0), EXIT(), JA(-2),
         EXIT());
    return 0;
}

#define OBJ_PIN 6
#define OBJ_GET 7
#define PROG_BY_ID 13
#define MAP_BY_ID 14
#define OBJ_RDONLY (1 << 3)
#define OBJ_WRONLY (1 << 4)
#define OBJ_PATH_FD (1 << 14)

static long object_at(int cmd, int fd, const char *path, uint32_t flags, int dir) {
    struct {
        uint64_t pathname;
        uint32_t bpf_fd, file_flags;
        int32_t path_fd;
        uint32_t zero;
    } a = {(uintptr_t)path, (uint32_t)fd, flags, dir, 0};
    return bpf(cmd, &a, 20);
}
static long pin(int fd, const char *path) { return object_at(OBJ_PIN, fd, path, 0, 0); }
static long reopen(const char *path, uint32_t flags) { return object_at(OBJ_GET, 0, path, flags, 0); }

/* Whether the object with `id` is found, 0 or the errno. */
static long found(int cmd, uint32_t id) {
    uint32_t by_id[3] = {id, 0, 0};
    long fd = bpf(cmd, by_id, sizeof by_id);
    if (fd < 0) return fd;
    close((int)fd);
    return 0;
}
/* A program's maps go some time after it, once no reader is left. */
static long map_gone(uint32_t id) {
    long r = 0;
    for (int i = 0; i < 500 && !(r = found(MAP_BY_ID, id)); i++) {
        struct timespec ten = {0, 10000000};
        nanosleep(&ten, 0);
    }
    return r;
}
/* What a get gives: the program, the file's access and its flags. */
static void got_program(const char *name, long fd, uint32_t id) {
    if (fd < 0) {
        say("%s: %ld", name, fd);
        return;
    }
    say("%s: the same program %d", name, prog_id((int)fd) == id);
    fdinfo((int)fd);
    close((int)fd);
}
static void pinned_file(const char *name, const char *path) {
    struct stat st;
    if (stat(path, &st)) {
        say("%s: no file, %s", name, strerror(errno));
        return;
    }
    say("%s: mode %o links %lu uid %u gid %u size %lld", name, st.st_mode, (unsigned long)st.st_nlink,
        st.st_uid, st.st_gid, (long long)st.st_size);
}

static int case_pin(void) {
    char base[] = "/tmp/bpf-prog-pin-XXXXXX";
    if (!mkdtemp(base) || chdir(base) || chmod(".", 0755) || mkdir("fs", 0755)) return 1;
    umask(022);
    if (unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)) return 1;
    if (mount("bpf", "fs", "bpf", 0, "mode=0755")) return 1;
    int used = map(2, 4, 8, 1, 0);
    uint32_t info[32] = {0};
    uint64_t get[2] = {(uint32_t)used | (uint64_t)sizeof info << 32, (uintptr_t)info};
    if (bpf(15, get, sizeof get)) return 1;
    uint32_t map_id = info[1];
    int prog = PROGRAM(LD_MAP(1, used), MOV(0, 0), EXIT());
    uint32_t id = prog_id(prog);
    say("program %d", prog > 0 && id > 0);

    say("pin %ld", pin(prog, "fs/p"));
    pinned_file("pinned", "fs/p");
    say("pin again %ld", pin(prog, "fs/p"));
    say("pin with an access %ld", object_at(OBJ_PIN, prog, "fs/q", OBJ_RDONLY, 0));
    say("pin outside %ld", pin(prog, "p"));
    say("pin a map %ld", pin(used, "fs/m"));
    int dir = open("fs", O_RDONLY | O_DIRECTORY);
    say("pin from a directory %ld", object_at(OBJ_PIN, prog, "rel", OBJ_PATH_FD, dir));
    say("open %d", open("fs/p", O_RDONLY) < 0 ? errno : 0);

    /* A map's descriptor has the access asked for; a program's does not. */
    got_program("get", reopen("fs/p", 0), id);
    got_program("get to read", reopen("fs/p", OBJ_RDONLY), id);
    got_program("get to write", reopen("fs/p", OBJ_WRONLY), id);
    got_program("get for both", reopen("fs/p", OBJ_RDONLY | OBJ_WRONLY), id);
    got_program("get from a directory", object_at(OBJ_GET, 0, "rel", OBJ_PATH_FD, dir), id);
    close(dir);

    /* One taken for the other. Another program, as a socket lets go of its
       filter some time after the detach, and the rows below need this one
       to have no other holder. */
    int pair[2], other = PROGRAM(MOV(0, 0), EXIT());
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) || pin(other, "fs/other")) return 1;
    int as_map = (int)reopen("fs/other", 0), as_prog = (int)reopen("fs/m", 0);
    say("a program and a map got %d", as_map >= 0 && as_prog >= 0);
    uint32_t key = 0;
    uint64_t value = 0;
    struct {
        uint32_t fd, zero;
        uint64_t key, value, flags;
    } elem = {(uint32_t)as_map, 0, (uintptr_t)&key, (uintptr_t)&value, 0};
    say("look up in the program %ld", bpf(1, &elem, sizeof elem));
    elem.fd = (uint32_t)as_prog;
    say("look up in the map %ld", bpf(1, &elem, sizeof elem));
    say("attach the map %d", attach(pair[0], as_prog));
    say("attach the program %d", attach(pair[0], as_map));
    say("detach %d", option(pair[0], SO_DETACH_FILTER, 0));
    close(as_map);
    close(as_prog);
    close(other);

    /* The names alone, then a descriptor alone, then neither. */
    say("link %d", link("fs/p", "fs/p2") ? errno : 0);
    say("unlink the map %d", unlink("fs/m") ? errno : 0);
    say("unlink two names %d", unlink("fs/p") || unlink("fs/rel") ? errno : 0);
    close(used);
    close(prog);
    say("program by its last name alone %ld", found(PROG_BY_ID, id));
    say("its map %ld", found(MAP_BY_ID, map_id));
    int last = (int)reopen("fs/p2", 0);
    say("unlink the last name %d", unlink("fs/p2") ? errno : 0);
    say("get with no name %ld", reopen("fs/p2", 0));
    say("program by a descriptor alone %ld", found(PROG_BY_ID, id));
    say("its map %ld", found(MAP_BY_ID, map_id));
    say("pin it again %ld", pin(last, "fs/again"));
    close(last);
    say("program by its new name %ld", found(PROG_BY_ID, id));
    say("unlink it %d", unlink("fs/again") ? errno : 0);
    say("program with neither %ld", found(PROG_BY_ID, id));
    say("its map %ld", map_gone(map_id));

    /* Nobody needs the file's permission and no capability. */
    prog = PROGRAM(MOV(0, 0), EXIT());
    id = prog_id(prog);
    say("pin another %ld", pin(prog, "fs/p"));
    say("directory for all %d", mkdir("fs/all", 0755) || chmod("fs/all", 0777) ? errno : 0);
    pid_t child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        say("get as nobody %ld", reopen("fs/p", 0));
        say("get to read as nobody %ld", reopen("fs/p", OBJ_RDONLY));
        say("pin as nobody %ld", pin(prog, "fs/theirs"));
        say("pin as nobody where they may %ld", pin(prog, "fs/all/p"));
        pinned_file("theirs", "fs/all/p");
        _exit(0);
    }
    int status = 0;
    waitpid(child, &status, 0);
    say("nobody exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    say("chmod %d", chmod("fs/p", 0644) ? errno : 0);
    child = fork();
    if (child == 0) {
        if (setgid(65534) || setuid(65534)) _exit(1);
        say("get as nobody %ld", reopen("fs/p", 0));
        say("get to write as nobody %ld", reopen("fs/p", OBJ_WRONLY));
        got_program("get to read as nobody", reopen("fs/p", OBJ_RDONLY), id);
        _exit(0);
    }
    waitpid(child, &status, 0);
    say("nobody exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    close(prog);
    say("program in the file system %ld", found(PROG_BY_ID, id));
    say("unmount %d", umount("fs") ? errno : 0);
    say("program once it is unmounted %ld", found(PROG_BY_ID, id));
    if (rmdir("fs") || chdir("/") || rmdir(base)) return 1;
    return 0;
}

/* bpf-prog-copies: a register compared with itself, and which of a
   number's copies a jump tells. */
#define LOAD_MAPS(name, ...)                 \
    do {                                     \
        struct insn insns[] = {__VA_ARGS__}; \
        run(name, attr(insns, COUNT(insns))); \
    } while (0)
static int case_copies(void) {
    LOAD("a word equal to itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x1d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word at least itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x3d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word at most itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbd, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word signed at least itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x7d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word signed at most itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xdd, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word not equal to itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x5d, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word above itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x2d, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word below itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xad, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word signed above itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x6d, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word signed below itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xcd, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word's low half equal to itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x1e, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word's low half above itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x2e, 2, 2, 1, 0), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a byte plus 5 with bits of itself", I(0xb7, 0, 0, 0, 0), I(0x71, 2, 10, -8, 0), I(0x7, 2, 0, 0, 5), I(0x4d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a number below 0 with bits of itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x47, 2, 0, 0, -8), I(0x4d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a word with a bit set with bits of itself", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x47, 2, 0, 0, 1), I(0x4d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a byte with bits of itself", I(0xb7, 0, 0, 0, 0), I(0x71, 2, 10, -8, 0), I(0x4d, 2, 2, 1, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a sixth copy", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0xbf, 5, 2, 0, 0), I(0xbf, 6, 2, 0, 0), I(0xbf, 7, 2, 0, 0), I(0x25, 2, 0, 8, 100), I(0xbf, 0, 3, 0, 0), I(0xbf, 0, 4, 0, 0), I(0xbf, 0, 5, 0, 0), I(0xbf, 0, 6, 0, 0), I(0x25, 7, 0, 1, 100), I(0x95, 0, 0, 0, 0), I(0x71, 0, 7, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a sixth copy beside one nothing reads", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0xbf, 5, 2, 0, 0), I(0xbf, 6, 2, 0, 0), I(0xbf, 7, 2, 0, 0), I(0x25, 2, 0, 7, 100), I(0xbf, 0, 3, 0, 0), I(0xbf, 0, 4, 0, 0), I(0xbf, 0, 5, 0, 0), I(0x25, 7, 0, 1, 100), I(0x95, 0, 0, 0, 0), I(0x71, 0, 7, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a sixth copy, in a slot", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0xbf, 5, 2, 0, 0), I(0x7b, 10, 2, -16, 0), I(0x7b, 10, 2, -24, 0), I(0x25, 2, 0, 9, 100), I(0xbf, 0, 3, 0, 0), I(0xbf, 0, 4, 0, 0), I(0xbf, 0, 5, 0, 0), I(0x79, 0, 10, -16, 0), I(0x79, 3, 10, -24, 0), I(0x25, 3, 0, 1, 100), I(0x95, 0, 0, 0, 0), I(0x71, 0, 3, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a sixth copy beside a slot nothing reads", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0xbf, 5, 2, 0, 0), I(0x7b, 10, 2, -16, 0), I(0x7b, 10, 2, -24, 0), I(0x25, 2, 0, 8, 100), I(0xbf, 0, 3, 0, 0), I(0xbf, 0, 4, 0, 0), I(0xbf, 0, 5, 0, 0), I(0x79, 3, 10, -24, 0), I(0x25, 3, 0, 1, 100), I(0x95, 0, 0, 0, 0), I(0x71, 0, 3, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a copy plus 5 moved where it may not fit", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x77, 2, 0, 0, 20), I(0xbf, 3, 2, 0, 0), I(0x7, 3, 0, 0, 5), I(0xbc, 4, 3, 0, 0), I(0x25, 3, 0, 4, 100), I(0x25, 2, 0, 1, 95), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a copy plus 5 spilled where it may not fit", I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0x77, 2, 0, 0, 20), I(0xbf, 3, 2, 0, 0), I(0x7, 3, 0, 0, 5), I(0x63, 10, 3, -16, 0), I(0x25, 3, 0, 4, 100), I(0x25, 2, 0, 1, 95), I(0x95, 0, 0, 0, 0), I(0x71, 0, 2, 0, 0), I(0x95, 0, 0, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("copies nothing reads beside those a 32-bit sum made", I(0xbf, 6, 1, 0, 0), I(0xb7, 0, 0, 0, 0), I(0x71, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0x14, 3, 0, 0, 100), I(0xbf, 4, 2, 0, 0), I(0x4, 4, 0, 0, 2147483647), I(0xb7, 5, 0, 0, 50), I(0xbf, 7, 2, 0, 0), I(0x14, 7, 0, 0, 0), I(0xbf, 8, 2, 0, 0), I(0x4, 8, 0, 0, 0), I(0xbc, 9, 2, 0, 0), I(0x45, 4, 0, 1, 105), I(0x5, 0, 0, 1, 0), I(0x95, 0, 0, 0, 0), I(0x2d, 3, 2, 1, 0), I(0x5, 0, 0, 1, 0), I(0x95, 0, 0, 0, 0), I(0x15, 2, 0, 1, 105), I(0x95, 0, 0, 0, 0), I(0x71, 3, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("three copies, one nothing reads, two compared", I(0xbf, 6, 1, 0, 0), I(0xb7, 0, 0, 0, 0), I(0x79, 2, 10, -8, 0), I(0xbf, 3, 2, 0, 0), I(0x17, 3, 0, 0, 2147483647), I(0xbf, 4, 2, 0, 0), I(0xb7, 5, 0, 0, 50), I(0x2d, 4, 3, 1, 0), I(0x95, 0, 0, 0, 0), I(0xa5, 4, 0, 1, 1), I(0x95, 0, 0, 0, 0), I(0x71, 3, 4, 0, 0), I(0x95, 0, 0, 0, 0));
    LOAD("a copy plus a constant spilled where it may not fit, compared", I(0xbf, 6, 1, 0, 0), I(0xb7, 0, 0, 0, 0), I(0x61, 2, 6, 0, 0), I(0xbf, 3, 2, 0, 0), I(0xbf, 4, 2, 0, 0), I(0x7, 4, 0, 0, 2147483647), I(0x63, 10, 4, -16, 0), I(0xb7, 5, 0, 0, 50), I(0x6d, 2, 4, 1, 0), I(0x95, 0, 0, 0, 0), I(0xb5, 2, 0, 1, 100), I(0x95, 0, 0, 0, 0), I(0x71, 3, 2, 0, 0), I(0x95, 0, 0, 0, 0));
    /* What a helper is to read of the stack is read. */
    int array = map(2, 4, 8, 1, 0), queue = map(22, 0, 8, 1, 0), other = map(2, 4, 16, 1, 0);
    int wide = map(1, 16, 8, 1, 0);
    LOAD_MAPS("a key in the slot of the fifth copy", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 7, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), LDX_W(3, 10, -16), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, nothing reads the fifth's", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a key looked up", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 11, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a key deleted", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 11, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(3), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a key updated", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 15, 0), ST_DW(10, -24, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), MOV_REG(3, 10), ADD(3, -24), MOV(4, 0), CALL(2), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a value put in", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), STX_DW(10, 6, -8), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 15, 0), ST_DW(10, -24, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -24), MOV_REG(3, 10), ADD(3, -8), MOV(4, 0), CALL(2), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a value pushed", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), STX_DW(10, 6, -8), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 12, 0), LD_MAP(1, queue), MOV_REG(2, 10), ADD(2, -8), MOV(3, 0), CALL(87), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, looked up in a function", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 5, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), I(0x85, 0, 1, 0, 5), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, the fifth read after", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), I(0x85, 0, 1, 0, 6), LDX_W(3, 10, -8), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the map from a slot", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), LD_MAP(1, array), STX_DW(10, 1, -24), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 5, 0), LDX_DW(1, 10, -24), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, in a function given the slot", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), LD_MAP(1, array), STX_DW(10, 1, -24), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 2, 0), MOV_REG(1, 10), I(0x85, 0, 1, 0, 5), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), MOV_REG(2, 1), ADD(2, -16), LDX_DW(1, 1, -24), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, for either of two maps", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 11, 0), CALL(7), JEQ(0, 1, 3), LD_MAP(1, array), I(5, 0, 0, 2, 0), LD_MAP(1, other), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("wider map named, the map given to a function", LD_MAP(4, wide), CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 5, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), I(0x85, 0, 1, 0, 5), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("wider map named, the map from a slot", LD_MAP(4, wide), CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), LD_MAP(1, array), STX_DW(10, 1, -24), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 5, 0), LDX_DW(1, 10, -24), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("either of a map and a wider one, then the key", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), ST_DW(10, -8, 0), ST_DW(10, -16, 0), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 16, 0), CALL(7), JEQ(0, 1, 3), LD_MAP(1, array), I(5, 0, 0, 2, 0), LD_MAP(1, wide), MOV_REG(2, 10), ADD(2, -16), CALL(1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("wider map named, the map given to a function, the fifth read after", LD_MAP(4, wide), CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), I(0x85, 0, 1, 0, 6), LDX_W(3, 10, -8), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the map from a slot a function put it in", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 10, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -24), I(0x85, 0, 1, 0, 10), LDX_DW(1, 10, -24), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), STX_DW(2, 1, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in the slot of a sixth, the fifth's a wider key, of a map a function's function put in a slot", CALL(7), I(0xbc, 6, 0, 0, 0), MOV_REG(7, 6), MOV_REG(8, 6), MOV_REG(9, 6), ST_DW(10, -8, 0), ST_DW(10, -16, 0), LD_MAP(1, array), STX_DW(10, 1, -24), I(0x63, 10, 6, -8, 0), I(0x63, 10, 6, -16, 0), I(0x55, 6, 0, 13, 0), MOV_REG(1, 10), ADD(1, -24), I(0x85, 0, 1, 0, 15), LDX_DW(1, 10, -24), MOV_REG(2, 10), ADD(2, -16), CALL(1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -16), CALL(1), LDX_W(0, 0, 0), MOV_REG(3, 7), MOV_REG(3, 8), MOV_REG(3, 9), MOV(0, 0), EXIT(), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), LD_MAP(2, wide), STX_DW(1, 2, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("all of a 0, a key in its low half", MOV(6, 0), STX_DW(10, 6, -8), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, once ways meet", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same of an immediate", ST_DW(10, -8, 0), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("all of a 0, a key in its high half, once ways meet", MOV(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -4), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("all of 1 << 32, a key in its low half, once ways meet", MOV(6, 1), I(0x67, 6, 0, 0, 32), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("all of a number told to be 0, a key in its low half", CALL(7), I(0xbc, 6, 0, 0, 0), STX_DW(10, 6, -8), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, a key in its high half", CALL(7), I(0xbc, 6, 0, 0, 0), STX_DW(10, 6, -8), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -4), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, its high half read", CALL(7), I(0xbc, 6, 0, 0, 0), STX_DW(10, 6, -8), I(0x55, 6, 0, 3, 0), LDX_W(1, 10, -4), JEQ(1, 0, 1), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("all of a number of 64 bits told to be 0, a key in its low half", CALL(5), MOV_REG(6, 0), STX_DW(10, 6, -8), I(0x55, 6, 0, 6, 0), LD_MAP(1, array), MOV_REG(2, 10), ADD(2, -8), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, its high half read", CALL(5), MOV_REG(6, 0), STX_DW(10, 6, -8), I(0x55, 6, 0, 3, 0), LDX_W(1, 10, -4), JEQ(1, 0, 1), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("the high half of a pointer read, once ways meet", STX_DW(10, 10, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(3, 10, -4), MOV(0, 0), EXIT());
    LOAD_MAPS("a key in a caller's low half, where ways meet", MOV(6, 0), STX_DW(10, 6, -8), MOV_REG(1, 10), ADD(1, -8), I(0x85, 0, 1, 0, 2), MOV(0, 0), EXIT(), MOV_REG(6, 1), CALL(7), JEQ(0, 1, 1), MOV(3, 1), MOV_REG(2, 6), LD_MAP(1, array), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, its high half read after the return", MOV(6, 0), STX_DW(10, 6, -8), MOV_REG(1, 10), ADD(1, -8), I(0x85, 0, 1, 0, 3), LDX_W(3, 10, -4), MOV(0, 0), EXIT(), MOV_REG(6, 1), CALL(7), JEQ(0, 1, 1), MOV(3, 1), MOV_REG(2, 6), LD_MAP(1, array), CALL(1), LDX_W(0, 0, 0), MOV(0, 0), EXIT());
    LOAD_MAPS("a number of 64 bits, its low half read back", CALL(5), MOV_REG(6, 0), STX_DW(10, 6, -8), CALL(7), JEQ(0, 1, 1), MOV(3, 1), LDX_W(1, 10, -8), I(0x55, 1, 0, 2, 0), JEQ(6, 0, 1), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("four copies told to be 0 and read, not read again, then two numbers told alike", CALL(7), I(0xbc, 6, 0, 0, 0), I(123, 10, 6, -8, 0), I(123, 10, 6, -16, 0), I(123, 10, 6, -24, 0), I(123, 10, 6, -32, 0), JEQ(6, 0, 2), MOV(0, 0), EXIT(), LDX_W(5, 10, -8), LDX_W(5, 10, -16), LDX_W(5, 10, -24), LDX_W(5, 10, -32), CALL(7), I(0xbc, 7, 0, 0, 0), MOV_REG(8, 7), I(0x1d, 7, 6, 2, 0), MOV(0, 0), EXIT(), JEQ(8, 0, 1), MOV_REG(3, 9), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, their high halves read after", CALL(7), I(0xbc, 6, 0, 0, 0), I(123, 10, 6, -8, 0), I(123, 10, 6, -16, 0), I(123, 10, 6, -24, 0), I(123, 10, 6, -32, 0), JEQ(6, 0, 2), MOV(0, 0), EXIT(), LDX_W(5, 10, -8), LDX_W(5, 10, -16), LDX_W(5, 10, -24), LDX_W(5, 10, -32), CALL(7), I(0xbc, 7, 0, 0, 0), MOV_REG(8, 7), I(0x1d, 7, 6, 2, 0), MOV(0, 0), EXIT(), JEQ(8, 0, 1), MOV_REG(3, 9), LDX_W(5, 10, -4), LDX_W(5, 10, -12), LDX_W(5, 10, -20), LDX_W(5, 10, -28), MOV(0, 0), EXIT());
    LOAD_MAPS("the same, of 4 bytes each", CALL(7), I(0xbc, 6, 0, 0, 0), I(99, 10, 6, -8, 0), I(99, 10, 6, -16, 0), I(99, 10, 6, -24, 0), I(99, 10, 6, -32, 0), JEQ(6, 0, 2), MOV(0, 0), EXIT(), LDX_W(5, 10, -8), LDX_W(5, 10, -16), LDX_W(5, 10, -24), LDX_W(5, 10, -32), CALL(7), I(0xbc, 7, 0, 0, 0), MOV_REG(8, 7), I(0x1d, 7, 6, 2, 0), MOV(0, 0), EXIT(), JEQ(8, 0, 1), MOV_REG(3, 9), LDX_W(5, 10, -4), LDX_W(5, 10, -12), LDX_W(5, 10, -20), LDX_W(5, 10, -28), MOV(0, 0), EXIT());
    LOAD_MAPS("the same of 5, 8 bytes each", CALL(7), I(0xbc, 6, 0, 0, 0), I(123, 10, 6, -8, 0), I(123, 10, 6, -16, 0), I(123, 10, 6, -24, 0), I(123, 10, 6, -32, 0), JEQ(6, 5, 2), MOV(0, 0), EXIT(), LDX_W(5, 10, -8), LDX_W(5, 10, -16), LDX_W(5, 10, -24), LDX_W(5, 10, -32), CALL(7), I(0xbc, 7, 0, 0, 0), MOV_REG(8, 7), I(0x1d, 7, 6, 2, 0), MOV(0, 0), EXIT(), JEQ(8, 5, 1), MOV_REG(3, 9), LDX_W(5, 10, -4), LDX_W(5, 10, -12), LDX_W(5, 10, -20), LDX_W(5, 10, -28), MOV(0, 0), EXIT());
    return 0;
}

/* bpf-prog-ranges. R2 is the number. ALWAYS(jump) skips the read through
   it if the jump is taken; NEVER(jump) reaches it only if it is. */
#define TRAP LDX_B(0, 2, 0)
#define ALWAYS(...) I(__VA_ARGS__), TRAP, EXIT()
#define NEVER(...) I(__VA_ARGS__), EXIT(), TRAP, EXIT()
#define MARK LDX_W(2, 1, 8)    /* __sk_buff.mark: 32 bits */
#define WORD LDX_DW(2, 10, -8) /* 64 bits never written */
#define BYTE LDX_B(2, 10, -8)  /* 8 bits never written */
#define TWO32 MOV(3, 1), I(0x67, 3, 0, 0, 32) /* r3 = 1 << 32 */
static int case_ranges(void) {
    /* Programs it takes: the jump is decided. */
    LOAD("32-bit load below 2^32", MOV(0, 0), MARK, TWO32, ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("byte load at most 255", MOV(0, 0), BYTE, ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("byte load not above 255", MOV(0, 0), BYTE, NEVER(0x25, 2, 0, 1, 255));
    LOAD("byte load signed above -1", MOV(0, 0), BYTE, ALWAYS(0x65, 2, 0, 1, -1));
    LOAD("and of 7", MOV(0, 0), MARK, I(0x57, 2, 0, 0, 7), NEVER(0x25, 2, 0, 1, 7));
    LOAD("right shift by 60", MOV(0, 0), WORD, I(0x77, 2, 0, 0, 60), ALWAYS(0xa5, 2, 0, 1, 16));
    LOAD("arithmetic right shift by 56", MOV(0, 0), WORD, I(0xc7, 2, 0, 0, 56),
         ALWAYS(0xc5, 2, 0, 1, 128));
    LOAD("or of 1", MOV(0, 0), MARK, I(0x47, 2, 0, 0, 1), ALWAYS(0x45, 2, 0, 1, 1));
    LOAD("left shift by 1", MOV(0, 0), MARK, I(0x67, 2, 0, 0, 1), NEVER(0x45, 2, 0, 1, 1));
    LOAD("left shift of a byte", MOV(0, 0), BYTE, I(0x67, 2, 0, 0, 4), ALWAYS(0xb5, 2, 0, 1, 4080));
    LOAD("byte plus 10", MOV(0, 0), BYTE, ADD(2, 10), ALWAYS(0xb5, 2, 0, 1, 265));
    LOAD("byte plus 10 at least 10", MOV(0, 0), BYTE, ADD(2, 10), ALWAYS(0x35, 2, 0, 1, 10));
    LOAD("byte less a byte", MOV(0, 0), BYTE, LDX_B(3, 10, -16), I(0x1f, 2, 3, 0, 0),
         ALWAYS(0xc5, 2, 0, 1, 256));
    LOAD("byte times byte", MOV(0, 0), BYTE, MOV_REG(3, 2), I(0x2f, 2, 3, 0, 0),
         ALWAYS(0xb5, 2, 0, 1, 65025));
    LOAD("32-bit add", MOV(0, 0), WORD, I(0x04, 2, 0, 0, 1), TWO32, ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("32-bit move", MOV(0, 0), WORD, I(0xbc, 2, 2, 0, 0), TWO32, ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("32-bit jump on an and", MOV(0, 0), WORD, I(0x57, 2, 0, 0, 255), ALWAYS(0xb6, 2, 0, 1, 255));
    LOAD("copy", MOV(0, 0), BYTE, MOV_REG(4, 2), MOV_REG(2, 4), ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("spill and fill", MOV(0, 0), BYTE, STX_DW(10, 2, -16), LDX_DW(2, 10, -16),
         ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("after a comparison", MOV(0, 0), MARK, I(0x25, 2, 0, 3, 10), NEVER(0x25, 2, 0, 1, 20));
    LOAD("after a signed comparison", MOV(0, 0), WORD, I(0x65, 2, 0, 4, 10), I(0xc5, 2, 0, 3, -10),
         NEVER(0x65, 2, 0, 1, 10));
    LOAD("after an equality", MOV(0, 0), MARK, I(0x55, 2, 0, 2, 5), ALWAYS(0x15, 2, 0, 1, 5));
    LOAD("after a comparison of registers", MOV(0, 0), MARK, I(0x57, 2, 0, 0, 7), LDX_W(3, 1, 0),
         I(0x2d, 3, 2, 3, 0), NEVER(0x25, 3, 0, 1, 7));
    LOAD("the other side of a comparison", MOV(0, 0), BYTE, I(0xa5, 2, 0, 2, 100),
         ALWAYS(0x35, 2, 0, 1, 100));
    /* A negation is 0 - x: a byte's is in [-255, 0], a 32-bit one's below 2^32. */
    LOAD("negated byte at most 0", MOV(0, 0), BYTE, I(0x87, 2, 0, 0, 0), ALWAYS(0xd5, 2, 0, 1, 0));
    LOAD("negated byte at least -255", MOV(0, 0), BYTE, I(0x87, 2, 0, 0, 0),
         ALWAYS(0x75, 2, 0, 1, -255));
    LOAD("32-bit negation below 2^32", MOV(0, 0), BYTE, I(0x84, 2, 0, 0, 0), TWO32,
         ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("32-bit negation of a word below 2^32", MOV(0, 0), WORD, I(0x84, 2, 0, 0, 0), TWO32,
         ALWAYS(0xad, 2, 3, 1, 0));
    /* != at a bound's edge moves the bound; a set bit alone is known set;
       bits not set are known clear. */
    LOAD("not 0, at least 1", MOV(0, 0), BYTE, I(0x15, 2, 0, 2, 0), ALWAYS(0x35, 2, 0, 1, 1));
    LOAD("not 255, at most 254", MOV(0, 0), BYTE, I(0x15, 2, 0, 2, 255), ALWAYS(0xb5, 2, 0, 1, 254));
    LOAD("bit 2 set, at least 4", MOV(0, 0), MARK, I(0x45, 2, 0, 1, 4), EXIT(),
         ALWAYS(0x35, 2, 0, 1, 4));
    LOAD("high nibble clear, at most 15", MOV(0, 0), BYTE, I(0x45, 2, 0, 2, 0xf0),
         ALWAYS(0xb5, 2, 0, 1, 15));
    /* A byte swap: its known bits swapped, the bounds made again from them,
       and a 16- or 32-bit one truncated. BPF_TO_LE swaps nothing here. */
    LOAD("byte swapped 16, at most 0xff00", MOV(0, 0), BYTE, I(0xd7, 2, 0, 0, 16),
         ALWAYS(0xb5, 2, 0, 1, 0xff00));
    LOAD("byte swapped 16, low byte clear", MOV(0, 0), BYTE, I(0xd7, 2, 0, 0, 16),
         NEVER(0x45, 2, 0, 1, 0xff));
    LOAD("to_le 16 of a word below 2^16", MOV(0, 0), WORD, I(0xd4, 2, 0, 0, 16),
         ALWAYS(0xb5, 2, 0, 1, 0xffff));
    LOAD("bswap64 of a 32-bit load, low half clear", MOV(0, 0), MARK, I(0xd7, 2, 0, 0, 64),
         NEVER(0x45, 2, 0, 1, 0x7fffffff));
    LOAD("to_be 32 of a byte below 2^32", MOV(0, 0), BYTE, I(0xdc, 2, 0, 0, 32), TWO32,
         ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("a known value swapped", MOV(0, 0), MOV(2, 0x0102), I(0xd7, 2, 0, 0, 16),
         ALWAYS(0x15, 2, 0, 1, 0x0201));
    LOAD("to_le 64 keeps the bounds", MOV(0, 0), BYTE, I(0xd4, 2, 0, 0, 64), ALWAYS(0xb5, 2, 0, 1, 255));
    /* A sign extension: an interval that stays on one side of the sign, or
       else any value of the size's signed range. */
    LOAD("movsx8 of a byte up to 127", MOV(0, 0), BYTE, I(0x57, 2, 0, 0, 127), I(0xbf, 2, 2, 8, 0),
         ALWAYS(0xb5, 2, 0, 1, 127));
    LOAD("movsx8 of a byte at least -128", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0),
         ALWAYS(0x75, 2, 0, 1, -128));
    LOAD("movsx8 of a byte at most 127", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0), ALWAYS(0xd5, 2, 0, 1, 127));
    LOAD("ldsx of a stack byte at least -128", MOV(0, 0), I(0x91, 2, 10, -8, 0),
         ALWAYS(0x75, 2, 0, 1, -128));
    LOAD("32-bit movsx8 below 2^32", MOV(0, 0), BYTE, I(0xbc, 2, 2, 8, 0), TWO32,
         ALWAYS(0xad, 2, 3, 1, 0));
    LOAD("a known value sign-extended", MOV(0, 0), MOV(2, 0x80), I(0xbf, 2, 2, 8, 0),
         ALWAYS(0x15, 2, 0, 1, -128));
    /* A division or a remainder by a known value. */
    LOAD("remainder by 16 of a 32-bit load", MOV(0, 0), MARK, I(0x97, 2, 0, 0, 16),
         ALWAYS(0xb5, 2, 0, 1, 15));
    LOAD("byte remainder by 1000 is the byte", MOV(0, 0), BYTE, I(0x97, 2, 0, 0, 1000),
         ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("byte quotient by 16", MOV(0, 0), BYTE, I(0x37, 2, 0, 0, 16), ALWAYS(0xb5, 2, 0, 1, 15));
    LOAD("known quotient then remainder", MOV(0, 0), MOV(2, 64), I(0x37, 2, 0, 0, 0x7fffffff),
         I(0xb4, 3, 0, 0, -8), I(0x9f, 2, 3, 0, 0), ALWAYS(0x55, 2, 0, 1, 255));
    LOAD("32-bit remainder of -1 by 7", MOV(0, 0), MOV(2, -1), I(0x94, 2, 0, 0, 7),
         ALWAYS(0xa5, 2, 0, 1, 63));
    LOAD("signed quotient by -2", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0), I(0x37, 2, 0, 1, -2),
         ALWAYS(0xd5, 2, 0, 1, 64));
    LOAD("signed remainder by 10", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0), I(0x97, 2, 0, 1, 10),
         ALWAYS(0x75, 2, 0, 1, -9));
    LOAD("division by a register of 0", MOV(0, 0), WORD, MOV(3, 0), I(0x3f, 2, 3, 0, 0),
         ALWAYS(0x15, 2, 0, 1, 0));
    /* A product: the ends' products where none overflows. */
    LOAD("signed byte times -3", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0), I(0x27, 2, 0, 0, -3),
         ALWAYS(0xd5, 2, 0, 1, 384));
    LOAD("signed byte squared", MOV(0, 0), BYTE, I(0xbf, 2, 2, 8, 0), MOV_REG(3, 2), I(0x2f, 2, 3, 0, 0),
         ALWAYS(0x75, 2, 0, 1, -16256));
    LOAD("32-bit product of 17 bits by 3", MOV(0, 0), WORD, I(0x54, 2, 0, 0, 0x1ffff), I(0x24, 2, 0, 0, 3),
         ALWAYS(0xb5, 2, 0, 1, 393213));
    LOAD("64-bit product of 34 bits by 4", MOV(0, 0), WORD, I(0x77, 2, 0, 0, 30), I(0x27, 2, 0, 0, 4),
         I(0x77, 2, 0, 0, 36), ALWAYS(0x15, 2, 0, 1, 0));
    /* A product's known bits: long multiplication of the bits. */
    LOAD("any value times 4", MOV(0, 0), WORD, I(0x27, 2, 0, 0, 4), NEVER(0x45, 2, 0, 1, 3));
    LOAD("odd value times 3", MOV(0, 0), WORD, I(0x47, 2, 0, 0, 1), I(0x27, 2, 0, 0, 3),
         ALWAYS(0x45, 2, 0, 1, 1));
    LOAD("32-bit product by 6", MOV(0, 0), WORD, I(0x24, 2, 0, 0, 6), NEVER(0x45, 2, 0, 1, 1));
    /* A 32-bit jump narrows the low half, and with it the register. */
    LOAD("32-bit bound of a 32-bit load", MOV(0, 0), MARK, I(0x26, 2, 0, 4, 100),
         NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("sign-extended word not negative in 32 bits", MOV(0, 0), MARK, I(0xbf, 2, 2, 32, 0),
         I(0xc6, 2, 0, 4, 0), NEVER(0xc5, 2, 0, 1, 0), EXIT());
    LOAD("low half above 5", MOV(0, 0), WORD, I(0xb6, 2, 0, 4, 5), NEVER(0x15, 2, 0, 1, 0), EXIT());
    LOAD("low half equal to 7", MOV(0, 0), WORD, I(0x56, 2, 0, 4, 7), NEVER(0x45, 2, 0, 1, 8), EXIT());
    /* A jump tells every copy of the register it compares what it tells. */
    LOAD("original of a compared copy", MOV(0, 0), WORD, MOV_REG(3, 2), I(0x25, 3, 0, 4, 100),
         NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("32-bit copy of a 32-bit load", MOV(0, 0), MARK, I(0xbc, 3, 2, 0, 0),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("fill of a compared spill", MOV(0, 0), WORD, STX_DW(10, 2, -16), I(0x25, 2, 0, 5, 100),
         LDX_DW(2, 10, -16), NEVER(0x25, 2, 0, 1, 100), EXIT());
    /* And a copy plus a constant, moved by the constant. */
    LOAD("original of a compared copy plus 5", MOV(0, 0), BYTE, MOV_REG(3, 2), I(0x07, 3, 0, 0, 5),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 95), EXIT());
    LOAD("original of a compared 32-bit copy plus 5", MOV(0, 0), BYTE, MOV_REG(3, 2),
         I(0x04, 3, 0, 0, 5), I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 95), EXIT());
    LOAD("copy minus 5 of a compared original", MOV(0, 0), BYTE, MOV_REG(3, 2), I(0x17, 3, 0, 0, 5),
         I(0x25, 2, 0, 4, 50), NEVER(0x65, 3, 0, 1, 45), EXIT());
    /* And a narrower spill or fill of a value that fits in it. */
    LOAD("fill of a compared byte spill", MOV(0, 0), BYTE, I(0x73, 10, 2, -16, 0), I(0x25, 2, 0, 5, 100),
         LDX_B(2, 10, -16), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("original of a compared 4-byte fill", MOV(0, 0), MARK, STX_W(10, 2, -16), LDX_W(3, 10, -16),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("original of a compared byte fill of a 4-byte spill", MOV(0, 0), BYTE, STX_W(10, 2, -16),
         LDX_B(3, 10, -16), I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    /* A 32-bit jump's bounds of the low half stay for later 32-bit work. */
    LOAD("32-bit bound of a word, compared again", MOV(0, 0), WORD, I(0x26, 2, 0, 4, 100),
         NEVER(0x26, 2, 0, 1, 100), EXIT());
    LOAD("signed 32-bit bound of a word, compared again", MOV(0, 0), WORD, I(0x66, 2, 0, 4, 100),
         NEVER(0x66, 2, 0, 1, 100), EXIT());
    LOAD("32-bit move of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0xbc, 2, 2, 0, 0), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("32-bit sum of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x04, 2, 0, 0, 1), NEVER(0x26, 2, 0, 1, 101), EXIT());
    LOAD("fill of a word with a bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 6, 100),
         STX_DW(10, 2, -16), LDX_DW(3, 10, -16), NEVER(0x26, 3, 0, 1, 100), EXIT());
    /* And a 64-bit operation or a 4-byte fill works its low half out too. */
    LOAD("64-bit sum of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x07, 2, 0, 0, 1), NEVER(0x26, 2, 0, 1, 101), EXIT());
    LOAD("64-bit product of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x27, 2, 0, 0, 3), NEVER(0x26, 2, 0, 1, 300), EXIT());
    LOAD("64-bit or of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x47, 2, 0, 0, 1), NEVER(0x26, 2, 0, 1, 127), EXIT());
    LOAD("4-byte fill of a word with a bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 6, 100),
         STX_DW(10, 2, -16), LDX_W(3, 10, -16), NEVER(0x25, 3, 0, 1, 100), EXIT());
    LOAD("64-bit shift left by 2 of a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x67, 2, 0, 0, 2), NEVER(0x26, 2, 0, 1, 400), EXIT());
    LOAD("64-bit shift left by 24 of a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x67, 2, 0, 0, 24), NEVER(0x26, 2, 0, 1, 100 << 24), EXIT());
    LOAD("64-bit shift left by 32 of a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x67, 2, 0, 0, 32), NEVER(0x26, 2, 0, 1, 0), EXIT());
    LOAD("64-bit negation of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x87, 2, 0, 0, 0), NEVER(0x66, 2, 0, 1, 0), EXIT());
    LOAD("32-bit negation of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x84, 2, 0, 0, 0), NEVER(0xc6, 2, 0, 1, -100), EXIT());
    LOAD("conversion to little-endian of 32 bits of a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0xd4, 2, 0, 0, 32), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("sign extension by two shifts of a word's bounded low half", MOV(0, 0), WORD,
         I(0x66, 2, 0, 6, 100), I(0x67, 2, 0, 0, 32), I(0xc7, 2, 0, 0, 32), NEVER(0x65, 2, 0, 1, 100),
         EXIT());
    /* An equality is also decided by the low halves and by bits that differ,
       and BPF_JSET where either of the two is known. */
    LOAD("equal to a number above a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 4, 100),
         NEVER(0x15, 2, 0, 1, 110), EXIT());
    LOAD("not equal to a number above a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 3, 100), ALWAYS(0x55, 2, 0, 1, 110), EXIT());
    LOAD("an odd number is not 4", MOV(0, 0), MARK, I(0x47, 2, 0, 0, 1), NEVER(0x15, 2, 0, 1, 4));
    LOAD("no bit of a known 0", MOV(0, 0), MOV(2, 0), LDX_W(3, 1, 8), NEVER(0x4d, 2, 3, 1, 0));
    LOAD("the bit of a known 1 in an odd number", MOV(0, 0), MOV(2, 1), LDX_W(3, 1, 8),
         I(0x47, 3, 0, 0, 1), ALWAYS(0x4d, 2, 3, 1, 0));
    LOAD("the one multiple of 16 from 10 to 20", MOV(0, 0), MARK, I(0x57, 2, 0, 0, 0xf0),
         I(0x25, 2, 0, 4, 20), I(0xa5, 2, 0, 3, 10), ALWAYS(0x15, 2, 0, 1, 16), EXIT());

    /* Programs it refuses: the read is reached. */
    LOAD("32-bit load compared", MOV(0, 0), MARK, ALWAYS(0x25, 2, 0, 1, 100));
    LOAD("64-bit add that may wrap", MOV(0, 0), WORD, ADD(2, 1), ALWAYS(0x25, 2, 0, 1, 0));
    LOAD("and of an unknown", MOV(0, 0), MARK, LDX_W(3, 1, 0), I(0x5f, 2, 3, 0, 0),
         ALWAYS(0xb5, 2, 0, 1, 7));
    LOAD("left shift past the top", MOV(0, 0), BYTE, I(0x67, 2, 0, 0, 60), ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("32-bit jump on a 64-bit bound", MOV(0, 0), BYTE, I(0x67, 2, 0, 0, 28),
         ALWAYS(0xb6, 2, 0, 1, 0x7fffffff));
    LOAD("not equal tells nothing", MOV(0, 0), BYTE, I(0x15, 2, 0, 2, 5), ALWAYS(0x55, 2, 0, 1, 5));
    LOAD("negated word compared", MOV(0, 0), WORD, I(0x87, 2, 0, 0, 0), ALWAYS(0xd5, 2, 0, 1, 0));
    LOAD("32-bit negation of a word compared", MOV(0, 0), WORD, I(0x84, 2, 0, 0, 0),
         ALWAYS(0xd5, 2, 0, 1, 0));
    LOAD("negated byte may be -255", MOV(0, 0), BYTE, I(0x87, 2, 0, 0, 0),
         ALWAYS(0x75, 2, 0, 1, -254));
    LOAD("two bits, one set tells nothing", MOV(0, 0), MARK, I(0x45, 2, 0, 1, 6), EXIT(),
         ALWAYS(0x35, 2, 0, 1, 2));
    /* Bits not set: the bounds are forgotten and made again from the bits,
       so a byte at most 100 is then at most 126. */
    LOAD("bits not set forget the bounds", MOV(0, 0), BYTE, I(0x25, 2, 0, 3, 100),
         I(0x45, 2, 0, 2, 1), ALWAYS(0xb5, 2, 0, 1, 100));
    LOAD("byte swap of a word is any 16 bits", MOV(0, 0), WORD, I(0xd7, 2, 0, 0, 16),
         ALWAYS(0xb5, 2, 0, 1, 0xff00));
    LOAD("movsx8 of a word is any byte", MOV(0, 0), WORD, I(0xbf, 2, 2, 8, 0), ALWAYS(0x75, 2, 0, 1, 0));
    LOAD("remainder by 16 may be 15", MOV(0, 0), MARK, I(0x97, 2, 0, 0, 16), ALWAYS(0xa5, 2, 0, 1, 15));
    LOAD("quotient by a divisor not known", MOV(0, 0), BYTE, LDX_B(3, 10, -16), I(0x3f, 2, 3, 0, 0),
         ALWAYS(0xb5, 2, 0, 1, 255));
    LOAD("product that may overflow", MOV(0, 0), WORD, I(0x77, 2, 0, 0, 1), I(0x27, 2, 0, 0, 4),
         ALWAYS(0x75, 2, 0, 1, 0));
    LOAD("any value times 3 may be odd", MOV(0, 0), WORD, I(0x27, 2, 0, 0, 3), NEVER(0x45, 2, 0, 1, 1));
    LOAD("32-bit bound of a word", MOV(0, 0), WORD, I(0x26, 2, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100),
         EXIT());
    LOAD("copy changed after", MOV(0, 0), WORD, MOV_REG(3, 2), I(0x47, 3, 0, 0, 0),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("32-bit copy of a word", MOV(0, 0), WORD, I(0xbc, 3, 2, 0, 0), I(0x25, 3, 0, 4, 100),
         NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("copy plus two constants", MOV(0, 0), BYTE, MOV_REG(3, 2), I(0x07, 3, 0, 0, 5),
         I(0x07, 3, 0, 0, 1), I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("64-bit copy plus 5 beside a 32-bit one", MOV(0, 0), BYTE, MOV_REG(3, 2), I(0x04, 3, 0, 0, 5),
         MOV_REG(4, 2), I(0x07, 4, 0, 0, 5), I(0x25, 3, 0, 4, 100), NEVER(0x25, 4, 0, 1, 105), EXIT());
    LOAD("64-bit shift right of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x77, 2, 0, 0, 1), NEVER(0x26, 2, 0, 1, 50), EXIT());
    LOAD("64-bit sum of a word's bounded low half, wrapping", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x07, 2, 0, 0, -1), NEVER(0x26, 2, 0, 1, 99), EXIT());
    /* By 25 the greatest value would reach the top bit: only the known bits are left. */
    LOAD("64-bit shift left by 25 of a word's bounded low half", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x67, 2, 0, 0, 25), NEVER(0x26, 2, 0, 1, (int)(100u << 25)), EXIT());
    LOAD("64-bit shift left by 2 of a word's bounded low half, one less", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x67, 2, 0, 0, 2), NEVER(0x26, 2, 0, 1, 399), EXIT());
    LOAD("64-bit negation of a word's bounded low half, one less", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x87, 2, 0, 0, 0), NEVER(0x66, 2, 0, 1, -1), EXIT());
    LOAD("32-bit negation of a word's bounded low half, one less", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 100), I(0x84, 2, 0, 0, 0), NEVER(0xc6, 2, 0, 1, -99), EXIT());
    LOAD("64-bit division of a word's bounded low half", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0x37, 2, 0, 0, 2), NEVER(0x26, 2, 0, 1, 50), EXIT());
    LOAD("64-bit sign-extending move of a byte beyond its range", MOV(0, 0), WORD,
         I(0x26, 2, 0, 5, 200), I(0xbf, 2, 2, 8, 0), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("unsigned 32-bit jump after a signed bound", MOV(0, 0), WORD, I(0x66, 2, 0, 4, 100),
         NEVER(0x26, 2, 0, 1, 100), EXIT());
    LOAD("byte spill of a word", MOV(0, 0), WORD, I(0x73, 10, 2, -16, 0), LDX_B(3, 10, -16),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("4-byte fill of a spill told by a copy plus 0", MOV(0, 0), BYTE, STX_W(10, 2, -16), MOV_REG(3, 2),
         I(0x07, 3, 0, 0, 0), I(0x25, 3, 0, 6, 100), LDX_W(4, 10, -16), I(0x25, 4, 0, 4, 50),
         NEVER(0x25, 2, 0, 1, 50), EXIT());
    LOAD("byte fill of a 32-bit spill", MOV(0, 0), MARK, STX_W(10, 2, -16), LDX_B(3, 10, -16),
         I(0x25, 3, 0, 4, 100), NEVER(0x25, 2, 0, 1, 100), EXIT());
    /* A subtraction forgets the step of a product: 12x - 5 up to 100 may be
       99 by its bits. */
    LOAD("a byte times 12 less 5 by a subtraction", MOV(0, 0), BYTE, I(0x27, 2, 0, 0, 12),
         I(0x17, 2, 0, 0, 5), I(0x25, 2, 0, 1, 100), NEVER(0x25, 2, 0, 1, 91));
    /* And a 32-bit product whose 64-bit values may reach 2^32. */
    LOAD("a word times 12 in 32 bits", MOV(0, 0), WORD, I(0x24, 2, 0, 0, 12), I(0x26, 2, 0, 1, 100),
         NEVER(0x26, 2, 0, 1, 96));
    return 0;
}

/* Every row here must differ on an older kernel: the case is `latest`. */
static int case_arcs(void) {
    /* Programs master takes: an interval may go past the least number or
       the greatest one, so what is added and taken away again is known. */
    LOAD("past the least number and back", MOV(0, 0), WORD, I(0x65, 2, 0, 6, 7), ADD(2, -1), ADD(2, 1),
         NEVER(0x65, 2, 0, 1, 7), EXIT());
    LOAD("a stack pointer moved by up to the greatest number", MOV(0, 0), MOV_REG(3, 10), ADD(3, -16),
         BYTE, I(0x57, 2, 0, 0, 7), ADD(2, 7), I(0x0f, 3, 2, 0, 0), WORD, I(0xc5, 2, 0, 1, 8),
         I(0x0f, 3, 2, 0, 0), EXIT());
    /* != leaves out its number, at an end or not. */
    LOAD("not 5, of any number", MOV(0, 0), WORD, I(0x15, 2, 0, 3, 5), ALWAYS(0x55, 2, 0, 1, 5), EXIT());
    LOAD("not 5, of any low half", MOV(0, 0), WORD, I(0x16, 2, 0, 3, 5), ALWAYS(0x56, 2, 0, 1, 5),
         EXIT());
    /* From 80 to 2^32 + 16 with a low half up to 16: 2^32 is the least. */
    LOAD("a least number its low half leaves out", MOV(0, 0), TWO32, MOV_REG(4, 3), ADD(4, 16), WORD,
         I(0xa5, 2, 0, 5, 80), I(0x2d, 2, 4, 4, 0), I(0x26, 2, 0, 3, 16), ALWAYS(0x3d, 2, 3, 1, 0),
         EXIT());
    /* A sign extension of 64 bits keeps a low half that fits. */
    LOAD("64-bit sign-extending move of a byte", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0xbf, 2, 2, 8, 0), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("64-bit sign-extending move of 32 bits", MOV(0, 0), WORD, I(0x26, 2, 0, 5, 100),
         I(0xbf, 2, 2, 32, 0), NEVER(0x25, 2, 0, 1, 100), EXIT());
    LOAD("sign-extending byte load of a spilled word", MOV(0, 0), WORD, I(0x26, 2, 0, 6, 100),
         STX_DW(10, 2, -16), I(0x91, 2, 10, -16, 0), NEVER(0x25, 2, 0, 1, 100), EXIT());

    /* Programs master refuses: of -5 to -1 and 95 to 250, which 7.0 tells
       by two intervals, one interval is -5 to 250. */
    LOAD("at least 95, of -5 to 250", MOV(0, 0), BYTE, ADD(2, -5), I(0xa5, 2, 0, 3, 95),
         ALWAYS(0x25, 2, 0, 1, 45), EXIT());
    LOAD("at least 95 in 32 bits, of -5 to 250", MOV(0, 0), BYTE, I(0x04, 2, 0, 0, -5),
         I(0xa6, 2, 0, 3, 95), ALWAYS(0x26, 2, 0, 1, 45), EXIT());
    return 0;
}

/* A program's statistics, with BPF_LOG_STATS: its lines of the stack and
   of each function, as in the log. */
static void statistics(const char *name, const struct insn *insns, unsigned count) {
    struct prog_attr p = attr(insns, count);
    p.log_level = 4;
    memset(log_text, 0, sizeof log_text);
    long fd = bpf(PROG_LOAD, &p, sizeof p);
    say("%s: %ld", name, fd < 0 ? fd : 0);
    for (const char *line = log_text; *line;) {
        const char *end = strchr(line, '\n');
        int n = end ? (int)(end - line) : (int)strlen(line);
        if (!strncmp(line, "stack depth ", 12) || !strncmp(line, "subprog ", 8))
            say("  %.*s", n, line);
        line += n + (end != NULL);
    }
    if (fd >= 0) close((int)fd);
}
#define STATISTICS(name, ...)                                   \
    do {                                                        \
        static const struct insn insns[] = {__VA_ARGS__};       \
        statistics(name, insns, COUNT(insns));                  \
    } while (0)

/* Every row here must differ on an older kernel: the case is `latest`. */
static int case_statistics(void) {
    STATISTICS("a function called twice", ST_W(10, -8, 1), CALLF(3), CALLF(2), MOV(0, 0), EXIT(),
               ST_W(10, -16, 1), MOV(0, 1), EXIT());
    STATISTICS("a chain of three", ST_B(10, -8, 0), CALLF(2), MOV(0, 0), EXIT(), ST_B(10, -24, 0),
               CALLF(2), MOV(0, 0), EXIT(), ST_B(10, -40, 0), MOV(0, 0), EXIT());
    STATISTICS("refused in a function", CALLF(2), MOV(0, 0), EXIT(), MOV_REG(0, 6), EXIT());
    STATISTICS("refused as the functions are found", CALLF(2), CALLF(-10), EXIT(), MOV(0, 0),
               EXIT());
    return 0;
}

/* Every row here must differ on an older kernel: the case is `latest`. */
static int case_steps(void) {
    /* Programs master takes: a product by a known number, and a sum with
       one, keep the step the values are apart, which the bits do not: 12x
       up to 100 is up to 96, as 97 to 100 are not of the step. */
    LOAD("a byte times 12, up to 100", MOV(0, 0), BYTE, I(0x27, 2, 0, 0, 12), I(0x25, 2, 0, 1, 100),
         NEVER(0x25, 2, 0, 1, 96));
    LOAD("a byte times 12 plus 5, up to 100", MOV(0, 0), BYTE, I(0x27, 2, 0, 0, 12), ADD(2, 5),
         I(0x25, 2, 0, 1, 100), NEVER(0x25, 2, 0, 1, 89));
    LOAD("a byte times 12 plus -5, up to 100", MOV(0, 0), BYTE, I(0x27, 2, 0, 0, 12), ADD(2, -5),
         I(0x25, 2, 0, 1, 100), NEVER(0x25, 2, 0, 1, 91));
    LOAD("a byte times 3, shifted left by 2, up to 100", MOV(0, 0), BYTE, I(0x27, 2, 0, 0, 3),
         I(0x67, 2, 0, 0, 2), I(0x25, 2, 0, 1, 100), NEVER(0x25, 2, 0, 1, 96));
    /* In 32 bits, where no 64-bit product reaches 2^32. */
    LOAD("a byte times 12 in 32 bits, up to 100", MOV(0, 0), BYTE, I(0x24, 2, 0, 0, 12),
         I(0x26, 2, 0, 1, 100), NEVER(0x26, 2, 0, 1, 96));
    /* A stack pointer moved by 12x up to 95, which is up to 84: 4 bytes at
       fp - 88 + 84 end at fp; at 92, which the bits allow, they would not. */
    LOAD("a stack pointer moved by a byte times 12, up to 95", MOV(0, 0), MOV_REG(3, 10), ADD(3, -88),
         BYTE, I(0x27, 2, 0, 0, 12), I(0x25, 2, 0, 2, 95), I(0x0f, 3, 2, 0, 0), STX_W(3, 0, 0), EXIT());
    return 0;
}

/* bpf-prog-zero-spills. R2 is read from the stack, and the program is taken
   only if the verifier knows it is 0. An aligned store is a spill, of 0 or
   of 1; one at fp-4 leaves bytes of 0. BYTE comes before the stores, so the
   index it reads stays unknown. */
#define INDEX(mask) BYTE, I(0x57, 2, 0, 0, mask)
#define AT_INDEX MOV_REG(3, 10), ADD(3, -16), I(0x0f, 3, 2, 0, 0), LDX_B(2, 3, 0)
static int case_zero_spills(void) {
    /* Master takes bytes of a spill of 0 as bytes of 0, with others that
       are 0 too; 7.0 does not. */
    LOAD("a word of zeros and a 4-byte spill of 0", MOV(0, 0), ST_W(10, -4, 0), ST_W(10, -8, 0),
         LDX_DW(2, 10, -8), NEVER(0x55, 2, 0, 1, 0));
    LOAD("a byte at an unknown offset into a spill of 0", MOV(0, 0), INDEX(7), MOV(1, 0),
         STX_DW(10, 1, -16), AT_INDEX, NEVER(0x55, 2, 0, 1, 0));
    LOAD("a byte at an unknown offset into spills of 0 and zeros", MOV(0, 0), INDEX(15), MOV(1, 0),
         STX_DW(10, 1, -16), ST_W(10, -4, 0), ST_W(10, -8, 0), AT_INDEX, NEVER(0x55, 2, 0, 1, 0));
    /* Neither takes a spill of 1 as 0. */
    LOAD("a word of zeros and a 4-byte spill of 1", MOV(0, 0), ST_W(10, -4, 0), ST_W(10, -8, 1),
         LDX_DW(2, 10, -8), NEVER(0x55, 2, 0, 1, 0));
    LOAD("a byte at an unknown offset into a spill of 1", MOV(0, 0), INDEX(7), MOV(1, 1),
         STX_DW(10, 1, -16), AT_INDEX, NEVER(0x55, 2, 0, 1, 0));
    return 0;
}
/* bpf-prog-value-offsets. R6 points at an array's 8-byte value, which a
   random number R0 may move. */
#define VALUE_OF(fd) KEY4(fd), CALL(LOOKUP), MOV_REG(6, 0)
#define MOVED(mask, add) CALL(7), I(0x57, 0, 0, 0, mask), ADD(0, add), I(0x0f, 6, 0, 0, 0)
static int case_value_offsets(void) {
    int array = map(2, 4, 8, 1, 0);
    int rdonly = map(2, 4, 8, 1, 1 << 7);
    say("maps %d", array > 0 && rdonly > 0);
    /* Master counts the fixed offset in the least one: a read below the
       value has a negative least offset there, and 7.0 one outside the
       value. */
    LOAD_MAPS("a read below the value", VALUE_OF(array), ADD(6, -8), LDX_B(0, 6, 0), EXIT());
    /* An index from -4 to 3 with 4 added: 0 to 7 in master, and in 7.0 an
       offset of 4 and an index with no greatest value unsigned. */
    LOAD_MAPS("a negative index and a constant that brings it back", VALUE_OF(array), MOVED(7, -4),
              ADD(6, 4), LDX_B(0, 6, 0), EXIT());
    /* An index from 0 to 3 with 4 taken away: -4 to -1 in master, which has
       no greatest value unsigned, and in 7.0 an offset of -4 the read's 4
       brings back. */
    LOAD_MAPS("an index and a negative constant read back in", VALUE_OF(array), MOVED(3, 0), ADD(6, -4),
              LDX_B(0, 6, 4), EXIT());
    /* A write into a read-only value at an index from 2 to 5: master names
       the least offset, 2, and 7.0 the fixed one, 0. */
    LOAD_MAPS("a write into a read-only value at an index", VALUE_OF(rdonly), MOVED(3, 2), ST_B(6, 0, 1),
              MOV(0, 0), EXIT());
    /* The stack's pointer at a fixed offset, moved by an index: master's
       line names the one offset, the fixed one with the index, and the
       instruction's own; 7.0's the index alone and the two fixed ones. */
    LOAD_MAPS("the stack read below its end at an index", MOV_REG(6, 10), ADD(6, -2048), CALL(7),
              I(0x57, 0, 0, 0, 7), I(0x0f, 6, 0, 0, 0), LDX_B(0, 6, -8), EXIT());
    LOAD_MAPS("a key at an index past the frame pointer", CALL(7), I(0x57, 0, 0, 0, 7), MOV_REG(2, 10),
              ADD(2, -8), I(0x0f, 2, 0, 0, 0), LD_MAP(1, array), CALL(LOOKUP), MOV(0, 0), EXIT());
    return 0;
}
#undef VALUE_OF
#undef MOVED
/* bpf-prog-null-checks. R6 is a hash's lookup, compared with R1; the jump
   skips the read through R6 where R6 is null, so the program loads only
   where the comparison tells the verifier so. */
#define HASHED KEY8(hash), CALL(LOOKUP), MOV_REG(6, 0)
static int case_null_checks(void) {
    int hash = map(1, 8, 8, 4, 0);
    say("map %d", hash > 0);
    /* Master learns it from a register known to be 0 (2f4cb53eed44), as
       from the immediate 0, for every copy; 7.0 from the immediate only. */
    LOAD_MAPS("equal to a register of 0", HASHED, MOV(1, 0), I(0x1d, 6, 1, 1, 0), LDX_DW(0, 6, 0),
              EXIT());
    LOAD_MAPS("a copy, not equal to a register of 0", HASHED, MOV_REG(7, 6), MOV(1, 0),
              I(0x5d, 6, 1, 1, 0), EXIT(), LDX_DW(0, 7, 0), EXIT());
    /* 7.0 learns from equality with any pointer the lookup is not, such as
       the stack's, that it is not null; master only from one that cannot
       be null (d3ef6c097ba0). */
    LOAD_MAPS("equal to the stack", HASHED, MOV_REG(1, 10), I(0x5d, 6, 1, 1, 0), LDX_DW(0, 6, 0),
              EXIT());
    return 0;
}
#undef HASHED
#undef TRAP
#undef ALWAYS
#undef NEVER
#undef MARK
#undef WORD
#undef BYTE
#undef TWO32
#undef INDEX
#undef AT_INDEX

/* bpf-prog-tail-call. */
#define TAIL_CALL 12
static int tail_count, tail_jumps;
/* A program that adds 1 to the count, calls the program at the index that
   `index` puts in R3, and gives 7 if it comes back (R0 set unless not
   `set`). */
static int counting(const struct insn *index, unsigned n, int set) {
    struct insn head[] = {MOV_REG(6, 1), KEY4(tail_count), CALL(LOOKUP), JEQ(0, 0, 3), LDX_DW(1, 0, 0),
                          ADD(1, 1), STX_DW(0, 1, 0), MOV_REG(1, 6), LD_MAP(2, tail_jumps)};
    struct insn tail[] = {CALL(TAIL_CALL), MOV(0, 7), EXIT()};
    struct insn p[32];
    unsigned at = COUNT(head);
    memcpy(p, head, sizeof head);
    memcpy(p + at, index, n * sizeof *index);
    at += n;
    memcpy(p + at, tail, sizeof tail);
    at += COUNT(tail);
    if (!set) p[at - 2] = p[at - 1], at--;
    memset(log_text, 0, sizeof log_text);
    return load(p, at);
}
#define COUNTING(set, ...)                                      \
    ({                                                          \
        struct insn index_[] = {__VA_ARGS__};                   \
        counting(index_, COUNT(index_), set);                   \
    })
static uint64_t runs_so_far(void) {
    uint64_t v = 0;
    elem(1, tail_count, 0, (uint32_t *)&v, 0);
    return v;
}
static void runs(const char *name, int prog) {
    uint64_t before = runs_so_far();
    uint32_t r0 = 0;
    long r = run_once(prog, &r0);
    say("%s: run %ld, R0 %u, runs %llu", name, r, r0, (unsigned long long)(runs_so_far() - before));
}
static int case_tail_call(void) {
    tail_count = map(2, 4, 8, 1, 0);
    tail_jumps = map(3, 4, 4, 2, 0);
    say("maps %d", tail_count > 0 && tail_jumps > 0);
    int to_itself = COUNTING(1, MOV(3, 0));
    uint32_t value = (uint32_t)to_itself;
    say("loaded %d, in slot 0 %ld", to_itself > 0, elem(2, tail_jumps, 0, &value, 0));
    runs("to itself", to_itself);
    runs("an empty slot", COUNTING(1, MOV(3, 1)));
    runs("past the end", COUNTING(1, MOV(3, 2)));
    runs("an index of 64 bits", COUNTING(1, LD64(3, 1ull << 32)));
    /* On a socket: the packet keeps 7 bytes. */
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return 1;
    say("attached %d", attach(pair[1], to_itself));
    uint64_t before = runs_so_far();
    through("through a socket", pair[0], pair[1], 16);
    say("  runs %llu", (unsigned long long)(runs_so_far() - before));
    /* The verifier: R0 is not set by the call. */
    say("R0 after it: %d", COUNTING(0, MOV(3, 0)));
    reason();
    /* Its arguments. A map of another type: the line runs into the
       statistics, cut at their first word. */
    struct insn not_context[] = {MOV(1, 1), LD_MAP(2, tail_jumps), MOV(3, 0), CALL(TAIL_CALL), MOV(0, 0),
                                 EXIT()};
    say("not the context: %d", load(not_context, COUNT(not_context)));
    reason();
    struct insn no_index[] = {LD_MAP(2, tail_jumps), CALL(TAIL_CALL), MOV(0, 0), EXIT()};
    say("no index: %d", load(no_index, COUNT(no_index)));
    reason();
    struct insn other_map[] = {LD_MAP(2, tail_count), MOV(3, 0), CALL(TAIL_CALL), MOV(0, 0), EXIT()};
    say("another map: %d", load(other_map, COUNT(other_map)));
    /* Linux writes each instruction before it at level 1, so the line is
       the one the statistics are in, from its start. */
    const char *stats = strstr(log_text, "processed");
    const char *start = stats;
    while (start && start > log_text && start[-1] != '\n') start--;
    say("  log %.*s", stats ? (int)(stats - start) + 9 : 0, start ? start : "");
    return 0;
}
#undef COUNTING
#undef TAIL_CALL

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    alarm(20);
    if (!strcmp(mode, "bpf-prog-verify")) return case_verify();
    if (!strcmp(mode, "bpf-prog-maps")) return case_maps();
    if (!strcmp(mode, "bpf-prog-array")) return case_prog_array();
    if (!strcmp(mode, "bpf-prog-tail-call")) return case_tail_call();
    if (!strcmp(mode, "bpf-prog-excl")) return case_excl();
    if (!strcmp(mode, "bpf-prog-map-hash")) return case_map_hash();
    if (!strcmp(mode, "bpf-prog-context")) return case_context();
    if (!strcmp(mode, "bpf-prog-context-memory")) return case_context_memory();
    if (!strcmp(mode, "bpf-prog-attach")) return case_attach();
    if (!strcmp(mode, "bpf-prog-copies")) return case_copies();
    if (!strcmp(mode, "bpf-prog-corpus")) return case_corpus();
    if (!strcmp(mode, "bpf-prog-classic")) return case_classic();
    if (!strcmp(mode, "bpf-prog-atomic")) return case_atomic();
    if (!strcmp(mode, "bpf-prog-acqrel")) return case_acqrel();
    if (!strcmp(mode, "bpf-prog-ldabs")) return case_ldabs();
    if (!strcmp(mode, "bpf-prog-calls")) return case_calls();
    if (!strcmp(mode, "bpf-prog-explained")) return case_explained();
    if (!strcmp(mode, "bpf-prog-trace")) return case_trace();
    if (!strcmp(mode, "bpf-prog-limit")) return case_limit();
    if (!strcmp(mode, "bpf-prog-long-paths")) return case_long_paths();
    if (!strcmp(mode, "bpf-prog-long-paths-before")) return case_long_paths_before();
    if (!strcmp(mode, "bpf-prog-long-paths-branches")) return case_long_paths_branches();
    if (!strcmp(mode, "bpf-prog-references")) return case_references();
    if (!strcmp(mode, "bpf-prog-far")) return case_far();
    if (!strcmp(mode, "bpf-prog-known-jumps")) return case_known_jumps();
    if (!strcmp(mode, "bpf-prog-rewrites")) return case_rewrites();
    if (!strcmp(mode, "bpf-prog-udp")) return case_udp();
    if (!strcmp(mode, "bpf-prog-tcp")) return case_tcp();
    if (!strcmp(mode, "bpf-prog-segments")) return case_segments();
    if (!strcmp(mode, "bpf-prog-testrun")) return case_testrun();
    if (!strcmp(mode, "bpf-prog-cfg")) return case_cfg();
    if (!strcmp(mode, "bpf-prog-pin")) return case_pin();
    if (!strcmp(mode, "bpf-prog-ranges")) return case_ranges();
    if (!strcmp(mode, "bpf-prog-arcs")) return case_arcs();
    if (!strcmp(mode, "bpf-prog-statistics")) return case_statistics();
    if (!strcmp(mode, "bpf-prog-steps")) return case_steps();
    if (!strcmp(mode, "bpf-prog-zero-spills")) return case_zero_spills();
    if (!strcmp(mode, "bpf-prog-value-offsets")) return case_value_offsets();
    if (!strcmp(mode, "bpf-prog-null-checks")) return case_null_checks();
    return 2;
}
