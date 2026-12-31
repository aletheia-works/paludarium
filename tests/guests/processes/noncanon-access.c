/* What a thread gets that reads or writes memory at an address that is not
 * canonical, by the instruction: through a register, through the frame or
 * the stack pointer, with a segment override or an index, by an instruction
 * that also uses the stack, by a string instruction and by one of SSE or of
 * x87. With where the signal finds the thread and how far a repeated
 * instruction got. Its handler runs on a stack of its own.
 *
 * No address here, nor the eight bytes under it that a push writes, is
 * canonical with four levels of page tables and not with five, or the rows
 * would differ by the machine: so none has bit 47 or bit 56 as its highest
 * (under bit 56 alone, and under the first address of the kernel's half, a
 * machine with five levels has canonical addresses, and a push there takes a
 * page fault on a Xeon Platinum 8573C). For the same reason there is no pop
 * to a destination that only an fs or gs base puts at no canonical address,
 * with a good stack: the sum of two user addresses is canonical with five
 * levels (with four it is #GP: Linux 7.4 on a Xeon 6975P-C and an EPYC 9V45,
 * with a gs base of 0x7fffffffe000 and `pop %gs:(%rsp)`). No access runs over
 * the last canonical address. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

/* Each takes the address in rdi and leaves the address of its last
 * instruction in r12 and the stack pointer just before it in r13. One that
 * does not fault exits with 1. */
#define LAST "lea 1f(%rip), %r12\n mov %rsp, %r13\n1: "
#define DONE "\n mov $60, %eax\n mov $1, %edi\n syscall\n"
char buffer[64];
/* A page under 4 GiB that exits with 1, for a far call that goes. */
char *low;
void go_read(uint64_t), go_write(uint64_t), go_read_bp(uint64_t), go_read_bp_ds(uint64_t), go_read_ss(uint64_t),
    go_push(uint64_t), go_pop(uint64_t), go_read_sp(uint64_t), go_ret(uint64_t), go_call(uint64_t), go_leave(uint64_t),
    go_movs_to(uint64_t), go_movs_from(uint64_t), go_stos(uint64_t), go_movaps(uint64_t), go_movaps_off(uint64_t),
    go_movups(uint64_t), go_read_bp_gs(uint64_t), go_read_index(uint64_t), go_read_bp_index(uint64_t),
    go_read_index_bp(uint64_t), go_call_at(uint64_t), go_jmp_at(uint64_t), go_push_at(uint64_t), go_pop_at(uint64_t),
    go_push_at_sp(uint64_t), go_add(uint64_t), go_enter(uint64_t), go_pushf(uint64_t), go_popf(uint64_t),
    go_fld(uint64_t), go_pop_at_sp(uint64_t), go_pop_at_same(uint64_t), go_lret(uint64_t),
    go_lcall_at(uint64_t), go_lcall_at_sp(uint64_t);
__asm__(".text\n"
        "go_read: mov %rdi, %rax\n" LAST "mov (%rax), %rcx" DONE
        "go_write: mov %rdi, %rax\n" LAST "mov %rcx, (%rax)" DONE
        "go_read_bp: mov %rdi, %rbp\n" LAST "mov (%rbp), %rcx" DONE
        "go_read_bp_ds: mov %rdi, %rbp\n" LAST ".byte 0x3e\n mov (%rbp), %rcx" DONE
        "go_read_ss: mov %rdi, %rax\n" LAST ".byte 0x36\n mov (%rax), %rcx" DONE
        "go_push: mov %rdi, %rsp\n" LAST "push %rcx" DONE
        "go_pop: mov %rdi, %rsp\n" LAST "pop %rcx" DONE
        "go_read_sp: mov %rdi, %rsp\n" LAST "mov 8(%rsp), %rcx" DONE
        "go_ret: mov %rdi, %rsp\n" LAST "ret" DONE
        "go_call: mov %rdi, %rsp\n" LAST "call 2f\n2: nop" DONE
        "go_leave: mov %rdi, %rbp\n" LAST "leave" DONE
        "go_movs_to: lea buffer(%rip), %rsi\n mov $16, %ecx\n" LAST "rep movsb" DONE
        "go_movs_from: mov %rdi, %rsi\n lea buffer(%rip), %rdi\n mov $16, %ecx\n" LAST "rep movsb" DONE
        "go_stos: mov $16, %ecx\n" LAST "rep stosb" DONE
        "go_movaps: mov %rdi, %rax\n" LAST "movaps (%rax), %xmm0" DONE
        "go_movaps_off: lea 1(%rdi), %rax\n" LAST "movaps (%rax), %xmm0" DONE
        "go_movups: mov %rdi, %rax\n" LAST "movups (%rax), %xmm0" DONE
        "go_read_bp_gs: mov %rdi, %rbp\n" LAST ".byte 0x65\n mov (%rbp), %rcx" DONE
        "go_read_index: mov %rdi, %rax\n xor %ebx, %ebx\n" LAST "mov (%rbx,%rax,1), %rcx" DONE
        "go_read_bp_index: mov %rdi, %rax\n xor %ebp, %ebp\n" LAST "mov (%rbp,%rax,1), %rcx" DONE
        "go_read_index_bp: mov %rdi, %rax\n xor %ebp, %ebp\n" LAST "mov (%rax,%rbp,1), %rcx" DONE
        "go_call_at: mov %rdi, %rax\n" LAST "call *(%rax)" DONE
        "go_jmp_at: mov %rdi, %rax\n" LAST "jmp *(%rax)" DONE
        "go_push_at: mov %rdi, %rax\n" LAST "push (%rax)" DONE
        "go_pop_at: mov %rdi, %rax\n" LAST "pop (%rax)" DONE
        "go_push_at_sp: lea buffer(%rip), %rax\n mov %rdi, %rsp\n" LAST "push (%rax)" DONE
        "go_add: mov %rdi, %rax\n" LAST "add %rcx, (%rax)" DONE
        "go_enter: mov %rdi, %rsp\n" LAST "enter $0, $0" DONE
        "go_pushf: mov %rdi, %rsp\n" LAST "pushf" DONE
        "go_popf: mov %rdi, %rsp\n" LAST "popf" DONE
        "go_fld: mov %rdi, %rax\n" LAST "fldl (%rax)" DONE
        "go_pop_at_sp: lea buffer(%rip), %rax\n mov %rdi, %rsp\n" LAST "pop (%rax)" DONE
        "go_pop_at_same: mov %rdi, %rax\n mov %rdi, %rsp\n" LAST "pop (%rax)" DONE
        "go_lret: mov %rdi, %rsp\n" LAST "lretq" DONE
        "go_lcall_at: mov %rdi, %rax\n" LAST "rex.W lcall *(%rax)" DONE
        /* A far pointer with an offset of 32 bits, which AMD's processors take too, to the page at `low`, in the
         * code segment of a 64-bit task. */
        "go_lcall_at_sp: lea buffer(%rip), %rax\n mov low(%rip), %rdx\n mov %edx, (%rax)\n movw $0x33, 4(%rax)\n"
        " mov %rdi, %rsp\n" LAST "lcall *(%rax)" DONE);

static uint64_t target;
static const char *where(char *text, size_t size, uint64_t value) {
    long long off = (long long)(value - target);
    if (!value) return "0";
    if (off < -64 || off > 64) return "other";
    snprintf(text, size, "the address%+lld", off);
    return text;
}
static void on_signal(int number, siginfo_t *info, void *context) {
    ucontext_t *u = context;
    long long *g = u->uc_mcontext.gregs;
    char line[320], a[40], c[40];
    const char *address = where(a, sizeof a, (uint64_t)info->si_addr);
    const char *cr2 = where(c, sizeof c, (uint64_t)g[REG_CR2]);
    int n = snprintf(line, sizeof line, "signal %d code %d addr %s trap %lld err %#llx cr2 %s rip %s rsp %+lld rcx %lld\n", number,
                     info->si_code, address, g[REG_TRAPNO], g[REG_ERR], cr2, g[REG_RIP] == g[REG_R12] ? "the instruction" : "other",
                     g[REG_RSP] - g[REG_R13], g[REG_RCX] & 0xff);
    write(1, line, (size_t)n);
    _exit(0);
}
static void row(const char *name, uint64_t address, void (*go)(uint64_t)) {
    printf("%s: ", name);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        struct rlimit none = {0, 0};
        setrlimit(RLIMIT_CORE, &none);
        alarm(10);
        target = address;
        static char other[1 << 16];
        stack_t on = {.ss_sp = other, .ss_size = sizeof other};
        sigaltstack(&on, NULL);
        struct sigaction a = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO | SA_ONSTACK};
        for (int s = 1; s < 32; s++) if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD) sigaction(s, &a, NULL);
        go(address);
        _exit(2);
    }
    int status = 0;
    waitpid(p, &status, 0);
    if (WIFSIGNALED(status)) printf("ended by signal %d\n", WTERMSIG(status));
    else if (WEXITSTATUS(status)) printf("status %#x\n", status);
    fflush(stdout);
}
int main(void) {
    static const struct { const char *name; uint64_t address; } places[] = {
        {"bit 63 alone", 0x8000000000000000ull},
        {"bit 60 alone", 0x1000000000000000ull},
        {"bit 62 alone", 0x4000000000000000ull},
        {"all but bit 63, less 4095", 0x7ffffffffffff000ull},
        {"the second page of the kernel's half", 0xffff800000001000ull},
        {"an unmapped page of its own", 0x10000ull},
    };
    static const struct { const char *name; void (*go)(uint64_t); } hows[] = {
        {"read by a register", go_read}, {"write by a register", go_write}, {"read by rbp", go_read_bp},
        {"read by rbp with ds", go_read_bp_ds}, {"read by a register with ss", go_read_ss}, {"push", go_push},
        {"pop", go_pop}, {"read by rsp", go_read_sp}, {"ret", go_ret}, {"call", go_call}, {"leave", go_leave},
        {"rep movsb to", go_movs_to}, {"rep movsb from", go_movs_from}, {"rep stosb", go_stos},
        {"movaps", go_movaps}, {"movaps, off by one", go_movaps_off}, {"movups", go_movups},
        {"read by rbp with gs", go_read_bp_gs}, {"read by an index", go_read_index},
        {"read by rbp and an index", go_read_bp_index}, {"read by a register and rbp as its index", go_read_index_bp},
        {"call through memory", go_call_at}, {"jmp through memory", go_jmp_at}, {"push from memory", go_push_at},
        {"pop to memory", go_pop_at}, {"push from memory onto", go_push_at_sp}, {"add to memory", go_add},
        {"enter", go_enter}, {"pushf", go_pushf}, {"popf", go_popf}, {"fld", go_fld},
        {"pop to memory from", go_pop_at_sp}, {"pop to memory, both", go_pop_at_same},
        {"lret", go_lret},
        {"lcall through memory", go_lcall_at}, {"lcall through memory onto", go_lcall_at_sp},
    };
    static const unsigned char leave_with_one[] = {0xb8, 60, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0x0f, 0x05};
    low = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (low == MAP_FAILED) return 1;
    memcpy(low, leave_with_one, sizeof leave_with_one);
    char name[96];
    for (unsigned i = 0; i < sizeof places / sizeof *places; i++)
        for (unsigned how = 0; how < sizeof hows / sizeof *hows; how++) {
            snprintf(name, sizeof name, "%s at %s", hows[how].name, places[i].name);
            row(name, places[i].address, hows[how].go);
        }
    puts("done");
    return 0;
}
