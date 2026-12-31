/* What a thread gets that jumps, calls or returns to an address it cannot
 * run at: one that is no canonical address, one in the kernel's half, and
 * one of its own that is not mapped. By the form of the instruction, with
 * where the signal finds the thread: at the instruction or at the target,
 * with its stack pointer moved or not, and the word under it written or
 * not.
 *
 * A call to an address that is not canonical does not say whether the word
 * was written: Intel's processors write the return address before the
 * fault, and AMD's do not (Linux 7.4 on a Xeon 6975P-C, and on an EPYC 9V45
 * and an EPYC 7763).
 *
 * No address here has bit 47 as its highest: with five-level paging, which
 * some of the machines that run this have, such an address is canonical. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

/* Each takes the target in rdi and leaves the address of its last
 * instruction in r12 and the stack pointer just before it in r13, with a
 * zero in the word under that. */
void go_jmp(uint64_t), go_call(uint64_t), go_ret(uint64_t), go_ret_more(uint64_t), go_jmp_at(uint64_t),
    go_call_at(uint64_t);
__asm__(".text\n"
        "go_jmp: mov %rdi, %rax; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: jmp *%rax\n"
        "go_call: mov %rdi, %rax; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: call *%rax\n"
        "go_ret: push %rdi; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: ret\n"
        "go_ret_more: push %rdi; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: ret $16\n"
        "go_jmp_at: push %rdi; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: jmp *(%rsp)\n"
        "go_call_at: push %rdi; lea 1f(%rip), %r12; mov %rsp, %r13; movq $0, -8(%rsp)\n1: call *(%rsp)\n");

static uint64_t target;
static int calls;
static void on_signal(int number, siginfo_t *info, void *context) {
    ucontext_t *u = context;
    long long *g = u->uc_mcontext.gregs;
    uint64_t rip = (uint64_t)g[REG_RIP], before = (uint64_t)g[REG_R13];
    char line[256];
    const char *under = *(uint64_t *)(before - 8) ? "written" : "as it was";
    if (calls && info->si_code == SI_KERNEL) under = "not said";
    int n = snprintf(line, sizeof line, "signal %d code %d addr %s trap %lld err %#llx cr2 %s rip %s rsp %+lld under %s\n",
                     number, info->si_code, info->si_addr == (void *)target ? "target" : info->si_addr ? "other" : "0",
                     g[REG_TRAPNO], g[REG_ERR], (uint64_t)g[REG_CR2] == target ? "target" : g[REG_CR2] ? "other" : "0",
                     rip == target ? "target" : rip == (uint64_t)g[REG_R12] ? "the instruction" : "other",
                     (long long)((uint64_t)g[REG_RSP] - before), under);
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
        calls = go == go_call || go == go_call_at;
        struct sigaction a = {.sa_sigaction = on_signal, .sa_flags = SA_SIGINFO};
        for (int s = 1; s < 32; s++) if (s != SIGKILL && s != SIGSTOP && s != SIGCHLD) sigaction(s, &a, NULL);
        go(address);
        _exit(1);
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
        {"bit 56 alone", 0x0100000000000000ull},
        {"bit 62 alone", 0x4000000000000000ull},
        {"all but bit 63", 0x7fffffffffffffffull},
        {"the last page", 0xfffffffffffff000ull},
        {"the first of the kernel's half", 0xffff800000000000ull},
        {"an unmapped page of its own", 0x10000ull},
    };
    static const struct { const char *name; void (*go)(uint64_t); } hows[] = {
        {"jmp by a register", go_jmp},   {"call by a register", go_call}, {"ret", go_ret},
        {"ret that pops more", go_ret_more}, {"jmp by memory", go_jmp_at}, {"call by memory", go_call_at},
    };
    char name[96];
    for (unsigned i = 0; i < sizeof places / sizeof *places; i++)
        for (unsigned how = 0; how < sizeof hows / sizeof *hows; how++) {
            snprintf(name, sizeof name, "%s to %s", hows[how].name, places[i].name);
            row(name, places[i].address, hows[how].go);
        }
    puts("done");
    return 0;
}
