// What is left of a signal's action that SA_RESETHAND undid as its handler started: the default, with the flags and the
// mask that it had (get_signal), also in a child.
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static void handler(int number) { (void)number; }
static void tell(const char *what, int number) {
    struct sigaction now;
    sigaction(number, NULL, &now);
    printf("%s: %s, flags %#x, mask", what,
           now.sa_handler == SIG_DFL   ? "the default"
           : now.sa_handler == handler ? "ours"
                                       : "another",
           (unsigned)now.sa_flags);
    for (int i = 1; i <= 64; i++)
        if (sigismember(&now.sa_mask, i) == 1) printf(" %d", i);
    printf("\n");
}
static void left(const char *what, int number, int flags) {
    struct sigaction action = {.sa_handler = handler, .sa_flags = flags};
    sigemptyset(&action.sa_mask);
    sigaddset(&action.sa_mask, SIGUSR2);
    sigaddset(&action.sa_mask, SIGTERM);
    sigaction(number, &action, NULL);
    tell(what, number);
    raise(number);
    tell("  after it", number);
    fflush(stdout);
    // A child has it so, and a second signal finds the default.
    if (fork() == 0) {
        tell("  in a child", number);
        fflush(stdout);
        raise(number);
        tell("  after another", number);
        fflush(stdout);
        _exit(0);
    }
    int status;
    wait(&status);
    printf("  the child: %#x\n", (unsigned)status);
}

int main(void) {
    left("nothing more", SIGCHLD, 0);
    left("SA_RESETHAND", SIGUSR1, (int)SA_RESETHAND);
    left("and SA_NODEFER", SIGUSR1, (int)(SA_RESETHAND | SA_NODEFER));
    left("and SA_RESTART and SA_ONSTACK", SIGWINCH, (int)(SA_RESETHAND | SA_RESTART | SA_ONSTACK));
    left("of one that is queued", SIGRTMIN, (int)SA_RESETHAND);
    return 0;
}
