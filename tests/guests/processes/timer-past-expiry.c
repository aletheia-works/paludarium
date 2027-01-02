#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* POSIX timers that are set to a time of their clock that has passed: the
 * intervals since then are overruns of the first signal, and the next expiry
 * keeps to the intervals from the time given, not from the call. */

static volatile int count, overrun;
static void on_signal(int number, siginfo_t *info, void *context) {
    (void)number;
    (void)context;
    count++;
    overrun = info->si_overrun;
}

/* The seconds left, rounded up. */
static long left(timer_t timer) {
    struct itimerspec state;
    if (timer_gettime(timer, &state) != 0) return -1;
    return state.it_value.tv_sec + (state.it_value.tv_nsec != 0);
}

static void past(const char *name, clockid_t clock, int notify, long ago, long interval) {
    struct sigevent event;
    memset(&event, 0, sizeof event);
    event.sigev_notify = notify;
    event.sigev_signo = SIGUSR1;
    timer_t timer;
    if (timer_create(clock, &event, &timer) != 0) {
        printf("%s: %s\n", name, strerror(errno));
        return;
    }
    struct timespec now;
    clock_gettime(clock, &now);
    struct itimerspec spec = {{interval, 0}, {now.tv_sec - ago, now.tv_nsec}}, old;
    count = overrun = 0;
    int result = timer_settime(timer, TIMER_ABSTIME, &spec, &old);
    usleep(2000);
    long rest = left(timer);
    int again = timer_getoverrun(timer);
    printf("%s, %ld ago every %ld: %d, %d signals, %d overruns, %ld left, %d overruns\n", name, ago, interval, result,
           count, overrun, rest, again);
    /* A relative one counts none. */
    spec.it_value = (struct timespec){0, 1};
    count = overrun = 0;
    timer_settime(timer, 0, &spec, NULL);
    usleep(2000);
    rest = left(timer);
    printf("  from now: %d signals, %d overruns, %ld left\n", count, overrun, rest);
    timer_delete(timer);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = on_signal;
    action.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &action, NULL);
    static const struct {
        const char *name;
        clockid_t clock;
    } clocks[] = {{"realtime", CLOCK_REALTIME}, {"monotonic", CLOCK_MONOTONIC}, {"boottime", CLOCK_BOOTTIME}};
    for (int i = 0; i < 3; i++) {
        /* The clock has run for longer than that by then. */
        struct timespec started = {8, 0};
        clock_nanosleep(clocks[i].clock, TIMER_ABSTIME, &started, NULL);
        past(clocks[i].name, clocks[i].clock, SIGEV_SIGNAL, 7, 2);
        past(clocks[i].name, clocks[i].clock, SIGEV_SIGNAL, 7, 0);
        past(clocks[i].name, clocks[i].clock, SIGEV_NONE, 7, 2);
        past(clocks[i].name, clocks[i].clock, SIGEV_NONE, 7, 0);
    }
    past("realtime", CLOCK_REALTIME, SIGEV_SIGNAL, 3500, 1000);
    past("realtime", CLOCK_REALTIME, SIGEV_NONE, 3500, 1000);
    past("realtime", CLOCK_REALTIME, SIGEV_SIGNAL, 1000000000, 300000000);
    return 0;
}
