// Timers and sleeps across sets of the realtime clock, which the guest
// cannot make: it asks the test that runs it, line by line on standard
// output, and the test has ci/latest-kernel/clock-sets.sh set the host's
// clock. "set back" and "set forward" move it an hour and are answered by a
// line on standard input once done; "soon back" and "soon forward" are made
// half a second later, unanswered, while the guest sleeps. Every set made
// is undone before the guest ends. Times are printed in minutes or whole
// seconds, rounded, so that the time the sets take does not show.
//   clock-sets timers|sleeps
#define _GNU_SOURCE
#include <errno.h>       // ECANCELED, EAGAIN
#include <signal.h>      // sigtimedwait, SIGEV_NONE
#include <stdarg.h>      // say's arguments
#include <stdio.h>       // the lines asked and printed
#include <string.h>      // the mode's name
#include <sys/timerfd.h> // the two timerfds
#include <time.h>        // POSIX timers and clock_nanosleep
#include <unistd.h>      // read and write

#define HOUR 3600
#define CLOCK_TAI_ID 11
#define TFD_CANCEL (1 << 1)

static void say(const char *format, ...) {
  char line[256];
  va_list list;
  va_start(list, format);
  int n = vsnprintf(line, sizeof line, format, list);
  va_end(list);
  if (write(1, line, (size_t)n) != n) _exit(3);
}

/// Asks for a set and waits for it to be made.
static void set(const char *way) {
  say("set %s\n", way);
  char answer;
  if (read(0, &answer, 1) != 1) _exit(4);
}

static long long seconds(clockid_t clock) {
  struct timespec t;
  clock_gettime(clock, &t);
  return t.tv_sec + (t.tv_nsec >= 500000000);
}

static timer_t posix_timer(clockid_t clock, int signal) {
  struct sigevent event = {.sigev_notify = signal ? SIGEV_SIGNAL : SIGEV_NONE,
                           .sigev_signo = signal};
  timer_t timer;
  if (timer_create(clock, &event, &timer) != 0) {
    say("timer_create %d: %s\n", clock, strerror(errno));
    _exit(5);
  }
  return timer;
}

static void arm(timer_t timer, int flags, long long value, long long interval) {
  struct itimerspec spec = {.it_value = {.tv_sec = value}, .it_interval = {.tv_sec = interval}};
  if (timer_settime(timer, flags, &spec, 0) != 0) {
    say("timer_settime: %s\n", strerror(errno));
    _exit(6);
  }
}

static long long minutes(struct timespec left) {
  return (left.tv_sec + (left.tv_nsec != 0) + 30) / 60;
}

static long long timer_left(timer_t timer) {
  struct itimerspec spec;
  timer_gettime(timer, &spec);
  return minutes(spec.it_value);
}

static long long timerfd_left(int fd) {
  struct itimerspec spec;
  timerfd_gettime(fd, &spec);
  return minutes(spec.it_value);
}

static const char *timerfd_read(int fd) {
  unsigned long long ticks;
  if (read(fd, &ticks, sizeof ticks) == sizeof ticks) return "ticks";
  return errno == ECANCELED ? "ECANCELED" : errno == EAGAIN ? "EAGAIN" : strerror(errno);
}

/// Prints the time left of each timer, read one after the other in this
/// order; `periodic` only once `looked`, not as it is armed.
static void report(const char *when, timer_t absolute, timer_t quiet, timer_t periodic, int looked,
                   timer_t tai, timer_t relative, int cancel, int plain) {
  long long left_absolute = timer_left(absolute);
  long long left_quiet = timer_left(quiet);
  int quiet_overrun = timer_getoverrun(quiet);
  long long left_periodic = looked ? timer_left(periodic) : -1;
  long long left_tai = timer_left(tai);
  long long left_relative = timer_left(relative);
  long long left_cancel = timerfd_left(cancel);
  long long left_plain = timerfd_left(plain);
  const char *read_cancel = timerfd_read(cancel);
  say("%s: absolute %lld, quiet %lld (overrun %d), periodic %lld, tai %lld, relative %lld, "
      "timerfd %lld %lld, read %s\n",
      when, left_absolute, left_quiet, quiet_overrun, left_periodic, left_tai, left_relative,
      left_cancel, left_plain, read_cancel);
}

static void timers(void) {
  sigset_t alarm;
  sigemptyset(&alarm);
  sigaddset(&alarm, SIGALRM);
  sigprocmask(SIG_BLOCK, &alarm, 0);
  long long now = seconds(CLOCK_REALTIME);
  // Absolute on CLOCK_REALTIME: one shot, every ten minutes without a
  // signal (SIGEV_NONE, never armed on Linux, so only read), and every ten
  // minutes with a signal.
  timer_t absolute = posix_timer(CLOCK_REALTIME, 0);
  timer_t quiet = posix_timer(CLOCK_REALTIME, 0);
  timer_t periodic = posix_timer(CLOCK_REALTIME, SIGALRM);
  arm(absolute, TIMER_ABSTIME, now + 300, 0);
  arm(quiet, TIMER_ABSTIME, now + 300, 600);
  arm(periodic, TIMER_ABSTIME, now + 300, 600);
  // Relative on CLOCK_TAI and on CLOCK_REALTIME.
  timer_t tai = posix_timer(CLOCK_TAI_ID, 0);
  timer_t relative = posix_timer(CLOCK_REALTIME, 0);
  arm(tai, 0, 1800, 0);
  arm(relative, 0, 1800, 0);
  // timerfds: absolute and set to cancel, and relative.
  int cancel = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
  int plain = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK);
  struct itimerspec spec = {.it_value = {.tv_sec = now + 300}};
  timerfd_settime(cancel, TFD_TIMER_ABSTIME | TFD_CANCEL, &spec, 0);
  spec.it_value.tv_sec = 1800;
  timerfd_settime(plain, 0, &spec, 0);
  report("armed", absolute, quiet, periodic, 0, tai, relative, cancel, plain);
  const char *ways[] = {"back", "forward", "forward", "back", 0};
  for (const char **way = ways; *way; way++) {
    set(*way);
    if (way == ways + 2) {
      // An hour on: the periodic timer's signal has come, with five
      // periods more as overruns. It is taken before the timer is read,
      // which moves a timer whose signal is to come on (`common_timer_get`).
      struct timespec wait = {.tv_sec = 2};
      int got = sigtimedwait(&alarm, 0, &wait);
      say("signal %d, overrun %d\n", got, timer_getoverrun(periodic));
    }
    report(*way, absolute, quiet, periodic, 1, tai, relative, cancel, plain);
  }
}

static void sleeps(void) {
  // A relative sleep on CLOCK_REALTIME, the clock set an hour back in it.
  long long start = seconds(CLOCK_MONOTONIC);
  say("soon back\n");
  struct timespec two = {.tv_sec = 2};
  int ended = clock_nanosleep(CLOCK_REALTIME, 0, &two, 0);
  say("relative sleep: %d after %lld s\n", ended, seconds(CLOCK_MONOTONIC) - start);
  set("forward");
  // An absolute one half an hour on, the clock set an hour forward in it.
  start = seconds(CLOCK_MONOTONIC);
  struct timespec until = {.tv_sec = seconds(CLOCK_REALTIME) + HOUR / 2};
  say("soon forward\n");
  ended = clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME, &until, 0);
  say("absolute sleep: %d, %s\n", ended,
      seconds(CLOCK_MONOTONIC) - start < 60 ? "ended by the set" : "slept on");
  set("back");
}

int main(int count, char **words) {
  const char *mode = count > 1 ? words[1] : "";
  if (!strcmp(mode, "timers")) {
    timers();
    return 0;
  }
  if (!strcmp(mode, "sleeps")) {
    sleeps();
    return 0;
  }
  return 2;
}
