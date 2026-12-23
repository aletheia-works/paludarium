#!/bin/bash
# In the virtual machine: run every differential suite, each with a limit, and
# leave in /vm/logs what it printed (<suite>.log), the cases it has
# (<suite>.cases) and those of them it ignores (<suite>.ignored). The console
# shows how far it is. differences.py judges.
cd "$(cat /vm/workspace)" || exit 1
root="$PWD"
export CARGO_MANIFEST_DIR="$root/crates/paludarium-harness" CARGO=/usr/local/bin/cargo
export PALUDARIUM_PERF_SAMPLE_RATE_WRITES=1
# The cases marked `latest` must match here (tests/diff_processes.rs).
export PALUDARIUM_LATEST_KERNEL=1
uname -a
grep -m1 'model name' /proc/cpuinfo
say() { echo "$(date +%T) $*" | tee /dev/console; }
# What every process is doing, for a suite that has stopped.
dump() {
  # shellcheck disable=SC2009
  ps -eo pid,ppid,pgid,user,stat,etimes,wchan:30,args --sort=pid | grep -v '\]$'
  for pid in $(pgrep -u runner; pgrep -f target/guests); do
    echo "== $pid $(tr '\0' ' ' < "/proc/$pid/cmdline" | cut -c1-120)"
    sudo -n cat "/proc/$pid/stack"
  done
}
cp tests.list /vm/logs/
while read -r name binary; do
  case "$name" in
    diff_processes) limit=1300 ;;
    diff_network) limit=400 ;;
    *) limit=150 ;;
  esac
  log="/vm/logs/$name.log"
  "./$binary" --list --ignored 2> /dev/null | sed -n 's/: test$//p' > "/vm/logs/$name.ignored"
  "./$binary" --list 2> /dev/null | sed -n 's/: test$//p' > "/vm/logs/$name.cases"
  started=$SECONDS
  beat=$SECONDS
  say "$name started"
  # Bash starts a background command with SIGINT and SIGQUIT ignored, which the guests would inherit.
  # shellcheck disable=SC2016
  (cd crates/paludarium-harness && exec setsid perl -e '$SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec @ARGV or die' \
    "$root/$binary" --nocapture < /dev/null > "$log" 2>&1) &
  suite=$!
  while kill -0 $suite 2> /dev/null; do
    sleep 1
    if [ $((SECONDS - beat)) -ge 60 ]; then
      beat=$SECONDS
      say "  last: $(grep -aE '^test .* \.\.\. ' "$log" | tail -1 | cut -c1-100)"
    fi
    if [ $((SECONDS - started)) -ge $limit ]; then
      say "$name stopped after $limit s"
      dump > "/vm/logs/$name.stuck" 2>&1
      sudo -n kill -KILL -- "-$suite"
      sudo -n pkill -KILL -f "$binary"
      break
    fi
  done
  wait $suite
  say "$name ended with $? after $((SECONDS - started)) s: $(grep -aE '^test result:' "$log" | tail -1)"
done < tests.list
# Last and alone, the rows that set the realtime clock (diff_signals_time's
# clock_sets, ignored everywhere else), through the root helper, which puts
# the clock back as it ends.
clock=/run/paludarium-clock
: > /vm/logs/clock_sets.ignored # it runs ignored cases, and ignores none
binary="$(awk '$1 == "diff_signals_time" { print $2 }' tests.list)"
"./$binary" --list --ignored 2> /dev/null | sed -n 's/: test$//p' | grep '^clock_sets::' > /vm/logs/clock_sets.cases
# With no cases listed (the list's format or the module's name changed),
# --exact with no names would run every ignored case of the binary: run
# none, and leave a log with no result, which differences.py reports.
if [ -s /vm/logs/clock_sets.cases ]; then
  # How far the realtime clock is ahead of the time since boot, in seconds,
  # before and after, which shows the clock put back.
  offset() { awk -v now="$(date +%s.%N)" '{ printf "%.1f", now - $1 }' /proc/uptime; }
  before=$(offset)
  sudo -n bash ci/latest-kernel/clock-sets.sh "$clock" "$(id -un)" &
  helper=$!
  for _ in $(seq 50); do [ -p "$clock/done" ] && break; sleep 0.1; done
  say "clock_sets started"
  started=$SECONDS
  # shellcheck disable=SC2046 # one argument per case
  (cd crates/paludarium-harness && PALUDARIUM_CLOCK_SETS=1 timeout -k 10 600 "$root/$binary" --ignored \
    --test-threads=1 --exact $(cat /vm/logs/clock_sets.cases) --nocapture < /dev/null) > /vm/logs/clock_sets.log 2>&1
  status=$?
  say "clock_sets ended with $status after $((SECONDS - started)) s: $(grep -aE '^test result:' /vm/logs/clock_sets.log | tail -1)"
  [ -p "$clock/request" ] && echo end > "$clock/request"
  wait $helper
  say "clock_sets: the realtime clock was $before s ahead of the time since boot, and is $(offset) s"
else
  say "clock_sets: no cases listed"
  echo "no clock_sets cases listed" > /vm/logs/clock_sets.log
fi
# Then the rows that set kernel.threads-max (diff_processes' task_limits,
# ignored everywhere else), with nothing beside them that needs a new task. The
# guest puts it back as each row ends.
binary="$(awk '$1 == "diff_processes" { print $2 }' tests.list)"
"./$binary" --list --ignored 2> /dev/null | sed -n 's/: test$//p' | grep '^linux::task_limits::' > /vm/logs/task_limits.cases
: > /vm/logs/task_limits.ignored
if [ -s /vm/logs/task_limits.cases ]; then
  before=$(cat /proc/sys/kernel/threads-max)
  say "task_limits started"
  started=$SECONDS
  # shellcheck disable=SC2046 # one argument per case
  (cd crates/paludarium-harness && PALUDARIUM_TASK_LIMITS=1 timeout -k 10 200 "$root/$binary" --ignored \
    --test-threads=1 --exact $(cat /vm/logs/task_limits.cases) --nocapture < /dev/null) > /vm/logs/task_limits.log 2>&1
  status=$?
  say "task_limits ended with $status after $((SECONDS - started)) s: $(grep -aE '^test result:' /vm/logs/task_limits.log | tail -1)"
  say "task_limits: kernel.threads-max was $before, and is $(cat /proc/sys/kernel/threads-max)"
else
  say "task_limits: no cases listed"
  echo "no task_limits cases listed" > /vm/logs/task_limits.log
fi
