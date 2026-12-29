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
# First the cases of diff_processes that mostly sleep (side-by-side.txt), a few at
# a time, each in a process of its own with a log of its own. The suite itself
# then runs all the others, one at a time, but for $lockup_case, which runs at the
# very end. differences.py checks that each case is in one of the three.
lockup_case=linux::perf_throttle
binary="$(awk '$1 == "diff_processes" { print $2 }' tests.list)"
"./$binary" --list 2> /dev/null | sed -n 's/: test$//p' > /vm/logs/diff_processes.all
grep '^linux::' ci/latest-kernel/side-by-side.txt > /vm/logs/side_by_side.cases
: > /vm/logs/side_by_side.ignored
mkdir /vm/logs/side_by_side
say "side_by_side started"
started=$SECONDS
# shellcheck disable=SC2016
(cd crates/paludarium-harness && PALUDARIUM_GUESTS_BUILT=1 exec setsid timeout -k 10 600 perl -e \
  '$SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec @ARGV or die' \
  xargs -P 4 -I CASE sh -c '"$0" --exact "$1" --nocapture < /dev/null > "/vm/logs/side_by_side/${1##*::}" 2>&1' \
  "$root/$binary" CASE < /vm/logs/side_by_side.cases)
status=$?
sudo -n pkill -KILL -f "$binary"
say "side_by_side ended with $status after $((SECONDS - started)) s"
while read -r name binary; do
  case "$name" in
    diff_processes) limit=1300 ;;
    diff_network) limit=400 ;;
    *) limit=150 ;;
  esac
  log="/vm/logs/$name.log"
  "./$binary" --list --ignored 2> /dev/null | sed -n 's/: test$//p' > "/vm/logs/$name.ignored"
  "./$binary" --list 2> /dev/null | sed -n 's/: test$//p' > "/vm/logs/$name.cases"
  others=()
  if [ "$name" = diff_processes ]; then
    grep -vxF -f /vm/logs/side_by_side.cases /vm/logs/diff_processes.all > /vm/logs/diff_processes.cases
    sed -i "/^$lockup_case\$/d" /vm/logs/diff_processes.cases
    while read -r case; do others+=(--skip "$case"); done < /vm/logs/side_by_side.cases
    others+=(--skip "$lockup_case")
    others+=(--exact)
  fi
  started=$SECONDS
  beat=$SECONDS
  say "$name started"
  # Bash starts a background command with SIGINT and SIGQUIT ignored, which the guests would inherit.
  # shellcheck disable=SC2016
  (cd crates/paludarium-harness && exec setsid perl -e '$SIG{INT} = $SIG{QUIT} = "DEFAULT"; exec @ARGV or die' \
    "$root/$binary" --nocapture "${others[@]}" < /dev/null > "$log" 2>&1) &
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
# After them and alone, the rows that set the realtime clock (diff_signals_time's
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
# Then the rows that set kernel.threads-max, and those that change the mode, owner,
# times and extended attributes of the machine's own /dev, /proc and /sys
# (diff_processes' task_limits, ignored everywhere else), with nothing beside them that needs a new task. The
# guest puts all back as each row ends, and the times that nobody may only set
# to now once nobody's rows end.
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
# At the very end, the case that throttles perf events, in the suite perf_throttle:
# on Linux 7.4 it now and then locks up a CPU for minutes, on the native side, and
# every case after it then fails. If it fails, the kernel's messages from its start
# on, which a line written there marks, go to perf_throttle.dmesg, by which
# differences.py tells a lockup from a difference.
echo "$lockup_case" > /vm/logs/perf_throttle.cases
: > /vm/logs/perf_throttle.ignored
mark="paludarium: $lockup_case starts"
echo "$mark" | sudo -n tee /dev/kmsg > /dev/null
say "perf_throttle started"
started=$SECONDS
(cd crates/paludarium-harness && PALUDARIUM_GUESTS_BUILT=1 timeout -k 10 200 "$root/$binary" \
  --exact "$lockup_case" --nocapture < /dev/null) > /vm/logs/perf_throttle.log 2>&1
status=$?
say "perf_throttle ended with $status after $((SECONDS - started)) s: $(grep -aE '^test result:' /vm/logs/perf_throttle.log | tail -1)"
if [ $status -ne 0 ]; then
  # The kernel tells of a lockup only some time after it began, minutes at worst,
  # and may tell of another task's first: wait for the guest's own, as LOCKED in
  # differences.py does. Only a run that ended out of time, as OUT_OF_TIME there
  # says, can be one.
  waits=1
  if [ $status -eq 124 ] || [ $status -eq 137 ] ||
    grep -qaE 'timed out|out of its [0-9]+ seconds|out of time' /vm/logs/perf_throttle.log; then
    waits=180
  fi
  sudo -n dmesg | grep -qaF "$mark" ||
    say "perf_throttle: the kernel's messages have no line of its start, so a lockup would look like a difference"
  for _ in $(seq $waits); do
    sudo -n dmesg | sed "1,/$mark/d" > /vm/logs/perf_throttle.dmesg
    grep -qaE 'soft lockup - CPU#[0-9]+ stuck for [0-9]+s! \[perf:[0-9]+\]' /vm/logs/perf_throttle.dmesg && break
    sleep 1
  done
fi
