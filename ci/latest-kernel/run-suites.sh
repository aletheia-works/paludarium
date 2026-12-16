#!/bin/bash
# In the virtual machine: run every differential suite, each with a limit, and
# leave in /vm/logs what it printed (<suite>.log) and the cases it has
# (<suite>.cases). The console shows how far it is. differences.py judges.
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
