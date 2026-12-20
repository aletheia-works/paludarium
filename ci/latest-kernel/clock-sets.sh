#!/bin/bash
# In the virtual machine, as root: sets the realtime clock for the rows of
# diff_signals_time that need a set of it (mod clock_sets), which the guest
# cannot make. run-suites.sh starts it after every other suite and stops it
# with "end"; nothing else starts it, so no other machine's clock is set.
#   clock-sets.sh <directory> <user>
# It makes <directory> with the FIFOs `request` and `done`, which only <user>
# may use. A request is "back" or "forward", which moves the clock by an hour,
# answered "done", or "end". The clock never goes more than two hours from
# where it was, nor is it set more than 32 times; anything else is answered
# "refused". Whatever happens, the clock is put back as it exits.
set -u
dir="$1"
user="$2"
step=3600
most=$((2 * step))
limit=32
net=0
count=0
# Moves the clock by $1 seconds from where it is now, to the nanosecond.
move() {
  local now target
  now=$(date +%s%N)
  target=$((now + $1 * 1000000000))
  date -s "@${target:0:-9}.${target: -9}" > /dev/null
}
finish() {
  [ "$net" -ne 0 ] && move $((-net))
  rm -rf "$dir"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP
mkdir -m 700 "$dir" || exit 1
mkfifo -m 600 "$dir/request" "$dir/done" || exit 1
chown "$user" "$dir" "$dir/request" "$dir/done" || exit 1
while true; do
  read -r word < "$dir/request" || continue
  case "$word" in
    back) by=$((-step)) ;;
    forward) by=$step ;;
    end) exit 0 ;;
    *) by= ;;
  esac
  if [ -z "$by" ] || [ "$count" -ge "$limit" ] || [ $((net + by)) -gt "$most" ] ||
    [ $((net + by)) -lt $((-most)) ]; then
    echo "clock-sets: refused \"$word\" (moved $net s, $count times)" >&2
    echo refused > "$dir/done"
    continue
  fi
  move "$by"
  net=$((net + by))
  count=$((count + 1))
  echo "done" > "$dir/done"
done
