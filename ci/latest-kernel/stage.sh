#!/usr/bin/env bash
# Build the tests and the guests on the host and gather what the virtual machine needs of them.
#   stage.sh <staging directory>
set -euo pipefail
stage="$1"
# The suites of ci.yml's differential job; scripts/ci-changes.py checks that none is missing.
tests=(--test diff_core --test diff_instructions --test parallel_instructions --test diff_signals_time
  --test diff_terminal --test diff_encodings --test diff_events --test diff_threads --test diff_files
  --test diff_network --test diff_processes)
cargo build --locked -p paludarium
build="$(mktemp)"
cargo test --locked -p paludarium-harness "${tests[@]}" --no-run --message-format=json > "$build"
bash tests/guests/build.sh target/guests
bash tests/guests/events/build.sh target/guests/events
# Its Rust guest needs rustc, which the virtual machine does not have.
bash tests/guests/processes/build.sh target/guests/processes
mkdir -p "$stage/target/debug"
git archive HEAD | tar -x -C "$stage"
cp target/debug/paludarium "$stage/target/debug/"
cp -a target/guests "$stage/target/"
cp -a target/events-rust-guests "$stage/target/"
find "$stage/target/events-rust-guests" "$stage/target/guests" \( -name deps -o -name build -o -name .fingerprint -o -name incremental \) \
  -type d -prune -exec rm -rf {} +
: > "$stage/tests.list"
for name in "${tests[@]}"; do
  [ "$name" = --test ] && continue
  binary="$(jq -r --arg name "$name" 'select(.reason == "compiler-artifact" and .target.name == $name and .executable != null) | .executable' \
    "$build" | tail -1)"
  test -x "$binary"
  mkdir -p "$stage/target/debug/deps"
  cp "$binary" "$stage/target/debug/deps/"
  echo "$name target/debug/deps/$(basename "$binary")" >> "$stage/tests.list"
done
du -sh "$stage"
