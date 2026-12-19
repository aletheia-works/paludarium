#!/usr/bin/env bash
# Tests scripts/deny.sh with a fake cargo that records its arguments and
# fails the first fetches of the advisory database or the index.
set -euo pipefail

script=$(cd "$(dirname "$0")" && pwd)/deny.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat > "$work/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_CALLS"
case "$*" in
  *"fetch db"*) kind=db ;;
  *"fetch index"*) kind=index ;;
  *" check") kind=check ;;
  *) kind=other ;;
esac
count=$(( $(cat "$FAKE_COUNT.$kind" 2>/dev/null || echo 0) + 1 ))
echo "$count" > "$FAKE_COUNT.$kind"
failures=FAKE_$(echo "$kind" | tr a-z A-Z)_FAILURES
[ "$count" -gt "${!failures:-0}" ]
FAKE
chmod +x "$work/bin/cargo"
export PATH="$work/bin:$PATH" DENY_FETCH_DELAY=0
export FAKE_CALLS="$work/calls" FAKE_COUNT="$work/count"

run() {
  rm -f "$FAKE_CALLS" "$FAKE_COUNT".*
  bash "$script"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
count() { grep -c -- "$1" "$FAKE_CALLS" || true; }

# The database is fetched once; every workspace fetches its index entries and
# is then checked offline, in this order.
run
expected="deny --locked fetch db
deny --locked --manifest-path Cargo.toml fetch index
deny --locked --manifest-path Cargo.toml --offline check
deny --locked --manifest-path fuzz/Cargo.toml fetch index
deny --locked --manifest-path fuzz/Cargo.toml --offline check
deny --locked --manifest-path tests/guests/events/rust/Cargo.toml fetch index
deny --locked --manifest-path tests/guests/events/rust/Cargo.toml --offline check"
[ "$(cat "$FAKE_CALLS")" = "$expected" ] || fail "calls were: $(cat "$FAKE_CALLS")"

# A failed fetch of the database or the index is tried again.
FAKE_DB_FAILURES=2 FAKE_INDEX_FAILURES=1 run
[ "$(count 'fetch db')" = 3 ] || fail "expected 3 database fetches"
[ "$(count 'fetch index')" = 4 ] || fail "expected 4 index fetches"
[ "$(count 'check')" = 3 ] || fail "expected 3 checks"

# A fetch gives up after DENY_FETCH_ATTEMPTS failures, and nothing is checked.
if DENY_FETCH_ATTEMPTS=2 FAKE_DB_FAILURES=5 run 2>/dev/null; then
  fail "expected a failure after the last database fetch"
fi
[ "$(count 'fetch db')" = 2 ] || fail "expected exactly 2 database fetches"
[ "$(count 'check')" = 0 ] || fail "a check ran without the database"
if FAKE_INDEX_FAILURES=5 run 2>/dev/null; then
  fail "expected a failure after the last index fetch"
fi
[ "$(count 'check')" = 0 ] || fail "a check ran without the index"
[ "$(count 'fetch db')" = 1 ] || fail "a failed index fetch fetched the database again"

# A failed check is not tried again, and fails the run.
if FAKE_CHECK_FAILURES=1 run 2>/dev/null; then
  fail "expected a failed check to fail the run"
fi
[ "$(count 'check')" = 1 ] || fail "a failed check was tried again or the run went on"

echo "deny: all tests passed"
