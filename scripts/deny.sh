#!/usr/bin/env bash
# Runs cargo-deny for the workspace and for the two workspaces of their own
# that share its policy: the fuzz crate and the Rust events guest.
#
# Each `cargo deny check` used to fetch the RustSec database from GitHub
# again, three times a run. This fetches it once and checks every workspace
# offline against that same copy: none of them has a deny.toml of its own, so
# they all read the root one and name the same database. Each workspace's
# crates.io index entries are fetched before its check, so that a yanked
# version is still found offline (cargo-deny's `--offline` turns off both).
#
# A fetch is only a download, so a failed one is tried again; a failed check
# is not, so an advisory, a yanked version or a license still fails at once.
# A fetch that still fails stops the run before anything is checked.
#
# DENY_FETCH_ATTEMPTS (default 3) and DENY_FETCH_DELAY (seconds, default 30,
# multiplied by the attempt number) tune the retries.
set -euo pipefail

attempts=${DENY_FETCH_ATTEMPTS:-3}
delay=${DENY_FETCH_DELAY:-30}

retried() {
  local attempt=1
  until "$@"; do
    if [ "$attempt" -ge "$attempts" ]; then
      echo "$* failed $attempts times" >&2
      return 1
    fi
    echo "::warning::$* failed (attempt $attempt of $attempts); retrying"
    sleep $((attempt * delay))
    attempt=$((attempt + 1))
  done
}

retried cargo deny --locked fetch db
for manifest in Cargo.toml fuzz/Cargo.toml tests/guests/events/rust/Cargo.toml; do
  retried cargo deny --locked --manifest-path "$manifest" fetch index
  cargo deny --locked --manifest-path "$manifest" --offline check
done
