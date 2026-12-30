# Contributing to paludarium

Please discuss large changes in an issue before implementation. Keep each PR
focused on one problem and include reproducible evidence for correctness claims.
AI-assisted contributions follow the same standard; identify the tool and model
used, and verify the output before submitting it.

## Getting started

Use [README.md](README.md) for the toolchain, builds, and test commands, and
[docs/release.md](docs/release.md) for packaging and publication. Repository
settings (rulesets, labels, the `release` and `github-pages` environments) are
managed with OpenTofu in [infra/github/](infra/github/README.md); change them
there, not in the UI. The documentation site
(<https://aletheia-works.github.io/paludarium/>, sources in [docs/](docs/))
describes the supported features, the architecture, the design decisions and
how correctness is verified; read the relevant pages before changing emulator
behaviour, and update them with it. When a page disagrees with the code, trust
the code and name the mismatch in the PR.

This repository uses Jujutsu (`jj`), including for fork synchronization:

```sh
jj git fetch --all-remotes
jj new main@upstream
```

Here `origin` is your fork and `upstream` is `aletheia-works/paludarium`.
In PowerShell quote revision expressions containing `@`, such as `jj log -r '@'`.
Resolve mise-managed executables from their installation directories rather than
using `mise exec` or shims; declared tasks still use `mise run <task>`.

The Rust toolchain is the nightly pinned in `rust-toolchain.toml`; a weekly
pull request moves it to the latest nightly, so do not write its date into
workflows (use `$RUST_TOOLCHAIN`). The native crates must also build with the
latest stable Rust, which `rust-version` in `Cargo.toml` names and a weekly
pull request moves; CI runs clippy with it (`stable-clippy` in `ci.yml`). Do not copy
code from other projects (including jart/blink); use them only as references for
behavior and design. New dependencies must come from crates.io and have
licenses compatible with Apache-2.0 (`cargo deny` checks this).

## Verification

Run checks appropriate to the affected files and record exact commands, results,
and any unverified behavior in the PR:

```sh
cargo fmt --all --check
scripts/stable-cargo.sh clippy --locked --workspace --all-targets -- -D warnings
PALUDARIUM_TEST_NODE=<absolute path to node> cargo test --locked --workspace
```

`mise run lint:all` runs the first two, the second for the Linux, macOS and
Windows targets as CI's `stable-clippy` does, and clippy of the `fuzz/` crate;
clippy is only that of the stable Rust, not the pinned nightly's.
Run `mise run lint:all` first, and only when it fails `mise run lint:all:fix`
and then `mise run lint:all` again: the fixes run clippy once more and rebuild.
`mise run test` runs the unit tests, and gives what
follows `--` to the `cargo test` of every crate (`mise run test -- --no-fail-fast`).
`scripts/stable-cargo.sh` runs the cargo of the stable Rust that `rust-version`
names, installing it when it is missing (mise's cargo is the pinned nightly's).
`PALUDARIUM_SKIP_STABLE_CLIPPY=1` leaves clippy out of `lint:all`, as CI's
Polyglot lint does, since `stable-clippy` runs it;
`mise tasks` lists the other checks (differential tests, coverage, fuzzing).
On x86-64 Linux, `mise run test:diff` needs
`sudo sysctl -w kernel.core_pattern=core kernel.core_uses_pid=0` for the
core-dump case, `sudo sysctl -w net.unix.max_dgram_qlen=10` for the
unix-datagram case and
`sudo sysctl -w net.core.wmem_max=4194304 net.core.rmem_max=4194304` for the
buffer-most case, as CI sets. The net-core-files case needs the machine's
first network namespace (not a container's own). The protected-names case needs
`fs.protected_hardlinks`, `fs.protected_fifos`, `fs.protected_regular` and
`fs.protected_symlinks` to be 1 or more, and fails, naming the one, where the
host has one at 0; CI sets `fs.protected_regular` to 2 and the others to 1.
A new process case is a mode of a guest in `tests/guests/processes` and one
line of the `cases!` list of `crates/paludarium-harness/tests/diff_processes.rs`,
in its place by test name, with `root` when Linux's side must run as root and a
comment above saying why. A case of what only Linux master has is marked
`latest`, with a comment above saying what that is; see "The latest kernel" in
[docs/design/quality.md](docs/design/quality.md#the-latest-kernel). A test
fails when the list is out of order or holds a case twice, and
`mise run test` runs it on every OS. A guest of its own
is a new `.c` file there; `build.sh` builds each one with the flags they share,
so it needs no line of its own.
`lint:all` also checks that the system-call tables of the features pages, in
English and Japanese, list exactly the calls the kernel implements: a new
system call gets its name in `scripts/syscall-docs.py` and a place in both
tables. It also checks, through `scripts/interface-docs.py`, that the
command-line pages list exactly the options `crates/paludarium/src/cli.rs`
parses, that the JavaScript pages name everything
`packages/paludarium-wasm/index.d.ts` declares, with exactly its run options in
the table, that the Rust pages name everything the `paludarium` crate
re-exports, with the public fields and methods of the types an embedder uses
(`DETAILED` in the script; `UNDOCUMENTED` lists the items left out, with why)
and exactly the `ErrorKind` variants in the table, that every English page has a
Japanese page with the same headings, and that every link to a heading
(`page#section`) resolves. VitePress decomposes a heading's text (NFKD) into its
id, so a link to a Japanese heading with a dakuten such as プ does not match it;
give such a heading an explicit id, such as
`## 確かめたプログラム {#programs-verified}`.
`lint:all` also checks that `tests/guests/processes/x87_transcendental.h`, the
x87 transcendental results, is what `x87_transcendental.py` writes; after
changing the script, `mise run x87:table` writes the header again.
`lint:all` also fails on a guest `printf` with two or more arguments that call
something or read `errno`, since gcc runs them right to left and a row may read
before it writes. Run the calls into variables first, in the label's order, or,
when the row does not depend on the order, add the line the check prints to
`scripts/printf-order-allow.txt` with one of the reasons its header defines
(`mise run guests:printf-order`).

The emulator is correct when it matches the latest native x86-64 Linux, the
master branch of torvalds/linux. Where an older kernel differs, master wins. The
differential tests compare with the CI runner's kernel, which is older, and are
the evidence where it behaves as master does. Where it does not, cover master's
behaviour with unit tests, leave the row out of the native comparison with the
reason written beside it, and give the difference in
`docs/guide/limitations.md`, in English and Japanese. Name the kernel commit that
made the change, and do not call the behaviour verified against a real kernel
([Which Linux it reproduces](docs/design/quality.md#which-linux-it-reproduces)).

Differential tests,
line coverage (80% floor), and fuzzing only produce real evidence on x86-64
Linux, which CI runs on every pull request that changes what they cover (and on
main before a release); a macOS or Windows run is not a substitute. Nor is
`mise run linux-dev` on an Arm Mac: Docker runs the x86-64 programs there, the
native side included, under QEMU's user-mode emulation, which handles signals
itself, so even the native results can differ from Linux (a stopped and
continued child sends SIGCHLD despite `SA_NOCLDSTOP`, for one).
`mise run linux-dev-compare` lists only the cases whose result there differs
from main's ([Testing and verification](docs/design/quality.md)). Do not lower
coverage floors, add skips, or weaken comparison masks to make a check pass. Measure speed only with background load stopped. For
documentation or GitHub configuration changes, check syntax, referenced paths,
and the final diff; a full emulator rebuild is unnecessary.

## Pull requests

Use Conventional Commits for commit messages and PR titles, for example
`docs: clarify contribution guidelines` or `chore: add repository metadata`.
Link the relevant issue, explain the change, and highlight review risks.
Do not rewrite shared history. Sign off commits created through GitHub's web UI.
Pin every GitHub Action to a full commit SHA. Do not apply workflow labels by
judgment; labels are applied mechanically.
Do not rerun by hand the jobs of a `CI`, `Full quality`, `macOS host and
fuzz` or `Nightly` run that no runner acquired; `rerun-unacquired.yml` reruns
them (see [Testing and verification](docs/design/quality.md)). It does not
watch other workflows, such as `Publish` or `release-acceptance`.

Contributions use [Apache-2.0](LICENSE). Follow the
[Code of Conduct](https://github.com/aletheia-works/.github/blob/main/CODE_OF_CONDUCT.md)
and use the private channel in [SECURITY.md](SECURITY.md) for vulnerabilities.
