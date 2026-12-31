# paludarium

A user-mode x86-64 Linux emulator in Rust. It runs statically linked x86-64
Linux programs, and those on musl's or glibc's dynamic linker, unchanged on
Linux, macOS and Windows, and in WebAssembly (Node.js and browsers), with a JIT for
WebAssembly and, on x86-64 Linux, a native one. The Linux it reproduces is the
latest one, torvalds/linux master
([which Linux it reproduces](docs/design/quality.md#which-linux-it-reproduces)).

**Documentation: <https://aletheia-works.github.io/paludarium/>**
([日本語](https://aletheia-works.github.io/paludarium/ja/)): what paludarium
is, installation, the command line, the Rust and JavaScript APIs, supported
platforms and features, limitations, architecture, verification, design
decisions, and a [live demo](https://aletheia-works.github.io/paludarium/demo)
that runs in your browser.

paludarium is a from-scratch Rust counterpart of
[jart/blink](https://github.com/jart/blink) (behaviour and design are a
reference; no code is copied). Its first user is
[formicarium](https://github.com/aletheia-works/formicarium).

| Package | Install |
|---|---|
| [`paludarium`](https://crates.io/crates/paludarium) (library and command) | `cargo install paludarium` / `cargo add paludarium` |
| [`@aletheia-works/paludarium-wasm`](https://www.npmjs.com/package/@aletheia-works/paludarium-wasm) | `npm install @aletheia-works/paludarium-wasm` |
| [`@aletheia-works/paludarium-wasm` on JSR](https://jsr.io/@aletheia-works/paludarium-wasm) | `npx jsr add @aletheia-works/paludarium-wasm` |

## Development

### Requirements

- Rust: the nightly pinned in `rust-toolchain.toml` (rustup installs it).
- [mise](https://mise.jdx.dev/): `mise install` provides the other tools (bun,
  Node.js, Python, cargo-deny, cargo-llvm-cov, OpenTofu and the linters), and
  `mise tasks` lists the tasks below. mise also reads `rust-toolchain.toml`, so
  a global `rust` in mise does not override the pinned nightly here.
- Differential tests, coverage and fuzzing: x86-64 Linux (CI's Ubuntu runners,
  or the development container below) with musl-tools.

### Build and run

```sh
mise run build         # cargo build --release --locked
paludarium [--env KEY=VALUE]... [--mount HOST:GUEST]... [--no-jit] [--jit[=N]] [--report-enosys] <program> [args...]
mise run wasm:build    # paludarium.wasm for packages/paludarium-wasm
```

Within mise, `target/release` is on `PATH`.

### Tests and checks

| Task | What it runs |
|---|---|
| `mise run test` | Unit tests of every crate, and the check of the process cases' list (Linux, macOS, Windows) |
| `mise run test:diff` | Differential tests (x86-64 Linux only) |
| `mise run test:diff:jit` | The same, with the native JIT in [the suites that use it](docs/design/quality.md#the-native-jit) (x86-64 Linux only) |
| `mise run coverage` | The core and workspace line-coverage gates of CI; each fails under 80 % (x86-64 Linux) |
| `mise run fuzz <target> [--seconds N]` | One target in `fuzz/fuzz_targets/` with the nightly's settings (x86-64 Linux) |
| `mise run deny` | `cargo deny --locked check` for the workspace, the fuzz crate in `fuzz/` and the Rust events guest in `tests/guests/events/rust`, offline against one fetch of the advisory database (`scripts/deny.sh`) |
| `mise run lint:all` | `rust:check` (rustfmt, and clippy of the stable Rust of `rust-version`), `shell:check` (ShellCheck), `actions:check` (arbitre), `python:check` (Ruff), `toml:check` (Tombi) and `markdown:check` (rumdl) |
| `mise run ci` | `lint:all`, `build`, `test` and `deny` |

Each `<lang>:check` has a `<lang>:check:fix`, and CI runs `lint:all` on every
pull request (`test-lint-check.yml`, called by `ci.yml`). `lint-autofix.yml` runs `lint:all:fix`
there too, and aletheia-works-bot commits any fixes to the pull request branch
as a signed `style:` commit (a pull request from a fork needs "Allow edits by
maintainers"); fetch it before pushing to that branch again.

Differential tests build the guests under `tests/guests/` from source, run each
one natively and in the emulator, and compare standard output, standard error
and the exit status byte for byte (instruction guests also compare registers,
flags and memory; undefined flags are listed in
`tests/guests/insn/UNDEFINED.md`). Expected results are produced natively on
every run and never stored. Each case has a 30-second timeout. The native side is
the machine's own kernel (the runner's in CI); what Linux master does differently
is covered by unit tests instead
([Testing and verification](docs/design/quality.md#which-linux-it-reproduces)).

### Linux tests from macOS or Windows

`ci/linux-dev/Dockerfile` is an x86-64 Linux environment with everything the
differential tests, coverage and fuzzing need:

```sh
mise run linux-dev -- cargo test --locked -p paludarium-harness --test diff_core -- --nocapture
```

On an Arm Mac some cases fail there on main too, as QEMU runs the native
side; `mise run linux-dev-compare` lists only the results that differ from
main's ([Testing and verification](docs/design/quality.md)).

The working tree is copied into a named volume first, so Docker Desktop does
not need to share the repository path (`PALUDARIUM_DEV_MOUNT=bind` mounts it
directly). Each checkout keeps its build output in volumes of its own, so one
checkout never reuses crates another built; `docker volume ls` lists them, and
the shared `paludarium-work` and `paludarium-target` volumes of earlier versions
can be removed with `docker volume rm`. Docker on an Arm Mac runs x86-64,
native programs included, under QEMU's user-mode emulation, so its results are
not evidence of native Linux behaviour, and its signals can differ from Linux
even on the native side; CI is the evidence.

### Documentation site

```sh
mise run docs:dev      # http://localhost:5173/paludarium/
```

mise installs the site's packages (`bun install`) when you enter the directory
or run a task.

## CI

- `ci.yml` (every pull request): unit tests on three OSes, rustfmt, clippy
  (`-D warnings`, with the stable Rust that `rust-version` names, for the
  Linux, macOS and Windows targets), the wasm32 build, cargo-deny, differential tests, 80 %
  coverage, probe, aube, ripgrep, coreutils and brush differential tests, the WebAssembly acceptance
  tests, polyglot lint, the documentation build and the release package
  check. A pull request runs the jobs its changed files need
  (`scripts/ci-changes.py`); the expensive jobs start once lint, clippy,
  polyglot lint and the Linux unit tests passed; `ci-ok`, the required check,
  passes when every job passed or was not needed. A push to main runs only
  the quick jobs, or every job while the workspace version has no tag yet
  (the release evidence).
- `nightly.yml`: fuzzing of every target for 600 seconds with ASan and LSan,
  and the full quality run (macOS, Windows, Node.js, Chromium, Firefox and the
  real Safari, with and without the JIT). A failure opens an issue; the next
  passing night closes it.
- `release-pr.yml` (weekly pin jobs, every Monday): moves the nightly pinned in
  `rust-toolchain.toml`, the workspace's `rust-version` (the latest stable
  Rust) and the aube, ripgrep, coreutils and brush guests in
  `tests/guests/programs/source-lock.json` to their latest releases
  (`scripts/bump-pins.py`), one pull request each from aletheia-works-bot that
  merges itself once `ci-ok` passes. To run the pin jobs by hand, dispatch
  `release-pr.yml` with `operation=bump-pins`. Workflows name the toolchain through
  `$RUST_TOOLCHAIN` (`scripts/rust-toolchain.sh`), never the date.
- `schedule-watch.yml` (every day): checks that each scheduled workflow
  started on time. A run that fails before its first job (`startup_failure`)
  reports nothing itself, so a run that did not start, a schedule that did not
  run and a disabled workflow open an Issue; the next clean day closes it.
- `docs.yml`: builds the documentation site (`docs-build.yml`) and deploys it
  from main.
- `release-pr.yml` (every Monday, or by hand), `publish.yml`: releases; see
  [docs/release.md](docs/release.md).

Actions are pinned by commit SHA and the default token is read-only.

## Repository layout

| Path | Contents |
|---|---|
| `crates/paludarium-types` | Shared types (`GuestAddr`, `Errno`, `ExitReason`, `ExitStatus`, `Error`) |
| `crates/paludarium-decoder` | Decoder wrapping iced-x86 |
| `crates/paludarium-mmu` | Software MMU |
| `crates/paludarium-cpu` | Interpreter |
| `crates/paludarium-jit` | Code cache interface and the WebAssembly JIT |
| `crates/paludarium-loader` | ELF loading and the initial stack |
| `crates/paludarium-vfs` | Virtual filesystem and host directory mounts |
| `crates/paludarium-kernel` | Linux system calls |
| `crates/paludarium-host` | The `Host` trait and the native and WebAssembly hosts |
| `crates/paludarium-runtime` | `Session` and the execution loop |
| `crates/paludarium` | Public API and the command |
| `crates/paludarium-harness` | Differential tests (not published) |
| `crates/paludarium-wasm` | WebAssembly entry point (not published) |
| `packages/paludarium-wasm` | The npm package |
| `tests/guests/` | Sources of the differential test guests |
| `fuzz/` | cargo-fuzz targets |
| `docs/` | The documentation site (VitePress) and the release process |
| `infra/github/` | Repository settings (OpenTofu) |
| `spikes/wasm-threads/` | The early check that WebAssembly threads can wait and wake |

## License

[Apache License 2.0](LICENSE)
