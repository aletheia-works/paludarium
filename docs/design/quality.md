# Testing and verification

paludarium is correct when it gives the same results as a real x86-64 Linux,
and the Linux it reproduces is the latest one.

## Which Linux it reproduces

The emulator reproduces the latest Linux: the master branch of
[torvalds/linux](https://github.com/torvalds/linux). Where an older kernel
behaves differently, master wins, for new features and bug fixes alike. Some
areas still follow Linux 7.0, which the emulator followed before, and are
moving to master one by one; the [limitations](../guide/limitations) give the
known differences.

The differential tests below compare with the kernel of the CI runner, which
is older than master (Linux 7.0 when this was written). So:

- Where that kernel and master behave the same, the differential tests are
  the evidence.

- Where they differ, the emulator does as master does, and unit tests cover
  it. The case leaves that row out of the comparison with native Linux, with
  the reason written beside it, and the limitations give the difference. No
  comparison mask is widened for it, and no test is skipped.

- The results those unit tests expect are read from master's source. They
  have not been compared with a running kernel, so they are weaker evidence
  than a differential test. Once the runner's kernel has master's behaviour,
  the row goes into the comparison.

- A feature that only master has can instead have a case of its own, marked
  `latest` in the `cases!` list, which must match on the newest tagged kernel
  ([The latest kernel](#the-latest-kernel)).

Every night the differential tests also run on the newest tagged Linux, which is
close to master ([The latest kernel](#the-latest-kernel)).

## Differential tests

The same guest program runs on a real x86-64 Linux and on paludarium, and the
results are compared. Expected results are not stored in the repository: every
CI run produces them afresh on an x86-64 Linux runner.

- **Per instruction**: registers, flags and memory.

- **Per program**: standard output, standard error and the exit status, byte
  for byte.

- Flags and values that x86 leaves undefined (AF after logic instructions,
  the flags after `div`, …) are skipped, following a per-instruction table.

- Where x86 only bounds a result and Intel's and AMD's CPUs differ in it
  (`RCPPS` and the like, and the last bit of x87's transcendental
  instructions), a case prints whether the result is within that bound of a
  reference, which each CPU's is, rather than its bits; it still prints every
  bit where the CPUs agree. Limitations names each such place.

- Values that change from run to run, such as pids, times, random numbers and
  addresses, are normalised or excluded before the comparison.

- New instructions and system calls get their test cases, and the result on
  real Linux, before they are implemented.

- Each case has a 30-second timeout, or a longer one for a case that waits
  out a timer of Linux's own, such as `TIME_WAIT`.

- The emulated side of the program cases runs on a virtual clock
  (`RecordingHost`): a sleep or a timed wait jumps it to its deadline after
  10 ms of real time (no more than the wait itself) for a wake-up from
  another thread. They are five rounds of 2 ms, and a round goes on until
  every other guest thread has run, waited or ended in it, for at most 5
  seconds in all, so a loaded machine that stops a thread for longer does
  not make the clock jump over what it was about to do. A signal another
  process sends just as a long sleep starts therefore still comes before the
  sleep ends, as on Linux, unless that process runs for some 10 ms first.
  The clock is shared by every process and thread of the guest, so one that
  sleeps moves the time another one sees. A case therefore prints no times,
  and compares how long a wait took only when no other process or thread
  sleeps meanwhile. To wait for another process, it uses a pipe or a
  descriptor to wait on without a timeout, not a sleep.

- The core-dump case needs Linux to keep the kernel's default `core_pattern`
  (`core`, with `core_uses_pid` 0). CI sets it with `sysctl`; elsewhere the
  case stops and says so, rather than compare with a core sent to a crash
  handler.

- The AF_UNIX datagram case needs the kernel's default
  `net.unix.max_dgram_qlen` of 10, which systemd raises on many hosts. CI
  sets it with `sysctl` (a container's own network namespace has it);
  elsewhere the case stops and says so.

- The `buffer-most` case needs the kernel's default `net.core.wmem_max` and
  `net.core.rmem_max` of 4194304. CI sets them with `sysctl`, as its runners
  have a smaller `rmem_max`; elsewhere the case stops and says so. A
  container cannot set them: set them on its host.

- The `net-core-files` case needs the machine's first network namespace,
  where those files take a write; in a container's own it stops and says so.

- The protected-names case needs `fs.protected_hardlinks`,
  `fs.protected_fifos`, `fs.protected_regular` and `fs.protected_symlinks` to
  be 1 or more, so that Linux refuses what it compares. The harness reads the
  host's values, prints them and gives them to the emulated guest alone. CI
  sets `fs.protected_regular` to 2 and the others to 1 with `sysctl`; where
  one is 0 the case fails and names it.

- The perf throttle case sets `kernel.perf_event_max_sample_rate` to 1, so
  that Linux throttles each interrupt of a tick, and puts the value back
  after; the harness puts it back too should the case not. The sysctl is
  the whole kernel's, so only CI's workflow lets the case run
  (`PALUDARIUM_PERF_SAMPLE_RATE_WRITES=1`), the cases running one at a time
  there so that no other perf case sees it; elsewhere the case stops and
  says so, leaving the host's value alone.

- The `chroot` case takes `CAP_SYS_CHROOT` in a user namespace of its own,
  which Linux grants. Ubuntu's AppArmor refuses every capability there
  (the `unprivileged_userns` profile) while
  `kernel.apparmor_restrict_unprivileged_userns` is 1, so CI sets it to 0
  with `sysctl`; elsewhere the case differs from such a host's native run.

- Whether Linux gets a large folio for a tmpfs page depends on its free
  memory, unless it may reclaim and compact for it: under the default
  `defrag=madvise`, only for a fault of a mapping advised `MADV_HUGEPAGE`
  (`vma_thp_gfp_mask`). So the `tmpfs-huge` case takes each large folio
  from such a fault, and tries a write, `fallocate` and an unadvised fault
  only on a mount of one page, where no larger folio fits whatever the
  memory. That a write, `fallocate`, `huge=within_size` and an unadvised
  fault on `huge=always` take a large folio is checked by the in-memory
  file system's unit tests alone.

- The native side must be a real x86-64 Linux. Docker on an Arm Mac runs
  x86-64 programs under QEMU's user-mode emulation, which handles signals
  itself, so there even native results can differ from Linux: a stopped and
  continued child sends SIGCHLD to a parent that set `SA_NOCLDSTOP`, where
  Linux sends none. Such a run is not evidence, in either direction.
  On main, 27 of the process cases and 5 of the network cases fail there
  for such reasons. QEMU:
  - refuses socket options it does not know (`SO_PEEK_OFF`,
    `SO_PASSPIDFD`, `SO_PASSRIGHTS`, `SO_TIMESTAMP_NEW`, …), and gives
    `SO_TIMESTAMPING` back as an `int`;
  - leaves `MSG_CTRUNC` out of `recvmsg`'s flags;
  - handles `SA_NOCLDSTOP`, `SA_NOCLDWAIT`, `F_SETSIG`, core dumps and
    `sigqueue` itself;
  - shows its own threads and timer numbers;
  - does not pass `FIOQSIZE` on;
  - takes `socket` type flags Linux refuses with `EINVAL`.

  Docker's own kernel counts a datagram's buffer differently, and the
  slower native side can time out. The container's musl is Debian's (1.2.5
  in Debian 13), not the runner's (1.2.4), so where musl's wrapper changed
  (`accept4`) a guest checks the kernel through the system call itself.
  Docker mounts `/proc/sys` read-only. `mise run linux-dev` makes writable
  only the sysctls of the container's own namespaces (`net.*`,
  `fs.mqueue.*` and the IPC and UTS keys of `kernel.*`), so a native run can
  set those; the rest, the Docker host's own, stays read-only.
  `mise run linux-dev-compare` runs the tests there for a checkout and for
  main, each in the image its own `ci/linux-dev/Dockerfile` makes (so a
  checkout that changes the image shows that change too), and lists only
  the cases whose result differs. A case that fails
  only on the checkout runs once more: if it passes then, it is listed as
  flaky, as some cases' timing is under QEMU; else it fails the task, as
  does a case that main ran and the checkout did not (a suite that
  stopped).

- The native results are those of the CI runner's kernel (Linux 7.0 on
  `ubuntu-26.04`, which the `differential` and coverage jobs of `ci.yml` and
  `quality.yml` name instead of `ubuntu-latest`; the jobs that compare fixed
  programs stay on `ubuntu-latest`). Where that kernel and Linux master
  differ, the emulator follows master ([Which Linux it
  reproduces](#which-linux-it-reproduces)). Where a result depends on how a
  kernel is built rather than on its version, as in what a UDP datagram takes
  of the receive buffer, whose small head cache that kernel's Hyper-V
  networking makes 704 bytes (640 under Docker), the emulator follows the
  runner's build. A runner with another kernel can fail the cases that depend
  on either. `listen` on a connected AF_UNIX socket is one: it is `EINVAL` as
  Linux's fix of 2026 makes it, where `ubuntu-24.04`'s 7.0.0-1017-azure still
  succeeded when this was written.

- The `cases!` list of `diff_processes` is the only list of the process cases,
  and the tests are made from it, so a listed case always runs. A test checks
  that the list is sorted by test name and holds no case twice; it needs no
  Linux, and `mise run test` runs it too.

- `scripts/ci-changes.py --self-test`, which every pull request runs, checks
  that each differential test of `crates/paludarium-harness/tests` runs
  somewhere. `diff_programs`, `diff_windows`, `diff_macos` and `diff_jit` run
  in workflows of their own. Every other one is in `mise run test:diff` and
  the `differential` jobs of `ci.yml` and `quality.yml`, and in
  `mise run test:diff:jit` and the `differential-jit` job of `ci.yml`.
  `diff_events` and `diff_threads` run the emulator's binary, which those
  jobs build first (`cargo build -p paludarium`); it runs with `--no-jit`,
  and with the JIT with `--jit=N`, which compiles in the background. The harness's own guests wait
  for their code, which the JIT's own thread compiles there too, so that a
  guest thread's CPU time has no compiling in it.

- The network cases (`diff_network`) serve the guest from the test itself, on
  127.0.0.1, so that native Linux and the emulator talk to the same server;
  the emulator may reach only that server's port and one that nothing
  listens on. The `listen` and `udp` cases serve on the guest's own loopback, which
  both run in their own way: Linux's network stack, and the emulator's
  kernel. Name resolution on Linux depends on the runner's own files and
  servers, so it is checked under the emulator only, against `localhost`,
  over UDP through musl's resolver and over TCP with a query of its own.

- The WebAssembly package's network is checked on Node.js, directly and,
  for `limits.memory`, resets and closes, also through the
  [relay](../guide/relay) (`wasm-network.test.mjs`), and the relay
  mainly in `wasm-relay.test.mjs`: freestanding guests reach a server the test runs
  on 127.0.0.1, and `localhost` is resolved. The relay's own tests cover its
  allow list and tickets, its window in both directions (with a peer that
  writes everything before it reads anything), what it keeps for a client
  that does not read, and its parity with the kernel's rules. `wasm-browser-network.mjs` runs the guests through the
  relay in Chromium, Firefox, WebKit and Safari in CI.

- Every night, Debian's own dynamically linked programs run natively and
  under the emulator, once without and once with the native JIT, in a Debian
  container, and their exit status and
  standard output are compared (`tests/guests/distro/compare.py`): shells
  (fish among them), awk, Perl, Python, Ruby, PHP, Lua, LuaJIT, Tcl,
  Node.js, Go, Java, Erlang, OCaml, R, Guile, SBCL, pandoc, Emacs, BusyBox,
  SQLite, PostgreSQL, Redis, memcached, nginx, compressors, Git, OpenSSL,
  GnuPG, rsync, make, CMake, Ninja, gcc, g++ and binutils, among others, and
  cases that use signals and timers, child processes and threads, sockets on
  the loopback, netlink (iproute2's `ip` and glibc's `getifaddrs` on `lo`),
  file locks (SQLite's WAL with several writers) and `/proc`.
  Under the emulator they run with the container's root mounted, so both
  sides load the same libraries. Each case writes to its own directory, and
  none prints times, so no output is masked. Every case succeeds natively;
  one that fails there counts as a failure, since comparing two failures
  would check little. The emulator is a static musl
  build, since the container's glibc may be older than the runner's. The
  Debian image and packages are not pinned, so that the emulator is checked
  against what Debian ships now. This comparison is also part of the run
  before a release, so a Debian update that breaks a program blocks a release
  until the emulator is fixed; the versions are kept with the results.

## The latest kernel

Every night the differential suites of `ci.yml` run on the newest tagged Linux,
release candidates included, rather than the runner's kernel
(`latest-kernel.yml`). The kernel is Ubuntu's mainline build of the tag, with no
patches of Ubuntu's; `ci/latest-kernel/kernel.json` pins its version, URLs and
SHA-256, which are checked before it is used. The pin moves to a newer tag every
week, in a pull request. As a runner cannot change its own kernel, both the
native and the emulated side run in a virtual machine under KVM, set up as the
`differential` job sets up the runner. Without KVM the job fails, as a CPU that
QEMU emulates is not evidence. The native JIT's comparison and coverage do not
run there.

`ci/latest-kernel/known-differences.txt` names the cases that differ there, one
a line with a short reason. It is a list of work left to do, not a way to skip
tests:

- Every case runs every night, whether the list names it or not.
- The pull request that fixes a case takes its line out of the list.
- The job fails for a difference the list does not name, for a listed case that
  no longer differs or no longer exists, and for a suite that does not end.
- A line is added when a newer kernel brings a difference, or for one just found
  in the pinned kernel; never to let a change to the emulator or a guest pass.

A listed case is compared only as a whole: while it is in the list, another
difference in the same case goes unseen there. The runner's kernel still checks
it on every pull request.

`diff_signals_time`'s `clock_sets` run only here, last and alone: they set the
virtual machine's realtime clock, which the guest cannot set (the emulator never
sets the host's clocks), through `ci/latest-kernel/clock-sets.sh`. That helper
runs as root, only moves the clock an hour back or forward, at most two hours
away and 32 times, as a case asks through its FIFOs, and puts the clock back as
it ends. Everywhere else the cases are ignored, and no helper or FIFO is made.
`diff_processes`' `task_limits` run after them, alone too: they lower
`kernel.threads-max` to 1, at which nothing on the machine makes a task, and
the guest puts it back as each row ends. `attributes_machine` and
`attribute_limits_machine` among them change the mode, owner, times and extended
attributes of the machine's own files, such as `/dev/null`, and put them back too, the times that nobody may only set to now once nobody's rows end.

`perf_throttle` of `diff_processes` runs after all else, as a suite of its own. On
Linux 7.4 it now and then locks up a CPU for minutes on the native side, and every
case after it then fails too. If the kernel logs a soft lockup of its guest while it
runs, and the case ends for lack of time, the job says "not measured" rather than a
new difference. It still fails: a case that was not measured never counts as
passed, but the results of all the others hold. A pull request that changes perf
events needs a run that measures it.

`ci/latest-kernel/side-by-side.txt` names the cases of `diff_processes` that take
seconds and mostly sleep. They run first, four at a time, each in a process of its
own with a log of its own, and show as the suite `side_by_side`; the others
run one at a time, as in the `differential` job. Only a case that shares nothing
with the rest of the machine, and has no short time limits, may be in that list.
The job fails if a case is in none of these parts, or in two.

A case of `diff_processes` marked `latest` must match only in this job, for
what only Linux master has:

- It runs on the runner's kernel too, in every pull request. There it must run to
  its end on both sides, and its output may differ.
- Ubuntu's kernel can have the change of master's before its version says so, and
  CI's runners use several builds of that kernel at once, some with it and some
  without. So a case whose output is the same there passes, with a warning on the
  run's page that names the case and the kernel (`uname -r`).
- Once those warnings have come from every kernel build that CI's runners use, and
  no run on one of them still differs, take the mark off: the case is then
  compared in every pull request. Where it differs, the log has
  `differs on Linux <uname -r>`. Taken off too early, the case fails on a runner
  with an older build.
- A difference in it beside the expected one goes unseen there. So its guest has
  only rows that need master; a row an older kernel can match goes in an
  ordinary case.
- The line above it in the list says what only master has, and the summary of the
  `differential` job names every such case.

`ci-ok` does not need this job. A failure is reported as the other nightly checks'
are, in the Issue that `nightly.yml` opens, which names the job. The job's log and
summary name the cases and show what the harness said of the new differences, with
control characters escaped: every row that differs, up to 40 of one output, and how
many more there are. That goes for the first 30 of them, up to 700 lines in all.
Its first line names the suites whose cases it could not count. Its artifact
holds all that each suite printed. A pull request
that changes `ci/latest-kernel/` runs the job too, as does the weekly one that
moves the kernel to the newest tag (`scripts/bump-pins.py kernel`). That one does
not merge itself, so that the new differences are added to the list first.

When that kernel's version is not the one the emulator reports, the weekly pull
request and the job's summary say so, and the job does not fail for it: the
reported version goes up in a pull request of its own
([The kernel version a program sees](decisions#the-kernel-version-a-program-sees)).

## Fuzzing

Fifteen targets (decoding, ELF loading, system call arguments, filesystem
paths, MMU operations, the CPU, threads, futexes, events, sockets, BPF socket
filters and the two JITs)
each run for 600 seconds with AddressSanitizer and LeakSanitizer, every night.

Fuzzing for a fixed time does not prove that every input is safe, but it keeps
checking that no guest input makes the emulator panic. Every target builds the
kernel with its `fuzzing` feature, so a BPF program the verifier took that
then reads or writes outside what it points to panics in any of them, as it
does in a debug build.

A pull request also fuzzes seven of them (`vfs_paths`, `load_elf`,
`syscall_args`, `kernel_threads`, `kernel_futex`, `kernel_events` and
`kernel_sockets`), for the same 600 seconds with the
same sanitizers, from `-seed=1` and an empty corpus. As the seed and corpus
are fixed, a target that does not link the changed code repeats main's search,
so only the targets that can see the change run. A target links the
workspace packages its source names (with the modules it includes by
`#[path]`) and their dependencies, which `scripts/ci-changes.py` reads from
`cargo metadata`; a change to one of those packages runs the target. A
change to a manifest, `Cargo.lock`, `rust-toolchain.toml`, `fuzz/`,
`fuzz-pr.yml`, the selection script or anything else the fuzz group needs,
and a push to main that runs every job ([CI](#ci)), run all seven. When no target can see the change,
the fuzz job is skipped; a separate job still checks that all fifteen
targets build whenever the change could affect them.

## Memory order

Litmus tests (`crates/paludarium-cpu/tests/litmus.rs`) run small programs of
`MOV`, `MFENCE`, `XCHG` and `LOCK OR` on two to four guest threads that share
memory, for many rounds, and fail on any outcome x86 forbids: MP, LB, SB with
each kind of fence, 2+2W, S and IRIW. They run on every host in CI, the Arm
one (macOS) included, where the emulator itself has to keep x86's order.

They are meant for an order the emulator breaks in its own logic, such as a
store it holds back or a value it keeps too long. A missing host fence they
mostly do not catch: an emulated instruction takes long enough that a
host's store has become visible before the next one runs, and on the Arm
machines tried, removing the fence of `MFENCE` or of a locked instruction left
every test passing.

## Coverage and static checks

- Line coverage must stay at 80 % or more. The measurement before the first
  release was about 94 % for the whole workspace. The coverage jobs of
  `ci.yml` hold five gates to that floor, each counting only its own tests:
  the whole workspace; the core packages, with the harness's tests run but
  its own files left out; the Rust crates the WebAssembly build uses; the
  crates behind the terminal; and the CPU and decoder under the encodings
  tests.
- The core and workspace gates share their instrumented builds and one run of
  each test. The core packages' and the harness's tests run first and the
  core gate reports on their profiles; the other packages' tests then add
  theirs and the workspace gate reports on all of them. Cargo builds the
  same units for the two runs as for one run of the whole workspace, so both
  numbers are the ones separate runs give. The other three gates each clean
  and run their own tests, as a report counts every test binary in the
  target directory; before the terminal gate the job removes the test
  binaries of the packages outside the core gate, which the gate's report
  would count too. The copy of these jobs in
  `quality.yml` (nightly and before a release) runs the gates the same way,
  and `mise run coverage` runs the core and workspace gates so. On one
  commit, the separate runs and the shared run counted the same lines in
  every gate, and their missed lines differed only in a few lines that
  depend on thread timing.
- CI measures in two jobs that run at the same time (`coverage-parts`) and adds
  them up in a third (`coverage`), as one job came near its limit of 60
  minutes: it took 42 to 52 in six runs of December 2026, and 59 in another.
  The first part runs the core
  packages' and the harness's tests with three quarters of `diff_processes`'
  cases, and the other packages' tests. The second runs the rest of those
  cases, and then the three gates that count only their own tests. The first
  part hands over its profiles, merged into one file for the core gate and one
  for the workspace gate, and its test binaries; the second only profiles for
  the core gate. The third job puts them together as one run would
  have left them, reports, and compares with the floor. The parts take 26 to 33
  minutes and the third job one. As both parts build the program, they cost 5
  to 16 more minutes of runner time together. A part
  that fails leaves the third job skipped, and `ci-ok` fails for the part: while
  one of the second part's own gates fails, the core and workspace rates are not
  shown.
  `scripts/coverage-part.py` refuses the parts unless every file of both is
  there as it was sealed, both are of this commit, and every case of
  `diff_processes` was given to exactly one of them, whose run of its cases
  passed (an ignored case is given to one too, and does not run). On one commit, the two parts
  and a single job counted the same lines in every gate, and the lines hit
  differed by five at most. llvm-cov warns of functions with mismatched data,
  which it leaves out: as many with a single job, with the first part alone
  and with both, so the second part's build adds none.
- In the first of these jobs, the core run's `diff_processes` runs as a process of its
  own, at the same time as the run's other tests. Its cases run one at a
  time and mostly wait on timers and the network, so it took 10 to 13
  minutes of the core step alone. Both runs select the same packages, so
  Cargo builds the same units, and each test process writes its own
  profile, which the core report reads with the others. The background run
  starts with SIGINT and SIGQUIT at their defaults: bash starts a
  background command with them ignored, and native guests would inherit
  that. On one commit, the parallel run counted the same lines in every
  gate as one run did, and the hit lines differed by two or fewer, as they
  do between any two runs. These times are those of the single job of then,
  which took 24.0 minutes against 31.1.
  `mise run coverage` runs the core tests as one run.
- Each gate's printed table counts the same packages and files as the
  gate. A `cargo llvm-cov report` without `-p` counts every workspace
  member whose code the test binaries link, so the terminal and encodings
  reports used to add `paludarium-jit-native`, which the `paludarium`
  binary and the harness link, at 0%: their totals read below the
  measured rates (79.86% for 80.83%). Starting a gate from a clean target
  directory instead of the earlier steps' binaries gave the same lines
  and the same rates, but for lines that depend on thread timing.
- The terminal gate runs the libraries' unit tests, not the harness's
  differential tests. So that the system calls those check count there too,
  some kernel unit tests (`replay_tests.rs`, `ptrace_replay_tests.rs`,
  `bpf_tests.rs`, `bpf_prog_tests.rs`, `mqueue_tests.rs`, `pty_tests.rs`,
  `mctp_tests.rs`, `seccomp_tests.rs`, `signalfd_tests.rs`,
  `sock_diag_tests.rs`, `extack_tests.rs`, `mempolicy_tests.rs`,
  `context_tests.rs`, `tasks_tests.rs`, `perf_sample_tests.rs` and
  `perf_side_band_tests.rs` in
  `crates/paludarium-kernel/src/`) make a differential guest's calls in
  the same order and compare its lines with what the guest prints on
  native Linux: as printed on the runner's Linux 7.0, or as printed under
  the emulator for a case whose differential test finds it equal to
  Linux's. The differential tests still compare the whole guests with
  Linux on every run.
- The summary of the second part prints, for each gate that writes an lcov
  (WebAssembly, terminal and encodings), the lcov's hit and measured lines,
  their rate, and how many hit lines it has above the 80% floor (rounded up
  to a whole line), so a pull request sees a margin shrink before its gate
  fails. `--fail-under-lines` does not read the lcov file: cargo-llvm-cov
  compares the line totals of llvm-cov's JSON export of the same test
  binaries, profile and ignored files, which count the same lines, so the
  printed rate is the one the gate compared. The core and workspace gates
  write no lcov; they compare the totals their printed table's TOTAL line
  shows. Where a gate also prints a table (terminal and encodings), the
  summary says whether its TOTAL line counts the same hit and measured
  lines. On main (run 44284364893) both did. A TOTAL differs only when the
  `report` reads other binaries or files than the gated run, as the
  terminal and encodings tables did when they added `paludarium-jit-native`
  (above).
- `cargo fmt --check`, clippy (warnings are errors) and `cargo deny` (licences,
  sources, known vulnerabilities) run on every pull request. Clippy runs
  with the stable Rust that `rust-version` names (the latest, moved weekly)
  for the Linux, macOS and Windows targets, so the native crates keep building
  with stable; the pinned nightly's clippy is not run, and the tests use only
  the pinned nightly. Clippy also checks the `fuzz/` crate, a workspace of its
  own, for Linux.
  `cargo deny` also checks the `fuzz/` crate and the Rust events guest
  (`tests/guests/events/rust`), so their lockfiles meet the same policy. Its
  only exception lets the fuzz crate's `libfuzzer-sys` carry LLVM's former
  NCSA license as well.
  `scripts/deny.sh`, which CI and `mise run deny` run, fetches the RustSec
  database once (trying up to three times) and checks all three offline
  against it, after fetching each one's crates.io index entries (also tried
  up to three times), so that a yanked version is still found. A failed
  fetch only stops the run; it never lets a check pass.
  `mise run lint:all` runs the same clippy locally (`rust:check`), through
  `scripts/stable-cargo.sh`; Polyglot lint, which runs `lint:all` in CI,
  leaves it to `stable-clippy`, and the lint autofix applies its fixes.
- `lint:all` also checks the order of guest `printf` arguments
  (`scripts/printf-order.py`). C does not fix the order in which a call's
  arguments run, and gcc runs them right to left, so a row that writes in one
  argument and reads in the next reads first. The guest runs the same way on
  both sides of a differential test, so the comparison cannot see it. Every
  `printf`-family call (and a guest's own function that takes a format) with
  two or more arguments that call something or read `errno` fails the check,
  unless `scripts/printf-order-allow.txt` lists it with the reason it does not
  depend on the order. A list of calls that change state would miss rows, as
  a hand audit did; a call missing from the script's list of value-only
  functions only adds a row to check. The check does not look inside one
  argument (`f() | g()`) or into calls nested in an argument. Of the guests'
  own functions it knows only a `void` one that the same file defines with a
  format parameter named `format` or `fmt`.
- Every GitHub Actions action is pinned to a commit SHA.

## CI

| When | What |
|---|---|
| Every pull request | unit tests on Linux, macOS and Windows (when the change can reach them, below); lint; dependency checks; the WebAssembly build; differential tests on x86-64 Linux, also with the native JIT; coverage; probe, aube, ripgrep, coreutils and brush differential tests; acceptance tests in the four WebAssembly environments (Safari when the change can reach the Wasm module, below) and in WebKit on x86-64 Linux, which include the x87 process cases compared byte for byte with x86-64 Linux; fuzzing of the seven pull-request targets the change can affect (above) |
| Every push to main | lint, clippy, the unit tests on Linux, the dependency checks and the build of the fuzz targets; every job of `ci.yml` while the workspace version has no tag yet (below) |
| Every night | fuzzing of the 15 targets; differential tests on x86-64 Linux with the newest tagged kernel, and on macOS and Windows; Debian's own programs on x86-64 Linux, with and without the native JIT; the four WebAssembly environments and WebKit on x86-64 Linux with and without the JIT; the performance measurement |
| Every day | every scheduled workflow is checked to have started on time; one that failed to start, did not run or was disabled opens an Issue |
| Every week | Release Please opens the release PR, which merges itself once its checks pass ([Release process](../release)); the kernel of the nightly differential tests moves to the newest tag, in a pull request that runs them on it and waits for a person; the pinned nightly Rust, the workspace's `rust-version` (the latest stable Rust) and the aube, ripgrep, coreutils and brush guests move to their latest releases, each in a pull request that merges itself once its checks pass |
| Before a release | all of the above on the exact code being released (below) |

An ordinary push to main runs only the cheap jobs, about ten machine minutes
instead of about four and a half hours, since its pull request ran the
others. While the workspace version has no tag yet (from the merge of the
release PR until its release is published), a push runs every job: the
release evidence takes the `ci.yml` push run of exactly the head it
releases. `scripts/ci-changes.py --push` asks GitHub for the tag with the
evidence's own code and, when it gets no answer, runs every job. Two pull
requests that pass apart and break main together therefore show on main only
in the cheap jobs, and otherwise in the nightly run or the next pull
request.

A pull request reads the build caches that runs on main saved, and its own.
`nightly.yml` saves those of the differential tests, coverage and the unit
tests on macOS and Windows on main each night, and the job with the native
JIT reads the differential tests' cache. After a change of dependencies or
toolchain, until that night, such a job compiles the dependencies itself,
which took one or two minutes more in December 2026.

On a pull request and on a push to main that runs every job, the expensive jobs — the
differential tests, coverage, fuzzing, the guest programs and the
WebAssembly checks — start only after the quick stage passed: lint, clippy
(with the stable Rust), polyglot lint and the Linux unit tests, which
take two to four minutes. A head that fails them, or that a later push
supersedes in those minutes, takes no runners for the long jobs. A quick
check the change does not need is skipped (polyglot lint on a push to main,
lint and clippy when no Rust changed), and a skip would pass down to every
job that needs it, so each expensive job tests the quick stage's own result
instead. `ci-ok`, the required check, needs every job itself, so a job
skipped because the quick stage failed cannot make it pass;
`scripts/ci-changes.py --self-test` refuses a `ci.yml` where it does not.
Dependency Review runs only on pull requests that change a Cargo or npm
manifest or lockfile, a workflow or a local action. A merge queue's run
(`merge_group`; no queue is set up) compiles only: the stable clippy, for
Linux, macOS and Windows, and the production wasm. Every other job is skipped.

Two kinds of job run only when the change can reach what they test, as
macOS runners can be scarce. The unit test jobs (Linux, macOS and Windows)
run when the change touches a crate they test (the harness only for its
library), a manifest, the lockfile or the toolchain, or a file outside the
crates that their sources name by a relative path (`#[path]`,
`include_str!`, a path joined to the crate's directory) or that the
harness's instruction list reads under `tests/guests`. So a new
differential guest or a script alone does not run them, and a change to
`packages/paludarium-wasm/jit-support.mjs`, which a JIT unit test reads,
does. The Safari row of the WebAssembly checks is left out when the only
crates a change reaches are ones the Wasm module (`paludarium-wasm`) does
not link, such as the harness, the command or the native JIT; the Linux
rows still run. It is also left out when only Playwright is updated, which
drives the other browsers but not Safari. `scripts/ci-changes.py` names
Playwright's two files itself and reads the rest from `cargo metadata` and
the sources, and its self-test fails on a unit test source that builds
a path at run time without saying what it reads.

GitHub cancels a job that no hosted runner acquires, as macOS arm64 runners
run short of capacity, with an annotation ("not acquired by Runner") and no
step run. `ci-ok` fails then, as those tests did not run. When such jobs
are the only failures of a run of `CI`, `Full quality`, `macOS host and
fuzz` or `Nightly` (but for CI's `ci-ok`), `rerun-unacquired.yml` reruns the
failed jobs with `gh run rerun --failed`, at most twice per run, and not when a
later run of the branch replaced it. A job that ran a step and failed is never
rerun, and then nothing is. Its log says why each run was or was not rerun;
`scripts/ci-rerun.py --self-test` checks the decision. GitHub starts no
`workflow_run` for a run the `GITHUB_TOKEN` started, so the workflow never
sees the quality runs the release evidence (`scripts/release/evidence.py`)
dispatches. The evidence makes the same decision on every run it waits for:
it waits for the workflow's rerun of a run the workflow sees, such as the CI
push run, and reruns the others' failed jobs itself, so no run is rerun
twice.

So do not rerun such jobs of those runs by hand: the workflow starts as soon
as the run completes. It watches only those four, not `Publish`,
`Release package checks` or `release-acceptance`. A hand rerun started
first makes it see an attempt that is not the latest, and it then reruns
nothing. Rerun by hand only when its log says the run was already rerun
twice, or when a job that ran a step failed and you have reason to think the
failure was a flake.

A nightly run whose jobs no runner took opens no Issue while they can still be
rerun. After the second rerun, a night still without them opens one, or
comments on the open one, and names the check that did not finish. GitHub also
cancels a job that runs into its time limit. Such a job is not rerun, and the
Issue names it the same night. A night a person cancels is not reported.

The source of aube, ripgrep, coreutils and brush is fixed in
`tests/guests/programs/source-lock.json` by its revision, the hash of its
`Cargo.lock` and one hash of its whole tree (every file by its path and
content, every symbolic link by its path and text; file modes and empty
directories are not counted, and a name or a link's text with a line break is
refused). The build unpacks each
archive in a directory of its own, which must hold that revision's directory
and nothing beside it, and compares the tree with that hash, also where the
source directory was already there. The weekly bump takes the revision of the
new release's tag from GitHub and writes the two hashes from that revision's
archive. The bump stops at three shapes of an archive that unpacking may
write in more than one way: a file or link given twice under one name, a link
whose text is not normalized, and a line break in a name or a link's text. It
does not name every such shape. Where its hash is not the unpacked tree's,
the build stops at the tree mismatch: the build's comparison is the check.

Before a guest program is built, its dependencies must pass `cargo deny`
under the root policy. The build fetches the RustSec database once, trying
up to three times, and checks every guest offline against that same copy,
after fetching the guest's crates.io index entries (also tried up to three
times), so that a yanked version is still found. A failed fetch only stops
the build; it never lets a check pass. Only aube, ripgrep, coreutils and brush have exceptions.
coreutils has one license exception, for itself alone: the CC0-1.0 license of
`notify` 8.2.2, which `uu_tail` uses; the build keeps its full license text.
aube has the licenses of two crates. ripgrep has no license exception. brush
has five, for itself alone: `notify` 8.2.2 and `tiny-keccak` 2.0.2 (CC0-1.0),
`terminfo` 0.9.0 (WTFPL), and `colored` 3.1.1 and `indent` 0.1.1 (MPL-2.0),
which only its tests use; the build keeps each full license text. Each may
have advisory exceptions that the user allowed until the pinned release no
longer locks the affected crate version: a RustSec advisory, or a yanked crate
version. ripgrep, coreutils and brush now allow the yanked `serde`,
`serde_core` and `serde_derive` 1.0.229 and three `serde_json` advisories
(RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659); coreutils also
allows the yanked `pin-project-lite` 0.2.17, which it locks through tokio, and
brush the yanked `pin-project-lite` 0.2.18. Each gives its reason
in its ignore entry. An exception that no crate matches fails the audit, and the
build stops before the audit when the guest's `Cargo.lock` does not lock the
exact crate version an exception names. So when a release's `Cargo.lock` no
longer has the crate, the weekly bump (`scripts/bump-pins.py`) removes the
exception in the same pull request. `tests/guests/programs/evidence.py`
lists every exception, and `source-lock.json` names them with the exact crate
versions. The native Linux, macOS and Windows oracles check the built guests
they receive against the build's receipt, and the receipt against
`source-lock.json` of their own checkout: the toolchain, the target, and the
revision, `Cargo.lock` hash and tree hash of aube, ripgrep, coreutils and brush. The
probe is this repository's own code and has no entry there.

## Acceptance before a release

Before a version is published, the exact code to be released must meet all of
these, or nothing is published ([Release process](../release)):

- The eight probe checks pass on Linux, macOS and Windows, and on Node.js,
  Chromium, Firefox and Safari.
- The four aube operations give the same standard output and exit status as
  real x86-64 Linux everywhere. In the four WebAssembly environments they
  also match when the filesystem is rebuilt from its snapshot before each
  operation, and each rebuilt filesystem has the same snapshot.
- Results with and without the JIT agree in the four WebAssembly
  environments.
- The JIT is faster, by a statistically significant margin (below).

## JIT and the interpreter

The JIT must mean exactly what the interpreter means. It has no semantics of
its own: the same differential tests run with and without it. Instructions the
JIT cannot translate run in the interpreter, and such runs do not count as JIT
successes. In the four WebAssembly environments, probe, aube, the ripgrep
searches and the coreutils cases all run in both modes, and each JIT run must
execute translated code.

### The native JIT

The native JIT has no semantics of its own either. Its unit tests run every
form it compiles, and random runs of them, from random registers, flags and
memory, and compare the registers, flags and memory with the interpreter's;
a stop before an instruction must be one the interpreter faults on. On every
pull request the `differential-jit` job also runs the differential tests with
`PALUDARIUM_TEST_JIT=1`. The guests of `diff_core`, `diff_instructions`,
`parallel_instructions`, `diff_signals_time`, `diff_terminal`,
`diff_encodings`, `diff_network`, `diff_files` and `diff_processes` then run
with every block compiled: the first time it runs, the instruction it starts
with alone, and from the second time on the whole block, so that both are
compared. The thread that runs it waits (and the test host's virtual clock does not jump over what others
sleep for), and those of `diff_events` and `diff_threads` with the command's
`--jit=1`, which compiles in the background. The cases that call the
interpreter itself rather than run a guest program run as without it. The
`jit_native` fuzz target compares compiled code with the interpreter for
arbitrary instruction bytes. About half of the unit tests' runs start with the slots of the thread's TLB filled, so that compiled
code loads and stores through them, and the MMU's tests check which pages a
slot lets it read and write after `mprotect`, `fork`, `clear_refs` and
`UFFDIO_WRITEPROTECT`. Stores through a slot that a load just filled again
after `mprotect` and `UFFDIO_WRITEPROTECT` must fault, and one after `clear_refs` must set the
soft-dirty bit again.

`differential-jit` is two jobs that run at the same time, as one took nearly 45
minutes on the slower runners, and so is `differential`, which took up to 30.
`scripts/processes-part.py` shares the cases of `diff_processes` between the two
by their place in the test's own list, so each is in exactly one, and a job fails
if not all of its cases ran. The first job runs the other suites too, and so
fewer of those cases.

### How speed is measured

In a Node.js Worker, the whole probe program runs forty times with and forty
times without the JIT, in pairs, in a fixed order that starts each pair with
either mode equally often. Every run uses a new Session and includes the JIT's
translation time. A one-sided sign-flip test over the pairs' differences must
give p < 0.05, and the JIT must be faster on average. The test draws 65,536
sign flips from a fixed seed, so the same runs always give the same p, and
counts the observed signs as one more draw: p = (extreme + 1) / 65,537, which
is never smaller than the exact p on average. No outliers are dropped and
nothing is measured again until it passes.

There were ten pairs until 0.20.0. With ten, one or two slow runs with the JIT
were enough to fail the check: at the JIT's usual margin of about 7 %, it failed
in 4 of 35 runs on one machine, and in the 0.20.0 run on CI. Forty pairs keep the
same test and threshold. Resampled from those runs, they fail at that margin in
under 1 % of runs instead of about 12 %. They also pass less often when the JIT
is slower on average: 0.5 % of runs instead of 7.6 %, when it is 1 % slower.

Before the first release (Node.js 26.12.0), with ten pairs, the mean was 5.75 s
without the JIT and 4.55 s with it (about 21 % faster), with p = 1/1024. No
speed-up is claimed for other CPUs or browsers.

### Comparing a native JIT change

The `Native JIT A/B` workflow (`jit-ab.yml`) times a change to the native JIT
against the commit it starts from, on one runner. Run it by hand, or push the
change to a `jit-bench-*` branch of a fork. It runs the cases of `jit-speed.yml`
five times each, in four sides: the old commit without the JIT, the old JIT,
the new JIT, and the old JIT a second time under another name. That last side
is the A/A row. Its binary is the same as the old JIT's, so any difference it
shows is only the runner's noise, measured in the same rounds as the change.
The three JIT sides take turns at going first.

`.github/jit-bench/ab.py` prints the medians against the old JIT. Then, for the
A/A row and for the change, it lists the cases where every round is slower than
every round of the old JIT, or faster. A change is judged by its row next to
the A/A row of the same run, so both come from the same CPU model. The
workflow cannot choose the runner, and noise differs from one CPU model to the
next. The run fails only when a program's output differs from native Linux's.

On an Intel Xeon 6975P-C (run 45961866278, with two copies of main), the A/A
row had no case slower or faster than every round. Its median of medians was
+0.0%, and the medians ranged from −7.7% to +6.9%, the widest in the shortest
cases. So a median a few percent off is no evidence on its own.
