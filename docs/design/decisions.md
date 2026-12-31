# Design decisions

The main decisions made while building paludarium, and why.

## Using existing components

External crates and tools are welcome, after checking that their licence is
compatible with Apache-2.0. Anything with copyright or licence concerns, or
with bugs or a poor fit, is written in-house for that part. Dependencies come
from crates.io only, and `cargo deny` checks them.

No code is copied from other emulators. blink and others are references for
behaviour and design only. The blink derivatives whose history contained
malware (`lanmower/blink` and its line) are never referenced or depended on.

## Wrapping an existing decoder

The first plan was to write the decoder too. When the policy on external
components was revised, [iced-x86](https://github.com/icedland/iced) (MIT) was
chosen instead. `paludarium-decoder` wraps it and shows only its own
instruction types to other crates, so the decoder can be replaced, or partly
rewritten, without touching anything else.

## A software MMU

WebAssembly (wasm32) memory stops at 4 GB, so a guest's 64-bit address space
cannot be placed in it directly. paludarium therefore uses a software MMU with
two-level page tables of 4 KiB pages on every host. Every access is checked; a
missing page or a permission violation becomes a guest exception. A cache
of the private pages used last (a software TLB of 1024 entries) lets the
next access to one of them skip the page table, still checking its
protection; it is emptied whenever a mapping or a page entry may change.

An entry holds the bytes of its page's frame, but not the frame's charge to
the session's memory meter (`memory.current`), which the page tables and
shared memory hold. A thread empties its TLB only at its next access, so a
thread that is waiting may hold the bytes of pages that are gone; they no
longer count, and new frames find the room at once. Only a frame that had no
bytes when the TLB took it is held whole, as another space sharing it may
give it bytes without this space's lock.

Each guest thread has a TLB of its own. Its loads, stores and instruction
fetches, and its locked instructions within one 8-byte word, take no lock
when the TLB holds the page, so threads do not wait for each other. The TLB
is valid while the address space keeps the epoch it was filled at. The epoch
moves on whenever a mapping or a page entry may change, and every access
compares it. A store says which epoch it is under while it is under way, and
moving the epoch on waits until no store is under the old one. Then, as with
Linux's TLB shootdown, no other thread writes through the old page after
`mprotect` or `fork` returns. The wait is usually for one store per thread,
but a store that spans words first waits its turn behind the others to the
same page (below), so it can last as long as that queue.

A write that copies a page `fork` shares changes only that page's entry. It
moves the epoch on for the other threads as any change does, but the writing
thread's own TLB forgets only the copied page and keeps the others, as Linux
flushes only that page's entry after a copy-on-write fault. A shell's
subshells, which fork without `exec`, copy page after page, and each copy
used to empty the TLB, so that the pages already in it were looked up again
under the lock.

The pages of a private file mapping go in the TLB too: the file's page-cache
pages, which the mapping shows until it writes them, and the copies it has
made. Their file can shrink without the address space's lock, by `ftruncate`
from any process, so an access through the TLB to one of them also checks
that the page is not wholly past the end of the file, which raises SIGBUS,
and, for a copy, that the file has not shrunk since the TLB took it, after
which Linux may have dropped the copy. Otherwise it takes the locks, which do
both. Each access checks both itself, so the order in which a truncation
changes them does not matter: an access that saw neither change comes before
the truncation, as one under way while it ran, and a copy that the truncation
leaves past the end is replaced at the next access under the locks, so a
store that landed in it is never seen. No access that starts after the
truncation returns uses the page. Under the locks, an access checks the end
of the file again after it has brought the page entry up to date, as a
truncation may come between the two. The page cache gives the new size, and
zeros past it, before it counts the shrink, and a copy of a page-cache page
records the count read before it copies. So an entry that records the new
count was made after the new size could be seen, and a copy that took bytes
from before the shrink records an older count, and goes if the page is past
the end.

The pages of a shared mapping (`MAP_SHARED` memory or file, System V shared
memory) go in the TLB too, with the memory they show. A store through the
TLB does what one under the locks does: it moves the memory's generation on
before and after its bytes, and marks the page dirty in between, so that a
write-back, which marks a page clean before it reads it, either hands over
the store or leaves the page dirty for the next one. Other processes that
share the memory already stored to it without this space's lock, so taking
none here changes nothing they can see. A store to a shared mapping that
another space may run code from moves that space's code generation on, as
before.

A TLB entry holds neither the file nor the memory's owner, only the file's
size and count of shrinks, which the file keeps apart for this, and the
memory's generation. Holding the file would keep it open after `munmap`
until the thread's next access, and System V shared memory counts its
attachments (`shm_nattch`) by who holds them.

A locked instruction within one word is one compare-and-swap of the word, so
it stays atomic against the stores that take no lock, and it is a full fence.
A split lock across two words, or `CMPXCHG16B`, takes the locks and first
moves the epoch on, which waits for the stores under way and sends the next
ones to the locks. Until it ends, only loads run without a lock, and a load
that spans the words may see one of them written before the other, except an
aligned 16-byte load (below).

A guest's threads see each other's memory in the order x86 gives (TSO): a
thread's loads and stores stay in order, except that a load may pass an earlier
store. The page contents are read with acquire and written with release
ordering, which keeps that order on an Arm host too, without the lock. A write
to an executable page that an instruction was fetched from moves the code
generation on after its bytes, so whoever sees the new generation sees the new
code. The first fetch from a page marks it under the locks after moving the
epoch on, so a store through the TLB only loads the mark: either it sees the
mark, or the fetch sees its bytes.

An aligned load of 16 bytes (`MOVDQA`, for one) is one access on an x86-64
CPU, so it sees a `CMPXCHG16B` or a 16-byte store of another thread whole.
The emulator keeps page contents as 8-byte words, and a load takes no lock, so
each page counts the writes of more than one word it has started and finished.
Such a load reads its two words again while one of them may have come between
them; other loads and writes pay nothing for it. The counts also make such
writes to a page take turns, as stores take no lock: two 16-byte stores never
leave the low word of one with the high word of the other.

## Owning the waiting primitives

`futex`, `epoll`, `eventfd` and `timerfd` are implemented in paludarium's
kernel instead of with the host's equivalents. macOS and Windows have no Linux
`futex`, and in WebAssembly the only way to wait is `Atomics.wait` and
`notify`. The host provides only the smallest tools: wait, wake, and sleep with
a deadline. The price is care with races in the wait queues.

## Separating the CPU and the kernel

The CPU stops at a system call or an exception and returns the reason; it does
not know the kernel. The kernel owns the thread state. Each can then be tested
alone, and the JIT and the interpreter are easy to swap.

## Separating the kernel and the filesystem

The filesystem is separate from the kernel so that the guarantee "a guest
cannot leave the given directory" can be checked in `paludarium-vfs` alone, and
fuzzed with a narrow target. Host directories are reached only relative to a
directory capability opened when the Session is created (with cap-std on
native hosts).

## Threads in WebAssembly

This was one of the biggest uncertainties, so it was tried at small scale in
the first stage: two Workers sharing memory used `memory.atomic.wait32` and
`notify` successfully on Node.js, Chromium, Firefox and the real Safari before
the real work started.

- The JavaScript launcher creates the Workers: WebAssembly cannot create
  Workers itself, the main thread cannot wait, and the launcher can stop them
  all at once.
- In WebKit, the launcher grows the shared memory to its maximum of 1 GiB
  before any guest runs. There, growing a shared memory while other threads run
  in it sometimes makes them fail with "Out of bounds memory access" or crashes
  the page: 13 of 2,700 runs of a test program that grows its memory while
  threads start and end, against none of 2,700 with the memory grown
  beforehand. The allocator gets more memory only by growing it, so the
  launcher allocates the heap and frees it at once: in blocks of 64 MiB while
  they fit, then of half that size and so on down to 64 bytes, so that the
  memory ends at its maximum. With the allocator's header a block of a whole
  page takes a little more than a page, so it cannot take the last one; the
  smaller blocks do. It does not write to these blocks,
  so on macOS their pages take no physical memory until used. Other browsers
  grow the memory as needed, since on Windows, and in Firefox on Linux, a
  grown memory counts against the system's commit limit at once.
  WebKit browsers are told apart by their user agent: `AppleWebKit/` without
  `Chrome/`, which includes every browser on iOS. `diagnostics()` reports what
  the reserve returned and the memory's size before and after it
  (`heapReserve`, null where none ran), as does the host error of a Worker
  that traps, and the browser checks log both. The crash is reported as
  [WebKit bug 330591](https://bugs.webkit.org/show_bug.cgi?id=330591), with a
  reproduction that needs no paludarium; once it is fixed, WebKit may not need
  this.
- On Node.js with a V8 before 15.7.100, the launcher reserves the heap in the
  same way, except on Windows. In such a V8, a thread that did not grow a
  shared memory checks its bulk and atomic instructions (`memory.copy`,
  `memory.fill`, `memory.atomic.notify`) against a size it read earlier, so it
  fails with "memory access out of bounds" on pages another thread has just
  grown; plain loads and stores do not. A test program of some 50 lines showed
  it in Node.js 22, 24, 25, 26 and 27.0.0-alpha.0 (V8 12.4 to 15.6), and not in
  the nightly builds with V8 15.9 and 16.2, nor in Chromium 161, Firefox 162 or
  WebKit 27.2; older browsers were not run. V8's change is in its tags from
  15.7.100, which is where the launcher stops reserving. A network test of
  paludarium failed with this message in CI now and then; that it was this
  fault was not shown. Calling `memory.grow(0)` at each of the guest's system
  calls and after each wait did not stop it (2 of 50 runs of the tests failed)
  and made a loop of 2,000,000 system calls about 10% slower. Without the
  reserve that loop's medians were 4383 to 4620 ms, and with it 4326 to
  4471 ms; the tests' largest resident size was 767 and 768 MiB. That the
  reserve ends the failures was not shown: 50 runs passed with it, and 50
  without it. On Linux a grown page counts against a strict commit limit
  (`vm.overcommit_memory=2`) or a limit on the data size; what the reserve
  costs there was not measured. `createPaludarium({ reserveHeap: false })`
  leaves it out, and `true` takes it anywhere.
- A finished Worker waits for the next thread, and only ends with the launcher.
  In WebKit, a Worker with an instance of a shared memory ending while another
  thread grows that memory crashes the page.
- To share the whole emulator (the Rust heap and std) between Workers, std is
  rebuilt with atomics, and every run and guest thread gets a stack and TLS of
  its own, freed when it ends; an idle Worker takes the next thread's. The
  destructors of thread-locals never run there, so what those own is freed by
  hand as the thread ends (`end_host_thread`), or a launcher would run out of
  memory after some 10,000 threads.

## The JIT as a separate component

The JIT is a component of its own, next to the interpreter. A setting turns it
on or off, and the same tests compare both. Instruction semantics then live in
two places, the CPU and the JIT, so differential tests keep them equal.

Rust translates blocks into WebAssembly bytes; the JavaScript in the guest's
Worker compiles and runs them. Generated code keeps the MMU's permission and
range checks, and translations of rewritten pages are discarded.

## A native JIT with Cranelift

Native builds get a JIT of their own rather than the WebAssembly one, which
needs a JavaScript engine to compile its output. It compiles with Cranelift,
a code generator written in Rust that compiles a small function in tens to
hundreds of microseconds, rather than with LLVM, which is far slower to
compile with and is not a Rust library. It compiles the forms the
interpreter already works out when it decodes, not instructions of its own,
so each instruction it compiles has one meaning, the interpreter's, which
unit tests from random states, a fuzz target and the differential tests
([most with every block compiled](./quality#the-native-jit)) check.

It is a crate of its own because it needs `unsafe`, to map code and call it, and
every other crate but the host's forbids it. Compiling happens on a thread of
its own while the interpreter goes on, because compiling on the thread that runs
the block made short programs, which run many blocks only a few hundred times,
up to twice as slow. It compiles with Cranelift's `none` level, at a block's
300th entry. `speed` made faster code but cost more to compile. With a threshold
of 100 that made programs of 0.1–0.25 s up to 12% slower than without the JIT,
because they compiled dozens of blocks they then ran too few times. In one run
of the speed check below (fork run 44116579985), `none` at 300 cut the cases the
JIT made slower from 14 to 3. It kept most of the long programs' gain, though
less of it for some: Perl's hash benchmark was 46% faster instead of 53%, `perl
-c` 3% instead of 10%. The registers live in memory, not in Cranelift variables:
each early exit then needs no copy of every register, which made compiling about
three times faster and the code faster too. It keeps Cranelift's default
register allocator. The single-pass one (`regalloc_algorithm=single_pass`)
compiled a block 27–50% faster, but made code about twice as large, and that
code ran slower. In an [A/B check](./quality#comparing-a-native-jit-change)
(fork run 46484639220, AMD EPYC 7763), next to an A/A row with no case strictly
slower or faster, 10 of 36 cases were strictly slower and none faster: Perl's
hash benchmark by 41%, its mixed benchmark by 38%, OCaml by 22%.

It now compiles more of each block than when it was added, and it is much
faster for long programs. The numbers, and what is still slower, are in the
criteria below. Every Debian program still gives native Linux's results with
it. It is off by default until those criteria hold.

### When the native JIT is turned on by default

On Linux x86-64 hosts the native JIT is on by default, with `--no-jit` to
turn it off. It was turned on on 2026-12-13, when the following held but
for one night of the second (the record below says why it did not wait), and
`--jit` is still accepted there, so that scripts that pass it keep working. Other
hosts and the WebAssembly package keep the behaviour they had. Each
criterion is read off CI's own records, so anyone can check it:

1. **Correctness on main, 14 days in a row.** Every run of the
   `differential-jit` job on main passed (`ci.yml`, which runs on each push to
   main that changes Rust; the job is now two that share the cases, and both
   must pass), and so did every night's Debian comparison with
   the JIT (the `jit` run of `distro-programs.yml`), with every case giving
   native Linux's result. One failure starts the count again, unless it also
   happens without the JIT: a failure does not count when the same case fails
   in the same run without the JIT, that is in the `differential` job of the
   same `ci.yml` run, or in the `interpreter` run of the same night's
   `distro-programs.yml`. Each job's log names the case on its `FAILED` or
   `DIFF` line, so the two logs show whether it is the same case. A failure
   counts when nothing shows the case failing without the JIT: when only the
   `differential-jit` job runs the case, or when the job without the JIT in
   the same run was skipped or cancelled. The `differential-jit` job and the
   Debian comparison complement each other: the first compiles every block,
   its first instruction alone the first time it runs and all of it from the
   second, over [most of the differential tests](./quality#the-native-jit);
   the second uses the default threshold, over Debian's real programs. Until
   2026-12-16 the first compiled nearly every block as its first instruction
   alone, all that is decoded by then, so for the record below blocks of
   several instructions were compared almost only by the second (in fork run
   49787707711, 176 of 1.1 billion entries of compiled blocks were of longer
   ones). It now compiles the whole block from its second run.
2. **Fuzzing.** The nightly `jit_native` fuzz target, which compares compiled
   code with the interpreter for arbitrary instruction bytes, found nothing in
   each of those 14 nights. The target exists already, so no new one is needed.
3. **No open correctness bug.** No open issue labelled `type: bug` is about
   the native JIT (`gh issue list --state open --label "type: bug" --search
   jit`).
4. **Speed.** The `Native JIT speed` workflow (`jit-speed.yml`), run by hand
   on the JIT's default settings, passes on one kind of Intel runner and one
   kind of AMD runner. A kind of runner is its CPU model, which the summary
   names first; the workflow cannot choose it. On one runner it times the
   probe, ripgrep and aube cases, Perl's benchmarks and 12 Debian programs,
   five rounds each, with and without the JIT. It fails when the JIT makes a
   case slower than every round without it. Short programs count as much as
   long ones, since turning the JIT on by default would add its cost to every
   command.

A note on reading the first criterion: `ci.yml` cancels a run on main when a
newer push to main starts one (`concurrency` with `cancel-in-progress`), so
many of main's `differential-jit` jobs show as cancelled. A cancelled job did
not finish its comparison, so it is neither a pass nor a failure: the count
skips cancelled jobs and reads the runs that finished. That held until
December 2026: since then a push to main runs `differential-jit` only while
the workspace version has no tag yet, that is for a release
([CI](./quality#ci)), and pull requests run it as before.
Days on which no workflow ran on main are skipped the same way: they are not
counted as passing, they do not start the count again, and the days on either
side join into one count (decided on 2026-12-11).

The record, read on 2026-12-13 from main's runs since 2026-11-22. The last
failure that counts is the `differential-jit` job of run 45014446165 on
2026-11-22 (`processes_proc_stat_counts`, fixed by #923); the `differential`
job of that run passed. Since then every `differential-jit` job on main that
finished has passed: about 12.6 days up to the job of run 47459537514 on
2026-12-05, then 21 jobs from run 48796264884 on 2026-12-11 to run
49078744860 on 2026-12-13, about 1.7 days more, so about 14.3 days in all.
Neither `ci.yml` nor the nightly workflow ran on main from 2026-12-05 to
2026-12-11, so those days are skipped, and the nightly schedule did not fire
again until 2026-12-13. Thirteen nights have run: the `jit` run of the Debian
comparison passed on 12 of them, and failed on 2026-11-28 on `python-pty` as
that night's `interpreter` run did, so that night does not count; the
`jit_native` fuzz target found nothing on all 13. No open `type: bug` issue is
about the JIT. So the first, third and fourth criteria held, and the second
was one night short of its 14. It was decided on 2026-12-13 not to wait for
the fourteenth night: 14 days of differential runs and 13 nights had found
nothing the JIT caused, and `--no-jit` turns it off again.

The last criterion holds. With three rounds, the case that tripped changed
from runner to runner (aube's `list` by 3% on an Intel Xeon 6973P-C; probe's
`fs-basic`, probe's `tokio-timer` and ripgrep's `parallel` case by 1–4% on an
AMD EPYC 7763), which looked like noise around the line rather than one cost.
So each case now runs five rounds. Five rounds widen both ranges, which makes
the check easier to pass: a slowdown smaller than the rounds' spread can pass
on one run and fail on the next. The check finds what is slower beyond that
spread, not every slowdown.

The evidence is two fork runs of main at `c615ddf8` (the default of a
threshold of 300 and compiling in the background) with the five-round
workflow: an Intel Xeon Platinum 8573C (run 44193580662) and an AMD EPYC 9V74
(run 44193575557). In both no case was slower; Java was 43–50% faster, Perl's
hash benchmark 34–41% and OCaml 36–42%. These runs count for the switch while
the JIT compiles and runs code as it did at `c615ddf8`, with the same defaults.
A change to the compiled code, to how blocks are compiled or entered, or to the
threshold or compiling in the background, is measured again, on the commit
that brings it, before the switch.

The workflow ran again on 2026-12-01 on main at `6cbf4a23`, three fork runs,
all on AMD runners hosted on Azure: two on an AMD EPYC 9V74 (runs 46591936472
and 46591940793) and one on an AMD EPYC 7763 (run 46756566016). In all three
no case was slower; Java was 59–61% faster, Perl's hash benchmark 67–70% and
OCaml 63–65%. The largest slowdown of a case's median was 3.6–4.2% (probe's
`fs-basic`, `rayon` and `fs-symlink`), inside the spread of the rounds, and
ripgrep's `no-match` was 0.1–1.5% faster. No Intel runner came up in the three
runs, so for this commit the speed criterion has been measured on AMD only.

**A known limitation of the default.** Short programs pay for their first
compiles. A third run of the same commit, on an AMD EPYC 7763 (run
44193570604), failed on one case: ripgrep's `no-match` was 2% slower, about
3 ms (225–230 ms against 219–223 ms). On all three runners the ripgrep cases'
medians are up to 2% slower with the JIT. Compiling more instructions of each
block does not help: it lengthens those compiles, and made ripgrep's
`no-match` 2.4% slower again than main's JIT on the 7763 (#758, closed; run
44219431384). The Intel Xeon 6973P-C has not been run with five rounds. An
older version of this comparison started only the JIT through a shell wrapper,
which made programs of about 20 ms look slower than they are.

## One way to create a filesystem

A snapshot is passed back to `createFileSystem` as its `entries` rather than to
a separate restore call, so it combines with `files`, and `run()` accepts it the
same way. Modification times are kept, because programs such as aube decide
whether their state is fresh by them. Inode numbers are not kept, only which
paths share one. A hard link may name a symlink, as on Linux, so every state a
guest can create can be rebuilt; a hard link to a directory is rejected.

## Three entry points

A library, a command and a WebAssembly package give each kind of user a fitting
entry point, and the command serves the differential tests. The price is more
interfaces to keep compatible.

## Single-stepping outside the JIT

The trap flag makes every instruction trap, which a JIT block or a long
interpreted run would step over. The runtime looks at the flag once per
run, where it chooses how to run the guest: with the flag set, the
interpreter runs one instruction and reports the trap, so a run without it
pays one test and nothing per instruction. `popf`, the only instruction
that sets the flag, ends its run when it does, so the next one is stepped;
the kernel sets it only between runs (`rt_sigreturn`, a tracer). Neither
JIT needs to know of the flag. Hardware breakpoints go the same way: while
a tracer has one enabled, the interpreter runs the guest one instruction at
a time and matches it against them, and a guest without any pays nothing
for them.

## A machine with 4-level paging

paludarium is always a machine with 4-level page tables: user space ends
below 2^47 bytes, and `TASK_SIZE_MAX` is 2^47 - 4096, on every host. A guest
then behaves the same on a Linux host with 5-level paging, on macOS and in
WebAssembly, and its results do not depend on the paging depth of the
machine it runs on. Little is lost: Linux maps above 2^47 only for a
process that asks for it with an `mmap` hint there. What differs from a
Linux on a CPU with 5-level paging is listed in the
[limitations](../guide/limitations); the differential tests use no value
whose result there would depend on the paging depth.

## The vDSO of a running machine

A guest's `[vdso]` and `[vvar]` behave as on a Linux machine that is
already running many processes, whatever else runs beside the guest. On
Linux, `smaps` counts these pages by how many processes really map them.
A process that maps one alone sees it as private, and a few that share it
each get a share of `Pss`. paludarium counts every touched page of them as
shared by the whole machine instead: `Shared_Clean`, with no `Pss`. The
numbers then do not change with what else the host is running, and a
program sees what it would see on a real system, where many processes map
those pages. This was decided on 2026-12-19.

For the same reason, the vDSO's clock functions make their system calls
and read no counter, as Linux's vDSO does on a machine whose clocksource it
cannot read, such as `hpet` or `acpi_pm`. With the time stamp counter
turned off (`PR_SET_TSC`, seccomp's strict mode), they therefore do not
fault. On a machine with the TSC or `kvm-clock`, Linux's vDSO would fault.
The [limitations](../guide/limitations) list both differences, with their
reasons.

## Following the latest Linux

The Linux paludarium reproduces is the latest one, the master branch of
torvalds/linux. Until December 2026 it mostly followed Linux 7.0, the kernel
of the CI runners, and took changes in master case by case. Most of those cases
were bugs that master had fixed: copying an old kernel's bugs helps no guest,
and the question came back with every difference. So master now wins wherever
an older kernel differs, in bug fixes, refactors and new features alike.

The cost is evidence. The runners' kernel cannot show what only master does, so
unit tests written from master's source cover it until that kernel has it too
([Which Linux it reproduces](./quality#which-linux-it-reproduces)).
The differential tests keep their comparison masks as they are.

### The kernel version a program sees

`uname`, `/proc/version`, `kernel.osrelease` and the vDSO's note give the version
in Linux master's `Makefile`, without its `-rc`, followed by `-paludarium`. All
of them come from one line, `linux_version!` in
`crates/paludarium-types/src/lib.rs`.

Some programs choose what to call by that number, so a new one can send them
to system calls that are not here yet. When master's version changes:

1. Read in the sources of the programs the nightly comparison runs, and of their
   C library and runtimes, which versions between the old number and the new
   one they ask for, and what they call from there on.
2. Change the line, and the tests that name the version.
3. Run the distribution programs (`distro-programs.yml`) on the branch, and
   compare with the last night's run on main: no program may newly differ, and
   `--report-enosys` may name no new system call.
4. Where a program takes a path that fails here, implement what it calls before
   the number goes up.

## Explicit CPU differences

When a `REP` instruction faults midway, Intel and AMD leave different flags.
paludarium does not inspect the host CPU to choose; it models the behaviour
explicitly, following Intel's design by default. `CPUID` names AMD for glibc's
sake ([Features](../guide/features)), and that name does not change this.

## A relay for the browser's network

A browser cannot open TCP connections or resolve names, so its guests reach
the network through a WebSocket relay. Each connection and each lookup is a
WebSocket of its own: nothing is multiplexed, so neither side keeps state
between them and each connection's flow control is its own. The relay
resolves the names, and signs each address it gives with a ticket, because
the guest then connects to the address and the relay, perhaps another
instance, must know which allowed name it came from. The kernel's allow list
still decides first; the relay keeps its own, since anything in a page is
public.

## The guest's own loopback

A guest may run its own TCP and UDP servers, but only for its own sockets:
a connection from a guest socket to a loopback address where a guest socket
listens is joined in the kernel, two in-memory streams like the host's, and
a datagram goes straight to the socket that takes it; neither reaches the
host. Serving the host or other machines would let a
guest open ports on the user's machine, which the allow list does not
govern, so it is left out. The allow list does not govern the guest's own
loopback either, as nothing leaves the guest; a loopback port where no guest
socket listens is refused, as Linux's loopback is, unless the list allows
the host's.

## Trusted Publishing only

Releases go to crates.io and npm by Trusted Publishing (OIDC) only, and to
JSR by the OIDC token of the repository linked to the package, with no
long-lived token stored anywhere; npm and JSR packages carry provenance. Published
versions cannot be deleted, so a problem is handled with a crates.io yank or an
npm deprecation and a fixed release.
