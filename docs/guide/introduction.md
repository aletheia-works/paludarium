# What is paludarium?

paludarium is a user-mode x86-64 Linux emulator written in Rust. It runs
statically linked x86-64 Linux programs (such as static-musl binaries), and
those on musl's or glibc's dynamic linker, unchanged on Linux, macOS and
Windows, and in WebAssembly (Node.js and browsers).

*User mode* means that paludarium does not emulate a whole operating system.
It emulates only what programs ask the kernel for, the system calls. No kernel
boots, so programs start at once.

## What it does

- Runs x86-64 integer and SSE instructions in software.
- Implements, inside the guest, the Linux system calls programs commonly use:
  files, memory, threads and futexes, signals, time, eventfd, timerfd and
  epoll, AF_UNIX sockets, TCP and UDP over IPv4 and IPv6
  ([Network](./features#network)), and starting other programs.
- Gives every run its own in-memory filesystem, and shows a host directory
  only when you ask for it, safely.
- In WebAssembly, runs each guest thread in its own Worker, and can translate
  x86-64 code to WebAssembly with a JIT.

There are three ways to use it:

| Use | For |
|---|---|
| [The `paludarium` command](./cli) | running one program on your machine |
| [The Rust library](./rust) | embedding the emulator in your program |
| [The npm package](./javascript) | running programs in the browser or Node.js |

## Use cases

- **Command-line tools in a web page or Node.js.** Run a Linux build of a
  tool inside a page, with no server doing the work. This is what
  [formicarium](https://github.com/aletheia-works/formicarium) does, and the
  [live demo](../demo) runs a small program in this site the same way.
- **One Linux build for every desktop.** Ship the Linux binary of a tool to
  macOS and Windows users too, or embed it in an application through
  [the Rust library](./rust), without a virtual machine or a container. The
  same ELF behaves the same on every host ([Platforms](./platforms)).
- **Programs you don't fully trust.** A guest sees only the system calls
  paludarium implements, only the host directories you mount, and only the
  network destinations you allow ([Principles](#principles)).
- **Runnable examples and teaching.** Let readers run real x86-64 Linux
  programs from documentation or course pages, each run with its own
  in-memory filesystem that starts clean.
- **Results that match Linux.** paludarium aims for the same results as a
  real x86-64 Linux, and differential tests run programs on both and compare
  them ([Testing and verification](../design/quality)).

[Limitations](./limitations) lists what a guest program cannot use, such as
32-bit x86 and AVX, which are out of scope.

## Why

[jart/blink](https://github.com/jart/blink) is a user-mode x86-64 Linux
emulator written in C. paludarium does the same job, rebuilt from scratch in
Rust for safety and maintainability. Its first user is the sibling project
[formicarium](https://github.com/aletheia-works/formicarium), which runs
command-line tools in the browser.

paludarium follows blink's behaviour and design as a reference; it does not
copy its code.

## Principles

- **The guest stays inside.** Guest system calls are never passed to the host
  by number. Only implemented calls are handled, through an explicit table;
  everything else returns `ENOSYS`. A shown host directory cannot be left
  through `..` or symbolic links.
- **No input stops the emulator.** Whatever instruction bytes, memory, system
  call arguments or ELF contents a guest brings, the emulator does not panic
  and has no undefined behaviour. Fuzzing checks this.
- **Same results as real Linux.** Correctness means the same results as a real
  x86-64 Linux, and the latest one: the master branch of torvalds/linux.
  Differential tests run each program on both and compare; unit tests cover
  what master does differently from the kernel they run on
  ([Testing and verification](../design/quality#which-linux-it-reproduces)).
- **No network unless allowed.** A guest reaches only the destinations the
  embedder allows by name or address, as a TCP client, and resolves only
  those names; its own TCP and UDP servers serve only its own sockets, on
  its loopback ([Network](./features#network)).
