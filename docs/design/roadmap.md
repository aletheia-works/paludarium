# Roadmap

paludarium was built from the ground up in these stages.

| Stage | Goal | Status |
|---|---|---|
| 1 | A static-musl hello world runs on native Linux | Done |
| 2 | probe and aube run on native Linux | Done |
| 3 | probe and aube run in Node.js and three browsers (Chromium-based, Firefox, Safari) | Done |
| 4 | probe and aube run on macOS and Windows hosts | Done |
| 5 | A minimal WebAssembly JIT, faster than the interpreter in Node.js | Done |
| Release | Publish to crates.io, npm and JSR | crates.io and npm since 0.1.0, JSR from the first release after 0.15.0 ([releases](https://github.com/aletheia-works/paludarium/releases)) |

Each stage moved on only after differential tests showed that its programs give
the same results as a real x86-64 Linux. ripgrep, uutils coreutils and the
brush shell have since joined probe and aube as verified programs ([Supported features](../guide/features#programs-verified)).

## Next

Nothing here is a promise, but these are on the table:

- Comparing the brush shell on macOS, Windows and in WebAssembly too; it is
  compared on Linux only so far.
- Moving the areas that still follow Linux 7.0 to the latest Linux
  ([Which Linux it reproduces](./quality#which-linux-it-reproduces)).
- More system calls and instructions (see [Limitations](../guide/limitations)).
- The native JIT (on by default on Linux x86-64): other hosts (Arm64, macOS,
  Windows), and compiling more of each block (more instructions, blocks joined to each other, flags worked out
  only when they are read).
- Revisiting building with stable Rust.
- Revisiting how much checking a release needs.
