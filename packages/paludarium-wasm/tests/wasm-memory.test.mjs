// What a guest thread's execution keeps for its host thread goes as it ends:
// each execution has a WebAssembly instance and thread-locals of its own, whose
// destructors never run, so what they own has to be freed by hand
// (paludarium_runtime::end_host_thread). Without that, each one kept some
// 100 KiB: a launcher failed after some 10,000 of them, at 1 GiB.
//
// Each case ends many executions one way, and checks that the shared memory
// stops growing. It may still take a few steps after the first executions: each
// one has a stack of 2 MiB, which the coordinator frees when it hears of the
// end, a moment after the guest does, so the next execution may start before.
// The memory grows when more stacks overlap than ever before, and later
// executions use that room again. What an execution keeps for good makes the
// memory grow over and over instead.
//
// The launchers here take no heap reserve (reserveHeap: false): with one the
// memory is at its maximum from the start, and these could tell nothing.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { imports, putBuffer, takeBuffer } from "../worker-support.mjs";

// The launcher's memory, which it tells the size of only in diagnostics(),
// which runs two executions of its own.
let shared;
const Memory = WebAssembly.Memory;
WebAssembly.Memory = function (descriptor) {
  const memory = new Memory(descriptor);
  if (descriptor.shared) shared = memory;
  return memory;
};
const { createPaludarium } = await import("../index.mjs");

const KiB = 1024;
// How many times in a row the same executions may make the memory grow.
const TRIES = 5;

// Built from x86-64 assembly (clang -target x86_64-linux-gnu). Each starts 100
// tasks, one after the other, waits for each to end, and exits 0, or 1 if a
// system call fails.
const TASKS = {
  // fork, _exit(0) in the child, wait4.
  "a process that exits": "bb64000000b8390000000f054885c07829741eb83d00000048c7c7ffffffff31f631d24531d20f054885c0780dffcb75d4b83c00000031ff0f05b83c000000bf010000000f05",
  // fork, kill(getpid(), SIGSTOP) in the child, wait4 with WUNTRACED,
  // kill(child, SIGKILL), wait4.
  "a process that is killed": "bb64000000b8390000000f054885c07868744f89c5b83d00000089ef31f6ba020000004531d20f054885c0784cb83e00000089efbe090000000f054885c07839b83d00000089ef31f631d24531d20f054885c07824ffcb75acb83c00000031ff0f05b8270000000f0589c7b83e000000be130000000f05ebe9b83c000000bf010000000f05",
  // fork, execve of the guest itself with an argument, which exits, wait4.
  "a process that ran execve": "48833c2401773bbb64000000b8390000000f054885c078487431b83d00000048c7c7ffffffff488d7424f831d24531d20f054885c07829837c24f8007522ffcb75cab83c00000031ff0f05488b7c24086a0057574889e631d2b83b0000000f05b83c000000bf010000000f05",
  // clone with the flags of a thread, exit in it, and a futex wait on its
  // CLONE_CHILD_CLEARTID word.
  "a thread that exits": "bb64000000488d6c24c0c7450001000000b838000000bf000f2500488db42400f0ffff31d24989ea4531c00f054885c07827741c8b550085d27411b8ca0000004889ef31f64531d20f05ebe8ffcb75bab83c00000031ff0f05b8e7000000bf010000000f05",
};

/** A static x86-64 ELF with `code` at 0x401000. */
function elf(code) {
  const bytes = Uint8Array.from(code.match(/../g), byte => parseInt(byte, 16));
  const image = new Uint8Array(4096 + bytes.length), view = new DataView(image.buffer);
  image.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  for (const [at, value] of [[16, 2], [18, 62], [52, 64], [54, 56], [56, 1]]) view.setUint16(at, value, true);
  for (const [at, value] of [[20, 1], [64, 1], [68, 5]]) view.setUint32(at, value, true);
  for (const [at, value] of [[24, 0x401000], [32, 64], [72, 4096], [80, 0x401000], [88, 0x401000], [96, bytes.length], [104, bytes.length], [112, 4096]]) view.setBigUint64(at, BigInt(value), true);
  image.set(bytes, 4096);
  return image;
}
const guest = async name => new Uint8Array(await readFile(new URL(`guests/${name}`, import.meta.url)));

/** Runs `program` to its end, and gives how it ended, or its error. */
async function run(launcher, program, started = () => {}) {
  const running = launcher.run({ program: "/guest", args: ["/guest"], files: { "/guest": program } });
  const streams = Promise.allSettled([new Response(running.stdout).arrayBuffer(), new Response(running.stderr).arrayBuffer()]);
  const ended = running.exited.catch(error => ({ kind: "error", error: error.kind }));
  started(running);
  const status = await ended;
  await streams;
  return status;
}

/** Checks that after `warm` rounds of `round`, a series of `more` further ones comes, among the first `TRIES`, that does not make the memory grow at all. */
async function bounded(warm, more, round) {
  const launcher = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url), reserveHeap: false });
  const memory = shared;
  try {
    for (let i = 0; i < warm; i++) await round(launcher);
    const sizes = [memory.buffer.byteLength / KiB];
    do {
      assert.ok(sizes.length <= TRIES, `the memory grew each time, in KiB: ${sizes.join(", ")}`);
      for (let i = 0; i < more; i++) await round(launcher);
      sizes.push(memory.buffer.byteLength / KiB);
    } while (sizes.at(-1) > sizes.at(-2));
  } finally { await launcher.dispose(); }
}

for (const [name, code] of Object.entries(TASKS)) {
  test(`${name} leaves no memory in use`, async () => {
    const program = elf(code);
    await bounded(1, 2, async launcher => assert.deepEqual(await run(launcher, program), { kind: "exited", code: 0 }));
  });
}

test("a run leaves no memory in use, however it ends", async t => {
  const hello = await guest("hello"), fault = await guest("divide_fault"), infinite = await guest("infinite");
  await t.test("by exit", () => bounded(20, 200, async launcher => assert.deepEqual(await run(launcher, hello), { kind: "exited", code: 0 })));
  await t.test("by a signal", () => bounded(20, 200, async launcher => assert.deepEqual(await run(launcher, fault), { kind: "signaled", signal: 8 })));
  await t.test("by Guest.kill()", () => bounded(20, 200, async launcher => assert.deepEqual(await run(launcher, infinite, running => setTimeout(() => running.kill(), 5)), { kind: "signaled", signal: 9 })));
  // The program is refused before any guest code runs, so this one kept little before either.
  await t.test("by an error", () => bounded(20, 200, async launcher => assert.deepEqual(await run(launcher, new TextEncoder().encode("not ELF")), { kind: "error", error: "invalid-program" })));
});

// Writes 1 MiB of zeros to stdout for every byte it reads from stdin, and exits
// 0 at its end, or 1 if a system call fails.
const MiB = 1024 * KiB, WRITES = "b80900000031ffbe00001000ba0300000041ba2200000049c7c0ffffffff4531c90f054885c0784d4889c331c031ff488d7424f8ba010000000f054885c0742c78334989dc41bd00001000b801000000bf010000004c89e64c89ea0f054885c07e134901c44929c575e1ebbfb83c00000031ff0f05b83c000000bf010000000f05";

test("output that was handed over is not kept, however long the run", async () => {
  const launcher = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url), reserveHeap: false });
  const memory = shared;
  try {
    const running = launcher.run({ program: "/guest", args: ["/guest"], files: { "/guest": elf(WRITES) } });
    // Caught at once: disposing after a failed check would reject it, and hide which check failed.
    const ended = running.exited.catch(error => ({ kind: "error", error: error.kind }));
    const stdin = running.stdin.getWriter(), stdout = running.stdout.getReader();
    // The next MiB is asked for only once this one has come, so no more than one waits at a time.
    const round = async () => {
      await stdin.write(new Uint8Array(1));
      for (let left = MiB; left > 0;) {
        const { value, done } = await stdout.read();
        assert.ok(!done && value.length <= left, `${value?.length} bytes with ${left} left`);
        left -= value.length;
      }
    };
    for (let i = 0; i < 4; i++) await round();
    const before = memory.buffer.byteLength;
    for (let i = 0; i < 28; i++) await round();
    const grown = memory.buffer.byteLength - before;
    // Of the 28 MiB; the heap may still take a step.
    assert.ok(grown <= 4 * MiB, `the memory grew by ${grown / KiB} KiB, from ${before / KiB} KiB`);
    await stdin.close();
    assert.equal((await stdout.read()).done, true);
    assert.deepEqual(await ended, { kind: "exited", code: 0 });
  } finally { await launcher.dispose(); }
});

test("session_take_output gives only what was written since the last call", async () => {
  // The coordinator asks every 10 ms, so what it gets, and copies, must not be all the output so far.
  const own = new WebAssembly.Memory({ initial: 128, maximum: 16384, shared: true });
  const module = await WebAssembly.compile(await readFile(new URL("../paludarium.wasm", import.meta.url)));
  const e = (await WebAssembly.instantiate(module, imports(own))).exports;
  const put = bytes => putBuffer(e, bytes, own), text = value => put(new TextEncoder().encode(value));
  const config = e.config_new(text("/guest"));
  assert.equal(e.config_file_mode(config, text("/guest"), put(await guest("hello")), 0o755), 0);
  const session = e.session_from_config_fs(config, put(new Uint8Array()), 0);
  assert.equal(e.session_run(session), 0);
  const taken = () => new TextDecoder().decode(takeBuffer(e, e.session_take_output(session, 1), own));
  assert.notEqual(taken(), "");
  assert.equal(taken(), "");
  e.session_drop(session);
});

test("the launcher refuses a paludarium.wasm without session_take_output", async () => {
  // As one of an older version, which a page may still have cached: before any guest runs.
  const bytes = await readFile(new URL("../paludarium.wasm", import.meta.url)), name = "session_take_output";
  for (let at = bytes.indexOf(name); at >= 0; at = bytes.indexOf(name, at)) bytes.write("session_old_output_", at);
  const directory = await mkdtemp(join(tmpdir(), "paludarium-"));
  try {
    const older = join(directory, "paludarium.wasm");
    await writeFile(older, bytes);
    await assert.rejects(createPaludarium({ wasmUrl: pathToFileURL(older) }), { kind: "host", message: /another version/ });
  } finally { await rm(directory, { recursive: true }); }
});

test("diagnostics() leaves no memory in use", () => bounded(5, 100, launcher => launcher.diagnostics()));
