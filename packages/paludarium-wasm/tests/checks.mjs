import { createPaludarium, PaludariumError } from "../index.mjs";
const encode = new TextEncoder();
async function collect(stream) {
  const reader = stream.getReader(); const chunks = []; let length = 0;
  while (true) { const { done, value } = await reader.read(); if (done) break; chunks.push(value); length += value.length; }
  const bytes = new Uint8Array(length); let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return bytes;
}
function hex(bytes) { return [...bytes].map(value => value.toString(16).padStart(2, "0")).join(""); }
async function digest(bytes) { return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))); }
function check(condition, label) { if (!condition) throw new Error(label); }
async function observe(runtime, bytes, stdin, jit = false) {
  const run = runtime.run({ program: "/guest", files: { "/guest": bytes }, jit });
  const outputs = Promise.all([collect(run.stdout), collect(run.stderr), run.exited]);
  const writer = run.stdin.getWriter(); if (stdin) await writer.write(stdin); await writer.close();
  const [stdout, stderr, status] = await outputs;
  return { stdout: hex(stdout), stderr: hex(stderr), status };
}
export async function runChecks({ wasmUrl, readGuest, native }) {
  const runtime = await createPaludarium({ wasmUrl }); const results = [];
  try {
    const expected = new Map(native.map(row => [row.name, row]));
    for (const name of ["hello", "integer", "atomic", "divide_fault", ...native.map(row => row.name).filter(name => name.startsWith("encodings-") || name.startsWith("events-"))]) {
      const bytes = await readGuest(name), row = expected.get(name);
      check(row && !row.timed_out && await digest(bytes) === row.sha256, `${name}: native source mismatch`);
      const observed = await observe(runtime, bytes);
      const desired = row.returncode < 0 ? { kind: "signaled", signal: -row.returncode } : { kind: "exited", code: row.returncode };
      check(JSON.stringify(observed.status) === JSON.stringify(desired), `${name}: exit/signal mismatch`);
      // CPUID is a deliberately virtual identity/features contract. The native
      // host row proves fixture execution/provenance, not identity equivalence.
      // Leaf 1's EAX, EBX, ECX and EDX: family 15, the 64-byte CLFLUSH line,
      // and x86-64's baseline with CLFLUSH.
      let desiredStdout = name === "encodings-cpuid" ? "000f0000" + "00080000" + "00000000" + "01818807" : row.stdout;
      if (["events-52", "events-53", "events-54"].includes(name)) {
        const policyStdout = "9fffffffffffffff" + "00".repeat(24);
        check(row.policy_exception === "AF_INET/AF_INET6 unavailable: EAFNOSUPPORT" && row.policy_stdout === policyStdout, `${name}: missing network policy boundary`);
        desiredStdout = policyStdout;
      }
      check(observed.stdout === desiredStdout && observed.stderr === row.stderr, `${name}: streams mismatch`);
      results.push({ case: name, pass: true, ...observed });
    }
    // The JIT compiles only code that runs again: the loop's block, and nothing of hello.
    for (const [name, compiled] of [["hello", false], ["loop", true]]) {
      const bytes = await readGuest(name), row = expected.get(name);
      check(row && !row.timed_out && await digest(bytes) === row.sha256, `${name}: native source mismatch`);
      const observed = await observe(runtime, bytes, undefined, true);
      check(observed.stdout === row.stdout && observed.stderr === row.stderr
        && observed.status.kind === "exited" && observed.status.code === row.returncode, `jit-enabled ${name} comparison failed`);
      const diagnostics = await runtime.diagnostics();
      const jit = diagnostics.workers.at(-1)?.jit;
      check(jit && BigInt(jit.executedBlocks) > 0n === compiled && BigInt(jit.executedInstructions) > 0n === compiled,
        `jit-enabled ${name} executed ${compiled ? "no" : "some"} translated blocks`);
      results.push({ case: `jit-enabled-${name}`, pass: true, ...observed, jit });
    }
    {
      let error;
      try { await observe(runtime, encode.encode("not ELF")); } catch (cause) { error = cause; }
      check(error instanceof PaludariumError && error.kind === "invalid-program", "invalid ELF must reject with typed error");
      results.push({ case: "invalid-ELF", pass: true, errorKind: error.kind });
    }
    {
      const bytes = await readGuest("stdin"), row = expected.get("stdin");
      check(row && !row.timed_out && await digest(bytes) === row.sha256, "stdin native expectation missing/mismatch");
      const observed = await observe(runtime, bytes, encode.encode("input\n"));
      check(observed.stdout === row.stdout && observed.stderr === row.stderr && observed.status.kind === "exited" && observed.status.code === row.returncode, "streaming stdin mismatch");
      results.push({ case: "streaming-stdin", pass: true, ...observed });
    }
    {
      const bytes = await readGuest("infinite");
      const run = runtime.run({ program: "/guest", files: { "/guest": bytes } });
      const streams = Promise.all([collect(run.stdout), collect(run.stderr)]);
      setTimeout(() => run.kill(), 50);
      const status = await run.exited; await streams;
      check(status.kind === "signaled" && status.signal === 9, "kill did not produce SIGKILL");
      results.push({ case: "kill-shared-session", pass: true, status });
    }
    // Several simultaneous nested execution Workers use actual Arc<Session>/WasmHost objects.
    const integer = await readGuest("integer");
    // One after the other, a run takes the Worker the one before it left.
    for (let run = 0; run < 2; run++) await observe(runtime, integer);
    // Four at once, each held on its input until all four have started: a run that ended before the next
    // began would leave it its stack, TLS and Worker, which the check below would take for a shared one.
    const stdinGuest = await readGuest("stdin"), stdinRow = expected.get("stdin");
    const startedBefore = (await runtime.diagnostics()).workers.length;
    const held = Array.from({ length: 4 }, () => runtime.run({ program: "/guest", files: { "/guest": stdinGuest } }));
    const heldOutputs = held.map(run => Promise.all([collect(run.stdout), collect(run.stderr), run.exited]));
    const startDeadline = performance.now() + 30000;
    while ((await runtime.diagnostics()).workers.length < startedBefore + 4) {
      check(performance.now() < startDeadline, "simultaneous shared Rust sessions did not all start");
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    for (const run of held) { const writer = run.stdin.getWriter(); await writer.write(encode.encode("input\n")); await writer.close(); }
    const simultaneous = (await Promise.all(heldOutputs)).map(([stdout, stderr, status]) => ({ stdout: hex(stdout), stderr: hex(stderr), status }));
    check(simultaneous.every(result => result.stdout === stdinRow.stdout && result.stderr === stdinRow.stderr && result.status.kind === "exited" && result.status.code === stdinRow.returncode), "simultaneous shared Rust sessions failed");
    results.push({ case: "simultaneous-shared-Rust-sessions", pass: true, workers: simultaneous.length });
    const report = await runtime.diagnostics(), diagnostics = report.workers;
    check(diagnostics.length >= 10, "nonzero nested Worker diagnostics missing");
    check(diagnostics.every(row => row.sharedMemory && row.nestedWorker && row.token === 73 && row.tlsBefore === 0 && row.tlsAfter > 0 && row.stackTop > row.regionPointer && row.tlsAfter !== row.coordinatorTls && row.threadToken !== row.coordinatorThreadToken), "shared heap/stack/TLS initialization check failed");
    // A finished run's Worker serves the next: in WebKit one that ended while a guest ran could crash the page.
    check(Number.isInteger(diagnostics.at(-6).workerSerial) && diagnostics.at(-6).workerSerial === diagnostics.at(-5).workerSerial, "a finished Worker was not reused");
    // Those two and the four at once, on no more Workers than ran at once.
    check(new Set(diagnostics.slice(-6).map(row => row.workerSerial)).size <= 4, "finished Workers were not reused");
    const concurrent = diagnostics.slice(-4);
    check(new Set(concurrent.map(row => row.stackTop)).size === 4 && new Set(concurrent.map(row => row.tlsAfter)).size === 4 && new Set(concurrent.map(row => row.threadToken)).size === 4, "concurrent nested Workers reused stack/TLS/thread identity");
    results.push({ case: "actual-shared-heap-nested-Worker", pass: true, diagnostics });
    const probe = report.sharedProbe;
    check(probe.value === "2000" && probe.allocations.every(row => row.allocations === 128 && row.atomicAdds === 1000), "shared AddressSpace/std allocator probe failed");
    check(probe.notified === 1 && probe.waited === 0, "Rust shared heap wait/notify failed");
    check(new Set(probe.workers.map(row => row.threadToken)).size === 2 && new Set(probe.workers.map(row => row.tlsAfter)).size === 2, "shared probe TLS reused");
    results.push({ case: "shared-Rust-allocator-AddressSpace-wait-notify", pass: true, probe });
    const second = await createPaludarium({ wasmUrl });
    try {
      const repeated = await observe(second, await readGuest("hello"));
      check(repeated.stdout === expected.get("hello").stdout && repeated.status.kind === "exited" && repeated.status.code === 0, "second independent runtime initialization failed");
      results.push({ case: "initialize-twice", pass: true, ...repeated });
    } finally { await second.dispose(); }
    const disposing = await createPaludarium({ wasmUrl });
    const blocked = disposing.run({ program: "/guest", files: { "/guest": await readGuest("stdin") } });
    const settled = Promise.allSettled([blocked.exited, collect(blocked.stdout), collect(blocked.stderr)]);
    await new Promise(resolve => setTimeout(resolve, 50));
    const started = performance.now();
    await Promise.all([disposing.dispose(), disposing.dispose()]);
    const outcomes = await settled;
    check(performance.now() - started < 2000 && outcomes.every(row => row.status === "rejected" && row.reason instanceof PaludariumError && row.reason.kind === "host"), "dispose left an active stdin guest or output stream unsettled");
    let disposedError;
    try { disposing.run({ program: "/guest" }); } catch (cause) { disposedError = cause; }
    check(disposedError instanceof PaludariumError && disposedError.kind === "host", "disposed factory accepted another guest");
    results.push({ case: "dispose-active-stdin-session", pass: true, settled: outcomes.length, elapsed_ms: performance.now() - started });
    return { pass: true, caseCount: results.length, results, productionLauncher: true, sharedMemory: true };
  } finally { await runtime.dispose(); }
}
