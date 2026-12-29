// The guest's network on Node.js: the coordinator connects for the guest
// to what `network.allow` names, and its DNS stub answers allowed names from
// Node's resolver. Freestanding guests talk to a server this test runs. Under
// limits.memory the same is asked of a connection through a relay.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import { connect, createServer } from "node:net";
import { createPaludarium } from "../index.mjs";
import { startRelay } from "../relay.mjs";
import { PROTOCOL, WINDOW } from "../relay-protocol.mjs";
import { sendRest } from "../socket-support.mjs";
import { DNS, SENDER, TCP, data, elf, hex, query, steps } from "./wasm-network-guests.mjs";

async function run(runtime, program, network, limits) {
  const guest = runtime.run({ program: "/guest", files: { "/guest": program }, network, ...(limits && { limits }) });
  // Both at once: a run that fails rejects `exited`, which nobody would wait for yet.
  const [stdout, status] = await Promise.all([Array.fromAsync(guest.stdout), guest.exited]);
  return { status, stdout: new Uint8Array(Buffer.concat(stdout)) };
}

test("a guest connects only to what network.allow names", async (t) => {
  // Echoes what follows the first byte, until the end of input.
  const server = createServer(socket => {
    let first = true;
    socket.on("data", chunk => { socket.write(first ? chunk.subarray(1) : chunk); first = false; });
    socket.on("end", () => socket.end());
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const { port } = server.address();
  const runtime = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url) });
  t.after(() => runtime.dispose());
  const bytes = data(port);
  bytes.set(new TextEncoder().encode("ehello"), 16);
  const program = elf(hex(TCP), bytes);
  const allowed = await run(runtime, program, { allow: [`127.0.0.1:${port}`] });
  assert.deepEqual(allowed.status, { kind: "exited", code: 0 });
  assert.equal(new TextDecoder().decode(allowed.stdout), "hello");
  // Another loopback port, where no guest socket listens, is refused, and
  // without network.allow there is no network.
  assert.deepEqual((await run(runtime, program, { allow: [`127.0.0.1:${port + 1}`] })).status, { kind: "exited", code: 111 });
  assert.deepEqual((await run(runtime, program)).status, { kind: "exited", code: 97 });
  assert.throws(() => runtime.run({ program: "/guest", files: { "/guest": program }, network: { allow: ["bad name"] } }), { kind: "invalid-program" });
  assert.throws(() => runtime.run({ program: "/guest", files: { "/guest": program }, network: {} }), { kind: "invalid-program" });
  // Entries of the right shape that the kernel still refuses reject the run the same way.
  for (const entry of ["host:99999", "host:0", "a..b", "[1.2.3.4]"]) {
    await assert.rejects(runtime.run({ program: "/guest", files: { "/guest": program }, network: { allow: [entry] } }).exited, { kind: "invalid-program" }, entry);
  }
  // The launcher still runs guests after them.
  assert.deepEqual((await run(runtime, program, { allow: [`127.0.0.1:${port}`] })).status, { kind: "exited", code: 0 });
});

const KIB = 1024, MIB = 1024 * KIB;
/** Both ways to a server on 127.0.0.1:`port`: from this process, and through a relay. */
async function ways(t, port) {
  const allow = [`127.0.0.1:${port}`], relay = await startRelay({ host: "127.0.0.1", port: 0, allow });
  t.after(() => relay.close());
  return [["direct", { allow }], ["relay", { allow, relay: { url: relay.url } }]];
}
/** A server on 127.0.0.1 that gives each connection to `handler`; its port. */
async function serve(t, handler) {
  const open = new Set(), server = createServer({ allowHalfOpen: true }, socket => {
    open.add(socket); socket.on("close", () => open.delete(socket)); socket.on("error", () => {}); handler(socket);
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => { for (const socket of open) socket.destroy(); server.close(); });
  return server.address().port;
}
async function launcher(t) {
  const runtime = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url) });
  t.after(() => runtime.dispose());
  return runtime;
}
/**
 * A server for guests of two connections: `peer(socket, settled)` has the first, and the second gets a byte
 * once that called `settled` and the host was given time to see it, and another later.
 */
function pairs(t, peer) {
  let first;
  return serve(t, socket => {
    socket.resume();
    if (!first) { first = new Promise(resolve => peer(socket, resolve)); return; }
    void first.then(() => { for (const after of [700, 1400]) setTimeout(() => socket.write("x"), after); });
    first = undefined;
  });
}

test("what waits for a guest that reads nothing counts, past the limit by 16 KiB at most", { timeout: 60_000 }, async (t) => {
  const port = await pairs(t, (socket, settled) => { socket.write(new Uint8Array(4 * MIB)); settled(); });
  const runtime = await launcher(t), wait = [["o", 0], ["o", 1], ["r", 1, 1]];
  for (const [way, network] of await ways(t, port)) {
    // The guest itself needs 76 KiB. With room the whole buffer fills.
    for (const [memory, waits] of [[128 * KIB, 68 * KIB], [192 * KIB, 132 * KIB], [16 * MIB, 256 * KIB]]) {
      const { status } = await run(runtime, steps(port, [...wait, ["f", 0, waits], ["x"]]), network, { memory });
      assert.deepEqual(status, { kind: "exited", code: 0 }, `${way} ${memory}`);
    }
    // It leaves the guest that much less.
    for (const [bytes, status] of [[MIB - 384 * KIB, { kind: "exited", code: 0 }], [MIB - 192 * KIB, { kind: "signaled", signal: 9 }]]) {
      assert.deepEqual((await run(runtime, steps(port, [...wait, ["m", 0, bytes], ["x"]]), network, { memory: MIB })).status, status, `${way} ${bytes}`);
    }
  }
});

test("whatever becomes of a connection, its peer goes on and nothing of it counts", { timeout: 120_000 }, async (t) => {
  const memory = 4 * MIB, end = socket => socket.end();
  // What the peer does, and calls `settled` once the host has all of that from it.
  const send = (bytes, then) => (socket, settled) => { socket.once("finish", settled); socket.write(new Uint8Array(bytes), () => { if (then) then(socket); else settled(); }); };
  // A reset once the guest has sent something, or its end has come.
  const reset = (bytes, after) => (socket, settled) => { socket.write(new Uint8Array(bytes)); socket.once(after, () => { socket.resetAndDestroy(); settled(); }); };
  const PART = 64 * KIB;
  const cases = [
    // Read whole, to an idle peer.
    ...[1, 16 * KIB, 16 * KIB + 616, 80 * KIB, 100_000, 5 * PART].map(bytes => [`${bytes} read, idle`, send(bytes), [["r", 0, bytes]]]),
    // The buffer fills before the guest reads any, and the rest waits outside it.
    ["a full buffer and more, read late, idle", (socket, settled) => { socket.write(new Uint8Array(6 * PART)); settled(); }, [["r", 1, 1], ["r", 0, 6 * PART]]],
    ["read to the end", send(300_000, end), [["e", 0]]],
    ["read to the end, and closed", send(300_000, end), [["e", 0], ["c", 0]]],
    ["read, then reset", reset(20_000, "data"), [["r", 0, 20_000], ["s", 0, 1]]],
    // Closed while more comes, also with the sending shut before, or with nothing read at all.
    ["closed", send(8 * MIB, end), [["r", 0, 1000], ["c", 0]]],
    ["closed at once", send(8 * MIB, end), [["c", 0]]],
    ["shut and closed", send(8 * MIB, end), [["r", 0, 1000], ["h", 0], ["c", 0]]],
    ["closed, idle", send(1 * MIB), [["r", 0, 1000], ["c", 0]]],
    ["closed, then reset", reset(100_000, "end"), [["r", 0, 1000], ["c", 0]]],
    ["sent, and closed", (socket, settled) => { let got = 0; socket.on("data", chunk => { got += chunk.length; if (got === 128 * KIB) settled(); }); socket.on("end", () => end(socket)); }, [["s", 0, PART], ["s", 0, PART], ["c", 0]]],
  ];
  const runtime = await launcher(t);
  const attempt = async (network, port, acts, left) => (await run(runtime, steps(port, [["o", 0], ["o", 1], ...acts, ["r", 1, 1], ["m", 0, memory - left], ["x"]]), network, { memory })).status;
  // What the guest needs itself, with its buffer in use.
  const quiet = await pairs(t, (socket, settled) => { socket.write(new Uint8Array(PART)); settled(); }), [[, direct]] = await ways(t, quiet);
  let own = PART;
  while ((await attempt(direct, quiet, [["r", 0, PART], ["c", 0]], own)).kind !== "exited") { own += 4 * KIB; assert.ok(own < 256 * KIB); }
  await Promise.all(cases.flatMap(([name, peer, acts]) => [0, 1].map(async index => {
    const port = await pairs(t, peer), [way, network] = (await ways(t, port))[index];
    assert.deepEqual(await attempt(network, port, acts, own + 8 * KIB), { kind: "exited", code: 0 }, `${way}: ${name}`);
  })));
});

test("the peer of a guest that sends and closes with its receive buffer full gets all and goes on", { timeout: 60_000 }, async (t) => {
  // The close comes while what the guest sent before it is still taken: at another moment in each of the runs.
  const gets = [], all = 8 * MIB, sends = 300;
  let first = true;
  const port = await serve(t, socket => {
    if (!first) { void gets.at(-1).then(() => socket.write("x")); setTimeout(() => socket.write("x"), 500); first = true; return; }
    first = false;
    let got = 0;
    socket.on("data", chunk => { got += chunk.length; });
    gets.push(Promise.all([new Promise(resolve => socket.end(new Uint8Array(all), resolve)), new Promise(resolve => socket.on("end", () => resolve(got)))]));
  });
  const runtime = await launcher(t);
  for (const [way, network] of await ways(t, port)) for (let run_ = 0; run_ < 5; run_++) {
    const guest = steps(port, [["o", 0], ["o", 1], ["r", 1, 1], ["b", 0, sends], ["c", 0], ["r", 1, 1], ["x"]]);
    assert.deepEqual((await run(runtime, guest, network, { memory: 16 * MIB })).status, { kind: "exited", code: 0 }, way);
    assert.equal((await gets.at(-1))[1], sends, way);
  }
});

/** A server whose first connection of each two, once the guest sends, brings `size` bytes in small pieces and then a reset, and the other one byte later. */
function failingPeer(t, size) {
  let first = true;
  return serve(t, socket => {
    const fails = first;
    first = !first;
    if (!fails) { setTimeout(() => socket.write("x"), 500); return; }
    let left = size;
    const fill = () => {
      // The reset leaves the bytes time to reach the guest's host.
      if (left === 0) { setTimeout(() => socket.resetAndDestroy(), 200); return; }
      const n = Math.min(left, 1000);
      left -= n; socket.write(new Uint8Array(n), () => setImmediate(fill));
    };
    socket.once("data", fill);
  });
}
/** Accepts a WebSocket as a relay does: `message` gets each message's opcode and bytes. */
function upgraded(request, socket, message) {
  const accept = createHash("sha1").update(`${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest("base64");
  const chosen = request.headers["sec-websocket-protocol"] ? `Sec-WebSocket-Protocol: ${PROTOCOL}\r\n` : "";
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n${chosen}\r\n`);
  const send = (opcode, payload) => socket.write(Buffer.concat([Buffer.from(payload.length < 126 ? [0x80 | opcode, payload.length] : [0x80 | opcode, 126, payload.length >> 8, payload.length & 255]), payload]));
  let bytes = Buffer.alloc(0);
  socket.on("error", () => {});
  socket.on("data", chunk => {
    for (bytes = Buffer.concat([bytes, chunk]); bytes.length >= 6;) {
      // A length of 126 is 16 bits more, one of 127 is 64.
      const short = bytes[1] & 127, wide = short === 127 ? 8 : short === 126 ? 2 : 0, start = 6 + wide;
      if (bytes.length < start) return;
      const length = wide ? bytes.readUIntBE(start - 4 - Math.min(wide, 6), Math.min(wide, 6)) : short;
      if (bytes.length < start + length) return;
      const payload = Buffer.from(bytes.subarray(start, start + length)).map((byte, i) => byte ^ bytes[start - 4 + i % 4]), opcode = bytes[0] & 15;
      bytes = bytes.subarray(start + length);
      message(opcode, payload);
    }
  });
  return { send, tell: value => send(1, Buffer.from(JSON.stringify(value))) };
}
/** A relay whose first connection of each two, once the guest sends, brings `size` bytes and then a failure, and the other one byte later. */
async function failingRelay(t, size) {
  const listener = createHttpServer();
  let first = true;
  listener.on("upgrade", (request, socket) => {
    const fails = first;
    first = !first;
    let room = WINDOW, left = size;
    const fill = () => {
      while (left && room) { const n = Math.min(room, left, 1000); room -= n; left -= n; send(2, Buffer.alloc(n)); }
      if (left === 0) { left = undefined; tell({ op: "failed", errno: 104 }); }
    };
    const { send, tell } = upgraded(request, socket, (opcode, payload) => {
      if (opcode === 8) { socket.end(); return; }
      if (opcode === 2) { fill(); return; }
      const message = JSON.parse(payload.toString());
      if (message.op === "open") { tell({ op: "connected", local: "127.0.0.1:1" }); if (!fails) setTimeout(send, 400, 2, Buffer.alloc(1)); }
      if (message.op === "credit") { room += message.bytes; if (fails) fill(); }
    });
  });
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => { listener.closeAllConnections(); listener.close(); });
  return `ws://127.0.0.1:${listener.address().port}/`;
}

test("a guest reads all that came before a reset, however late or slowly", { timeout: 60_000 }, async (t) => {
  // More than the receive buffer holds, or the limit: some of it still waits outside when the failure is known.
  const runtime = await launcher(t), cases = [undefined, 1 << 30, 160 * KIB].flatMap(memory => ["direct", "relay"].map(way => [way, memory]));
  const results = cases.flatMap(([way, memory]) => [["r", "at once", []], ["r", "late", [["r", 1, 1]]], ["l", "slowly", [["r", 1, 1]]], ["l", "slowly from the start", []]].map(async ([read, name, wait]) => {
    const relayed = way === "relay", size = relayed || memory !== 160 * KIB ? 300_000 : 200_000;
    const port = relayed ? 1 : await failingPeer(t, size);
    const network = { allow: [`127.0.0.1:${port}`], ...(relayed && { relay: { url: await failingRelay(t, size) } }) };
    // The error of the read behind them comes only then.
    const tries = [[[read, 0, size], ["x", 0, 7], 7], [[read, 0, size], ["e", 0], 104], [["p", 0, size], ["x", 0, 7], 7]];
    for (const [reads, then, code] of read === "l" ? tries.slice(0, 2) : tries) {
      const { status } = await run(runtime, steps(port, [["o", 0], ["o", 1], ["s", 0, 1], ...wait, reads, then]), network, memory && { memory });
      assert.deepEqual(status, { kind: "exited", code }, `${way}, ${name}, ${reads[0]}, ${memory}`);
    }
  }));
  await Promise.all(results);
});

test("a connection closed while its peer takes nothing ends", { timeout: 90_000 }, async (t) => {
  // A relay whose first connection has a peer that ended and takes nothing: it credits nothing. The other gets a byte
  // once the first is closed.
  const stuckRelay = async credit => {
    const listener = createHttpServer(), closed = Promise.withResolvers();
    let first = true, sent = 0, whole;
    listener.on("upgrade", (request, socket) => {
      const stuck = first;
      first = false;
      const { tell, send } = upgraded(request, socket, (opcode, payload) => {
        if (stuck && opcode === 2) { sent += payload.length; if (sent === WINDOW) { whole = performance.now(); credit?.(tell); } }
        if (opcode === 8) { if (stuck) closed.resolve({ sent, after: performance.now() - whole }); socket.end(); }
        if (opcode !== 1 || JSON.parse(payload.toString()).op !== "open") return;
        tell({ op: "connected", local: "127.0.0.1:1" });
        if (stuck) { send(2, Buffer.alloc(1)); tell({ op: "end" }); } else void closed.promise.then(() => send(2, Buffer.alloc(1)));
      });
    });
    await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
    t.after(() => { listener.closeAllConnections(); listener.close(); });
    setTimeout(() => closed.resolve({}), 60_000).unref();
    return { network: { allow: ["127.0.0.1:1"], relay: { url: `ws://127.0.0.1:${listener.address().port}/` } }, closed: closed.promise };
  };
  const runtime = await launcher(t), memory = 4 * MIB, whole = ["m", 0, memory - 128 * KIB], send = ["s", 0, 64 * KIB];
  const ends = async (sends, inTime) => {
    const { network, closed } = await stuckRelay();
    const { status } = await run(runtime, steps(1, [["o", 0], ["o", 1], ["r", 0, 1], ...Array(sends).fill(send), ["c", 0], ["r", 1, 1], whole, ["x"]]), network, { memory });
    const { sent, after } = await closed;
    assert.equal(sent, WINDOW);
    assert.ok(inTime(after), `${sends} sends: closed after ${after} ms`);
    assert.deepEqual(status, { kind: "exited", code: 0 });
  };
  // At the end of the run, too, the rest waits for as long.
  const exits = async () => {
    const { network, closed } = await stuckRelay();
    const { status } = await run(runtime, steps(1, [["o", 0], ["r", 0, 1], ...Array(6).fill(send), ["x"]]), network, { memory });
    assert.deepEqual(status, { kind: "exited", code: 0 });
    // The run itself does not wait for that.
    assert.equal(await Promise.race([closed, new Promise(resolve => setTimeout(resolve, 5000, "open"))]), "open");
    const { sent, after } = await closed;
    assert.equal(sent, WINDOW);
    assert.ok(after > 25_000 && after < 50_000, `closed after ${after} ms`);
  };
  // Any credit, however little, gives it as long again: 1 KiB at a time, which leaves its window full, for 33 seconds,
  // and then the rest. The guest closes the connection, or its run ends.
  const creeps = async (sends, ...then) => {
    const { network, closed } = await stuckRelay(tell => {
      const some = setInterval(() => tell({ op: "credit", bytes: 1024 }), 1000);
      setTimeout(() => { clearInterval(some); tell({ op: "credit", bytes: MIB }); }, 33_000);
    });
    const { status } = await run(runtime, steps(1, [["o", 0], ["o", 1], ["r", 0, 1], ...Array(sends).fill(send), ...then, ["x"]]), network, { memory });
    assert.deepEqual(status, { kind: "exited", code: 0 });
    assert.equal((await closed).sent, sends * 64 * KIB, `${sends} sends`);
  };
  // A socket of this process has all of it once the guest closed: it counts no more, though the peer still takes none.
  const direct = async () => {
    let first = true;
    const port = await serve(t, socket => {
      if (first) { first = false; socket.pause(); return; }
      socket.once("data", () => setTimeout(() => socket.write("x"), 700));
    });
    const { status } = await run(runtime, steps(port, [["o", 0], ["o", 1], ["n", 0], ["c", 0], ["s", 1, 1], ["r", 1, 1], whole, ["x"]]), { allow: [`127.0.0.1:${port}`] }, { memory });
    assert.deepEqual(status, { kind: "exited", code: 0 });
  };
  // The relay's window and no more: nothing is left to wait with. More than that: the rest waits in the guest's
  // socket, for 30 seconds, and counts no more once the connection ended.
  await Promise.all([ends(4, after => after < 10_000), ends(6, after => after > 25_000), exits(), creeps(7, ["c", 0], ["r", 1, 1]), creeps(6), direct()]);
});

test("what a guest sent before its run ended reaches the peer", { timeout: 60_000 }, async (t) => {
  // A peer that takes 64 KiB in 5 ms until the run ended, so that some of it still waits then.
  const sends = 64, runtime = await launcher(t);
  let ended, all;
  const port = await serve(t, socket => {
    let got = 0;
    all = new Promise(resolve => {
      socket.on("end", () => { resolve(got); socket.end(); });
      socket.on("close", () => resolve(got));
    });
    socket.on("data", chunk => { got += chunk.length; if (!ended) { socket.pause(); setTimeout(() => socket.resume(), 5); } });
  });
  for (const [way, network] of await ways(t, port)) {
    ended = false;
    const { status } = await run(runtime, steps(port, [["o", 0], ...Array(sends).fill(["s", 0, 64 * KIB]), ["x"]]), network);
    ended = true;
    assert.deepEqual(status, { kind: "exited", code: 0 }, way);
    assert.equal(await all, sends * 64 * KIB, way);
  }
});

/** `sendRest` on a socket of this process with `peer(socket, count)`, for `most` in all: whether and when it closed, and what came. */
async function leaves(t, size, ms, peer, most = 60_000) {
  let got = 0, ended = false;
  const port = await serve(t, socket => { socket.on("end", () => { ended = true; }); peer(socket, chunk => { got += chunk.length; }); });
  const socket = connect({ host: "127.0.0.1", port, allowHalfOpen: true });
  t.after(() => socket.destroy()); socket.on("error", () => {});
  await new Promise(resolve => socket.once("connect", resolve));
  const start = performance.now(), closing = new Promise(resolve => socket.once("close", () => resolve(true)));
  sendRest(socket, Array.from({ length: size / 65536 }, () => new Uint8Array(65536)), { relayed: false, blocked: false, ended: false, ms, most });
  const closed = await Promise.race([closing, new Promise(resolve => setTimeout(resolve, 20 * ms, false).unref())]), after = performance.now() - start;
  await new Promise(resolve => setTimeout(resolve, 100));
  return { closed, after, got, ended };
}

test("after a run a peer is cut off once it takes nothing, whatever it sends", { timeout: 60_000 }, async (t) => {
  const size = 32 * MIB, ms = 500;
  // All but the last send all the time, and none ends its side.
  const talk = socket => { const timer = setInterval(() => socket.write("x"), ms / 10); socket.on("close", () => clearInterval(timer)); };
  const [silent, slow, quick, late] = await Promise.all([
    leaves(t, size, ms, socket => { socket.pause(); talk(socket); }),
    // It takes some all along, for longer than twice its `ms`, which is longer than the others' so that it has enough of
    // it to read what the host still holds once all has gone.
    leaves(t, 3 * size, 4 * ms, (socket, count) => {
      talk(socket);
      socket.on("data", chunk => { count(chunk); socket.pause(); setTimeout(() => socket.resume(), 4); });
    }),
    leaves(t, size, ms, (socket, count) => { talk(socket); socket.on("data", count); }),
    // It would go on for ten seconds. Its host makes room in large steps: much slower, and nothing would go for `ms`.
    leaves(t, size, ms, (socket, count) => {
      socket.on("data", chunk => { count(chunk); socket.pause(); setTimeout(() => socket.resume(), 20); });
    }, 4 * ms),
  ]);
  assert.ok(silent.closed && silent.after < 8 * ms && !silent.ended, JSON.stringify(silent));
  assert.ok(slow.closed && slow.after > 8 * ms && slow.got === 3 * size && slow.ended, JSON.stringify(slow));
  assert.ok(quick.closed && quick.after < 8 * ms && quick.got === size && quick.ended, JSON.stringify(quick));
  assert.ok(late.closed && late.after >= 3.9 * ms && late.after < 8 * ms && late.got < size && !late.ended, JSON.stringify(late));
});

test("a long reply comes whole under any limits.memory the guest runs in", { timeout: 120_000 }, async (t) => {
  const reply = Uint8Array.from({ length: 300_000 }, (_, i) => i % 251);
  const port = await serve(t, socket => { socket.on("end", () => socket.end(reply)); socket.resume(); });
  // The guest writes to the page it reads into (movb $0, 0x402020) before it connects, and the server answers
  // once the guest has sent all: what comes then takes no room the guest still needs.
  const runtime = await launcher(t), program = elf(hex(`c604252020400000${TCP}`), data(port));
  for (const [way, network] of await ways(t, port)) {
    let pages = 0, result;
    while (result?.status.kind !== "exited") {
      assert.ok(++pages < 256);
      try { result = await run(runtime, program, network, { memory: pages * 4 * KIB }); } catch (error) { assert.equal(error.kind, "invalid-program"); }
    }
    for (const memory of [pages * 4 * KIB, (pages + 4) * 4 * KIB, 1 << 30]) {
      const { status, stdout } = await run(runtime, program, network, { memory });
      assert.deepEqual(status, { kind: "exited", code: 0 }, `${way} ${memory}`);
      assert.ok(Buffer.from(stdout).equals(Buffer.from(reply)), `${way} ${memory}: ${stdout.length} bytes`);
    }
  }
});

test("a guest that sends without a pause has only what waits counted", { timeout: 60_000 }, async (t) => {
  // SENDER 2000 times (mov $2000, %ebx) 64 KiB (mov $65536, %edx) with no sleep (nop for its syscall): far more than
  // the limit, which a full send buffer fits in.
  const port = await serve(t, socket => socket.resume()), runtime = await launcher(t);
  const program = elf(hex(SENDER.replace("bb64000000", "bbd0070000").replace("bae8030000", "ba00000100").replace("31f60f05", "31f69090")), Buffer.concat([data(port), Buffer.alloc(65536)]));
  await Promise.all((await ways(t, port)).map(async ([way, network]) => {
    assert.deepEqual((await run(runtime, program, network, { memory: MIB })).status, { kind: "exited", code: 0 }, way);
  }));
});

test("a guest that only sends hears of a reset behind bytes it does not read", { timeout: 60_000 }, async (t) => {
  // More than the receive buffer holds, then a reset once the guest sent something: SENDER exits with the errno of its send.
  // It sends 1000 times (mov $1000, %ebx): with its window full, macOS takes 200 ms to tell of the reset, and tells
  // a sender of it as EPIPE: SIGPIPE.
  const port = await serve(t, socket => { socket.write(new Uint8Array(1_000_000)); socket.once("data", () => socket.resetAndDestroy()); });
  const runtime = await launcher(t), program = elf(hex(SENDER.replace("bb64000000", "bbe8030000")), data(port));
  for (const [way, network] of await ways(t, port)) for (const memory of [MIB, 1 << 30, undefined]) {
    const { status } = await run(runtime, program, network, memory && { memory });
    assert.ok(status.code === 104 || status.signal === 13, `${JSON.stringify(status)} ${way} ${memory}`);
  }
});

test("the DNS stub answers an allowed name from Node's resolver", async (t) => {
  const runtime = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url) });
  t.after(() => runtime.dispose());
  const ask = async (name) => {
    const bytes = data(53), question = query(name);
    new DataView(bytes.buffer).setUint32(0x38, question.length, true);
    bytes.set(question, 0x40);
    const { status, stdout } = await run(runtime, elf(hex(DNS), bytes), { allow: ["localhost:80"] });
    assert.deepEqual(status, { kind: "exited", code: 0 });
    return stdout;
  };
  const answer = await ask("localhost");
  assert.deepEqual([...answer.subarray(0, 4)], [0x12, 0x34, 0x81, 0x80]);
  assert.ok(answer[7] >= 1, "at least one A record");
  assert.deepEqual([...answer.subarray(answer.length - 4)], [127, 0, 0, 1]);
  const refused = await ask("blocked.example");
  assert.equal(refused[3] & 15, 3, "NXDOMAIN");
});
