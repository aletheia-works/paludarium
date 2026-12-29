// The guest's network through the WebSocket relay (docs/guide/relay.md), as a
// browser has it, run here on Node.js: the guests of wasm-network.test.mjs
// reach a server through relay.mjs, and the relay's own allow list, tickets
// and window are checked with a WebSocket of its own.
import test from "node:test";
import assert from "node:assert/strict";
import { connect, createServer } from "node:net";
import { request } from "node:http";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { createPaludarium } from "../index.mjs";
import { PROTOCOL, WINDOW, canonicalIp } from "../relay-protocol.mjs";
import { parseRule, reachable, startRelay } from "../relay.mjs";
import { DNS, TCP, data, elf, hex, query, steps } from "./wasm-network-guests.mjs";

async function run(runtime, program, network) {
  const guest = runtime.run({ program: "/guest", files: { "/guest": program }, network });
  const chunks = [];
  for await (const chunk of guest.stdout) chunks.push(chunk);
  const stdout = new Uint8Array(chunks.reduce((size, chunk) => size + chunk.length, 0));
  chunks.reduce((at, chunk) => { stdout.set(chunk, at); return at + chunk.length; }, 0);
  return { status: await guest.exited, stdout };
}
/** A TCP server on 127.0.0.1 that answers each connection with `handler`. */
async function server(t, handler, options = {}) {
  const listener = createServer(options, handler);
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => listener.close());
  return listener.address().port;
}
async function relay(t, options) {
  const started = await startRelay({ host: "127.0.0.1", port: 0, ...options });
  t.after(() => started.close());
  return started;
}
async function launcher(t) {
  const runtime = await createPaludarium({ wasmUrl: new URL("../paludarium.wasm", import.meta.url) });
  t.after(() => runtime.dispose());
  return runtime;
}
/** The TCP guest, sending `text` to 127.0.0.1:`port`. */
function tcpGuest(port, text = "ehello") {
  const bytes = data(port);
  bytes.set(new TextEncoder().encode(text), 16);
  return elf(hex(TCP), bytes);
}
/** Echoes what follows the first byte, until the end of input. */
const echo = socket => {
  let first = true;
  socket.on("data", chunk => { socket.write(first ? chunk.subarray(1) : chunk); first = false; });
  socket.on("end", () => socket.end());
};
/** A WebSocket to the relay, with its messages queued for `next()`, which gives undefined after `timeout` ms. */
async function client(url, protocols) {
  const ws = new WebSocket(url, protocols);
  ws.binaryType = "arraybuffer";
  const queue = [], waiting = [];
  const push = item => { const wake = waiting.shift(); if (wake) wake(item); else queue.push(item); };
  ws.addEventListener("message", event => push(typeof event.data === "string" ? JSON.parse(event.data) : new Uint8Array(event.data)));
  ws.addEventListener("close", event => push({ closed: event.code }));
  await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", reject); });
  const next = timeout => {
    if (queue.length) return Promise.resolve(queue.shift());
    return new Promise(resolve => {
      const wake = item => { clearTimeout(timer); resolve(item); };
      const timer = timeout === undefined ? undefined : setTimeout(() => { waiting.splice(waiting.indexOf(wake), 1); resolve(undefined); }, timeout);
      waiting.push(wake);
    });
  };
  return { ws, next, send: value => ws.send(typeof value === "object" && !(value instanceof Uint8Array) ? JSON.stringify(value) : value) };
}

test("a guest reaches through the relay what both allow lists name", async (t) => {
  const port = await server(t, echo), other = await server(t, echo);
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const runtime = await launcher(t);
  const reached = await run(runtime, tcpGuest(port), { allow: [`127.0.0.1:${port}`], relay: { url } });
  assert.deepEqual(reached.status, { kind: "exited", code: 0 });
  assert.equal(new TextDecoder().decode(reached.stdout), "hello");
  // The kernel's allow list has the last word (a loopback port it does not
  // allow is refused, as nothing of the guest's listens there), and the
  // relay's its own.
  assert.deepEqual((await run(runtime, tcpGuest(other), { allow: [`127.0.0.1:${port}`], relay: { url } })).status, { kind: "exited", code: 111 });
  assert.deepEqual((await run(runtime, tcpGuest(other), { allow: [`127.0.0.1:${other}`], relay: { url } })).status, { kind: "exited", code: 101 });
  // A relay that is not there is ENETUNREACH too.
  assert.deepEqual((await run(runtime, tcpGuest(port), { allow: [`127.0.0.1:${port}`], relay: { url: "ws://127.0.0.1:1/" } })).status, { kind: "exited", code: 101 });
  for (const bad of [{ url: "http://127.0.0.1/" }, { url: "not a url" }, { url, protocols: ["a b"] }, { url, protocols: ["a", "a"] }, null]) {
    assert.throws(() => runtime.run({ program: "/guest", files: { "/guest": tcpGuest(port) }, network: { allow: [], relay: bad } }), { kind: "invalid-program" }, JSON.stringify(bad));
  }
});

test("a reply longer than the relay's window comes through whole", async (t) => {
  const reply = Uint8Array.from({ length: 4 * WINDOW + 12345 }, (_, index) => (index * 7) & 255);
  const port = await server(t, socket => { socket.resume(); socket.end(reply); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const reached = await run(await launcher(t), tcpGuest(port), { allow: [`127.0.0.1:${port}`], relay: { url } });
  assert.deepEqual(reached.status, { kind: "exited", code: 0 });
  assert.equal(reached.stdout.length, reply.length);
  assert.ok(reached.stdout.every((byte, index) => byte === reply[index]));
});

test("the relay resolves names for the DNS stub, within both allow lists", async (t) => {
  const runtime = await launcher(t);
  const ask = async (name, url) => {
    const bytes = data(53), question = query(name);
    new DataView(bytes.buffer).setUint32(0x38, question.length, true);
    bytes.set(question, 0x40);
    const { status, stdout } = await run(runtime, elf(hex(DNS), bytes), { allow: ["localhost:80", "*.localhost"], relay: { url } });
    assert.deepEqual(status, { kind: "exited", code: 0 });
    return stdout;
  };
  const { url } = await relay(t, { allow: ["localhost"] });
  const answer = await ask("localhost", url);
  assert.deepEqual([...answer.subarray(0, 4)], [0x12, 0x34, 0x81, 0x80]);
  assert.ok(answer[7] >= 1, "at least one A record");
  assert.deepEqual([...answer.subarray(answer.length - 4)], [127, 0, 0, 1]);
  assert.equal((await ask("blocked.example", url))[3] & 15, 3, "NXDOMAIN: the kernel's list");
  assert.equal((await ask("app.localhost", url))[3] & 15, 3, "NXDOMAIN: the relay's list");
});

test("a ticket lets a client connect to what an allowed name resolved to", async (t) => {
  const port = await server(t, echo);
  const { url } = await relay(t, { allow: [`localhost:${port}`], resolve: async () => [{ address: "127.0.0.1" }, { address: "10.0.0.1" }] });
  const resolver = await client(url);
  resolver.send({ v: 1, op: "resolve", name: "LocalHost." });
  const resolved = await resolver.next();
  // The private address is left out: only the loopback, for localhost.
  assert.deepEqual(resolved.addresses.map(item => item.address), ["127.0.0.1"]);
  // The relay leaves the closing to the client.
  assert.equal(await resolver.next(100), undefined);
  resolver.ws.close();
  const open = async tickets => {
    const connection = await client(url);
    connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}`, tickets });
    return { connection, reply: await connection.next() };
  };
  const { connection, reply } = await open([{ name: "localhost", ticket: resolved.addresses[0].ticket }]);
  assert.equal(reply.op, "connected");
  connection.send(new TextEncoder().encode("xping"));
  connection.send({ op: "end" });
  // The relay credits the bytes it wrote to the peer.
  const skip = async () => { let item; do item = await connection.next(); while (item?.op === "credit"); return item; };
  assert.equal(new TextDecoder().decode(await skip()), "ping");
  assert.deepEqual(await skip(), { op: "end" });
  connection.ws.close();
  assert.deepEqual(await skip(), { closed: 1000 });
  const forged = resolved.addresses[0].ticket.replace(/.$/, last => last === "A" ? "B" : "A");
  for (const tickets of [undefined, [], [{ name: "localhost", ticket: forged }], [{ name: "other.localhost", ticket: resolved.addresses[0].ticket }], [{ name: "localhost", ticket: "1.x" }]]) {
    const refused = await open(tickets);
    assert.deepEqual(refused.reply, { op: "failed", errno: 101 }, JSON.stringify(tickets));
    refused.connection.ws.close();
  }
  // A request of another version is refused.
  const old = await client(url);
  old.send({ v: 2, op: "resolve", name: "localhost" });
  assert.deepEqual(await old.next(), { closed: 1008 });
});

test("the relay sends no more than its window ahead of the credit", async (t) => {
  const size = 4 * WINDOW;
  const port = await server(t, socket => { socket.resume(); socket.end(new Uint8Array(size)); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const connection = await client(url);
  connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}` });
  assert.equal((await connection.next()).op, "connected");
  let received = 0, item;
  const take = async until => { while (received < until && (item = await connection.next()) instanceof Uint8Array) received += item.length; };
  await take(WINDOW);
  await new Promise(resolve => setTimeout(resolve, 300));
  // What the relay had already read when it paused may follow, but nothing more.
  while ((item = await connection.next(100)) instanceof Uint8Array) received += item.length;
  assert.equal(item, undefined);
  assert.ok(received >= WINDOW && received < WINDOW + 128 * 1024, `received ${received}`);
  while (received < size) {
    connection.send({ op: "credit", bytes: received });
    const before = received;
    await take(before + 1);
  }
  assert.equal(received, size);
});

/** A connection through the relay to a peer that reads nothing until `resume()`, with the relay's window full of what it did not take. */
async function stuck(t, options) {
  let peer;
  const port = await server(t, socket => { peer = socket; socket.on("error", () => {}); socket.pause(); t.after(() => socket.destroy()); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`], ...options }), connection = await client(url), piece = new Uint8Array(65536);
  t.after(() => connection.ws.close());
  connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}` });
  assert.equal((await connection.next()).op, "connected");
  let unacked = 0, sent = 0;
  for (let item = {}; item;) {
    while (unacked < WINDOW) { const n = Math.min(piece.length, WINDOW - unacked); connection.send(piece.subarray(0, n)); unacked += n; sent += n; }
    item = await connection.next(1500);
    if (item) unacked -= item.bytes;
  }
  assert.equal(unacked, WINDOW);
  return { url, connection, sent, peer, resume: () => peer.resume() };
}
test("the relay tells of a slow peer's progress in small steps", { timeout: 60_000 }, async (t) => {
  const { connection, resume } = await stuck(t), credits = [];
  resume();
  for (let left = WINDOW; left > 0;) { const { bytes } = await connection.next(); credits.push(bytes); left -= bytes; }
  // Behind the write that waited, a short one tells whether the peer goes on; then long ones, of which none is more
  // than a quarter of the window.
  assert.equal(credits[1], 4 * 1024, credits.join());
  assert.ok(Math.max(...credits) < 2 * 65536, credits.join());
});

/** Another clock for the timers of 10 seconds and more that this process sets from now on, as the relay's: `advance(ms)`. */
function clock(t) {
  const real = globalThis.setTimeout, cleared = globalThis.clearTimeout, timers = new Set();
  let now = 0;
  globalThis.setTimeout = (callback, ms, ...values) => {
    if (!(ms >= 10_000)) return real(callback, ms, ...values);
    const timer = { at: now + ms, callback, unref: () => timer };
    timers.add(timer);
    return timer;
  };
  globalThis.clearTimeout = timer => { if (!timers.delete(timer)) cleared(timer); };
  t.after(() => { globalThis.setTimeout = real; globalThis.clearTimeout = cleared; });
  return ms => { now += ms; for (const timer of [...timers]) if (timer.at <= now) { timers.delete(timer); timer.callback(); } };
}

test("a peer that goes on late gets all the client had sent, which counts as a connection until then", { timeout: 60_000 }, async (t) => {
  const advance = clock(t), { url, connection, sent, peer } = await stuck(t, { maxConnections: 1 });
  connection.ws.close();
  assert.deepEqual(await connection.next(), { closed: 1000 });
  await new Promise(resolve => setTimeout(resolve, 100));
  advance(59_000);
  await assert.rejects(client(url));
  let received = 0;
  peer.on("data", chunk => { received += chunk.length; });
  const ended = new Promise(resolve => { peer.on("end", () => resolve(true)); peer.on("close", () => resolve(false)); });
  peer.resume();
  assert.equal(await ended, true);
  assert.equal(received, sent);
  await new Promise(resolve => setTimeout(resolve, 100));
  (await client(url)).ws.close();
});

test("a peer's time runs from its client's close frame, whenever the client's connection closes", { timeout: 60_000 }, async (t) => {
  // A peer that took everything and never ends its side, and a client that leaves its connection open after its close
  // frame: the relay closes that one 5 seconds later.
  let dropped = false, ended;
  const end = new Promise(resolve => { ended = resolve; });
  const port = await server(t, socket => {
    const talk = setInterval(() => socket.write("x"), 50);
    socket.on("error", () => {}); socket.on("close", () => { dropped = true; clearInterval(talk); });
    socket.on("end", ended); socket.resume(); t.after(() => socket.destroy());
  }, { allowHalfOpen: true });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] }), advance = clock(t);
  const raw = connect({ host: "127.0.0.1", port: Number(new URL(url).port), allowHalfOpen: true });
  t.after(() => raw.destroy());
  const frame = (opcode, payload) => raw.write(Buffer.concat([Buffer.from([0x80 | opcode, 0x80 | payload.length, 0, 0, 0, 0]), payload]));
  const answer = text => new Promise(resolve => { let all = ""; raw.on("data", function take(chunk) { all += chunk.toString("latin1"); if (all.includes(text)) { raw.off("data", take); raw.resume(); resolve(); } }); });
  const switched = answer("101 Switching");
  raw.write("GET / HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
  await switched;
  const connected = answer('"connected"');
  frame(1, Buffer.from(JSON.stringify({ v: 1, op: "open", address: `127.0.0.1:${port}` })));
  await connected;
  const closed = new Promise(resolve => raw.once("close", resolve));
  frame(8, Buffer.from([0x03, 0xe8]));
  await end;
  await new Promise(resolve => setTimeout(resolve, 200));
  advance(25_000);
  // The relay's end of the connection: this one is half-open, so it writes until the relay is gone.
  const probe = setInterval(() => raw.write("x"), 100);
  raw.on("error", () => {});
  await closed; clearInterval(probe);
  await new Promise(resolve => setTimeout(resolve, 200));
  assert.equal(dropped, false);
  advance(6_000);
  await new Promise(resolve => setTimeout(resolve, 300));
  assert.equal(dropped, true);
});

test("a guest's connection closed with the relay's window nearly full gives a late peer all", { timeout: 60_000 }, async (t) => {
  // As much as this host's sockets and the window take, and up to three pieces of 64 KiB less.
  const { sent } = await stuck(t), most = Math.floor(sent / 65536), advance = clock(t), runtime = await launcher(t);
  const rows = await Promise.all([3, 2, 1, 0].map(async less => {
    const all = (most - less) * 65536;
    let peer, other, received = 0;
    const port = await server(t, socket => {
      t.after(() => socket.destroy()); socket.on("error", () => {});
      if (peer) { other = socket; return; }
      // Its side has ended: the package closes the WebSocket as soon as it ends its own.
      peer = socket; socket.pause(); socket.end("x");
    });
    const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
    // It tells the second connection that it closed the first, and ends once that answers.
    const guest = steps(port, [["o", 0], ["e", 0], ["o", 1], ...Array(most - less).fill(["s", 0, 65536]), ["c", 0], ["s", 1, 1], ["r", 1, 1], ["x"]]);
    const run_ = run(runtime, guest, { allow: [`127.0.0.1:${port}`], relay: { url } });
    while (!other) await new Promise(resolve => setTimeout(resolve, 10));
    await new Promise(resolve => other.once("data", resolve));
    return { all, finish: async () => {
      const ended = new Promise(resolve => { peer.on("end", () => resolve(true)); peer.on("close", () => resolve(false)); });
      peer.on("data", chunk => { received += chunk.length; });
      peer.resume();
      assert.equal(await ended, true, `${all} bytes: cut off at ${received}`);
      assert.equal(received, all);
      other.write("x");
      assert.deepEqual((await run_).status, { kind: "exited", code: 0 });
    } };
  }));
  await new Promise(resolve => setTimeout(resolve, 300));
  advance(45_000);
  await Promise.all(rows.map(row => row.finish()));
});

test("what the relay had read before a reset comes to the client", { timeout: 60_000 }, async (t) => {
  const sent = Uint8Array.from({ length: 4 * WINDOW }, (_, i) => i % 251), got = [];
  let peer;
  const port = await server(t, socket => { peer = socket; socket.on("error", () => {}); socket.resume(); socket.write(sent); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] }), connection = await client(url);
  connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}` });
  assert.equal((await connection.next()).op, "connected");
  // With no credit the relay stops at its window, and its socket reads some more ahead.
  let received = 0, item;
  while ((item = await connection.next(received < WINDOW ? 10_000 : 500))) { received += item.length; got.push(item); }
  peer.resetAndDestroy();
  await new Promise(resolve => setTimeout(resolve, 200));
  // A write finds the reset: the relay reads nothing meanwhile.
  let ahead = 0;
  while (item?.op !== "failed") {
    connection.send(new Uint8Array(1));
    while ((item = await connection.next(100)) && item.op !== "failed") if (item instanceof Uint8Array) { ahead += item.length; got.push(item); }
  }
  assert.ok(received >= WINDOW && ahead > 0, `${received} before, ${ahead} with the reset`);
  assert.ok(Buffer.concat(got).equals(sent.subarray(0, received + ahead)), "in order, and once");
  connection.ws.close();
});

test("a peer that writes before it reads does not stall a long upload", async (t) => {
  // The peer reads nothing until its whole reply is written, so the upload
  // waits on the reply's credit and the reply on the upload's; each is more
  // than the loopback's socket buffers hold.
  const size = 64 * WINDOW, reply = new Uint8Array(size), chunk = new Uint8Array(65536);
  const port = await server(t, socket => {
    socket.pause();
    let uploaded = 0;
    socket.write(reply, () => socket.resume());
    socket.on("data", bytes => { uploaded += bytes.length; if (uploaded === size) socket.end(); });
  });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const ws = new WebSocket(url);
  ws.binaryType = "arraybuffer";
  const done = await new Promise((resolve, reject) => {
    let sent = 0, unacked = 0, received = 0;
    const upload = () => { while (sent < size && unacked < WINDOW) { ws.send(chunk); sent += chunk.length; unacked += chunk.length; } };
    ws.addEventListener("open", () => ws.send(JSON.stringify({ v: 1, op: "open", address: `127.0.0.1:${port}` })));
    ws.addEventListener("message", event => {
      if (typeof event.data !== "string") { received += event.data.byteLength; ws.send(JSON.stringify({ op: "credit", bytes: event.data.byteLength })); return; }
      const message = JSON.parse(event.data);
      if (message.op === "connected") upload();
      else if (message.op === "credit") { unacked -= message.bytes; upload(); }
      else if (message.op === "end") resolve({ sent, received });
      else reject(new Error(event.data));
    });
    ws.addEventListener("close", () => reject(new Error("closed")));
  });
  ws.close();
  assert.deepEqual(done, { sent: size, received: size });
});

const frame = (opcode, payload = "", fin = true) => {
  const bytes = Buffer.from(payload), length = bytes.length, first = (fin ? 0x80 : 0) | opcode;
  return Buffer.concat([Buffer.from([...(length < 126 ? [first, 0x80 | length] : [first, 0x80 | 126, length >> 8, length & 255]), 0, 0, 0, 0]), bytes]);
};
const json = value => frame(1, JSON.stringify(value));
/**
 * A client of the relay at `url` that opened a connection to `port` and reads nothing until `listen()`, after which
 * `got()` counts bytes and `heard(text)` tells whether that came. `write(bytes)` gives whether the relay took them
 * within a second.
 */
async function silent(t, url, port) {
  const socket = connect(Number(new URL(url).port), "127.0.0.1");
  t.after(() => socket.destroy());
  socket.on("error", () => {});
  let bytes = 0, tail = "";
  const heard = text => tail.includes(text), got = () => bytes;
  socket.on("data", chunk => { bytes += chunk.length; tail = (tail + chunk.toString("latin1")).slice(-1_000_000); });
  socket.write("GET / HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
  assert.ok(await within(5000, () => heard("\r\n\r\n")));
  socket.write(json({ v: 1, op: "open", address: `127.0.0.1:${port}` }));
  assert.ok(await within(5000, () => heard('"connected"')));
  socket.pause(); bytes = 0;
  return { socket, heard, got, listen: () => socket.resume(), write: bytes => new Promise(resolve => {
    const timer = setTimeout(() => resolve(false), 1000);
    socket.write(bytes, () => { clearTimeout(timer); resolve(true); });
  }) };
}
/** Whether `condition` becomes true within `ms`. */
async function within(ms, condition) {
  for (const until = Date.now() + ms; Date.now() < until;) { if (condition()) return true; await new Promise(resolve => setTimeout(resolve, 10)); }
  return condition();
}
const MOST = 64 * 1024 * 1024;
/** A server that sends without a pause until `stop()`: how much of that was `written`, and what it `received`. */
async function sender(t) {
  const peer = { written: 0, received: "", ended: false, stop: () => { stopped = true; } };
  let stopped = false;
  peer.port = await server(t, socket => {
    t.after(() => { stopped = true; socket.destroy(); });
    socket.on("error", () => {});
    socket.on("data", chunk => { peer.received += chunk; });
    socket.on("end", () => { peer.ended = true; });
    const chunk = new Uint8Array(65536), more = () => { if (!stopped && peer.written < MOST) socket.write(chunk, () => { peer.written += chunk.length; more(); }); };
    more();
  });
  return peer;
}
/** Has `client` give credit for what it did not read, until the peer gets no further. */
async function fill(client, peer) {
  for (let before = -1, still = 0; still < 50 && peer.written < MOST;) {
    await client.write(json({ op: "credit", bytes: WINDOW }));
    await new Promise(resolve => setTimeout(resolve, 10));
    still = peer.written === before ? still + 1 : 0; before = peer.written;
  }
}

test("the relay takes no more from a client that does not read its answers, until it reads them", { timeout: 60_000 }, async (t) => {
  const port = await server(t, socket => { socket.on("error", () => {}); t.after(() => socket.destroy()); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const client = await silent(t, url, port);
  // More than the sockets between them hold.
  const pings = Buffer.concat(Array(4000).fill(frame(9, "x".repeat(125))));
  let sent = 0, took = true;
  while (took && sent < 400) { took = await client.write(pings); sent++; }
  assert.equal(took, false, "it went on taking them");
  // It answers each of them once the client reads.
  client.listen();
  assert.ok(await within(30_000, () => client.got() >= sent * 4000 * 127), `${client.got()} of ${sent * 4000 * 127}`);
  assert.equal(client.got(), sent * 4000 * 127);
});

test("the relay reads no more from the peer of a client that does not read, whatever it credits", { timeout: 60_000 }, async (t) => {
  const peer = await sender(t), { url } = await relay(t, { allow: [`127.0.0.1:${peer.port}`] });
  await fill(await silent(t, url, peer.port), peer);
  assert.ok(peer.written < MOST, "it went on reading");
});

test("what a client sent before its end reaches the peer, also where the relay had stopped reading", { timeout: 60_000 }, async (t) => {
  const peer = await sender(t), { url } = await relay(t, { allow: [`127.0.0.1:${peer.port}`] });
  const client = await silent(t, url, peer.port);
  await fill(client, peer);
  peer.stop();
  // Its answers wait behind what it has not read: more than the relay lets wait, with the upload after them.
  client.socket.end(Buffer.concat([...Array(300).fill(frame(9)), frame(2, "first "), frame(9), frame(2, "last")]));
  await new Promise(resolve => setTimeout(resolve, 300));
  client.listen();
  assert.ok(await within(20_000, () => peer.ended));
  assert.equal(peer.received, "first last");
});

test("what a client sends in many pieces takes the relay little more than its bytes", { timeout: 60_000 }, async (t) => {
  let peer;
  const port = await server(t, socket => { peer = socket; socket.on("error", () => {}); socket.pause(); t.after(() => socket.destroy()); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const pieces = 200_000, part = Buffer.concat(Array(pieces).fill(frame(0, "x", false)));
  setFlagsFromString("--expose-gc");
  const gc = runInNewContext("gc"), held = () => { gc(); const { heapUsed, external } = process.memoryUsage(); return heapUsed + external; };
  // Once what the tests before left is gone.
  const used = async () => {
    let now = held();
    for (let before = Infinity, tries = 0; before - now > 100_000 && tries < 20; tries++) { await new Promise(resolve => setTimeout(resolve, 50)); before = now; now = held(); }
    return now;
  };
  const client = await silent(t, url, port);
  client.listen();
  // One message of them, whose last part is still to come.
  let before = await used();
  client.socket.write(Buffer.concat([frame(2, "x", false), part, frame(9, "gathered")]));
  assert.ok(await within(20_000, () => client.heard("gathered")));
  let grew = await used() - before;
  assert.ok(grew < 16 * pieces, `${grew} bytes for the parts of a message`);
  client.socket.write(frame(0));
  // Messages to a peer that reads nothing, once as many bytes wait for it as may.
  for (let credited = -1; credited < client.got(); await new Promise(resolve => setTimeout(resolve, 300))) {
    credited = client.got();
    client.socket.write(frame(2, new Uint8Array(65535)));
    if (credited === client.got()) await within(300, () => client.got() > credited);
  }
  before = await used();
  client.socket.write(Buffer.concat([...Array(pieces).fill(frame(2, "x")), frame(9, "waiting")]));
  assert.ok(await within(20_000, () => client.heard("waiting")));
  grew = await used() - before;
  assert.ok(grew < 16 * pieces, `${grew} bytes for the messages`);
  // All of it arrives.
  let received = 0;
  peer.on("data", chunk => { received += chunk.length; });
  peer.on("end", () => { received += 0.5; });
  peer.resume();
  client.socket.end(json({ op: "end" }));
  assert.ok(await within(20_000, () => received % 1 === 0.5));
  assert.equal((received - 0.5 - 2 * pieces - 1) % 65535, 0);
});

test("the relay closes a connection whose client sends after its end", { timeout: 60_000 }, async (t) => {
  const port = await server(t, socket => { socket.resume(); t.after(() => socket.destroy()); });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`] });
  const connection = await client(url);
  connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}` });
  assert.equal((await connection.next(5000)).op, "connected");
  connection.send(new Uint8Array(100_000)); connection.send({ op: "end" }); connection.send(new Uint8Array(1));
  let item;
  do item = await connection.next(5000); while (item?.op === "credit" || item?.op === "end");
  assert.deepEqual(item, { closed: 1008 });
});

test("the relay refuses connections beyond its cap", async (t) => {
  const { url } = await relay(t, { allow: ["localhost"], maxConnections: 1 });
  const first = await client(url);
  await assert.rejects(client(url));
  first.ws.close();
  assert.deepEqual(await first.next(), { closed: 1000 });
  await new Promise(resolve => setTimeout(resolve, 50));
  // One that the relay closed still counts while its client has not answered the close frame.
  const { port } = new URL(url), raw = connect(Number(port), "127.0.0.1");
  t.after(() => raw.destroy());
  const switched = new Promise(resolve => raw.once("data", resolve));
  raw.write("GET / HTTP/1.1\r\nHost: relay\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
  assert.match(String(await switched), /^HTTP\/1.1 101/);
  const closed = new Promise(resolve => raw.once("data", resolve));
  raw.write(Uint8Array.of(0x81, 0x00)); // unmasked: a protocol error
  assert.deepEqual([...(await closed).subarray(0, 4)], [0x88, 2, 0x03, 0xea]);
  await assert.rejects(client(url));
  raw.destroy();
  await new Promise(resolve => setTimeout(resolve, 50));
  (await client(url)).ws.close();
});

test("connections closed one after another do not reach the relay's cap", { timeout: 60_000 }, async (t) => {
  // Peers that read, and never end their side.
  const port = await server(t, socket => { socket.resume(); socket.on("error", () => {}); t.after(() => socket.destroy()); }, { allowHalfOpen: true });
  const { url } = await relay(t, { allow: [`127.0.0.1:${port}`], maxConnections: 1 }), piece = new Uint8Array(65536);
  for (let i = 0; i < 100; i++) {
    const connection = await client(url);
    connection.send({ v: 1, op: "open", address: `127.0.0.1:${port}` });
    // Some leave before the relay has connected.
    if (i % 4) {
      assert.equal((await connection.next()).op, "connected");
      for (let sent = 0; sent < WINDOW; sent += piece.length) connection.send(piece);
    }
    connection.ws.close();
    while (!(await connection.next()).closed);
    // The relay's side of the WebSocket closes a moment after.
    await new Promise(resolve => setTimeout(resolve, 5));
  }
});

test("the relay picks a subprotocol the client offered, and checks the origin", async (t) => {
  const { url } = await relay(t, { allow: ["localhost"], origins: ["https://app.example"] });
  const handshake = (headers) => new Promise((resolve, reject) => {
    const call = request(url.replace("ws:", "http:"), { headers: { Connection: "Upgrade", Upgrade: "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", ...headers } });
    call.on("upgrade", (response, socket) => { socket.destroy(); resolve(response); });
    call.on("response", response => { response.resume(); resolve(response); });
    call.on("error", reject);
    call.end();
  });
  const origin = { Origin: "https://app.example" };
  assert.equal((await handshake({ Origin: "https://evil.example" })).statusCode, 403);
  assert.equal((await handshake({})).statusCode, 403);
  const plain = await handshake(origin);
  assert.equal(plain.statusCode, 101);
  assert.equal(plain.headers["sec-websocket-accept"], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
  assert.equal(plain.headers["sec-websocket-protocol"], undefined);
  const lambda = await handshake({ ...origin, "Sec-WebSocket-Protocol": "lambda-microvms, lambda-microvms.authentication.abc, lambda-microvms.port.8080" });
  assert.equal(lambda.headers["sec-websocket-protocol"], "lambda-microvms");
  const own = await handshake({ ...origin, "Sec-WebSocket-Protocol": `lambda-microvms, ${PROTOCOL}` });
  assert.equal(own.headers["sec-websocket-protocol"], PROTOCOL);
});

test("the relay reads its allow list as the kernel does", () => {
  assert.deepEqual(parseRule("GitHub.com:443"), { name: "github.com", subdomains: false, port: 443 });
  assert.deepEqual(parseRule("*.example.org"), { name: "example.org", subdomains: true, port: undefined });
  assert.deepEqual(parseRule("127.0.0.1:8080"), { ip: "127.0.0.1", port: 8080 });
  assert.deepEqual(parseRule("[::1]:9000"), { ip: "::1", port: 9000 });
  assert.deepEqual(parseRule("2001:db8::1"), { ip: "2001:db8::1", port: undefined });
  assert.deepEqual(parseRule("999.1.1.1"), { name: "999.1.1.1", subdomains: false, port: undefined });
  for (const bad of ["", "a:b", "a:0", "[::1", "[::1]x", "bad name", "a..b", "a:70000", "[1.2.3.4]"]) assert.throws(() => parseRule(bad), TypeError, bad);
  for (const [name, ip, ok] of [
    ["github.com", "140.82.112.3", true], ["github.com", "2606:50c0:8000::153", true],
    ["evil.example.org", "127.0.0.1", false], ["evil.example.org", "10.1.2.3", false], ["evil.example.org", "172.16.0.1", false],
    ["evil.example.org", "192.168.1.1", false], ["evil.example.org", "169.254.169.254", false], ["evil.example.org", "100.64.0.1", false],
    ["evil.example.org", "0.0.0.0", false], ["evil.example.org", "::1", false], ["evil.example.org", "fd00::1", false],
    ["evil.example.org", "fe80::1", false], ["evil.example.org", "::ffff:10.0.0.1", false], ["evil.example.org", "64:ff9b::7f00:1", false],
    ["evil.example.org", "64:ff9b::c0a8:101", false], ["github.com", "64:ff9b::8c52:7003", true], ["evil.example.org", "2002:a00:1::1", false],
    ["github.com", "2002:8c52:7003::1", true], ["localhost", "127.0.0.1", true], ["localhost", "::1", true],
    ["app.localhost", "127.0.0.2", true], ["localhost", "10.0.0.1", false],
  ]) assert.equal(reachable(name, canonicalIp(ip)), ok, `${name} ${ip}`);
});
