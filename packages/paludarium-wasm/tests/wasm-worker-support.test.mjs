import test from "node:test";
import assert from "node:assert/strict";
import { imports, putBuffer, takeBuffer } from "../worker-support.mjs";
function fixture() {
  const memory = new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true }), dropped = [];
  const exports = { buffer_new: () => 1, buffer_pointer: () => 32, buffer_drop: id => dropped.push(id), buffer_len: () => 3 };
  return { memory, exports, dropped };
}
test("bulk copy writes owned memory", () => { const { memory, exports } = fixture(); assert.equal(putBuffer(exports, new Uint8Array([1, 2, 3]), memory), 1); assert.deepEqual(new Uint8Array(memory.buffer, 32, 3), new Uint8Array([1, 2, 3])); });
test("bulk copy result owns bytes after handle release", () => { const { memory, exports, dropped } = fixture(); new Uint8Array(memory.buffer, 32, 3).set([1, 2, 3]); const bytes = takeBuffer(exports, 1, memory); new Uint8Array(memory.buffer, 32, 3).fill(0); assert.deepEqual(bytes, new Uint8Array([1, 2, 3])); assert.deepEqual(dropped, [1]); });
test("invalid pointer write releases buffer", () => { const { memory, exports, dropped } = fixture(); exports.buffer_pointer = () => 0; assert.throws(() => putBuffer(exports, new Uint8Array([1]), memory), /pointer/); assert.deepEqual(dropped, [1]); });
test("invalid read length releases buffer", () => { const { memory, exports, dropped } = fixture(); exports.buffer_len = () => -1; assert.throws(() => takeBuffer(exports, 1, memory), /handle/); assert.deepEqual(dropped, [1]); });
test("zero handle is empty", () => { const { memory, exports, dropped } = fixture(); assert.equal(takeBuffer(exports, 0, memory).length, 0); assert.equal(dropped.length, 0); });
test("failed allocation does not use pointer", () => { const { memory, exports } = fixture(); exports.buffer_new = () => 0; assert.throws(() => putBuffer(exports, new Uint8Array(), memory), /allocation/); });
test("stop timers go to the coordinator by number, with no pointer", () => { const { memory } = fixture(); const imported = imports(memory).paludarium; assert.equal(imported.stop_arm(1, 5), -1); imported.stop_cancel(1); const calls = [], enabled = imports(memory, { stop: request => calls.push(request) }).paludarium; for (const [id, ms] of [[0, 1], [-1, 1], [1.5, 1], [2, -1], [2, NaN]]) assert.equal(enabled.stop_arm(id, ms), -1); assert.equal(enabled.stop_arm(7, 0.5), 0); enabled.stop_cancel(7); assert.equal(enabled.stop_arm(8, 2 ** 40), 0); assert.deepEqual(calls, [{ op: "arm", id: 7, ms: 0.5 }, { op: "cancel", id: 7 }, { op: "arm", id: 8, ms: 0x7fffffff }]); });
test("spawn task rejects absent callback and invalid handles", () => { const { memory } = fixture(); const imported = imports(memory).paludarium; assert.equal(imported.spawn_task(1), -1); const calls = [], enabled = imports(memory, { spawnTask: id => calls.push(id) }).paludarium; for (const value of [0, -1, 1.5]) assert.equal(enabled.spawn_task(value), -1); assert.equal(enabled.spawn_task(7), 0); assert.deepEqual(calls, [7]); });
test("monotonic clock counts from the emulator's origin, real time from the epoch", () => {
  const { memory } = fixture();
  // Adding and taking away the origin, an epoch time, rounds by well under 1 ms.
  const own = imports(memory).paludarium, before = performance.now() - 1;
  const value = own.clock_ms(1);
  assert.ok(value >= before && value <= performance.now() + 1, `${before} ${value}`);
  const earlier = imports(memory, { origin: performance.timeOrigin - 5000 }).paludarium.clock_ms(1);
  assert.ok(earlier >= before + 5000 && earlier <= performance.now() + 5001, `${earlier}`);
  assert.equal(imports(memory, { origin: performance.timeOrigin + performance.now() + 60000 }).paludarium.clock_ms(1), 0);
  const now = Date.now(), real = own.clock_ms(0);
  assert.ok(real >= now && real <= Date.now(), `${now} ${real}`);
});
