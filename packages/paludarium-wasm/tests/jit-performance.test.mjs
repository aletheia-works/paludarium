import test from "node:test";
import assert from "node:assert/strict";
import { evaluate, PAIRS, schedule, SIGN_FLIPS, validateSchedule } from "./jit-performance.mjs";
function rows(off = 2, on = 1) {
  return Array.from({ length: PAIRS }, (_, pair) => [false, true].map(jit => ({ pair, jit,
    seconds: jit ? on : off, pass: true, timed_out: false, exit: 0, errors: [],
    statistics: { executedBlocks: "1", executedInstructions: "2" } }))).flat();
}
test("performance schedule is deterministic and balanced", () => {
  assert.deepEqual(schedule(), schedule());
  assert.equal(schedule().length, 40);
  assert.equal(schedule().filter(pair => pair.modes[0]).length, 20);
  assert.ok(schedule().every(pair => pair.modes[0] !== pair.modes[1]));
});
test("all-positive differences give the smallest p", () => {
  assert.equal(evaluate(rows()).p, 1 / (SIGN_FLIPS + 1)); assert.equal(evaluate(rows()).pass, true);
});
test("ties and all-negative results cannot pass", () => {
  assert.equal(evaluate(rows(1, 1)).p, 1); assert.equal(evaluate(rows(1, 2)).pass, false);
});
test("missing and duplicate observations fail closed", () => {
  assert.throws(() => evaluate(rows().slice(1)));
  const duplicate = rows(); duplicate[2] = duplicate[0]; assert.throws(() => evaluate(duplicate));
});
test("timeout exit failure and zero execution are retained failures", () => {
  for (const patch of [{ timed_out: true }, { exit: 1 }, { pass: false }, { statistics: { executedBlocks: "0", executedInstructions: "0" } }]) {
    const sample = rows(); Object.assign(sample[1], patch); assert.throws(() => evaluate(sample));
  }
});
test("invalid duration and mode are rejected", () => {
  for (const seconds of [NaN, Infinity, -1, 0, 30.001]) { const sample = rows(); sample[0].seconds = seconds; assert.throws(() => evaluate(sample)); }
  const sample = rows(); sample[0].jit = "false"; assert.throws(() => evaluate(sample));
});

test("frozen execution order cannot be exchanged", () => {
 const planned = schedule().flatMap(pair => pair.modes.map(jit => ({pair:pair.pair,jit})));
 validateSchedule(planned);
 [planned[0],planned[1]]=[planned[1],planned[0]];
 assert.throws(()=>validateSchedule(planned));
});
test("mixed signs agree with an independent Cartesian oracle", () => {
 // Nine nonzero differences among forty: the zero ones flip to zero, so the
 // exact p over the first eleven is what the random flips estimate.
 const sample=rows(); const differences=[1,-1,2,-2,0,1,0,-1,2,1,3];
 for(let i=0;i<PAIRS;i++) {sample[2*i].seconds=5+(differences[i]??0);sample[2*i+1].seconds=5;}
 let sums=[0];
 for(const difference of differences) sums=sums.flatMap(sum=>[sum-difference,sum+difference]);
 const observed=differences.reduce((a,b)=>a+b,0);
 const exact=sums.filter(sum=>sum>=observed).length/sums.length;
 const {p}=evaluate(sample);
 // Five standard errors of the estimate, about 0.01.
 assert.ok(Math.abs(p-exact)<5*Math.sqrt(exact*(1-exact)/SIGN_FLIPS)+1/SIGN_FLIPS,`${p} ${exact}`);
 assert.equal(evaluate(sample).p,p);
});
