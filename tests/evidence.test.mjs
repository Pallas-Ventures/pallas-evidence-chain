import test from 'node:test';
import assert from 'node:assert/strict';
import { append, verify, canonical } from '../index.mjs';

test('valid chain and deterministic object order', () => {
  assert.equal(canonical({b:2,a:1}), canonical({a:1,b:2}));
  const a = append(null, {action:'start'});
  const b = append(a, {action:'finish'});
  assert.equal(verify([a,b]), true);
});
test('tampering is detected', () => {
  const a = append(null, {result:'PASS'});
  assert.equal(verify([{...a,payload:{result:'FAIL'}}]), false);
});
test('sequence truncation and reordering are detected when expected head is available externally', () => {
  const a = append(null,{a:1}); const b = append(a,{b:2});
  assert.equal(verify([b,a]), false);
  assert.equal(verify([b]), false);
});
test('sensitive field names are rejected recursively', () => {
  assert.throws(() => append(null,{nested:{apiKey:'example'}}), /sensitive/);
  assert.throws(() => append(null,{Authorization:'example'}), /sensitive/);
});
test('invalid data is rejected', () => {
  assert.throws(() => append(null,{n:Infinity}), /Non-finite/);
  assert.throws(() => append(null,{n:undefined}), /Unsupported/);
});
test('payload is copied on append', () => {
  const payload = {a:1}; const record=append(null,payload); payload.a=2;
  assert.equal(verify([record]), true);
});
test('cyclic and deeply nested inputs fail safely', () => {
  const cycle={}; cycle.self=cycle;
  assert.throws(()=>canonical(cycle),/Cyclic/);
  let nested={}; for(let i=0;i<34;i++) nested={next:nested};
  assert.throws(()=>canonical(nested),/nesting/);
});
test('sparse arrays, undefined and non-JSON values rejected',()=>{
  assert.throws(()=>canonical([undefined]),/Unsupported/);
  assert.throws(()=>canonical(new Array(2)),/Sparse/);
  assert.throws(()=>canonical({x:NaN}),/Non-finite/);
});
test('bounded payload size',()=>{
  assert.throws(()=>append(null,{data:'x'.repeat(1024*1024)}),/size limit/);
});
test('external head detects truncation',()=>{
  const a=append(null,{a:1}); const b=append(a,{b:2});
  assert.equal(verify([a],{expectedHeadDigest:b.digest}),false);
  assert.equal(verify([a,b],{expectedHeadDigest:b.digest}),true);
});
test('forged previous record rejected',()=>{
  assert.throws(()=>append({sequence:1,digest:'a'.repeat(64),previousDigest:null,payload:{x:1}},{y:2}),/Invalid previous/);
});

test('accessors and symbol properties are rejected without executing getters',()=>{
  let called=false; const input={}; Object.defineProperty(input,'data',{enumerable:true,get(){called=true;return 'unsafe';}});
  assert.throws(()=>canonical(input),/Accessors/); assert.equal(called,false);
  assert.throws(()=>canonical({[Symbol('hidden')]:1}),/Symbol/);
});
test('unexpected record fields fail verification',()=>{
  const a=append(null,{event:'a'});
  assert.equal(verify([{...a,extra:'injected'}]),false);
});
test('head digest must be well formed',()=>{
  const a=append(null,{event:'a'});
  assert.equal(verify([a],{expectedHeadDigest:'not-a-digest'}),false);
});

test('array accessors and unexpected properties are rejected without executing getters', () => {
  let called = false;
  const a = [1];
  Object.defineProperty(a, '0', { enumerable: true, get() { called = true; return 7; } });
  assert.throws(() => canonical(a), /accessor/);
  assert.equal(called, false);
  const b = [1]; b.extra = 'ignored';
  assert.throws(() => canonical(b), /Unexpected array/);
});

test('record-level accessors rejected without execution', () => {
  const first = append(null, { event: 'safe' });
  for (const key of ['sequence', 'previousDigest', 'payload', 'digest']) {
    let executions = 0;
    const forged = { ...first };
    Object.defineProperty(forged, key, { enumerable: true, get() { executions++; throw new Error('getter executed'); } });
    assert.equal(verify([forged]), false);
    assert.equal(executions, 0);
    assert.throws(() => append(forged, { event: 'next' }));
    assert.equal(executions, 0);
  }
});

test('verify rejects top-level array accessors without invoking getters', () => {
  const entry = append(null, { event: 'safe' });
  const entries = [entry];
  let invoked = 0;
  Object.defineProperty(entries, '0', { enumerable: true, configurable: true, get() { invoked++; return entry; } });
  assert.equal(verify(entries), false);
  assert.equal(invoked, 0);
});

test('verify rejects extra top-level array properties', () => {
  const entries = [append(null, { event: 'safe' })];
  entries.extra = 'unexpected';
  assert.equal(verify(entries), false);
});

test('verify rejects sparse top-level arrays', () => {
  const entries = [append(null, { event: 'safe' })];
  entries.length = 2;
  assert.equal(verify(entries), false);
});

import { verify as verifyOptions } from '../index.mjs';

test('verify rejects hostile options without invoking getters', () => {
  let invoked = 0;
  const options = { get expectedHeadDigest() { invoked++; throw new Error('executed'); } };
  assert.equal(verifyOptions([], options), false);
  assert.equal(invoked, 0);
});

test('verify rejects invalid option types and unknown keys', () => {
  assert.equal(verifyOptions([], { allowPartial: 'yes' }), false);
  assert.equal(verifyOptions([], { unexpected: true }), false);
  assert.equal(verifyOptions([], null), false);
});

test('oversized sparse top-level chain fails before iteration', () => {
  const huge = []; huge.length = 100000000;
  assert.equal(verify(huge), false);
});

test('oversized payload array fails before serialization', () => {
  const huge = []; huge.length = 100000000;
  assert.throws(() => canonical(huge), /Array item limit/);
});

test('oversized payload object fails before value traversal', () => {
  const obj = Object.fromEntries(Array.from({length:10001}, (_,i)=>['k'+i,i]));
  assert.throws(() => canonical(obj), /Object property limit/);
});

test('Proxy get trap is not invoked during canonicalization', () => {
  let calls = 0;
  const input = new Proxy({ event: 'safe' }, { get(target, key, receiver) {
    if (key === 'event') { calls++; return 'changed'; }
    return Reflect.get(target, key, receiver);
  }});
  assert.equal(canonical(input), '{"event":"safe"}');
  assert.equal(calls, 0);
});
test('append uses a single descriptor snapshot rather than re-reading mutable payload', () => {
  let calls = 0;
  const input = new Proxy({ event: 'safe' }, { get(target, key, receiver) {
    if (key === 'event') { calls++; return 'changed'; }
    return Reflect.get(target, key, receiver);
  }});
  const entry = append(null, input);
  assert.equal(entry.payload.event, 'safe');
  assert.equal(calls, 0);
  assert.equal(verify([entry]), true);
});

test('verify does not invoke Proxy get traps on record fields', () => {
  const entry = append(null, { event: 'safe' });
  let calls = 0;
  const hostile = new Proxy(entry, { get(target, key, receiver) {
    if (key === 'digest') { calls++; return '0'.repeat(64); }
    return Reflect.get(target, key, receiver);
  }});
  assert.equal(verify([hostile]), true);
  assert.equal(calls, 0);
});
test('verify does not invoke Proxy get traps on chain elements', () => {
  const entry = append(null, { event: 'safe' });
  let calls = 0;
  const hostile = new Proxy([entry], { get(target, key, receiver) {
    if (key === '0') { calls++; throw new Error('unexpected get'); }
    return Reflect.get(target, key, receiver);
  }});
  assert.equal(verify(hostile), true);
  assert.equal(calls, 0);
});
test('append does not invoke Proxy get traps on previous record', () => {
  const entry = append(null, { event: 'safe' });
  let calls = 0;
  const hostile = new Proxy(entry, { get(target, key, receiver) {
    if (key === 'digest') { calls++; throw new Error('unexpected get'); }
    return Reflect.get(target, key, receiver);
  }});
  const next = append(hostile, { event: 'next' });
  assert.equal(verify([entry, next]), true);
  assert.equal(calls, 0);
});

test('shared acyclic graph cannot expand beyond cumulative traversal budget', () => {
  let value = { leaf: true };
  for (let i = 0; i < 28; i++) value = { left: value, right: value };
  assert.throws(() => canonical(value), /traversal limit/);
  assert.throws(() => append(null, value), /traversal limit/);
});
test('oversized scalar string is rejected before snapshot allocation', () => {
  assert.throws(() => canonical('x'.repeat(1024 * 1024 + 1)), /size limit/);
});

test('payload depth 32 survives append, verify, and chained append', () => {
  let payload = true;
  for (let i = 0; i < 32; i++) payload = { next: payload };
  const first = append(null, payload);
  assert.equal(verify([first]), true);
  const second = append(first, { event: 'next' });
  assert.equal(verify([first, second]), true);
});
test('payload depth 33 is rejected consistently', () => {
  let payload = true;
  for (let i = 0; i < 33; i++) payload = { next: payload };
  assert.throws(() => canonical(payload), /nesting/);
  assert.throws(() => append(null, payload), /nesting/);
});

test('cumulative string bytes are bounded before serialization', () => {
  const part = 'x'.repeat(600000);
  assert.throws(() => canonical({ first: part, second: part }), /size limit/);
  assert.throws(() => append(null, { first: part, second: part }), /size limit/);
});
test('cumulative object key bytes are bounded before serialization', () => {
  const keyA = 'a'.repeat(600000);
  const keyB = 'b'.repeat(600000);
  assert.throws(() => canonical({ [keyA]: 1, [keyB]: 2 }), /size limit/);
});
