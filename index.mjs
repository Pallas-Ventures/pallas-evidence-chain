import { createHash, timingSafeEqual } from 'node:crypto';

const BLOCKED = /(?:password|passwd|secret|token|api[_-]?key|credential|private[_-]?key|authorization|cookie)/i;
const MAX_DEPTH = 32;
const MAX_BYTES = 1024 * 1024;
const MAX_ITEMS = 10000;
const MAX_VISITS = 100000;

function spend(budget, amount = 1) {
  budget.visits += amount;
  if (budget.visits > MAX_VISITS) throw new RangeError('Payload traversal limit');
}
function chargeBytes(budget, value) {
  budget.bytes += Buffer.byteLength(value, 'utf8');
  if (budget.bytes > MAX_BYTES) throw new RangeError('JSON size limit');
}

// Snapshot own data descriptors once; avoid invoking caller get traps while serializing.
// Proxy metadata traps can still execute. Do not treat executable Proxy objects as inert JSON.
function snapshot(value, depth = 0, seen = new Set(), budget = { visits: 0, bytes: 0 }) {
  spend(budget);
  if (typeof value === 'string') chargeBytes(budget, value);
  if (depth > MAX_DEPTH) throw new RangeError('Payload nesting limit');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('Non-finite number');
    return value;
  }
  if (!value || typeof value !== 'object') throw new TypeError('Unsupported JSON value');
  if (seen.has(value)) throw new TypeError('Cyclic value');
  const array = Array.isArray(value);
  if (!array && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) throw new TypeError('Plain JSON objects only');
  seen.add(value);
  try {
    const keys = Reflect.ownKeys(value);
    if (keys.length > MAX_ITEMS + (array ? 1 : 0)) throw new RangeError(array ? 'Array item limit' : 'Object property limit');
    if (array) {
      const length = Object.getOwnPropertyDescriptor(value, 'length');
      if (!length || !Number.isSafeInteger(length.value) || length.value > MAX_ITEMS) throw new RangeError('Array item limit');
      const result = new Array(length.value);
      if (keys.length !== length.value + 1) throw new TypeError('Unexpected array property or Sparse array');
      for (let i = 0; i < length.value; i++) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
        if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Unexpected array property or accessor');
        result[i] = snapshot(descriptor.value, depth + 1, seen, budget);
      }
      return result;
    }
    const result = Object.create(null);
    for (const key of keys) {
      if (typeof key !== 'string') throw new TypeError('Symbol keys unsupported');
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Accessors and non-enumerable fields unsupported');
      if (BLOCKED.test(key)) throw new Error('Potentially sensitive field rejected');
      chargeBytes(budget, key);
      Object.defineProperty(result, key, { value: snapshot(descriptor.value, depth + 1, seen, budget), enumerable: true, writable: true, configurable: true });
    }
    return result;
  } finally { seen.delete(value); }
}
function serialize(value) {
  if (Array.isArray(value)) return `[${value.map(serialize).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key=>`${JSON.stringify(key)}:${serialize(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
function canonicalSnapshot(value) {
  const output = serialize(value);
  if (Buffer.byteLength(output, 'utf8') > MAX_BYTES) throw new RangeError('JSON size limit');
  return output;
}
export function canonical(value) { return canonicalSnapshot(snapshot(value)); }
export function digest(value) {
  return createHash('sha256').update(canonical(value),'utf8').digest('hex');
}
function recordDigest(record) {
  // The record wrapper is not part of the payload's depth allowance.
  return createHash('sha256').update(canonicalSnapshot(snapshot(record, -1)), 'utf8').digest('hex');
}
function safeRecord(record) {
  if (!record || typeof record !== 'object' || Array.isArray(record)) return false;
  const keys = Reflect.ownKeys(record);
  return keys.length === 4 && ['sequence','previousDigest','payload','digest'].every(key => {
    const d = Object.getOwnPropertyDescriptor(record,key);
    return d && d.enumerable && Object.hasOwn(d,'value');
  });
}
export function append(previous, payload) {
  const stablePayload = snapshot(payload);
  canonicalSnapshot(stablePayload);
  let stablePrevious = null;
  if (previous !== null && previous !== undefined) {
    stablePrevious = snapshot(previous, -1);
    if (!safeRecord(stablePrevious) || !Number.isSafeInteger(stablePrevious.sequence) ||
        stablePrevious.sequence < 1 || stablePrevious.sequence === Number.MAX_SAFE_INTEGER ||
        typeof stablePrevious.digest !== 'string' || !/^[0-9a-f]{64}$/.test(stablePrevious.digest) ||
        !verify([stablePrevious], {allowPartial:true})) throw new TypeError('Invalid previous record');
  }
  const entry = {
    sequence: stablePrevious ? stablePrevious.sequence + 1 : 1,
    previousDigest: stablePrevious ? stablePrevious.digest : null,
    payload: stablePayload
  };
  return { ...entry, digest: recordDigest(entry) };
}
export function verify(entries, options = {}) {
  try {
    // Exclude chain-array and record wrappers from the payload nesting allowance.
    const stableEntries = snapshot(entries, -2);
    const stableOptions = snapshot(options);
    if (!Array.isArray(stableEntries) || !stableOptions || Array.isArray(stableOptions)) return false;
    const keys = Object.keys(stableOptions);
    if (keys.some(key => key !== 'expectedHeadDigest' && key !== 'allowPartial')) return false;
    const { expectedHeadDigest, allowPartial = false } = stableOptions;
    if (typeof allowPartial !== 'boolean') return false;
    if (expectedHeadDigest !== undefined && (typeof expectedHeadDigest !== 'string' || !/^[0-9a-f]{64}$/.test(expectedHeadDigest))) return false;
    let previous = null;
    for (const entry of stableEntries) {
      if (!safeRecord(entry) || !Number.isSafeInteger(entry.sequence) || entry.sequence < 1) return false;
      if (Object.keys(entry).sort().join(',') !== 'digest,payload,previousDigest,sequence') return false;
      if (previous) {
        if (entry.sequence !== previous.sequence + 1 || entry.previousDigest !== previous.digest) return false;
      } else if (!allowPartial && (entry.sequence !== 1 || entry.previousDigest !== null)) return false;
      canonicalSnapshot(entry.payload);
      if (typeof entry.digest !== 'string' || !/^[0-9a-f]{64}$/.test(entry.digest)) return false;
      const expected = recordDigest({ sequence: entry.sequence, previousDigest: entry.previousDigest, payload: entry.payload });
      if (!timingSafeEqual(Buffer.from(entry.digest,'hex'),Buffer.from(expected,'hex'))) return false;
      previous = entry;
    }
    if (expectedHeadDigest !== undefined && (stableEntries.length === 0 || previous.digest !== expectedHeadDigest)) return false;
    return true;
  } catch { return false; }
}
