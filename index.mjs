import { createHash, timingSafeEqual } from 'node:crypto';

const BLOCKED = /(?:password|passwd|secret|token|api[_-]?key|credential|private[_-]?key|authorization|cookie)/i;
const MAX_DEPTH = 32;
const MAX_BYTES = 1024 * 1024;
const MAX_ITEMS = 10000;

function validate(value, depth = 0, seen = new Set()) {
  if (depth > MAX_DEPTH) throw new RangeError('Payload nesting limit');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') { if (!Number.isFinite(value)) throw new TypeError('Non-finite number'); return; }
  if (!value || typeof value !== 'object') throw new TypeError('Unsupported JSON value');
  if (seen.has(value)) throw new TypeError('Cyclic value');
  if (Object.getOwnPropertySymbols(value).length) throw new TypeError('Symbol keys unsupported');
  if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) throw new TypeError('Plain JSON objects only');
  seen.add(value);
  if (Array.isArray(value)) {
    if (value.length > MAX_ITEMS) throw new RangeError('Array item limit');
    for (const key of Reflect.ownKeys(value)) {
      if (key === 'length') continue;
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!/^(0|[1-9]\d*)$/.test(key) || !descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Unexpected array property or accessor');
    }
    for (let i=0;i<value.length;i++) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Sparse arrays unsupported');
      validate(descriptor.value,depth+1,seen);
    }
  } else {
    if (Reflect.ownKeys(value).length > MAX_ITEMS) throw new RangeError('Object property limit');
    for (const key of Reflect.ownKeys(value)) {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Accessors and non-enumerable fields unsupported');
      if (BLOCKED.test(key)) throw new Error('Potentially sensitive field rejected');
      validate(descriptor.value,depth+1,seen);
    }
  }
  seen.delete(value);
}

function serialize(value) {
  if (Array.isArray(value)) return `[${value.map(serialize).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(key=>`${JSON.stringify(key)}:${serialize(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}

export function canonical(value) {
  validate(value);
  const output = serialize(value);
  if (Buffer.byteLength(output,'utf8') > MAX_BYTES) throw new RangeError('JSON size limit');
  return output;
}
export function digest(value) {
  return createHash('sha256').update(canonical(value),'utf8').digest('hex');
}
function safeRecord(record) {
  if (!record || typeof record !== 'object' || Object.getPrototypeOf(record) !== Object.prototype) return false;
  if (Reflect.ownKeys(record).length !== 4) return false;
  for (const key of ['sequence', 'previousDigest', 'payload', 'digest']) {
    const descriptor = Object.getOwnPropertyDescriptor(record, key);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return false;
  }
  return true;
}

export function append(previous, payload) {
  canonical(payload);
  if (previous !== null && previous !== undefined) {
    if (!safeRecord(previous) || !Number.isSafeInteger(previous.sequence) || previous.sequence < 1 || previous.sequence === Number.MAX_SAFE_INTEGER || typeof previous.digest !== 'string' || !/^[0-9a-f]{64}$/.test(previous.digest)) throw new TypeError('Invalid previous record');
    if (!verify([previous], {allowPartial:true})) throw new TypeError('Invalid previous record');
  }
  const entry = { sequence: previous ? previous.sequence + 1 : 1, previousDigest: previous ? previous.digest : null, payload: structuredClone(payload) };
  return { ...entry, digest: digest(entry) };
}
export function verify(entries, options = {}) {
  if (!Array.isArray(entries)) return false;
  if (entries.length > MAX_ITEMS) return false;
  if (options === null || typeof options !== 'object') return false;
  let expectedHeadDigest;
  let allowPartial = false;
  try {
    if (Object.getPrototypeOf(options) !== Object.prototype && Object.getPrototypeOf(options) !== null) return false;
    for (const key of Reflect.ownKeys(options)) {
      if (key !== 'expectedHeadDigest' && key !== 'allowPartial') return false;
      const descriptor = Object.getOwnPropertyDescriptor(options, key);
      if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return false;
      if (key === 'expectedHeadDigest') expectedHeadDigest = descriptor.value;
      if (key === 'allowPartial') allowPartial = descriptor.value;
    }
    if (typeof allowPartial !== 'boolean') return false;
  } catch { return false; }
  try {
    for (const key of Reflect.ownKeys(entries)) {
      if (key === 'length') continue;
      const descriptor = Object.getOwnPropertyDescriptor(entries, key);
      if (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || !descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, 'value')) return false;
    }
    for (let i = 0; i < entries.length; i++) {
      const descriptor = Object.getOwnPropertyDescriptor(entries, String(i));
      if (!descriptor || !Object.hasOwn(descriptor, 'value')) return false;
    }
  } catch { return false; }
  if (expectedHeadDigest !== undefined && (typeof expectedHeadDigest !== 'string' || !/^[0-9a-f]{64}$/.test(expectedHeadDigest))) return false;
  let previous = null;
  try {
    for (const entry of entries) {
      if (!safeRecord(entry) || !Number.isSafeInteger(entry.sequence) || entry.sequence < 1) return false;
      if (Object.keys(entry).sort().join(',') !== 'digest,payload,previousDigest,sequence') return false;
      if (previous) {
        if (entry.sequence !== previous.sequence + 1 || entry.previousDigest !== previous.digest) return false;
      } else if (!allowPartial && (entry.sequence !== 1 || entry.previousDigest !== null)) return false;
      canonical(entry.payload);
      if (typeof entry.digest !== 'string' || !/^[0-9a-f]{64}$/.test(entry.digest)) return false;
      const expected = digest({ sequence: entry.sequence, previousDigest: entry.previousDigest, payload: entry.payload });
      if (!timingSafeEqual(Buffer.from(entry.digest,'hex'),Buffer.from(expected,'hex'))) return false;
      previous = entry;
    }
    if (expectedHeadDigest !== undefined && (entries.length === 0 || previous.digest !== expectedHeadDigest)) return false;
    return true;
  } catch { return false; }
}
