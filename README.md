# PALLAS Evidence Chain

A small, dependency-free Node.js library for tamper-evident, hash-linked JSON audit records.

**Status: public source review candidate, not an independently audited production release.**

## Usage

```js
import { append, verify } from './index.mjs';
const first = append(null, { event: 'build-started' });
const second = append(first, { event: 'build-finished', result: 'PASS' });
const expectedHeadDigest = second.digest; // Store this in an independently trusted location.
console.log(verify([first, second], { expectedHeadDigest })); // true
```

Run `npm test` with Node.js 20 or newer. No runtime dependencies are declared.

## Security boundaries

This library provides **tamper evidence, not tamper prevention, authentication, encryption or confidentiality**. Anyone who can rewrite a chain can recompute its digests. Store the expected final digest in an independently controlled trusted location and provide it as `expectedHeadDigest` to detect truncation or full replacement. `allowPartial` verifies local linkage only and does not prove complete history. An empty chain is structurally valid without an expected head digest.

The key-name filter is defense in depth, **not DLP**: secrets can be present in values or fields with innocuous names. Never submit secrets or personal data as payloads. The canonical format is project-specific, not RFC 8785/JCS.

JSON payload nesting is capped at 32 levels; serialized canonical values at 1 MiB; arrays, objects and evidence chains at 10,000 elements/fields/records. Snapshot traversal has a cumulative 100,000-visit limit, including repeated references in shared acyclic object graphs. A cumulative 1 MiB UTF-8 budget for string values and property names is enforced during snapshot traversal, before full serialization. These are bounded-processing defenses, **not** a guarantee against CPU/memory denial of service: large inputs, many strings or object keys, and hostile Proxy metadata traps can still consume resources. The library snapshots own data descriptors and does not invoke ordinary property getters, but `getPrototypeOf`, `ownKeys` and `getOwnPropertyDescriptor` Proxy traps may execute arbitrary caller code. For untrusted external input, parse constrained JSON rather than passing executable JavaScript objects or Proxies; enforce upstream byte/time limits and process isolation. Do not rely on this library to authorize production changes.

## Provenance and license

Independent public-release candidate inspired by engineering patterns developed within PALLAS Ventures. No production credentials, internal workflow configurations or private Git history are included. Copyright (c) 2026 PALLAS Ventures. MIT; see LICENSE.

## Review status

Public review is authorized. Production adoption and a versioned release remain on hold pending independent security review and documented disposition of findings.
