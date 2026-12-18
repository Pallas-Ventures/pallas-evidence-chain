# PALLAS Evidence Chain

A small, dependency-free Node.js library for tamper-evident, hash-linked JSON audit records.

**Status: public review workspace — not an independently audited production release.** Source package import is pending verification; do not install or rely on this repository yet.

## Security boundaries

Hash chaining provides tamper evidence, not authentication, encryption, or tamper prevention. Anyone able to rewrite a chain can recompute its hashes. Store an expected head digest independently to detect truncation or full replacement. Sensitive-field-name filtering is not data-loss prevention. Resource limits do not protect against all hostile inputs.

## Provenance and license

Copyright (c) 2026 PALLAS Ventures. MIT licensing approved by the owner; see the release-preflight package for the reviewed license text. Publication is limited to this new independent project, not the private PALLAS repositories.

## Review gate

Independent security assessment and disposition of findings remain outstanding. This README is a publication staging marker, not a release announcement.
