# Phase 4 Completion Context — Two-Round FROST Signing

**Timestamp:** 2026-11-25T16:10:33+05:00  
**Phase:** 4 — Threshold Schnorr / FROST signing  
**Status:** ✅ COMPLETE — 42/42 project tests pass  
**Git commit:** recorded after verification  
**Ciphersuite:** FROST(secp256k1, SHA-256), RFC 9591

---

## What Was Implemented

### Correct FROST ciphersuite primitives

- Added `signatures/frost.py` with RFC 9380 `expand_message_xmd` using
  SHA-256, FROST H1/H2/H3 wide reduction, H4/H5 domain-separated hashes,
  canonical scalar/point serialization, binding factors, group commitment,
  challenge, and Lagrange interpolation.
- Hiding and binding nonce commitments are separate secp256k1 points:
  `D_i = d_i * G`, `E_i = e_i * G`.
- Group nonce commitment is
  `R = Σ (D_i + rho_i * E_i)`.
- The per-signer signature share is
  `z_i = d_i + rho_i*e_i + lambda_i*sk_i*c mod n`.
- The aggregate signature is `(R, Σ z_i mod n)` and is accepted only if the
  Schnorr group equation verifies.
- Signature encoding is the fixed 65-byte secp256k1 form: compressed `R`
  followed by the 32-byte scalar `z`.

### Node-local secret handling

- Each `Node` generates and retains its own one-use nonce pair and emits only
  the public commitment points.
- Each node validates the signing package, verifies that its nonce commitments
  are present, checks its local public/private DKG shares, consumes its nonce
  pair exactly once, and returns only its public signature share.
- The signing coordinator takes Node instances rather than a dictionary of
  private shares. The CLI now uses that path and verifies signatures with the
  real Schnorr equation.
- Signing output contains no private shares or nonce scalars.

### Tests

`tests/test_signing.py` now covers complete 3-of-5 signing, per-signer FROST
share equations, Schnorr verification, tampering, invalid encodings, threshold
and participant validation, nonce commitment validity and uniqueness, rejected
raw-share mappings, and RFC 9591 Appendix E.5's secp256k1 binding-factor
vector.

---

## Verification

Command: `python -m pytest tests/ -q`  
Result: **42 passed in 12.49s**.

---

## Remaining Limitations

- FROST signing calls Node objects directly in this shared-memory simulator;
  nonce commitments and signature shares are not yet carried over the TCP
  protocol. The Coordinator is not passed secret scalars.
- Individual signature-share verification and the reusable aggregation and
  verifier modules are Phase 5 work. This phase checks the final aggregate
  signature before returning it.
- The elliptic-curve operations are pure Python and are not constant-time.
- Benchmark modules still use the older simplified signing helper API and
  require updates in the benchmark phase.
- The implementation follows RFC 9591's secp256k1/SHA-256 ciphersuite
  primitives and equations, but deployment security still requires an
  authenticated channel, robust process isolation, and side-channel-resistant
  cryptographic operations.

Phase 4's node-local FROST signing path is implemented and mathematically
verified. Phase 5 is next.
