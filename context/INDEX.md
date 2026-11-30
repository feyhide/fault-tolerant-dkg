# Project Context Index — Fault-Tolerant DKG & Threshold Signatures
**Project:** `C:\Users\DELL\fahad\fault-tolerant-dkg`
**Configuration:** 3-of-5 threshold (threshold=3, total_nodes=5), secp256k1

> This folder is the authoritative progress log for AI agents picking up this project.  
> Read the latest phase file before doing any work. Each file is named  
> `phase<N>_completion_<ISO8601timestamp>.md`.

---

## Phase Completion Log

| Phase | Topic | File | Status |
|-------|-------|------|--------|
| 1 | Mathematical Foundation & DKG | [phase1_completion_20261125T154657.md](phase1_completion_20261125T154657.md) | ✅ Reverified |
| 2 | TCP Networking — framing + DKG over TCP | [phase2_completion_20261125T152427.md](phase2_completion_20261125T152427.md) | ✅ Done |
| 3 | VSS — real EC Feldman verification | [phase3_completion_20261125T155639.md](phase3_completion_20261125T155639.md) | ✅ Done |
| 4 | Threshold Schnorr / FROST signing | [phase4_completion_20261125T161033.md](phase4_completion_20261125T161033.md) | ✅ Done |
| 5 | Partial signature verification & aggregation | [phase5_completion_20261125T161940.md](phase5_completion_20261125T161940.md) | ✅ Done |
| 6 | Byzantine fault detection | [phase6_completion_20261130T115607.md](phase6_completion_20261130T115607.md) | ✅ Done (simulated status handling; see limits) |
| 8 | Benchmarks & research paper accuracy | [phase8_completion_20261130T121325.md](phase8_completion_20261130T121325.md) | ✅ Done |
| 10 | Separate-process DKG/FROST over mutual TLS | [phase10_completion_20261130T124122.md](phase10_completion_20261130T124122.md) | ✅ Implemented; integration verified |
| 11 | Track D acceptance audit and IEEE report completion | [phase11_completion_20261130T130443.md](phase11_completion_20261130T130443.md) | ✅ Complete; 49 tests pass; 4-page PDF compiled |
| 12 | React DKG control dashboard | [phase12_completion_20261130T133500.md](phase12_completion_20261130T133500.md) | ✅ Complete; build and local protocol flow verified |
| 13 | Dashboard acceptance run and responsive Fault Lab fix | [phase13_completion_20261130T161326.md](phase13_completion_20261130T161326.md) | ✅ Dashboard flows verified; React build passes |

---

## Quick-Start for a New Agent

1. Read `README.md` in the project root for the overall architecture.
2. Read the **latest** completion file in this folder (highest phase number / latest timestamp), currently Phase 13.
3. Run `python -m pytest tests/ -v` — all tests from completed phases must still pass before touching anything.
4. Keep changes within the active phase and its explicit dependencies.
5. After finishing a phase, write a new `phase<N>_completion_<ISO8601timestamp>.md` here and update this index.

---

## Invariants That Must Never Break

- `FIELD_PRIME == SECP256K1_N` (group order n, not base field p)
- `DKGResult` contains zero private key material
- `Node.__dkg_*` attributes are name-mangled (not externally accessible)
- Master secret `Σ a_{i,0}` is never computed or stored anywhere in production code
- All tests for completed phases pass after every change (49 currently)
