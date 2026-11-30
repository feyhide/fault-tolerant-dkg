# A Prototype for Distributed Key Generation and FROST Threshold Signatures

**Track:** D — Fault-Tolerant Distributed Key Generation & Threshold Signatures  
**Implementation:** Python, secp256k1, 3-of-5 canonical configuration
**Evaluation date:** 2026-11-30

## Abstract

This report describes a Python prototype combining distributed key generation (DKG), Feldman verifiable secret sharing (VSS), and two-round FROST signatures over secp256k1. Nodes retain their own DKG shares and FROST nonce scalars; the coordinator receives public commitments and signature shares, never the reconstructed group secret. The repository now includes an optional separate-process mode with mutual TLS for DKG and FROST, alongside the in-process simulation mode. The benchmarked DKG and signing measurements use in-process node objects and therefore characterize local Python execution, not network latency. Invalid VSS shares and invalid FROST partials are rejected. This prototype does not implement authenticated evidence consensus or a production Byzantine agreement protocol. Reproducible benchmark results and their measurement scope are recorded in `benchmarks/benchmark_results.json`.

## 1. Scope and Contributions

The implementation provides: (1) polynomial-based DKG where each node is a dealer and receiver; (2) Feldman EC commitments and share checks; (3) node-local FROST nonces and secret shares, partial-share verification, verified aggregation, and final Schnorr verification; (4) simulation of invalid shares, invalid signatures, and availability changes; and (5) an optional controller and worker process mode that runs DKG and FROST requests over mutual TLS.

The benchmark and default simulation paths use a shared Python process. The separate-process mode starts one worker process per node, authenticates node identities using CA-signed certificate common names, and encrypts controller RPC plus peer DKG messages with mutually authenticated TLS 1.2 or newer. FROST commitments and partials cross the TLS RPC boundary; secret shares and nonce scalars stay inside the node process. The secure demo is one-shot and keeps shares only in worker memory. The repository does not provide certificate issuance/rotation, durable key storage, process sandboxing, or constant-time curve arithmetic. The legacy in-process mode remains available for tests and simulation. Feldman commitments are verifiable but not hiding.

## 2. Cryptographic Construction

Let `n_q` denote the order of the secp256k1 base point `G`; let `p_curve` denote the secp256k1 coordinate-field prime. Scalars and polynomial arithmetic use `Z_n_q`, not the coordinate field. Points are written additively.

For threshold `k`, dealer `i` samples a degree-`k-1` polynomial over `Z_n_q`,

\[
f_i(x)=\sum_{r=0}^{k-1}a_{i,r}x^r \pmod {n_q}.
\]

It publishes Feldman commitments `C_{i,r}=a_{i,r}G` and sends share `s_{i,j}=f_i(j)` to participant `j`. A receiver verifies

\[
s_{i,j}G=\sum_{r=0}^{k-1}j^r C_{i,r}.
\]

For the qualified dealer set `Q`, node `j` stores `x_j=\sum_{i\in Q}s_{i,j} \bmod n_q`; the collective public key is `Y=\sum_{i\in Q}C_{i,0}`. The complete scalar `\sum_i a_{i,0}` is not constructed by the production DKG path. Public DKG results contain the group key and public key share, not private key material.

The FROST signing path follows [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html), ciphersuite FROST(secp256k1, SHA-256). Each selected signer creates fresh hiding and binding nonces `(d_i,e_i)` and publishes `(D_i,E_i)=(d_iG,e_iG)`. Given binding factor `rho_i`, the group commitment is

\[
R=\sum_{i\in S}(D_i+\rho_iE_i).
\]

With RFC challenge `c` and interpolation coefficient `lambda_i`, signer `i` returns

\[
z_i=d_i+\rho_i e_i+\lambda_i c x_i \pmod {n_q}.
\]

The verifier checks `z_iG=D_i+rho_i E_i+lambda_i cY_i`; the aggregator verifies every share and the final Schnorr equation `zG=R+cY`. A node consumes its local nonce pair once per signing session. This is in-memory reuse protection; it is not durable across process loss or state rollback.

### Correctness arguments

Feldman verification is complete for an honestly generated share: substituting the polynomial evaluation gives `s_{i,j}G=(\sum_r a_{i,r}j^r)G=\sum_r j^r(a_{i,r}G)=\sum_r j^rC_{i,r}`. Conversely, if a different scalar `s'` passes against the same commitments, `(s'-f_i(j))G=O`; because `G` has prime order `n_q`, this implies `s'=f_i(j) mod n_q`. For a share held by an honest receiver, a failed equation is attributable to the dealer relative to its published commitment set. A missing message provides no such evidence and is classified as an availability failure.

For FROST, summing valid partial equations gives `zG=\sum_i(D_i+\rho_iE_i)+c\sum_i\lambda_iY_i=R+cY`. The public shares `Y_i` are evaluations of the aggregate degree-`k-1` public polynomial. Lagrange interpolation at zero gives `\sum_i\lambda_iY_i=Y`; hence the aggregate satisfies Schnorr verification. The implementation verifies each partial before summing, so an invalid contribution cannot cancel another contribution and pass aggregation.

### Protocol and adversary model

Each DKG run coordinates six phases: nodes create private degree-`k-1` polynomials, publish coefficient commitments, send private evaluations to peers, verify received shares locally, form a qualified dealer set, then sum qualified shares locally. The coordinator stores public commitments and verification outcomes; each node retains its scalar shares and final key share. Finalization never reconstructs the master scalar.

The prototype models unavailable nodes separately from nodes that provide inconsistent DKG data or invalid FROST partials. Offline processes and undelivered messages reduce the available set but do not prove malicious intent. A present share that fails its EC equation, malformed public commitments, and a partial that fails its share equation are detectable faults. In process mode, the result crosses authenticated TLS; a complete adversarial protocol would also need signed evidence, independent evidence validation, and agreed broadcast and finalization of ejections. Those mechanisms are outside this implementation, so DKG ejection is a coordinator policy rather than full Byzantine consensus.

Liveness is limited to the case where at least `k` online participants retain compatible shares and communicate successfully. The implementation does not guarantee termination under asynchronous delivery, arbitrary message scheduling, or collusion. Mutual TLS authenticates enrolled endpoints and protects messages in transit; it does not make an enrolled node honest or ensure multiple controllers agree on an ejection decision.

## 3. Fault Handling and Limits

The configured threshold determines the availability rule: signing needs at least `k` online nodes with initialized shares. A 3-of-5 deployment can therefore sign with up to two unavailable participants, assuming the remaining participants hold compatible DKG state. This counting argument does not establish asynchronous Byzantine consensus or guarantee progress under arbitrary malicious behavior.

Feldman verification rejects a share that does not match its dealer's public commitments. During DKG, a present but invalid share causes the coordinator to eject that dealer synchronously during verification and exclude it from the qualified set. A missing share instead marks the dealer unavailable for this round without claiming malicious intent. FROST verification rejects an invalid partial share and aggregation aborts if any supplied contribution fails; changing the signer set requires a fresh round because the signing package binds the participants and commitments. The implementation has no network-wide consensus or authenticated evidence broadcast for synchronizing ejections across independent controllers; in multi-process mode the coordinator trusts authenticated worker verification responses.

These limitations mean the system should not be treated as production key custody or a complete BFT protocol. Mutual TLS authenticates participating certificates and protects the transport but does not add distributed consensus, certificate revocation, durable key storage, or a hardened cryptographic implementation.

## 4. Benchmark Method

The benchmark suite was run with Windows 10 (AMD64), CPython 3.14.7, on 2026-11-30. The benchmark runner reports one host's local measurements; CPU model, power profile, and operating-system scheduling were not controlled or recorded. No cross-machine or TCP latency was measured. DKG timings use direct in-process protocol methods and exclude node startup. Signing timings use DKG-created shares and production `ThresholdSchnorr.execute_signing`; verification timing is a separate final-signature verification. Availability timing measures signing or below-threshold rejection after the same in-process DKG setup. Byzantine detection timing measures production partial-share verification after injecting corrupted public scalar shares; fresh-round success uses only the remaining honest node objects. Separate-process mTLS DKG and FROST are covered by an integration test, not by these timing measurements.

Communication fields are estimates, not captured traffic. DKG counts model one directed commitment delivery and one directed share delivery for each ordered pair of distinct nodes (`2n(n-1)`). DKG payload estimates count a 32-byte scalar share and `k` compressed 33-byte commitment points per pair, omitting identifiers, JSON, framing, acknowledgments, and transport headers. FROST counts use a coordinator model with `3p+1` logical messages. Estimated bytes count `p` 66-byte commitment submissions, `p` deliveries of the complete `p`-signer commitment package, `p` 32-byte partials, and one 65-byte final signature. The current FROST implementation does not transmit these messages over TCP.

Under this model, DKG uses `2n(n-1)=O(n^2)` logical messages and approximately `n(n-1)(32+33k)=O(n^2k)` payload bytes. FROST uses `3p+1=O(p)` coordinator messages, while distributing a full commitment package contributes `66p^2` bytes; its modeled payload is therefore `O(p^2)`. These bounds describe logical deliveries and exclude transport and cryptographic proof overhead.

| Protocol | Estimated logical messages | Estimated payload bytes |
|---|---:|---:|
| DKG | `2n(n-1)` | `n(n-1)(32+33k)` |
| FROST | `3p+1` | `66p^2+98p+65` |

Each latency result is the arithmetic mean over the listed independent trials; DKG additionally reports sample standard deviation. The full raw output, including all trial counts, machine metadata, and measurement notes, is in `benchmarks/benchmark_results.json`.

## 5. Results

### DKG scaling

| Nodes `n` | Threshold `k` | Mean (ms) | Sample SD (ms) | Estimated messages | Estimated payload bytes | Trials |
|---:|---:|---:|---:|---:|---:|---:|
| 3 | 2 | 50.356 | 5.962 | 12 | 588 | 5 |
| 5 | 3 | 132.639 | 17.320 | 40 | 2,620 | 5 |
| 7 | 4 | 264.634 | 54.707 | 84 | 6,888 | 5 |
| 9 | 5 | 408.388 | 14.276 | 144 | 14,184 | 5 |

The time grows with the participant count in this local Python run. These results do not measure network scaling.

![In-process DKG timing by node count](../benchmarks/dkg_node_scaling.png)

### FROST signing by participant threshold

Each configuration uses seven DKG participants and sets both DKG and FROST threshold to the listed `p`; the signing coordinator selects `p` participants. Each result covers 10 valid rounds. Timings exclude DKG setup.

| Signers / threshold `p` | Mean FROST round (ms) | Final verification (ms) | Estimated messages | Estimated payload bytes | Trials |
|---:|---:|---:|---:|---:|---:|
| 3 | 109.709 | 5.295 | 10 | 953 | 10 |
| 4 | 172.237 | 5.163 | 13 | 1,513 | 10 |
| 5 | 224.572 | 4.871 | 16 | 2,205 | 10 |
| 6 | 304.562 | 5.054 | 19 | 3,029 | 10 |
| 7 | 396.957 | 5.216 | 22 | 3,985 | 10 |

![FROST timing by participant threshold](../benchmarks/signing_participant_scaling.png)

![Estimated FROST coordinator payload model](../benchmarks/communication_overhead.png)

### Fault injection and availability

| Injected invalid shares `B` | Honest nodes | Fresh-round signing success | Mean detection (ms) | Trials |
|---:|---:|---:|---:|---:|
| 0 | 5 | 100% | 46.3270 | 20 |
| 1 | 4 | 100% | 46.2632 | 20 |
| 2 | 3 | 100% | 46.3194 | 20 |
| 3 | 2 | 0% | 44.1217 | 20 |

The fault experiment corrupts scalar shares after honest FROST rounds, checks that the production verifier rejects exactly those shares, then starts a fresh round using the honest subset if it meets threshold. It measures rejection and threshold availability, not a real malicious process, network attribution, or ejection consensus.

| Online nodes | Signing success | Mean attempt time (ms) | Trials |
|---:|---:|---:|---:|
| 1 | 0% | 0.1364 | 20 |
| 2 | 0% | 0.1304 | 20 |
| 3 | 100% | 112.0097 | 20 |
| 4 | 100% | 109.7741 | 20 |
| 5 | 100% | 107.9256 | 20 |

![Fresh-round signing success under injected faults](../benchmarks/byzantine_success_rate.png)

![Signing success by online participant count](../benchmarks/availability_success_rate.png)

![Signing success by online participant count](../benchmarks/availability_success_rate.png)

## 6. Conclusion

The repository demonstrates DKG, Feldman share verification, node-local FROST signing, verified aggregation, final signature verification, threshold-based availability, and an optional separate-process mTLS mode. The refreshed measurements show substantially higher local execution times than prior values because they use secp256k1 operations and the production FROST path. Communication figures are explicitly modeled estimates. Distributed Byzantine agreement, durable nonce/key state, certificate lifecycle management, process sandboxing, and constant-time cryptography remain future work.

## References

1. A. Shamir, “How to share a secret,” *Communications of the ACM*, vol. 22, no. 11, pp. 612–613, 1979.
2. P. Feldman, “A practical scheme for non-interactive verifiable secret sharing,” in *FOCS*, 1987, pp. 427–438.
3. T. P. Pedersen, “Non-interactive and information-theoretic secure verifiable secret-sharing,” in *CRYPTO ’91*, 1991, pp. 129–140.
4. R. Gennaro, S. Jarecki, H. Krawczyk, and T. Rabin, “Secure distributed key generation for discrete-log based cryptosystems,” in *EUROCRYPT ’99*, 1999, pp. 295–310.
5. C. P. Schnorr, “Efficient signature generation by smart cards,” *Journal of Cryptology*, vol. 4, pp. 161–174, 1991.
6. D. Connolly, C. Komlo, I. Goldberg, and C. A. Wood, [“Two-Round Flexible Round-Optimized Schnorr Threshold (FROST) Signatures,” RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html), IETF, 2024.
