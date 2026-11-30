# Fault-Tolerant DKG and Threshold Signatures

A coursework prototype for generating a shared secp256k1 signing key across multiple nodes, then signing messages with the FROST threshold Schnorr protocol. It combines Shamir polynomial shares, Feldman verifiable secret sharing (VSS), TCP node communication, FROST signing, fault demonstrations, benchmarks, and an optional React dashboard.

The default demo uses **5 nodes with a signing threshold of 3**. A signing threshold of 3 means any eligible group of 3 or more nodes can sign; fewer than 3 cannot. During DKG, each node contributes a polynomial and keeps its resulting private share locally. The complete private key is never reconstructed for the signing path.

> This is a research and teaching prototype, not a production key custody service. Read [Security model and limits](#security-model-and-limits) before interpreting the demo as a deployment design.

## What is in the repository?

```text
attacks/       Fault and invalid-share demonstrations
benchmarks/    Benchmark runner, JSON results, and generated graphs
dashboard/
  server/      Local Python API package (configuration, state, routes, app)
  client/      React + Vite UI; src/api and src/components hold UI modules
dkg/           Shamir polynomials and distributed key generation
nodes/         Node lifecycle, TCP transport, process workers, TLS support
signatures/    FROST Schnorr signing, partial checks, aggregation, verification
vss/           Feldman commitments and share verification
tests/         Automated protocol, networking, fault, and acceptance tests
paper/         IEEE-format report sources and compiled PDF
context/       Project progress log and archived earlier README
main.py        Interactive CLI entry point
```

### System at a glance

```mermaid
flowchart LR
    User[Operator] --> CLI[Interactive CLI<br/>main.py]
    User --> UI[React dashboard<br/>browser]
    UI --> API[Loopback Python API]
    CLI --> Manager[NodeManager]
    API --> Manager
    Manager --> N1[Node 1<br/>polynomial + share + nonces]
    Manager --> N2[Node 2<br/>polynomial + share + nonces]
    Manager --> N3[Node 3<br/>polynomial + share + nonces]
    Manager --> NN[Nodes 4..n]
    N1 <-->|TCP commitments / shares| N2
    N2 <-->|TCP commitments / shares| N3
    N3 <-->|TCP commitments / shares| NN
    DKG[DKG + Feldman VSS] -. protocol logic .-> Manager
    FROST[FROST signing + verification] -. protocol logic .-> Manager
    Tests[Pytest suite] -. checks .-> DKG
    Tests -. checks .-> FROST
```

The CLI and dashboard are two front ends to local demonstrations. The dashboard backend uses local TCP node listeners for normal DKG and invokes signing through the existing node objects. For an optional isolated-process mutual-TLS demonstration, see [Separate-process TLS demo](#optional-separate-process-mutual-tls-demo).

## Cryptographic workflow

### Distributed key generation and VSS

Every dealer creates a random polynomial, publishes Feldman coefficient commitments, and sends each participant its corresponding private evaluation. Receivers check the evaluation against the public commitments. Valid dealer contributions are aggregated; each node finalizes its own key share, while participants derive the same group public key.

```mermaid
sequenceDiagram
    autonumber
    participant C as Coordinator
    participant A as Node A / dealer
    participant B as Node B
    participant D as Node D
    A->>A: Generate polynomial f_A
    A->>C: Publish coefficient commitments
    A->>B: Send private evaluation f_A(x_B) over TCP
    A->>D: Send private evaluation f_A(x_D) over TCP
    B->>B: Verify evaluation against commitments
    D->>D: Verify evaluation against commitments
    B-->>C: Valid / invalid result
    D-->>C: Valid / invalid result
    C->>C: Qualify valid dealer contributions
    C->>A: Finalize local key share (own contribution)
    C->>B: Finalize local key share
    C->>D: Finalize local key share
    Note over A,D: Each node retains its private share, and no complete private key is assembled.
```

### Threshold signing (FROST Schnorr)

A coordinator chooses enough online participants that hold shares. Each participant creates fresh, one-use hiding and binding nonces locally, publishes only the corresponding commitments, then returns a partial signature. The system checks partials, aggregates a final signature, and verifies it against the group public key.

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant C as Coordinator
    participant P1 as Signer 1
    participant P2 as Signer 2
    participant P3 as Signer 3
    U->>C: Request signature for message m
    C->>C: Select at least k eligible nodes
    C->>P1: Start signing session (m)
    C->>P2: Start signing session (m)
    C->>P3: Start signing session (m)
    P1-->>C: Public hiding + binding commitments
    P2-->>C: Public hiding + binding commitments
    P3-->>C: Public hiding + binding commitments
    C->>C: Build signing package and binding factors
    C->>P1: Signing package
    C->>P2: Signing package
    C->>P3: Signing package
    P1-->>C: Partial signature z1
    P2-->>C: Partial signature z2
    P3-->>C: Partial signature z3
    C->>C: Verify partials and aggregate
    C->>C: Verify final Schnorr signature
    C-->>U: Signature + verification result
    Note over P1,P3: Private shares and nonce scalars remain node-local, and nonce pairs are consumed once.
```

## Prerequisites

- Python 3.10 or newer.
- `pytest` to run the test suite and use the CLI's test menu item.
- Node.js and npm to run or build the dashboard.
- `matplotlib` is optional; benchmarks still run without it, but graph generation is skipped.
- OpenSSL is needed only for the optional TLS certificate helper and related integration tests.

Install Python tooling from the repository root:

```powershell
python -m pip install pytest matplotlib
```

`matplotlib` may be omitted if you do not need benchmark plots. The project has no checked-in Python requirements manifest; the protocol implementation primarily uses the Python standard library.

## Run the CLI

From the repository root:

```powershell
python main.py
```

The default is a **3-of-5** configuration on local TCP ports beginning at 8000. Follow the numbered menu:

1. **Initialize Distributed Network** — start the five local node listeners and peer connections.
2. **Display Node Status** — inspect connectivity and whether each node holds a share.
3. **Execute Distributed Key Generation** — run the polynomial, commitment, share, verification, qualification, and local-share-finalization phases. Record the group public key.
4. **Verify Distributed Shares** — inspect the VSS verification/ejection status from the completed DKG.
5. **Request Threshold Signature** — enter a message (press Enter to use the sample). The CLI runs FROST signing with eligible nodes.
6. **Verify Digital Signature** — verify the most recent signature; optionally confirm that changing the message makes verification fail.
7. **Simulate Byzantine Attack** — choose invalid-share or corrupted-partial-signature demonstration.
8. **Simulate Node Failure** — disconnect a node by ID or enter `R` to reconnect all nodes. For 3-of-5, signing can proceed with at least three eligible nodes.
9. **Run Automated Tests** — invoke pytest from the CLI.
10. **Run Performance Benchmarks** — run scaling and availability measurements.
0. **Exit** — stop the node listeners cleanly.

A typical first run is **1 → 3 → 4 → 5 → 6 → 0**. Option 3 initializes the network automatically if needed, but doing option 1 explicitly makes the setup visible. Complete DKG again after changing node configuration or starting a fresh CLI session; shares are in memory and do not persist across process exit.

Run the test suite directly from a terminal (recommended when collecting a clear test result):

```powershell
python -m pytest tests/ -q
```

Run benchmarks independently:

```powershell
python benchmarks/run_benchmarks.py
```

Results are written to `benchmarks/benchmark_results.json`; plots are generated when matplotlib is installed. Benchmark results are research measurements for this implementation and machine, not universal performance guarantees.

## Run and verify the React dashboard

Run the API and frontend in **two terminals**, both opened at the repository root initially.

**Terminal 1 — Python API:**

```powershell
python -m dashboard.server
```

The API listens only on `127.0.0.1:8765`.

**Terminal 2 — React development server:**

```powershell
cd dashboard/client
npm install
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173). The Vite development server forwards `/api` requests to the local API.

### Dashboard check list

1. Confirm the API responds. From a third PowerShell terminal at the repository root:

   ```powershell
   Invoke-RestMethod http://127.0.0.1:8765/api/state | ConvertTo-Json -Depth 5
   ```

   A healthy API returns JSON containing `clusterRunning`, `config`, `nodes`, `dkg`, `job`, and `events`. Initially `clusterRunning` is `false`.

2. Confirm the browser page loads and the **Backend not connected** banner is absent. If the banner remains, check that both terminals are still running and refresh the page.
3. Use the left-side controls to start a 5-node cluster with threshold 3. The network panel should show five online nodes.
4. Run **DKG ceremony**. Wait for the job state to finish; the view should show a generated public key, qualified dealers, and a completed protocol flow.
5. In **Protocol controls**, choose **Sign message**, submit a non-empty message, and wait for completion. The Latest signature panel should display participants and a 65-byte signature marked **Verified**.
6. Select **Verify again**. The activity feed should show successful verification.
7. Optional fault-handling demo: select **Invalid share**, choose two different online nodes, and run it. The receiver rejects the corrupted share and the dealer is marked ejected; DKG should still complete if enough valid contributors remain. A fresh DKG clears the previous signature.
8. Take nodes offline and observe the threshold readiness meter. Signing should be unavailable below threshold and become available when enough online nodes with shares are restored.
9. Stop the cluster from the sidebar, then stop both terminal processes with Ctrl+C.

Build the production frontend to check its modules compile:

```powershell
cd dashboard/client
npm run build
```

Generated `node_modules/` and `dist/` files are ignored by Git. The component/source layout is in `dashboard/client/src/`; server modules and the dashboard-specific setup notes are in `dashboard/server/` and `dashboard/README.md`.

## Optional separate-process mutual-TLS demo

The default CLI and dashboard operate the in-process NodeManager simulation, whose node listeners communicate over local TCP. For a stronger deployment demonstration, the repository also supports separate node worker processes communicating over mutual TLS.

Generate local development certificates (requires OpenSSL):

```powershell
python -m nodes.dev_pki --output-dir .\certs\local-dev
```

Then run a one-shot DKG and signing session:

```powershell
python -m nodes.secure_cluster `
  --ca .\certs\local-dev\ca.crt `
  --controller-cert .\certs\local-dev\controller.crt `
  --controller-key .\certs\local-dev\controller.key `
  --node-cert-dir .\certs\local-dev `
  --message "Authorize transaction 1042"
```

The certificate directory contains `node-1.crt`/`node-1.key` through `node-5.crt`/`node-5.key`. The demo stops the workers at exit, so key shares are lost. Generated development keys are unencrypted and for local testing only.

## Security model and limits

- Feldman VSS verifies shares against public commitments; it is **not hiding**. The prototype's security claims follow that construction and its assumptions.
- The DKG/FROST design keeps private shares and FROST nonce scalars within node objects/processes. The local dashboard and ordinary CLI are for demonstrations; do not expose the dashboard API beyond loopback.
- Invalid-share detection and ejection are coordinator decisions based on local share verification. The project does not implement authenticated evidence consensus or agreement between independent controllers.
- A missing or offline participant is treated as unavailable, not automatically as malicious. Byzantine tolerance depends on enough qualified, online participants remaining for the configured threshold.
- The mutual-TLS path protects transport between the configured processes, but does not implement managed certificate rotation/revocation, encrypted-at-rest shares, persistent custody, or controller consensus.
- This repository is not a production custody system and has not been independently audited.

## Research report and project context

The IEEE-format report is available as:

- [`paper/research_paper.pdf`](paper/research_paper.pdf) — compiled paper.
- [`paper/research_paper.md`](paper/research_paper.md) — Markdown source.
- [`paper/research_paper.tex`](paper/research_paper.tex) — IEEEtran LaTeX source.

For implementation history, milestones, and the archived earlier README, see [`context/INDEX.md`](context/INDEX.md) and [`context/README.md`](context/README.md).
