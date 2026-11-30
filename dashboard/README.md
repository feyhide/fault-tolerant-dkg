# React DKG Dashboard

The dashboard provides a browser interface for operating and observing the local 3-of-5 DKG/FROST demonstration. The Python API is implemented with the standard library; the frontend uses React and Vite.

## Run locally

Use two terminals from the repository root.

Terminal 1 starts the API:

```powershell
python -m dashboard.server
```

Terminal 2 starts the frontend:

```powershell
cd dashboard/client
npm install
npm run dev
```

Open `http://127.0.0.1:5173`. Stop each process with Ctrl+C.

The backend is organized as a Python package under `dashboard/server/`: `config.py` holds shared settings, `state.py` owns demo state and protocol orchestration, `routes.py` defines API endpoints, and `app.py` starts the HTTP server. The React source is under `dashboard/client/src/`, with reusable UI components in `src/components/` and API helpers in `src/api/`.

## API routes

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/state` | Read cluster, DKG, signing, job, and event state |
| `GET` | `/api/benchmarks` | Read stored benchmark results |
| `POST` | `/api/cluster/start` | Start a configured local cluster |
| `POST` | `/api/cluster/stop` | Stop the cluster and clear in-memory demo state |
| `POST` | `/api/node/status` | Change one node's online/offline state |
| `POST` | `/api/dkg/run` | Start normal DKG |
| `POST` | `/api/dkg/attack` | Start the invalid-share demonstration |
| `POST` | `/api/sign` | Start a FROST signing session |
| `POST` | `/api/verify` | Verify the latest signature |

The state-changing routes require `POST`. Opening one directly in a browser address bar sends `GET`; the API responds with `405 Method Not Allowed`. Use the dashboard controls or send the documented method from an API client.

## Dashboard controls

- Configure and start or stop a local cluster, and change individual node availability.
- Run DKG and inspect its phases, contributor count, and resulting public key.
- Demonstrate invalid-share detection and coordinator ejection, then observe the available signing threshold.
- Sign a message with eligible nodes, inspect the public signature, and verify it.
- View bundled benchmark charts and recent operation events.

## Scope and security notes

The API binds to loopback (`127.0.0.1`) and the dashboard is intended for local coursework demonstrations. Normal DKG messages use the project's local TCP node transport. The attack demonstration simulates an invalid share in-process. FROST signing uses the existing `Node` objects, keeping private shares and nonce scalars within those objects.

This is a visualization/control surface, not a production network controller. It does not provide authenticated agreement among independent controllers, and local TCP mode is not a substitute for the separate-process mutual-TLS demo documented in the root README. Do not expose the API to an untrusted network.
