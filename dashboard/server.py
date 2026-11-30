"""Loopback-only API for the React DKG/FROST demonstration dashboard."""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dkg.key_generation import DistributedKeyGeneration
from nodes.node import NodeStatus
from nodes.node_manager import NodeManager
from signatures.threshold_signing import ThresholdSchnorr

HOST = "127.0.0.1"
PORT = 8765
ALLOWED_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}


class DashboardState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.operation_lock = threading.Lock()
        self.manager: NodeManager | None = None
        self.dkg: DistributedKeyGeneration | None = None
        self.results = {}
        self.collective_public_key: str | None = None
        self.signature = None
        self.signed_message: str | None = None
        self.signature_participants: list[int] = []
        self.job = {
            "id": None,
            "name": None,
            "state": "idle",
            "phase": None,
            "error": None,
        }
        self.events = deque(maxlen=60)
        self.add_event("Dashboard API ready on loopback.", "system")

    def add_event(self, message: str, kind: str = "info") -> None:
        with self.lock:
            self.events.appendleft({
                "id": uuid.uuid4().hex,
                "time": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                "message": message,
                "kind": kind,
            })

    def phase(self, job_id: str, label: str, message: str) -> None:
        with self.lock:
            if self.job["id"] == job_id:
                self.job["phase"] = label
        self.add_event(message, "protocol")

    def snapshot(self) -> dict:
        with self.lock:
            manager = self.manager
            dkg = self.dkg
            nodes = []
            if manager:
                for node_id, node in sorted(manager.get_all_nodes().items()):
                    ejected = bool(dkg and node_id in dkg.vss_verifier.get_ejected_nodes())
                    nodes.append({
                        "id": node_id,
                        "status": node.get_status().value,
                        "port": node.config.port,
                        "hasShare": node.has_private_key_share(),
                        "publicKeyShare": node.public_key_share,
                        "ejected": ejected,
                    })
            online = sum(node["status"] == NodeStatus.ONLINE.value for node in nodes)
            available_signers = sum(
                node["status"] == NodeStatus.ONLINE.value and node["hasShare"]
                for node in nodes
            )
            return {
                "config": {
                    "totalNodes": manager.total_nodes if manager else 5,
                    "threshold": manager.threshold if manager else 3,
                },
                "clusterRunning": manager is not None,
                "onlineNodes": online,
                "availableSigners": available_signers,
                "canSign": bool(manager and available_signers >= manager.threshold
                                 and self.collective_public_key),
                "nodes": nodes,
                "dkg": {
                    "complete": bool(dkg and dkg.dkg_complete and self.results),
                    "publicKey": self.collective_public_key,
                    "contributors": list(dkg.valid_contributors) if dkg else [],
                    "ejected": sorted(dkg.vss_verifier.get_ejected_nodes()) if dkg else [],
                    "unavailable": sorted(dkg.vss_verifier.get_offline_nodes()) if dkg else [],
                },
                "signature": ({
                    "message": self.signed_message,
                    "encoded": self.signature.to_bytes().hex(),
                    "participants": self.signature_participants,
                    "valid": bool(manager and self.collective_public_key and self.signed_message is not None
                                  and ThresholdSchnorr(manager.threshold, manager.total_nodes).verify_signature(
                                      self.signature, self.signed_message, self.collective_public_key)),
                } if self.signature else None),
                "job": dict(self.job),
                "events": list(self.events),
            }

    def _find_base_port(self, count: int) -> int:
        for base in range(18000, 58000 - count):
            sockets = []
            try:
                for port in range(base, base + count):
                    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    probe.bind((HOST, port))
                    sockets.append(probe)
                return base
            except OSError:
                continue
            finally:
                for probe in sockets:
                    probe.close()
        raise RuntimeError("Could not find a free local port range for the demo nodes")

    def start_cluster(self, total_nodes: int, threshold: int) -> None:
        if not 2 <= total_nodes <= 10:
            raise ValueError("Choose between 2 and 10 nodes for the local demo")
        if not 2 <= threshold <= total_nodes:
            raise ValueError("Threshold must be between 2 and the node count")
        with self.operation_lock:
            with self.lock:
                if self.manager:
                    raise ValueError("Stop the current cluster before changing its configuration")
            manager = NodeManager(
                total_nodes=total_nodes,
                threshold=threshold,
                host=HOST,
                base_port=self._find_base_port(total_nodes),
            )
            manager.create_nodes()
            for node in manager.get_all_nodes().values():
                node.register_dkg_handlers()
            try:
                manager.start_all_nodes()
                manager.setup_peer_connections()
            except Exception:
                manager.stop_all_nodes()
                raise
            with self.lock:
                self.manager = manager
                self.dkg = None
                self.results = {}
                self.collective_public_key = None
                self.signature = None
                self.signed_message = None
                self.signature_participants = []
            self.add_event(
                f"Started {total_nodes} local TCP nodes with a {threshold}-of-{total_nodes} threshold.",
                "success",
            )

    def stop_cluster(self) -> None:
        with self.operation_lock:
            with self.lock:
                manager = self.manager
                self.manager = None
                self.dkg = None
                self.results = {}
                self.collective_public_key = None
                self.signature = None
                self.signed_message = None
                self.signature_participants = []
            if manager:
                manager.stop_all_nodes()
                self.add_event("Stopped the local node cluster and cleared demo state.", "system")

    def launch(self, name: str, work: Callable[[str], None]) -> str:
        with self.lock:
            if self.job["state"] == "running":
                raise ValueError("Another protocol action is already running")
            job_id = uuid.uuid4().hex
            self.job = {"id": job_id, "name": name, "state": "running", "phase": "Starting", "error": None}
        self.add_event(f"Started {name.lower()}.", "system")

        def run() -> None:
            try:
                with self.operation_lock:
                    work(job_id)
                with self.lock:
                    if self.job["id"] == job_id:
                        self.job.update(state="succeeded", phase=None)
                self.add_event(f"{name} completed successfully.", "success")
            except Exception as exc:
                with self.lock:
                    if self.job["id"] == job_id:
                        self.job.update(state="failed", phase=None, error=str(exc)[:240])
                self.add_event(f"{name} failed: {str(exc)[:180]}", "error")

        threading.Thread(target=run, name=f"dashboard-{name.lower()}", daemon=True).start()
        return job_id

    def run_dkg(self, job_id: str, fault: dict | None = None) -> None:
        with self.lock:
            manager = self.manager
        if not manager:
            raise RuntimeError("Start the node cluster first")

        dkg = DistributedKeyGeneration(manager, manager.threshold, manager.total_nodes)
        with self.lock:
            self.dkg = dkg
            self.results = {}
            self.collective_public_key = None
            self.signature = None
            self.signed_message = None
            self.signature_participants = []

        if fault:
            dealer = int(fault["dealerId"])
            receiver = int(fault["receiverId"])
            if dealer == receiver or not (1 <= dealer <= manager.total_nodes and 1 <= receiver <= manager.total_nodes):
                raise ValueError("Choose two different node IDs from this cluster")
            if (manager.get_node(dealer).get_status() != NodeStatus.ONLINE
                    or manager.get_node(receiver).get_status() != NodeStatus.ONLINE):
                raise ValueError("Dealer and receiver must both be online for the fault-injection run")
            self.phase(job_id, "Creating polynomials", "Each node creates a local DKG polynomial.")
            dkg.generate_polynomials()
            self.phase(job_id, "Publishing commitments", "Nodes publish public Feldman commitments.")
            dkg.generate_commitments()
            self.phase(job_id, "Distributing shares", "Nodes distribute shares for the fault-injection run.")
            dkg.distribute_shares(use_tcp=False)
            manager.get_node(receiver).dkg_receive_share(dealer, 123456789)
            self.add_event(f"Injected an invalid share from node {dealer} to node {receiver}.", "warning")
        else:
            self.phase(job_id, "Generating polynomials", "Nodes create their local DKG polynomials.")
            dkg.generate_polynomials()
            self.phase(job_id, "Broadcasting commitments", "Nodes broadcast Feldman commitments over TCP.")
            dkg._generate_and_broadcast_commitments_tcp()
            self.phase(job_id, "Distributing shares", "Nodes send private shares over TCP.")
            dkg.distribute_shares(use_tcp=True)
            time.sleep(0.3)

        self.phase(job_id, "Verifying shares", "Receivers check each share against Feldman commitments.")
        dkg.verify_shares()
        self.phase(job_id, "Qualifying dealers", "The coordinator excludes invalid or unavailable dealers.")
        if not dkg.aggregate_contributions():
            raise RuntimeError("Fewer than the threshold number of valid DKG contributors remain")
        self.phase(job_id, "Finalizing shares", "Nodes finalize their own key shares locally.")
        results = dkg.calculate_key_shares()
        if len(results) < manager.threshold:
            raise RuntimeError("Not enough nodes finalized key shares")
        with self.lock:
            self.results = results
            self.collective_public_key = next(iter(results.values())).collective_public_key

    def run_signing(self, job_id: str, message: str) -> None:
        with self.lock:
            manager = self.manager
            public_key = self.collective_public_key
        if not manager or not public_key:
            raise RuntimeError("Complete DKG before requesting a signature")
        if not message.strip() or len(message) > 4096:
            raise ValueError("Enter a message between 1 and 4096 characters")
        participants = manager.get_all_nodes()
        signer = ThresholdSchnorr(manager.threshold, manager.total_nodes)
        self.phase(job_id, "FROST round 1", "Online signers create one-use nonce commitments locally.")
        self.phase(job_id, "FROST round 2", "Signers validate the package and return signature shares.")
        signature, partials = signer.execute_signing(message, participants, public_key)
        if not signer.verify_signature(signature, message, public_key):
            raise RuntimeError("Final Schnorr verification failed")
        with self.lock:
            self.signature = signature
            self.signed_message = message
            self.signature_participants = sorted(partials)
        self.add_event("Final Schnorr signature verified against the group public key.", "success")

    def verify_current_signature(self) -> bool:
        with self.lock:
            if not self.manager or not self.collective_public_key or not self.signature or self.signed_message is None:
                raise RuntimeError("Generate a threshold signature first")
            signer = ThresholdSchnorr(self.manager.threshold, self.manager.total_nodes)
            valid = signer.verify_signature(self.signature, self.signed_message, self.collective_public_key)
        self.add_event("Signature verification passed." if valid else "Signature verification failed.",
                       "success" if valid else "error")
        return valid


STATE = DashboardState()


class Handler(BaseHTTPRequestHandler):
    server_version = "FaultTolerantDKGDashboard/1.0"

    def log_message(self, *_args) -> None:
        return

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        origin = self.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 16_384:
            raise ValueError("Request body is too large")
        raw = self.rfile.read(length) if length else b"{}"
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Expected a JSON object")
        return value

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin")
        if origin not in ALLOWED_ORIGINS:
            self._json(403, {"error": "Origin is not allowed"})
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "600")
        self.send_header("Vary", "Origin")
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/state":
            self._json(200, STATE.snapshot())
        elif path == "/api/benchmarks":
            with (ROOT / "benchmarks" / "benchmark_results.json").open(encoding="utf-8") as source:
                self._json(200, json.load(source))
        else:
            self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin not in ALLOWED_ORIGINS:
            self._json(403, {"error": "Origin is not allowed"})
            return
        path = urlparse(self.path).path
        try:
            body = self._body()
            if path == "/api/cluster/start":
                total_nodes = body.get("totalNodes", 5)
                threshold = body.get("threshold", 3)
                if isinstance(total_nodes, bool) or not isinstance(total_nodes, int):
                    raise ValueError("Node count must be an integer")
                if isinstance(threshold, bool) or not isinstance(threshold, int):
                    raise ValueError("Threshold must be an integer")
                STATE.start_cluster(total_nodes, threshold)
                self._json(200, {"state": STATE.snapshot()})
            elif path == "/api/cluster/stop":
                STATE.stop_cluster()
                self._json(200, {"state": STATE.snapshot()})
            elif path == "/api/node/status":
                self._set_node_status(body)
            elif path == "/api/dkg/run":
                job_id = STATE.launch("DKG run", lambda jid: STATE.run_dkg(jid))
                self._json(202, {"jobId": job_id})
            elif path == "/api/dkg/attack":
                fault = {"dealerId": int(body.get("dealerId", 1)), "receiverId": int(body.get("receiverId", 2))}
                job_id = STATE.launch("Fault-injection DKG", lambda jid: STATE.run_dkg(jid, fault))
                self._json(202, {"jobId": job_id})
            elif path == "/api/sign":
                message = body.get("message")
                if not isinstance(message, str):
                    raise ValueError("Message must be text")
                job_id = STATE.launch("FROST signing", lambda jid: STATE.run_signing(jid, message))
                self._json(202, {"jobId": job_id})
            elif path == "/api/verify":
                result = STATE.verify_current_signature()
                self._json(200, {"valid": result})
            else:
                self._json(404, {"error": "Not found"})
        except (ValueError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
            self._json(400, {"error": str(exc)[:240]})
        except Exception as exc:
            self._json(500, {"error": f"Dashboard action failed ({type(exc).__name__})"})

    def _set_node_status(self, body: dict) -> None:
        with STATE.lock:
            manager = STATE.manager
            running = STATE.job["state"] == "running"
        if not manager:
            raise RuntimeError("Start the node cluster first")
        if running:
            raise RuntimeError("Wait for the current protocol operation to finish")
        node_id = int(body.get("nodeId", 0))
        node = manager.get_node(node_id)
        if not node:
            raise ValueError("Unknown node ID")
        desired = body.get("status")
        if desired not in {NodeStatus.ONLINE.value, NodeStatus.OFFLINE.value}:
            raise ValueError("Dashboard control supports online/offline states")
        node.set_status(NodeStatus(desired))
        STATE.add_event(f"Node {node_id} marked {desired}.", "warning" if desired == "offline" else "success")
        self._json(200, {"state": STATE.snapshot()})


def main() -> None:
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    print(f"Dashboard API listening on http://{HOST}:{PORT}")
    print("This local demo binds to loopback and keeps shares/nonces inside node objects.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STATE.stop_cluster()
        httpd.server_close()


if __name__ == "__main__":
    main()
