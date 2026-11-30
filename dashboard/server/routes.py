"""HTTP request handlers for dashboard API endpoints."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse

from nodes.node import NodeStatus
from .config import ALLOWED_ORIGINS, ROOT
from .state import STATE


class Handler(BaseHTTPRequestHandler):
    server_version = "FaultTolerantDKGDashboard/1.0"

    def log_message(self, *_args) -> None:
        return

    def _json(self, status: int, payload: dict, extra_headers: dict | None = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        origin = self.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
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
        elif path in {
            "/api/cluster/start",
            "/api/cluster/stop",
            "/api/node/status",
            "/api/dkg/run",
            "/api/dkg/attack",
            "/api/sign",
            "/api/verify",
        }:
            self._json(405, {"error": "Method not allowed. Use POST for this endpoint."}, {"Allow": "POST"})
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

