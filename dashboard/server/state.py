"""In-memory dashboard state and DKG/FROST orchestration."""
from __future__ import annotations

import socket
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Callable

from dkg.key_generation import DistributedKeyGeneration
from nodes.node import NodeStatus
from nodes.node_manager import NodeManager
from signatures.threshold_signing import ThresholdSchnorr
from .config import HOST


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
