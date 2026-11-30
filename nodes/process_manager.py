"""Controller for independently running node worker processes."""

import base64
import os
import subprocess
import sys
import time
from typing import Dict, List, Optional

from nodes.node import NodeConfig, NodeStatus
from nodes.node_manager import NodeManager
from nodes.rpc_client import NodeRPCClient
from nodes.secure_transport import TLSIdentity


class NodeProcessProxy:
    """Small Node-compatible facade whose methods cross mutual TLS RPC."""

    def __init__(self, config: NodeConfig, client: NodeRPCClient):
        self.config = config
        self._client = client
        self.process: Optional[subprocess.Popen] = None
        self.public_key: Optional[str] = None
        self.public_key_share: Optional[str] = None

    def _call(self, method: str, **params):
        return self._client.call(method, params)

    def get_status(self) -> NodeStatus:
        return NodeStatus(self._call("get_status"))

    def set_status(self, status: NodeStatus) -> None:
        self._call("set_status", status=status.value)

    def has_private_key_share(self) -> bool:
        return bool(self._call("has_private_key_share"))

    def add_peer(self, node_id: int, host: str, port: int) -> None:
        self._call("add_peer", node_id=node_id, host=host, port=port)

    def dkg_generate_polynomial(self, threshold: int, total_nodes: int, prime: int):
        return self._call(
            "dkg_generate_polynomial", threshold=threshold,
            total_nodes=total_nodes, prime=prime,
        )

    def dkg_generate_commitments(self):
        return self._call("dkg_generate_commitments")

    def broadcast_commitment_tcp(self, commitments: list):
        return {int(pid): ok for pid, ok in self._call(
            "broadcast_commitment_tcp", commitments=commitments
        ).items()}

    def dkg_distribute_shares_tcp(self, receiver_node_ids: list):
        return {int(pid): ok for pid, ok in self._call(
            "dkg_distribute_shares_tcp", receiver_node_ids=receiver_node_ids
        ).items()}

    def dkg_verify_received_shares(
        self, expected_dealers: list, commitments_by_dealer: dict,
        threshold: int, prime: int,
    ):
        result = self._call(
            "dkg_verify_received_shares",
            expected_dealers=expected_dealers,
            commitments_by_dealer=commitments_by_dealer,
            threshold=threshold,
            prime=prime,
        )
        return {int(pid): tuple(value) for pid, value in result.items()}

    def dkg_finalize_keys(self, valid_contributors: list,
                          commitments_by_dealer: dict, prime: int):
        result = self._call(
            "dkg_finalize_keys", valid_contributors=valid_contributors,
            commitments_by_dealer=commitments_by_dealer, prime=prime,
        )
        self.public_key, self.public_key_share = result
        return self.public_key, self.public_key_share

    def frost_commit(self, session_id: str):
        return tuple(self._call("frost_commit", session_id=session_id))

    def frost_sign_share(self, session_id: str, message: bytes,
                         collective_public_key: str, commitment_list: dict,
                         threshold: int):
        return self._call(
            "frost_sign_share",
            session_id=session_id,
            message_b64=base64.b64encode(message).decode("ascii"),
            collective_public_key=collective_public_key,
            commitment_list=commitment_list,
            threshold=threshold,
        )

    def frost_abort(self, session_id: str):
        return self._call("frost_abort", session_id=session_id)


class NodeProcessManager(NodeManager):
    """Start nodes as processes and expose only their public RPC facade."""

    def __init__(
        self,
        total_nodes: int,
        threshold: int,
        controller_identity: TLSIdentity,
        node_identities: Dict[int, TLSIdentity],
        host: str = "127.0.0.1",
        base_port: int = 8000,
        startup_timeout: float = 15.0,
    ):
        super().__init__(total_nodes, threshold, host, base_port)
        if set(node_identities) != set(range(1, total_nodes + 1)):
            raise ValueError("A unique TLS identity is required for every node")
        controller_identity.validate()
        for identity in node_identities.values():
            identity.validate()
        self.controller_identity = controller_identity
        self.node_identities = node_identities
        self.startup_timeout = startup_timeout

    def create_nodes(self):
        for node_id in range(1, self.total_nodes + 1):
            config = NodeConfig(
                node_id=node_id,
                host=self.host,
                port=self.base_port + node_id - 1,
                total_nodes=self.total_nodes,
                threshold=self.threshold,
            )
            self.nodes[node_id] = NodeProcessProxy(
                config,
                NodeRPCClient(node_id, self.host, config.port, self.controller_identity),
            )
        return self.nodes

    def start_all_nodes(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        try:
            for node_id, proxy in self.nodes.items():
                identity = self.node_identities[node_id]
                args = [
                    sys.executable, "-m", "nodes.worker",
                    "--node-id", str(node_id),
                    "--total-nodes", str(self.total_nodes),
                    "--threshold", str(self.threshold),
                    "--host", self.host,
                    "--port", str(proxy.config.port),
                    "--certificate", identity.certificate_file,
                    "--private-key", identity.private_key_file,
                    "--ca", identity.ca_file,
                ]
                proxy.process = subprocess.Popen(args, cwd=root)
            deadline = time.monotonic() + self.startup_timeout
            pending = set(self.nodes)
            last_errors = {}
            while pending and time.monotonic() < deadline:
                for node_id in list(pending):
                    proxy = self.nodes[node_id]
                    if proxy.process.poll() is not None:
                        raise RuntimeError(f"Node process {node_id} exited during startup")
                    try:
                        proxy.get_status()
                        pending.remove(node_id)
                    except (OSError, TimeoutError, ConnectionError, RuntimeError) as exc:
                        last_errors[node_id] = f"{type(exc).__name__}: {exc}"
                if pending:
                    time.sleep(0.1)
            if pending:
                details = {node_id: last_errors.get(node_id, "no response") for node_id in sorted(pending)}
                raise TimeoutError(
                    f"Node processes did not become ready: {details}"
                )
            return {node_id: proxy.config.port for node_id, proxy in self.nodes.items()}
        except Exception:
            self.stop_all_nodes()
            raise

    def setup_peer_connections(self):
        for node_id, node in self.nodes.items():
            for peer_id, peer in self.nodes.items():
                if peer_id != node_id:
                    node.add_peer(peer_id, peer.config.host, peer.config.port)

    def stop_all_nodes(self):
        processes = [node.process for node in self.nodes.values() if node.process]
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
