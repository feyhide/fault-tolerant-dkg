"""
Phase 2 Tests: TCP Networking and DKG-over-TCP

Verifies:
  A. Length-prefix framing correctly sends and receives messages of arbitrary size.
  B. send_message returns True on success and False when the peer is unreachable.
  C. DKG_COMMITMENT messages received via TCP are stored in commitments_received.
  D. DKG_SHARE messages received via TCP are stored in the name-mangled private state.
  E. DKG_SHARE values are never accessible from outside the Node (encapsulation check).
  F. Full DKG via execute_dkg_tcp() produces the same collective public key on all nodes.
  G. TCP path: nodes that miss share delivery (simulated offline) do not finalize.
  H. Message addressed to wrong node is silently dropped (receiver validation).
"""

import struct
import socket
import threading
import time
import pytest

from nodes.node import MAX_FRAME_BYTES, Node, NodeConfig, NodeStatus, _send_framed, _recv_framed
from nodes.node_manager import NodeManager
from dkg.key_generation import DistributedKeyGeneration


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_node(node_id: int, port: int = 0) -> Node:
    cfg = NodeConfig(node_id=node_id, host="127.0.0.1", port=port)
    return Node(cfg)


def _start_node(node: Node) -> int:
    """Start node and return its bound port."""
    return node.start()


# ---------------------------------------------------------------------------
# A. Framing helpers (unit tests — no sockets required)
# ---------------------------------------------------------------------------

class TestFramingHelpers:
    """Test the _send_framed / _recv_framed module-level helpers."""

    def _loopback(self):
        """Return a connected (server_sock, client_sock) pair."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        cli.connect(("127.0.0.1", port))
        conn, _ = srv.accept()
        srv.close()
        return conn, cli

    def test_small_message_roundtrip(self):
        """Short JSON message survives framing roundtrip."""
        conn, cli = self._loopback()
        payload = b'{"hello": "world"}'
        _send_framed(cli, payload)
        received = _recv_framed(conn)
        conn.close(); cli.close()
        assert received == payload

    def test_large_message_roundtrip(self):
        """A payload larger than 4096 bytes (old recv limit) survives framing."""
        conn, cli = self._loopback()
        # Build a payload that reliably exceeds 4096 bytes.
        # 50 strings of 100 chars each inside a JSON array = ~5100 bytes encoded.
        big_payload = ('{"data": "' + ("x" * 5000) + '"}').encode()
        assert len(big_payload) > 4096, (
            f"Test payload ({len(big_payload)} bytes) must exceed 4096-byte old recv limit"
        )
        _send_framed(cli, big_payload)
        received = _recv_framed(conn)
        conn.close(); cli.close()
        assert received == big_payload

    def test_empty_payload(self):
        """Zero-length payload is handled gracefully."""
        conn, cli = self._loopback()
        _send_framed(cli, b"")
        received = _recv_framed(conn)
        conn.close(); cli.close()
        assert received == b""

    def test_length_header_is_4_bytes_big_endian(self):
        """The 4-byte big-endian header encodes the exact payload length."""
        conn, cli = self._loopback()
        payload = b"hello"
        _send_framed(cli, payload)
        raw_header = b""
        while len(raw_header) < 4:
            raw_header += conn.recv(4 - len(raw_header))
        (length,) = struct.unpack(">I", raw_header)
        assert length == len(payload)
        conn.close(); cli.close()

    def test_oversized_frame_is_rejected_before_payload_read(self):
        conn, cli = self._loopback()
        cli.sendall(struct.pack(">I", MAX_FRAME_BYTES + 1))
        with pytest.raises(ValueError, match="frame exceeds"):
            _recv_framed(conn)
        conn.close(); cli.close()


# ---------------------------------------------------------------------------
# B. send_message success / failure
# ---------------------------------------------------------------------------

class TestSendMessage:

    def test_send_message_success(self):
        """send_message returns True when the peer is reachable and ACKs."""
        sender = _make_node(1)
        receiver = _make_node(2)
        p1 = sender.start()
        p2 = receiver.start()
        time.sleep(0.05)

        sender.add_peer(2, "127.0.0.1", p2)
        ok = sender.send_message(2, "PING", {"data": "test"})
        sender.stop(); receiver.stop()
        assert ok is True

    def test_send_message_unreachable_peer(self):
        """send_message returns False when no server is listening on the peer port."""
        sender = _make_node(10)
        sender.start()
        sender.add_peer(99, "127.0.0.1", 1)   # port 1 is never open in user space
        ok = sender.send_message(99, "PING", {})
        sender.stop()
        assert ok is False

    def test_send_message_node_offline(self):
        """send_message returns False when this node's own status is not ONLINE."""
        node = _make_node(11)
        node.start()
        node.set_status(NodeStatus.OFFLINE)
        node.add_peer(2, "127.0.0.1", 9999)
        ok = node.send_message(2, "PING", {})
        node.stop()
        assert ok is False


# ---------------------------------------------------------------------------
# C & D. TCP DKG message handlers
# ---------------------------------------------------------------------------

class TestDKGTCPHandlers:

    def test_dkg_commitment_handler_stores_data(self):
        """
        A DKG_COMMITMENT message received over TCP is stored in
        node.commitments_received[dealer_id].
        """
        sender = _make_node(1)
        receiver = _make_node(2)
        p1 = sender.start()
        p2 = receiver.start()
        time.sleep(0.05)

        receiver.register_dkg_handlers()
        sender.add_peer(2, "127.0.0.1", p2)

        fake_commits = ["aabbcc" * 11] * 3   # 3 fake 66-char hex strings
        ok = sender.send_message(2, "DKG_COMMITMENT", {
            "dealer_id": 1,
            "commitments": fake_commits,
        })
        time.sleep(0.05)

        sender.stop(); receiver.stop()
        assert ok is True
        assert 1 in receiver.commitments_received
        assert receiver.commitments_received[1] == fake_commits

    def test_dkg_share_handler_stores_privately(self):
        """
        A DKG_SHARE message received over TCP is stored in the receiver's
        private __dkg_received_shares dict (confirmed via dkg_has_share_from).
        """
        sender = _make_node(1)
        receiver = _make_node(2)
        p1 = sender.start()
        p2 = receiver.start()
        time.sleep(0.05)

        receiver.register_dkg_handlers()
        sender.add_peer(2, "127.0.0.1", p2)

        ok = sender.send_message(2, "DKG_SHARE", {
            "sender_id": 1,
            "share_value": 42,
        })
        time.sleep(0.05)

        sender.stop(); receiver.stop()
        assert ok is True
        assert receiver.dkg_has_share_from(1) is True

    # E. Encapsulation: share value must NOT be accessible from outside the node
    def test_dkg_share_value_not_accessible_externally(self):
        """
        After a DKG_SHARE is received and stored, the raw share value
        cannot be read by the controller through any public attribute.
        """
        node = _make_node(5)
        node.start()
        node.register_dkg_handlers()
        # Inject a share via the public dkg_receive_share interface
        node.dkg_receive_share(sender_id=3, share_value=99999)
        node.stop()

        # Public API only exposes a boolean
        assert node.dkg_has_share_from(3) is True

        # Must NOT find the value in any public attribute
        public_state = {k: v for k, v in vars(node).items()
                        if not k.startswith("_Node__")}
        for val in public_state.values():
            if isinstance(val, dict):
                assert 99999 not in val.values(), \
                    "Private share value leaked into a public dict attribute"

    # H. Wrong-node message is silently dropped
    def test_message_for_wrong_node_is_dropped(self):
        """
        A message addressed to a different node_id is silently dropped
        by the receiver; no handler is invoked.
        """
        called = []

        node = _make_node(7)
        port = node.start()
        node.register_handler("PING", lambda m: called.append(m))
        time.sleep(0.05)

        # Send a message addressed to node 99 (not 7)
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect(("127.0.0.1", port))
            import json as _json
            payload = _json.dumps({
                "sender_id": 1,
                "receiver_id": 99,     # Wrong node
                "message_type": "PING",
                "payload": {},
                "timestamp": time.time(),
            }).encode()
            import struct as _struct
            sock.sendall(_struct.pack(">I", len(payload)) + payload)
            sock.close()
        except Exception:
            pass

        time.sleep(0.1)
        node.stop()
        assert called == [], "Handler was invoked for a message addressed to a different node"


# ---------------------------------------------------------------------------
# F. Full DKG via TCP
# ---------------------------------------------------------------------------

class TestDKGOverTCP:

    def test_execute_dkg_tcp_all_nodes_agree_on_public_key(self):
        """
        execute_dkg_tcp() produces a consistent collective public key across
        all 5 participating nodes, using real TCP for share distribution and
        commitment broadcasting.
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=9100)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        # Register DKG TCP handlers on every node
        for node in manager.get_all_nodes().values():
            node.register_dkg_handlers()

        time.sleep(0.1)   # Let all servers start

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            results = dkg.execute_dkg_tcp()

            assert results, "execute_dkg_tcp() returned empty results"
            assert len(results) >= 3, "Fewer than threshold nodes finalized"

            # All nodes must agree on the same collective public key
            cpks = {r.collective_public_key for r in results.values()}
            assert len(cpks) == 1, \
                f"Nodes disagree on collective public key: {cpks}"

            # Public key must match what the controller computed
            assert dkg.collective_public_key in cpks

        finally:
            manager.stop_all_nodes()

    def test_execute_dkg_tcp_matches_direct_path_structure(self):
        """
        DKG result structure from TCP path is identical to the direct path:
        DKGResult has collective_public_key, public_key_share, valid_contributors,
        and has_private_share=True for each finalized node.
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=9200)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        for node in manager.get_all_nodes().values():
            node.register_dkg_handlers()

        time.sleep(0.1)

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            results = dkg.execute_dkg_tcp()

            for node_id, result in results.items():
                assert result.node_id == node_id
                assert isinstance(result.collective_public_key, str)
                assert len(result.collective_public_key) == 66   # SEC1 compressed hex
                assert isinstance(result.public_key_share, str)
                assert len(result.public_key_share) == 66
                assert result.has_private_share is True
                assert len(result.valid_contributors) >= 3

        finally:
            manager.stop_all_nodes()

    # G. Partial offline scenario
    def test_execute_dkg_tcp_with_one_offline_node(self):
        """
        DKG via TCP still succeeds when one node is offline before DKG starts,
        as long as at least threshold nodes remain.
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=9300)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        for node in manager.get_all_nodes().values():
            node.register_dkg_handlers()

        # Mark node 5 as offline before DKG
        manager.set_node_status(5, NodeStatus.OFFLINE)
        time.sleep(0.1)

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            results = dkg.execute_dkg_tcp()

            assert results, "DKG failed with 1 offline node (should succeed with 4)"
            cpks = {r.collective_public_key for r in results.values()}
            assert len(cpks) == 1, "Nodes disagree on collective public key"
            # Node 5 must not be in results
            assert 5 not in results

        finally:
            manager.stop_all_nodes()
