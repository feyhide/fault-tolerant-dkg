"""
Node implementation for distributed threshold cryptography system.

Each node is an independent process that:
- Has a unique node ID
- Maintains its own private key share
- Communicates with other nodes via TCP using length-prefix framing
- Participates in DKG and threshold signing
- Can simulate disconnection and malicious behavior

TCP Framing Protocol (Phase 2):
  Every message is prefixed with a 4-byte big-endian unsigned integer
  that gives the exact byte-length of the JSON payload that follows.
  This prevents truncation on large DKG messages (256-bit share values,
  secp256k1 commitment points, etc.).

  Wire format: [4 bytes: uint32 length] [<length> bytes: UTF-8 JSON]
"""

import socket
import struct
import threading
import json
import time
import base64
from typing import Dict, Optional, Callable, Any
from dataclasses import dataclass, field
from enum import Enum
from nodes.secure_transport import TLSIdentity, require_certificate_identity

MAX_FRAME_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# Framing helpers (module-level so they can be tested independently)
# ---------------------------------------------------------------------------

def _send_framed(sock: socket.socket, payload: bytes) -> None:
    """Send bytes with a 4-byte big-endian length prefix."""
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError(f"Frame exceeds the {MAX_FRAME_BYTES}-byte limit")
    header = struct.pack(">I", len(payload))
    sock.sendall(header + payload)


def _recv_framed(sock: socket.socket) -> bytes:
    """
    Receive a complete framed message.

    Reads the 4-byte header first, then reads exactly that many bytes,
    handling partial reads from the OS stream buffer.

    Raises:
        ConnectionError: if the connection is closed before a full message arrives.
    """
    # Read the 4-byte length header
    header = _recv_exact(sock, 4)
    if not header:
        raise ConnectionError("Connection closed before length header")
    (length,) = struct.unpack(">I", header)

    if length > MAX_FRAME_BYTES:
        raise ValueError(f"Incoming frame exceeds the {MAX_FRAME_BYTES}-byte limit")

    if length == 0:
        return b""

    return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from sock, handling partial reads."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"Connection closed after {len(buf)} of {n} expected bytes")
        buf.extend(chunk)
    return bytes(buf)


class NodeStatus(Enum):
    """Status of a node in the distributed system."""
    ONLINE = "online"
    OFFLINE = "offline"
    DISCONNECTED = "disconnected"
    MALICIOUS = "malicious"


@dataclass
class NodeConfig:
    """Configuration for a node."""
    node_id: int
    host: str = "127.0.0.1"
    port: int = 0  # 0 means OS will assign a random available port
    total_nodes: int = 5
    threshold: int = 3
    tls_identity: Optional[TLSIdentity] = None


@dataclass
class Message:
    """Message structure for inter-node communication."""
    sender_id: int
    receiver_id: int
    message_type: str
    payload: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)

    def to_json(self) -> str:
        """Convert message to JSON string."""
        return json.dumps({
            "sender_id": self.sender_id,
            "receiver_id": self.receiver_id,
            "message_type": self.message_type,
            "payload": self.payload,
            "timestamp": self.timestamp
        })

    @staticmethod
    def from_json(json_str: str) -> 'Message':
        """Create Message from JSON string."""
        data = json.loads(json_str)
        return Message(
            sender_id=data["sender_id"],
            receiver_id=data["receiver_id"],
            message_type=data["message_type"],
            payload=data["payload"],
            timestamp=data["timestamp"]
        )


class Node:
    """
    Independent node in the distributed threshold cryptography system.

    Each node runs as a separate process with its own TCP server,
    maintains its own state, and communicates with other nodes.
    """

    def __init__(self, config: NodeConfig):
        """
        Initialize a node.

        Args:
            config: NodeConfig with node settings
        """
        self.config = config
        self._server_tls_context = (
            config.tls_identity.server_context() if config.tls_identity else None
        )
        self._client_tls_context = (
            config.tls_identity.client_context() if config.tls_identity else None
        )
        self.status = NodeStatus.ONLINE
        # DKG private scalar material must remain node-local.  Keep it
        # name-mangled; callers can ask only whether it has been initialized.
        self.__private_key_share: Optional[int] = None
        self.public_key: Optional[str] = None
        self.public_key_share: Optional[str] = None
        self.shares_received: Dict[int, Any] = {}  # node_id -> share
        self.commitments_received: Dict[int, Any] = {}  # node_id -> commitment

        # Strictly node-local private DKG state (never exposed to controller)
        self.__dkg_polynomial = None
        self.__dkg_received_shares: Dict[int, int] = {}
        self.__dkg_prime: Optional[int] = None
        self.__frost_nonces: Dict[str, Any] = {}
        self.__frost_nonce_generator = None

        # Networking
        self.server_socket: Optional[socket.socket] = None
        self.is_running = False
        self.message_handlers: Dict[str, Callable] = {}
        self._client_slots = threading.BoundedSemaphore(64)

        # Peer registry
        self.peers: Dict[int, tuple] = {}  # node_id -> (host, port)

        # Lock for thread safety
        self.lock = threading.Lock()

    def start(self) -> int:
        """
        Start the node's TCP server.

        Returns:
            The port the server is listening on
        """
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.config.host, self.config.port))
        self.server_socket.listen(5)

        # Get the actual port if 0 was specified
        actual_port = self.server_socket.getsockname()[1]
        self.config.port = actual_port

        self.is_running = True

        # Start server thread
        server_thread = threading.Thread(target=self._server_loop, daemon=True)
        server_thread.start()

        print(f"Node {self.config.node_id} started on {self.config.host}:{actual_port}")
        return actual_port

    def stop(self):
        """Stop the node's TCP server."""
        self.is_running = False
        if self.server_socket:
            self.server_socket.close()
        print(f"Node {self.config.node_id} stopped")

    def _server_loop(self):
        """Main server loop to handle incoming connections."""
        while self.is_running:
            try:
                self.server_socket.settimeout(1.0)
                try:
                    client_socket, address = self.server_socket.accept()
                    if not self._client_slots.acquire(blocking=False):
                        client_socket.close()
                        continue
                    # Handle client in a separate thread
                    try:
                        client_thread = threading.Thread(
                            target=self._handle_client,
                            args=(client_socket, address),
                            daemon=True
                        )
                        client_thread.start()
                    except Exception:
                        self._client_slots.release()
                        client_socket.close()
                        raise
                except socket.timeout:
                    continue
            except Exception as e:
                if self.is_running:
                    print(f"Node {self.config.node_id} server error: {e}")

    def _handle_client(self, client_socket: socket.socket, address: tuple):
        """
        Handle a client connection using length-prefix framing.

        Wire format: [4-byte big-endian length][UTF-8 JSON payload]

        Reads the complete message regardless of size, then dispatches to
        the registered handler and sends a framed ACK back.

        Args:
            client_socket: The client socket
            address: The client address
        """
        try:
            client_socket.settimeout(10.0)
            peer_certificate = None
            if self._server_tls_context is not None:
                client_socket = self._server_tls_context.wrap_socket(
                    client_socket, server_side=True
                )
                peer_certificate = client_socket.getpeercert()
            data = _recv_framed(client_socket)
            if not data:
                return

            message = Message.from_json(data.decode('utf-8'))

            if isinstance(message.sender_id, bool) or not isinstance(message.sender_id, int):
                raise ValueError("Message sender ID must be an integer")
            if message.sender_id != 0 and not 1 <= message.sender_id <= self.config.total_nodes:
                raise ValueError("Message sender ID is outside the configured node set")

            if peer_certificate is not None:
                expected_identity = (
                    "controller" if message.sender_id == 0
                    else f"node-{message.sender_id}"
                )
                require_certificate_identity(peer_certificate, expected_identity)
                peer_types = {"DKG_COMMITMENT", "DKG_SHARE"}
                controller_types = {"NODE_RPC"}
                if ((message.sender_id == 0 and message.message_type not in controller_types)
                        or (message.sender_id != 0 and message.message_type not in peer_types)):
                    raise PermissionError("Message type is not allowed for this certificate role")

            # Verify message is addressed to this node
            if message.receiver_id != self.config.node_id:
                print(f"Node {self.config.node_id}: Message for node "
                      f"{message.receiver_id}, ignoring")
                return

            # Dispatch to registered handler and return bounded protocol data.
            try:
                response = self._handle_message(message)
                response_payload = {"original_type": message.message_type, "result": response}
            except Exception as exc:
                response_payload = {
                    "original_type": message.message_type,
                    "error": f"{type(exc).__name__}: {exc}",
                }

            # Send framed acknowledgment
            ack = Message(
                sender_id=self.config.node_id,
                receiver_id=message.sender_id,
                message_type="ACK",
                payload=response_payload
            )
            _send_framed(client_socket, ack.to_json().encode('utf-8'))

        except ConnectionError as e:
            # Remote end closed cleanly — not an error worth printing
            pass
        except Exception as e:
            print(f"Node {self.config.node_id} error handling client: {e}")
        finally:
            client_socket.close()
            self._client_slots.release()

    def _handle_message(self, message: Message):
        """
        Handle an incoming message.

        Args:
            message: The message to handle
        """
        handler = self.message_handlers.get(message.message_type)
        if handler:
            return handler(message)
        else:
            print(f"Node {self.config.node_id}: No handler for message type {message.message_type}")
            return None

    def register_handler(self, message_type: str, handler: Callable):
        """
        Register a message handler.

        Args:
            message_type: The type of message to handle
            handler: The handler function
        """
        self.message_handlers[message_type] = handler

    def _connect_peer(self, receiver_id: int, host: str, port: int, timeout: float):
        raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_socket.settimeout(timeout)
        raw_socket.connect((host, port))
        if self._client_tls_context is None:
            return raw_socket
        secure_socket = self._client_tls_context.wrap_socket(raw_socket)
        require_certificate_identity(
            secure_socket.getpeercert(), f"node-{receiver_id}"
        )
        return secure_socket

    def send_request(
        self, receiver_id: int, message_type: str, payload: Dict[str, Any]
    ) -> Any:
        """Send a framed request and return the handler's JSON result."""
        if self.status != NodeStatus.ONLINE:
            raise RuntimeError(f"Node {self.config.node_id} is not online")
        if receiver_id not in self.peers:
            raise ValueError(f"Unknown peer {receiver_id}")
        host, port = self.peers[receiver_id]
        client_socket = self._connect_peer(receiver_id, host, port, 5.0)
        try:
            message = Message(self.config.node_id, receiver_id, message_type, payload)
            _send_framed(client_socket, message.to_json().encode("utf-8"))
            ack_data = _recv_framed(client_socket)
            ack = Message.from_json(ack_data.decode("utf-8"))
            if (ack.message_type != "ACK" or ack.sender_id != receiver_id
                    or ack.receiver_id != self.config.node_id
                    or ack.payload.get("original_type") != message_type):
                raise ConnectionError("Invalid or mismatched request acknowledgement")
            if "error" in ack.payload:
                raise RuntimeError(ack.payload["error"])
            return ack.payload.get("result")
        finally:
            client_socket.close()

    def send_message(self, receiver_id: int, message_type: str, payload: Dict[str, Any]) -> bool:
        """
        Send a length-prefix-framed JSON message to another node and wait for ACK.

        Wire format (both directions): [4-byte big-endian length][UTF-8 JSON]

        This handles arbitrarily large payloads (DKG share values, Feldman
        commitment arrays, partial signature data, etc.) without truncation.

        Args:
            receiver_id: The ID of the receiving node
            message_type: The type of message (e.g. "DKG_SHARE", "DKG_COMMITMENT")
            payload: The message payload dict (must be JSON-serialisable)

        Returns:
            True if the message was sent and acknowledged, False on any failure.
        """
        if self.status != NodeStatus.ONLINE:
            print(f"Node {self.config.node_id} is not online, cannot send message")
            return False

        if receiver_id not in self.peers:
            print(f"Node {self.config.node_id}: Unknown peer {receiver_id}")
            return False

        try:
            self.send_request(receiver_id, message_type, payload)
            return True

        except Exception as e:
            print(f"Node {self.config.node_id}: Failed to send to node {receiver_id}: {e}")
            return False

    def add_peer(self, node_id: int, host: str, port: int):
        """
        Add a peer node to the registry.

        Args:
            node_id: The peer's node ID
            host: The peer's host
            port: The peer's port
        """
        with self.lock:
            self.peers[node_id] = (host, port)
            print(f"Node {self.config.node_id}: Added peer {node_id} at {host}:{port}")

    def set_status(self, status: NodeStatus):
        """
        Set the node's status.

        Args:
            status: The new status
        """
        with self.lock:
            self.status = status
            print(f"Node {self.config.node_id}: Status changed to {status.value}")

    def get_status(self) -> NodeStatus:
        """Get the node's current status."""
        with self.lock:
            return self.status

    def has_private_key_share(self) -> bool:
        """Return whether this node holds a derived private key share."""
        with self.lock:
            return self.__private_key_share is not None

    # ------------------------------------------------------------------
    # Node-local DKG operations (private polynomial & shares stay on node)
    # ------------------------------------------------------------------

    def dkg_generate_polynomial(self, threshold: int, total_nodes: int, prime: int) -> int:
        """
        Generate a fresh non-zero secret polynomial locally on this node.

        Returns only the polynomial degree (public metadata), never the secret
        or coefficients.
        """
        from dkg.polynomial import ShamirSecretSharing

        with self.lock:
            self.__dkg_polynomial = None
            self.__dkg_received_shares = {}
            self.__dkg_prime = prime
            self.__private_key_share = None
            self.public_key = None
            self.public_key_share = None
            self.shares_received = {}
            self.commitments_received = {}

            sss = ShamirSecretSharing(threshold=threshold, total_shares=total_nodes, prime=prime)
            secret = sss.generate_random_scalar(allow_zero=False)
            self.__dkg_polynomial = sss.generate_polynomial(secret)
            return self.__dkg_polynomial.degree

    def dkg_generate_commitments(self) -> list:
        """
        Generate Feldman elliptic-curve commitments C_m = a_m * G for this
        node's local polynomial. Returns public compressed hex strings only.
        """
        from dkg.curve import G

        with self.lock:
            if self.__dkg_polynomial is None:
                raise RuntimeError(f"Node {self.config.node_id}: DKG polynomial not generated")
            return [(coeff * G).to_hex() for coeff in self.__dkg_polynomial.coefficients]

    def dkg_distribute_shares(self, receiver_nodes: Dict[int, "Node"]) -> int:
        """
        Evaluate this node's polynomial at every participating node's ID
        (including its own self-share) and deliver shares directly to peers.

        Returns only the count of peer shares sent (never the share values).
        """
        with self.lock:
            if self.__dkg_polynomial is None:
                raise RuntimeError(f"Node {self.config.node_id}: DKG polynomial not generated")
            poly = self.__dkg_polynomial
            self_id = self.config.node_id

        # Store own self-share f_i(i) locally
        self_share = poly.evaluate(self_id)
        self.dkg_receive_share(sender_id=self_id, share_value=self_share)

        sent_to_peers = 0
        for receiver_id, receiver_node in receiver_nodes.items():
            if receiver_id == self_id:
                continue
            if receiver_node.get_status() != NodeStatus.ONLINE:
                continue
            share_val = poly.evaluate(receiver_id)
            receiver_node.dkg_receive_share(sender_id=self_id, share_value=share_val)
            sent_to_peers += 1

        return sent_to_peers

    def dkg_receive_share(self, sender_id: int, share_value: int) -> None:
        """Receive and store a DKG share locally on this node."""
        with self.lock:
            self.__dkg_received_shares[sender_id] = share_value

    def dkg_has_share_from(self, sender_id: int) -> bool:
        """Return whether this node received a share from sender_id."""
        with self.lock:
            return sender_id in self.__dkg_received_shares

    def dkg_verify_received_shares(
        self,
        expected_dealers: list,
        commitments_by_dealer: Dict[int, list],
        threshold: int,
        prime: int,
    ) -> Dict[int, tuple]:
        """
        Verify every received share (including self-share) against the dealers'
        public Feldman EC commitments:
            s_{i,j} * G == sum_{m=0}^{k-1} j^m * C_{i,m}

        Returns a dict mapping dealer_id -> (is_valid: bool, reason: str).
        Never exposes any share values.
        """
        from dkg.curve import ECPoint, G

        with self.lock:
            receiver_id = self.config.node_id
            shares_snapshot = dict(self.__dkg_received_shares)

        results: Dict[int, tuple] = {}
        for dealer_id in expected_dealers:
            if dealer_id not in shares_snapshot:
                results[dealer_id] = (False, "Missing share from dealer")
                continue

            raw_commits = commitments_by_dealer.get(dealer_id)
            if not raw_commits or len(raw_commits) != threshold:
                results[dealer_id] = (False, "Missing or invalid commitment count")
                continue

            try:
                commit_points = [ECPoint.from_hex(c) for c in raw_commits]
            except ValueError as exc:
                results[dealer_id] = (False, f"Invalid EC commitment point: {exc}")
                continue

            if commit_points[0].is_infinity():
                results[dealer_id] = (False, "Dealer constant-term commitment is identity (zero secret)")
                continue

            share_val = shares_snapshot[dealer_id]
            if not isinstance(share_val, int) or not (0 <= share_val < prime):
                results[dealer_id] = (False, "Share value out of scalar field range")
                continue

            lhs = share_val * G
            # Horner evaluation on EC points: sum_{m=0}^{k-1} receiver_id^m * C_{i,m}
            rhs = ECPoint.infinity()
            for c_point in reversed(commit_points):
                rhs = (receiver_id * rhs) + c_point

            if lhs == rhs:
                results[dealer_id] = (True, "Share verified against Feldman EC commitments")
            else:
                results[dealer_id] = (False, "Share does not match Feldman EC commitments")

        return results

    def dkg_finalize_keys(
        self,
        valid_contributors: list,
        commitments_by_dealer: Dict[int, list],
        prime: int,
    ) -> tuple:
        """
        Compute this node's final private key share (including self-share) and
        derive the collective public key purely from public EC commitments.

        Returns (collective_public_key_hex, public_key_share_hex).
        Never returns or prints the private key share.
        """
        from dkg.curve import ECPoint, G

        with self.lock:
            if not valid_contributors:
                raise ValueError("No valid contributors to finalize DKG")

            final_share = 0
            for sender_id in valid_contributors:
                if sender_id not in self.__dkg_received_shares:
                    raise ValueError(
                        f"Node {self.config.node_id}: Missing share from valid contributor {sender_id}"
                    )
                final_share = (final_share + self.__dkg_received_shares[sender_id]) % prime

            # Derive collective public key Y = sum_{i in Q} C_{i,0}
            collective_point = ECPoint.infinity()
            for sender_id in valid_contributors:
                c0_hex = commitments_by_dealer[sender_id][0]
                collective_point = collective_point + ECPoint.from_hex(c0_hex)

            if collective_point.is_infinity():
                raise ValueError("Derived collective public key is the point at infinity")

            collective_pk_hex = collective_point.to_hex()
            pub_share_hex = (final_share * G).to_hex()

            self.__private_key_share = final_share
            self.public_key = collective_pk_hex
            self.public_key_share = pub_share_hex
            return collective_pk_hex, pub_share_hex

    # ------------------------------------------------------------------
    # Node-local FROST signing operations
    # ------------------------------------------------------------------

    def frost_commit(self, session_id: str) -> tuple[str, str]:
        """Create and retain one FROST nonce pair; return only public points."""
        from signatures.nonce_generation import NonceGenerator

        with self.lock:
            if self.status != NodeStatus.ONLINE:
                raise RuntimeError(f"Node {self.config.node_id} is not online for FROST signing")
            if self.__private_key_share is None:
                raise RuntimeError(f"Node {self.config.node_id} has no DKG key share")
            if not isinstance(session_id, str) or not session_id or session_id in self.__frost_nonces:
                raise ValueError("FROST session ID must be unique and non-empty")
            if self.__frost_nonce_generator is None:
                self.__frost_nonce_generator = NonceGenerator(self.__dkg_prime)
            nonce = self.__frost_nonce_generator.generate_nonce(
                self.config.node_id, self.__private_key_share
            )
            self.__frost_nonces[session_id] = nonce
            return nonce.hiding_commitment.to_hex(), nonce.binding_commitment.to_hex()

    def frost_sign_share(
        self,
        session_id: str,
        message: bytes,
        collective_public_key: str,
        commitment_list: Dict[int, tuple[str, str]],
        threshold: int,
    ) -> int:
        """Consume a local nonce pair and return this node's public FROST share."""
        from dkg.curve import ECPoint, G, SECP256K1_N
        from signatures.frost import (
            compute_binding_factors,
            compute_challenge,
            compute_group_commitment,
            derive_interpolating_value,
        )

        with self.lock:
            nonce = self.__frost_nonces.pop(session_id, None)
            secret_share = self.__private_key_share
            own_public_key = self.public_key
            own_public_share = self.public_key_share
            online = self.status == NodeStatus.ONLINE
        if nonce is None or secret_share is None:
            raise RuntimeError("FROST nonce or DKG share is unavailable")
        if not online:
            raise RuntimeError("FROST signer went offline before round two")

        if not isinstance(message, bytes):
            raise TypeError("FROST message must be bytes")
        if own_public_key != collective_public_key:
            raise ValueError("FROST group public key does not match this node's DKG key")
        if threshold != self.config.threshold:
            raise ValueError("FROST threshold does not match this node's DKG configuration")
        if (not isinstance(commitment_list, dict)
                or not self.config.threshold <= len(commitment_list) <= self.config.total_nodes):
            raise ValueError("FROST commitment list size is outside the configured bounds")
        if self.config.node_id not in commitment_list:
            raise ValueError("FROST commitment list does not include this signer")

        public_key = ECPoint.from_hex(collective_public_key)
        if own_public_share is None or secret_share * G != ECPoint.from_hex(own_public_share):
            raise ValueError("Local DKG private and public key shares are inconsistent")
        parsed_commitments: Dict[int, tuple[ECPoint, ECPoint]] = {}
        for participant_id, pair in commitment_list.items():
            if (isinstance(participant_id, bool) or not isinstance(participant_id, int)
                    or not 1 <= participant_id <= self.config.total_nodes
                    or not isinstance(pair, (tuple, list)) or len(pair) != 2):
                raise ValueError("Malformed FROST participant commitment")
            hiding = ECPoint.from_hex(pair[0])
            binding = ECPoint.from_hex(pair[1])
            if hiding.is_infinity() or binding.is_infinity():
                raise ValueError("FROST nonce commitments cannot be the identity point")
            parsed_commitments[participant_id] = (hiding, binding)

        own_pair = parsed_commitments[self.config.node_id]
        if own_pair != (nonce.hiding_commitment, nonce.binding_commitment):
            raise ValueError("FROST commitment list does not match this signer's nonce")

        participants = sorted(parsed_commitments)
        binding_factors = compute_binding_factors(public_key, parsed_commitments, message)
        group_commitment = compute_group_commitment(parsed_commitments, binding_factors)
        challenge = compute_challenge(group_commitment, public_key, message)
        lagrange = derive_interpolating_value(participants, self.config.node_id)

        return (
            nonce.hiding_nonce
            + binding_factors[self.config.node_id] * nonce.binding_nonce
            + lagrange * secret_share * challenge
        ) % SECP256K1_N

    def frost_abort(self, session_id: str) -> None:
        """Discard an unused local FROST nonce after an aborted session."""
        with self.lock:
            self.__frost_nonces.pop(session_id, None)

    def register_dkg_handlers(self) -> None:
        """
        Register TCP message handlers for DKG protocol messages.

        Message types handled:
          DKG_COMMITMENT  — a dealer broadcasts its public Feldman commitments
          DKG_SHARE       — a dealer sends a secret share to this node

        These handlers store the data in the node's local DKG state so that
        the DKG controller can later call dkg_verify_received_shares() and
        dkg_finalize_keys() without ever seeing the raw share values.
        """
        self.register_handler("DKG_COMMITMENT", self._handle_dkg_commitment)
        self.register_handler("DKG_SHARE", self._handle_dkg_share)

    def register_controller_rpc(self) -> None:
        """Enable the explicit allowlisted controller RPC surface."""
        self.register_handler("NODE_RPC", self._handle_controller_rpc)

    def _handle_controller_rpc(self, message: "Message"):
        """Dispatch a restricted RPC; private scalars are never serializable."""
        payload = message.payload
        if not isinstance(payload, dict) or not isinstance(payload.get("params", {}), dict):
            raise ValueError("Malformed NODE_RPC payload")
        method = payload.get("method")
        params = payload.get("params", {})
        if method == "add_peer":
            self.add_peer(**params)
            return True
        if method == "set_status":
            self.set_status(NodeStatus(params["status"]))
            return True
        if method == "get_status":
            return self.get_status().value
        if method == "has_private_key_share":
            return self.has_private_key_share()
        if method == "frost_commit":
            return self.frost_commit(**params)
        if method == "frost_sign_share":
            if "message_b64" not in params:
                raise ValueError("FROST RPC requires base64 message bytes")
            params["message"] = base64.b64decode(params.pop("message_b64"), validate=True)
            params["commitment_list"] = {
                int(pid): pair for pid, pair in params["commitment_list"].items()
            }
            return self.frost_sign_share(**params)
        if method == "frost_abort":
            self.frost_abort(**params)
            return True

        allowed_methods = {
            "dkg_generate_polynomial",
            "dkg_generate_commitments",
            "dkg_distribute_shares_tcp",
            "dkg_verify_received_shares",
            "dkg_finalize_keys",
            "broadcast_commitment_tcp",
        }
        if method not in allowed_methods:
            raise ValueError("NODE_RPC method is not allowlisted")
        if method == "dkg_verify_received_shares":
            params["commitments_by_dealer"] = {
                int(pid): values for pid, values in params["commitments_by_dealer"].items()
            }
        if method == "dkg_finalize_keys":
            params["commitments_by_dealer"] = {
                int(pid): values for pid, values in params["commitments_by_dealer"].items()
            }
        return getattr(self, method)(**params)

    def _handle_dkg_commitment(self, message: "Message") -> None:
        """
        Handle an incoming DKG_COMMITMENT message.

        Payload schema:
            { "dealer_id": int, "commitments": [hex_str, ...] }
        """
        try:
            dealer_id = int(message.payload["dealer_id"])
            if dealer_id != message.sender_id:
                raise ValueError("Commitment dealer ID does not match authenticated sender")
            commitments = list(message.payload["commitments"])
            with self.lock:
                self.commitments_received[dealer_id] = commitments
        except (KeyError, ValueError, TypeError) as e:
            print(f"Node {self.config.node_id}: Malformed DKG_COMMITMENT from "
                  f"node {message.sender_id}: {e}")

    def _handle_dkg_share(self, message: "Message") -> None:
        """
        Handle an incoming DKG_SHARE message.

        Payload schema:
            { "sender_id": int, "share_value": int }

        The share value is stored directly into the name-mangled private DKG
        state — it is never accessible to the controller.
        """
        try:
            sender_id = int(message.payload["sender_id"])
            if sender_id != message.sender_id:
                raise ValueError("Share sender ID does not match authenticated sender")
            share_value = int(message.payload["share_value"])
            self.dkg_receive_share(sender_id=sender_id, share_value=share_value)
        except (KeyError, ValueError, TypeError) as e:
            print(f"Node {self.config.node_id}: Malformed DKG_SHARE from "
                  f"node {message.sender_id}: {e}")

    def broadcast_commitment_tcp(self, commitments: list) -> Dict[int, bool]:
        """
        Broadcast this node's Feldman commitments to all known online peers via TCP.

        Args:
            commitments: List of compressed SEC1 hex strings (C_0 … C_{k-1})

        Returns:
            Dict mapping peer_id -> True (sent) / False (failed or offline)
        """
        results: Dict[int, bool] = {}
        payload = {
            "dealer_id": self.config.node_id,
            "commitments": commitments,
        }
        with self.lock:
            peer_ids = list(self.peers.keys())

        for peer_id in peer_ids:
            ok = self.send_message(peer_id, "DKG_COMMITMENT", payload)
            results[peer_id] = ok
            if not ok:
                print(f"Node {self.config.node_id}: Failed to broadcast commitment "
                      f"to node {peer_id}")
        return results

    def send_dkg_share_tcp(self, receiver_id: int, share_value: int) -> bool:
        """
        Send a single DKG share to a specific peer via TCP.

        The share value travels over the loopback TCP connection and is stored
        directly into the receiver's name-mangled private DKG state.  It is
        never held by the controller.

        Args:
            receiver_id: Peer node ID
            share_value: The secret share f_i(receiver_id) mod n

        Returns:
            True if sent and acknowledged, False otherwise.
        """
        payload = {
            "sender_id": self.config.node_id,
            "share_value": share_value,
        }
        return self.send_message(receiver_id, "DKG_SHARE", payload)

    def dkg_distribute_shares_tcp(self, receiver_node_ids: list) -> Dict[int, bool]:
        """
        Evaluate this node's polynomial and distribute shares to all participating
        nodes via TCP, including delivering the self-share locally (not over TCP).

        This replaces the direct-call path in dkg_distribute_shares() with real
        TCP send_message calls so that shares travel over the actual network stack.

        Args:
            receiver_node_ids: List of all participating node IDs (including self)

        Returns:
            Dict mapping receiver_id -> True/False (self gets True always if online)
        """
        with self.lock:
            if self.__dkg_polynomial is None:
                raise RuntimeError(f"Node {self.config.node_id}: DKG polynomial not generated")
            poly = self.__dkg_polynomial
            self_id = self.config.node_id

        results: Dict[int, bool] = {}

        for receiver_id in receiver_node_ids:
            share_val = poly.evaluate(receiver_id)
            if receiver_id == self_id:
                # Self-share: store locally (no TCP round-trip to self)
                self.dkg_receive_share(sender_id=self_id, share_value=share_val)
                results[receiver_id] = True
            else:
                ok = self.send_dkg_share_tcp(receiver_id, share_val)
                results[receiver_id] = ok
                if not ok:
                    print(f"Node {self_id}: Failed to send DKG share to node {receiver_id}")

        return results

    def __repr__(self) -> str:
        return f"Node(id={self.config.node_id}, status={self.status.value}, port={self.config.port})"
