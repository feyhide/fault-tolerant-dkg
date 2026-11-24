"""
Node implementation for distributed threshold cryptography system.

Each node is an independent process that:
- Has a unique node ID
- Maintains its own private key share
- Communicates with other nodes via TCP
- Participates in DKG and threshold signing
- Can simulate disconnection and malicious behavior
"""

import socket
import threading
import json
import time
from typing import Dict, Optional, Callable, Any
from dataclasses import dataclass, field
from enum import Enum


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
        self.status = NodeStatus.ONLINE
        self.private_key_share: Optional[int] = None
        self.public_key: Optional[str] = None
        self.shares_received: Dict[int, Any] = {}  # node_id -> share
        self.commitments_received: Dict[int, Any] = {}  # node_id -> commitment

        # Networking
        self.server_socket: Optional[socket.socket] = None
        self.is_running = False
        self.message_handlers: Dict[str, Callable] = {}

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
                    # Handle client in a separate thread
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, address),
                        daemon=True
                    )
                    client_thread.start()
                except socket.timeout:
                    continue
            except Exception as e:
                if self.is_running:
                    print(f"Node {self.config.node_id} server error: {e}")

    def _handle_client(self, client_socket: socket.socket, address: tuple):
        """
        Handle a client connection.

        Args:
            client_socket: The client socket
            address: The client address
        """
        try:
            # Receive message
            data = client_socket.recv(4096)
            if not data:
                return

            message = Message.from_json(data.decode('utf-8'))

            # Verify message is for this node
            if message.receiver_id != self.config.node_id:
                print(f"Node {self.config.node_id}: Message for node {message.receiver_id}, ignoring")
                return

            # Handle message
            self._handle_message(message)

            # Send acknowledgment
            ack = Message(
                sender_id=self.config.node_id,
                receiver_id=message.sender_id,
                message_type="ACK",
                payload={"original_type": message.message_type}
            )
            client_socket.send(ack.to_json().encode('utf-8'))

        except Exception as e:
            print(f"Node {self.config.node_id} error handling client: {e}")
        finally:
            client_socket.close()

    def _handle_message(self, message: Message):
        """
        Handle an incoming message.

        Args:
            message: The message to handle
        """
        handler = self.message_handlers.get(message.message_type)
        if handler:
            handler(message)
        else:
            print(f"Node {self.config.node_id}: No handler for message type {message.message_type}")

    def register_handler(self, message_type: str, handler: Callable):
        """
        Register a message handler.

        Args:
            message_type: The type of message to handle
            handler: The handler function
        """
        self.message_handlers[message_type] = handler

    def send_message(self, receiver_id: int, message_type: str, payload: Dict[str, Any]) -> bool:
        """
        Send a message to another node.

        Args:
            receiver_id: The ID of the receiving node
            message_type: The type of message
            payload: The message payload

        Returns:
            True if sent successfully, False otherwise
        """
        if self.status != NodeStatus.ONLINE:
            print(f"Node {self.config.node_id} is not online, cannot send message")
            return False

        if receiver_id not in self.peers:
            print(f"Node {self.config.node_id}: Unknown peer {receiver_id}")
            return False

        host, port = self.peers[receiver_id]

        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.settimeout(5.0)
            client_socket.connect((host, port))

            message = Message(
                sender_id=self.config.node_id,
                receiver_id=receiver_id,
                message_type=message_type,
                payload=payload
            )

            client_socket.send(message.to_json().encode('utf-8'))

            # Wait for acknowledgment
            ack_data = client_socket.recv(4096)
            ack = Message.from_json(ack_data.decode('utf-8'))

            client_socket.close()

            if ack.message_type == "ACK":
                return True
            else:
                print(f"Node {self.config.node_id}: Unexpected response from node {receiver_id}")
                return False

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

    def __repr__(self) -> str:
        return f"Node(id={self.config.node_id}, status={self.status.value}, port={self.config.port})"
