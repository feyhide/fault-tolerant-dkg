"""Mutual-TLS controller client for the node's allowlisted RPC surface."""

import socket
from typing import Any, Dict

from nodes.node import Message, _recv_framed, _send_framed
from nodes.secure_transport import TLSIdentity, require_certificate_identity


class NodeRPCClient:
    def __init__(
        self,
        node_id: int,
        host: str,
        port: int,
        tls_identity: TLSIdentity,
        timeout: float = 5.0,
    ):
        self.node_id = node_id
        self.host = host
        self.port = port
        self.tls_identity = tls_identity
        self.timeout = timeout

    def call(self, method: str, params: Dict[str, Any] | None = None):
        if not method or not isinstance(params or {}, dict):
            raise ValueError("Invalid node RPC method or parameters")
        raw_socket = socket.create_connection((self.host, self.port), timeout=self.timeout)
        context = self.tls_identity.client_context()
        try:
            with context.wrap_socket(raw_socket) as secure_socket:
                require_certificate_identity(
                    secure_socket.getpeercert(), f"node-{self.node_id}"
                )
                message = Message(
                    sender_id=0,
                    receiver_id=self.node_id,
                    message_type="NODE_RPC",
                    payload={"method": method, "params": params or {}},
                )
                _send_framed(secure_socket, message.to_json().encode("utf-8"))
                ack_data = _recv_framed(secure_socket)
                ack = Message.from_json(ack_data.decode("utf-8"))
                if (ack.message_type != "ACK" or ack.sender_id != self.node_id
                        or ack.receiver_id != 0
                        or ack.payload.get("original_type") != "NODE_RPC"):
                    raise ConnectionError("Invalid node RPC acknowledgement")
                if "error" in ack.payload:
                    raise RuntimeError(ack.payload["error"])
                return ack.payload.get("result")
        except Exception:
            raw_socket.close()
            raise
