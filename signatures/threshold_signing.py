"""Two-round FROST signing over secp256k1 (RFC 9591 ciphersuite)."""

import secrets
from dataclasses import dataclass
from typing import Dict, List, Tuple, Union

from dkg.curve import ECPoint, G, SECP256K1_N
from signatures.frost import (
    compute_binding_factors,
    compute_challenge,
    compute_group_commitment,
    derive_interpolating_value,
)


@dataclass(frozen=True, init=False)
class PartialSignature:
    """Public output from one signer; contains no private key or nonce scalar."""

    participant_id: int
    signature_share: int
    hiding_nonce_commitment: str
    binding_nonce_commitment: str

    def __init__(
        self,
        participant_id: int,
        signature_share: int,
        hiding_nonce_commitment: str = "",
        binding_nonce_commitment: str = "",
        nonce_commitment=None,
    ):
        # Keep the earlier constructor argument available for attack fixtures
        # and callers migrating from the previous single-commitment shape.
        if nonce_commitment is not None:
            if isinstance(nonce_commitment, (tuple, list)) and len(nonce_commitment) == 2:
                hiding_nonce_commitment, binding_nonce_commitment = nonce_commitment
            else:
                hiding_nonce_commitment = binding_nonce_commitment = "INFINITY"
        object.__setattr__(self, "participant_id", participant_id)
        object.__setattr__(self, "signature_share", signature_share)
        object.__setattr__(self, "hiding_nonce_commitment", hiding_nonce_commitment)
        object.__setattr__(self, "binding_nonce_commitment", binding_nonce_commitment)

    @property
    def nonce_commitment(self) -> Tuple[str, str]:
        """Return the public hiding and binding commitments."""
        return self.hiding_nonce_commitment, self.binding_nonce_commitment


@dataclass(frozen=True)
class Signature:
    """Schnorr signature ``(R, z)`` with compressed SEC1 encoding for R."""

    r: str
    s: int

    def to_bytes(self) -> bytes:
        """Return the RFC 9591 secp256k1 encoding: 33-byte R followed by 32-byte z."""
        point = ECPoint.from_hex(self.r)
        if (point.is_infinity() or isinstance(self.s, bool) or not isinstance(self.s, int)
                or not 0 <= self.s < SECP256K1_N):
            raise ValueError("Signature contains an invalid point or scalar")
        return bytes.fromhex(point.to_hex()) + self.s.to_bytes(32, "big")

    @classmethod
    def from_bytes(cls, encoded: bytes) -> "Signature":
        """Parse and validate the fixed-width RFC 9591 secp256k1 signature."""
        if not isinstance(encoded, bytes) or len(encoded) != 65:
            raise ValueError("FROST secp256k1 signatures must be exactly 65 bytes")
        point = ECPoint.from_hex(encoded[:33].hex())
        scalar = int.from_bytes(encoded[33:], "big")
        if point.is_infinity() or scalar >= SECP256K1_N:
            raise ValueError("Signature contains an invalid point or scalar")
        return cls(r=point.to_hex(), s=scalar)


class ThresholdSchnorr:
    """Coordinate FROST without receiving any participant's private share."""

    def __init__(self, threshold: int, total_nodes: int, prime: int = SECP256K1_N):
        if threshold < 1 or total_nodes < threshold:
            raise ValueError("Require 1 <= threshold <= total_nodes")
        if total_nodes >= SECP256K1_N:
            raise ValueError("Participant identifiers must be less than the group order")
        if prime != SECP256K1_N:
            raise ValueError("FROST scalar modulus must equal secp256k1 group order n")
        self.threshold = threshold
        self.total_nodes = total_nodes
        self.prime = SECP256K1_N

    def select_participants(self, available_node_ids: List[int]) -> List[int]:
        """Select the lowest threshold-sized valid participant subset."""
        if len(set(available_node_ids)) != len(available_node_ids):
            raise ValueError("Participant IDs must be unique")
        if any(
            isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= self.total_nodes
            for pid in available_node_ids
        ):
            raise ValueError("Participant IDs must be configured non-zero node IDs")
        if len(available_node_ids) < self.threshold:
            raise ValueError(
                f"Need at least {self.threshold} participants, only {len(available_node_ids)} available"
            )
        return sorted(available_node_ids)[:self.threshold]

    def compute_lagrange_coefficient(self, participant_id: int, all_participants: List[int]) -> int:
        """Return this participant's interpolation coefficient at zero."""
        return derive_interpolating_value(all_participants, participant_id)

    def verify_signature(self, signature: Signature, message: Union[str, bytes], public_key: str) -> bool:
        """Verify ``s*G == R + c*PK`` with canonical scalar and point inputs."""
        try:
            message_bytes = message.encode("utf-8") if isinstance(message, str) else message
            if not isinstance(message_bytes, bytes):
                return False
            if isinstance(signature.s, bool) or not isinstance(signature.s, int):
                return False
            if not 0 <= signature.s < self.prime:
                return False
            nonce_point = ECPoint.from_hex(signature.r)
            public_point = ECPoint.from_hex(public_key)
            if nonce_point.is_infinity() or public_point.is_infinity():
                return False
            challenge = compute_challenge(nonce_point, public_point, message_bytes)
            return signature.s * G == nonce_point + challenge * public_point
        except (AttributeError, TypeError, ValueError):
            return False

    def execute_signing(
        self,
        message: Union[str, bytes],
        participants: Dict[int, object],
        public_key: str,
    ) -> Tuple[Signature, Dict[int, PartialSignature]]:
        """Run two-round FROST using Node participants that retain secret state.

        The coordinator receives only nonce commitment points and public
        signature shares. Passing integers or a mapping of private key shares
        is deliberately rejected.
        """
        message_bytes = message.encode("utf-8") if isinstance(message, str) else message
        if not isinstance(message_bytes, bytes):
            raise TypeError("message must be str or bytes")
        public_point = ECPoint.from_hex(public_key)
        if public_point.is_infinity():
            raise ValueError("Collective public key cannot be the identity point")
        if not isinstance(participants, dict):
            raise TypeError("participants must map node IDs to node objects")

        available = []
        for participant_id, node in participants.items():
            if (isinstance(participant_id, bool) or not isinstance(participant_id, int)
                    or not 1 <= participant_id <= self.total_nodes):
                raise ValueError("Invalid participant ID")
            if not callable(getattr(node, "frost_commit", None)):
                raise TypeError("FROST participants must keep signing state inside Node instances")
            if getattr(getattr(node, "config", None), "node_id", None) != participant_id:
                raise ValueError("Participant map keys must match node IDs")
            status = getattr(node, "get_status", lambda: None)()
            if getattr(status, "value", status) == "online" and node.has_private_key_share():
                available.append(participant_id)
        selected = self.select_participants(available)
        selected_nodes = {pid: participants[pid] for pid in selected}
        session_id = secrets.token_hex(32)
        created = []

        try:
            print("\nStarting two-round FROST signing")
            print(f"Message: {message_bytes.decode('utf-8', errors='replace')}")
            print(f"Participants: {selected}")

            # Round one: signers create two local one-use nonces and publish points.
            commitment_hex: Dict[int, Tuple[str, str]] = {}
            for pid, node in selected_nodes.items():
                commitment_hex[pid] = node.frost_commit(session_id)
                created.append(node)

            commitments: Dict[int, Tuple[ECPoint, ECPoint]] = {
                pid: (ECPoint.from_hex(pair[0]), ECPoint.from_hex(pair[1]))
                for pid, pair in commitment_hex.items()
            }
            binding_factors = compute_binding_factors(public_point, commitments, message_bytes)
            group_commitment = compute_group_commitment(commitments, binding_factors)

            # Round two: each node independently validates the package, consumes
            # its nonce pair once, and returns only z_i.
            partials: Dict[int, PartialSignature] = {}
            for pid, node in selected_nodes.items():
                z_i = node.frost_sign_share(
                    session_id=session_id,
                    message=message_bytes,
                    collective_public_key=public_key,
                    commitment_list=commitment_hex,
                    threshold=self.threshold,
                )
                partials[pid] = PartialSignature(
                    participant_id=pid,
                    signature_share=z_i,
                    hiding_nonce_commitment=commitment_hex[pid][0],
                    binding_nonce_commitment=commitment_hex[pid][1],
                )

            from signatures.aggregation import SignatureAggregator

            public_key_shares = {
                pid: node.public_key_share for pid, node in selected_nodes.items()
            }
            aggregation = SignatureAggregator(
                threshold=self.threshold,
                total_nodes=self.total_nodes,
                prime=self.prime,
            ).aggregate(
                partial_signatures=partials,
                commitment_list=commitment_hex,
                public_key_shares=public_key_shares,
                group_public_key=public_key,
                message=message_bytes,
            )
            signature = aggregation.final_signature

            print("FROST signing complete; final Schnorr signature verified")
            return signature, partials
        finally:
            for node in created:
                node.frost_abort(session_id)
