"""Schnorr verification for final FROST secp256k1 signatures."""

from typing import Union

from dkg.curve import ECPoint, G, SECP256K1_N
from signatures.frost import compute_challenge
from signatures.threshold_signing import Signature


class SignatureVerifier:
    """Verify canonical FROST signatures against a collective public key."""

    def __init__(self, prime: int = SECP256K1_N):
        if prime != SECP256K1_N:
            raise ValueError("FROST scalar modulus must equal secp256k1 group order n")
        self.prime = SECP256K1_N

    def compute_challenge(
        self, r: str, public_key: str, message: Union[str, bytes]
    ) -> int:
        """Compute the RFC 9591 H2 challenge from canonical points and message."""
        nonce_point = ECPoint.from_hex(r)
        public_point = ECPoint.from_hex(public_key)
        message_bytes = message.encode("utf-8") if isinstance(message, str) else message
        if not isinstance(message_bytes, bytes):
            raise TypeError("message must be str or bytes")
        return compute_challenge(nonce_point, public_point, message_bytes)

    def verify(self, signature: Signature, message: Union[str, bytes], public_key: str) -> bool:
        """Return whether ``s*G == R + c*PK`` holds for this message and key."""
        try:
            if not isinstance(signature, Signature):
                return False
            if (isinstance(signature.s, bool) or not isinstance(signature.s, int)
                    or not 0 <= signature.s < self.prime):
                return False
            nonce_point = ECPoint.from_hex(signature.r)
            public_point = ECPoint.from_hex(public_key)
            if nonce_point.is_infinity() or public_point.is_infinity():
                return False
            challenge = self.compute_challenge(signature.r, public_key, message)
            return signature.s * G == nonce_point + challenge * public_point
        except (AttributeError, TypeError, ValueError):
            return False

    def verify_with_replay_protection(
        self,
        signature: Signature,
        message: Union[str, bytes],
        public_key: str,
        used_signatures: set,
    ) -> bool:
        """Verify once and record the signature/message tuple on success."""
        try:
            if not isinstance(used_signatures, set) or not isinstance(public_key, str):
                return False
            message_bytes = message.encode("utf-8") if isinstance(message, str) else message
            if not isinstance(message_bytes, bytes):
                return False
            signature_key = (signature.to_bytes(), message_bytes, public_key)
        except (AttributeError, TypeError, ValueError):
            return False
        if signature_key in used_signatures:
            return False
        if not self.verify(signature, message_bytes, public_key):
            return False
        used_signatures.add(signature_key)
        return True
