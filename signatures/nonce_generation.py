"""Fresh two-scalar signing nonces for FROST participants."""

import secrets
from dataclasses import dataclass, field

from dkg.curve import ECPoint, G, SECP256K1_N
from signatures.frost import hash_to_scalar, serialize_scalar


@dataclass(frozen=True)
class Nonce:
    """FROST hiding/binding nonces and their public commitments.

    Secret nonce scalars are excluded from repr so logging a Nonce is safe.
    Participants should retain this object locally and publish only the
    commitment points.
    """

    participant_id: int
    hiding_nonce: int = field(repr=False)
    binding_nonce: int = field(repr=False)
    hiding_commitment: ECPoint
    binding_commitment: ECPoint

    @property
    def nonce_value(self) -> int:
        """Legacy benchmark accessor for the hiding nonce."""
        return self.hiding_nonce

    @property
    def commitment(self) -> ECPoint:
        """Legacy benchmark accessor for the hiding commitment point."""
        return self.hiding_commitment


class NonceGenerator:
    """Generate one-use FROST nonce pairs using fresh OS randomness."""

    def __init__(self, prime: int = SECP256K1_N):
        if prime != SECP256K1_N:
            raise ValueError("FROST nonce field must equal secp256k1 group order n")
        self.prime = SECP256K1_N
        self.used_nonces: set[int] = set()

    def _nonce(self, secret_share: int) -> int:
        if isinstance(secret_share, bool) or not isinstance(secret_share, int):
            raise ValueError("secret share must be a scalar")
        if not 0 <= secret_share < self.prime:
            raise ValueError("secret share is outside the scalar field")
        while True:
            fresh_randomness = secrets.token_bytes(32)
            nonce = hash_to_scalar(fresh_randomness + serialize_scalar(secret_share), b"nonce")
            if nonce != 0:
                return nonce

    def generate_nonce(self, participant_id: int, secret_share: int = 0) -> Nonce:
        """Generate and retain-check a fresh pair of non-zero nonce scalars."""
        if isinstance(participant_id, bool) or not isinstance(participant_id, int):
            raise ValueError("participant ID must be a non-zero scalar")
        if not 1 <= participant_id < self.prime:
            raise ValueError("participant ID must be a non-zero scalar")

        pair = (self._nonce(secret_share), self._nonce(secret_share))
        while pair[0] in self.used_nonces or pair[1] in self.used_nonces or pair[0] == pair[1]:
            pair = (self._nonce(secret_share), self._nonce(secret_share))
        self.used_nonces.update(pair)
        return Nonce(
            participant_id=participant_id,
            hiding_nonce=pair[0],
            binding_nonce=pair[1],
            hiding_commitment=pair[0] * G,
            binding_commitment=pair[1] * G,
        )

    def verify_commitment(self, nonce: Nonce) -> bool:
        """Check both public nonce commitments against their secret scalars."""
        return (
            isinstance(nonce, Nonce)
            and nonce.hiding_commitment == nonce.hiding_nonce * G
            and nonce.binding_commitment == nonce.binding_nonce * G
        )

    def reset(self):
        """Clear local reuse tracking; intended only for isolated tests."""
        self.used_nonces.clear()


def test_nonce_generation():
    """Small redacted smoke test for nonce generation."""
    generator = NonceGenerator()
    nonces = [generator.generate_nonce(i, secret_share=i) for i in range(1, 6)]
    assert all(generator.verify_commitment(nonce) for nonce in nonces)
    assert len({(n.hiding_nonce, n.binding_nonce) for n in nonces}) == len(nonces)
    print("Generated and verified five unique FROST nonce pairs [VALUES REDACTED]")


if __name__ == "__main__":
    test_nonce_generation()
