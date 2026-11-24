"""
Nonce Generation for Threshold Schnorr Signatures

This module implements nonce generation for the FROST (Flexible Round-Optimized Schnorr Threshold)
signing protocol. Nonces are critical for signature security and must never be reused.

FROST requires each participant to generate a fresh signing nonce for each signature round.
"""

import random
import sys
import os
from typing import Tuple
from dataclasses import dataclass

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@dataclass
class Nonce:
    """A signing nonce with its commitment."""
    nonce_value: int
    commitment: int
    participant_id: int


class NonceGenerator:
    """
    Generates nonces for threshold Schnorr signing.

    In FROST, each participant generates a random nonce and commits to it
    before revealing the actual nonce value. This prevents nonce reuse attacks.
    """

    def __init__(self, prime: int):
        """
        Initialize the nonce generator.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime
        self.used_nonces: set = set()  # Track used nonces to prevent reuse

    def generate_nonce(self, participant_id: int) -> Nonce:
        """
        Generate a fresh nonce and its commitment.

        Args:
            participant_id: ID of the participant generating the nonce

        Returns:
            Nonce with nonce_value and commitment
        """
        # Generate random nonce value
        nonce_value = random.randint(1, self.prime - 1)

        # Ensure nonce hasn't been used (defensive check)
        while nonce_value in self.used_nonces:
            nonce_value = random.randint(1, self.prime - 1)

        # Mark nonce as used
        self.used_nonces.add(nonce_value)

        # Generate commitment (in production: C = G * nonce)
        # For this implementation: hash-based commitment
        commitment = self._generate_commitment(nonce_value, participant_id)

        return Nonce(
            nonce_value=nonce_value,
            commitment=commitment,
            participant_id=participant_id
        )

    def _generate_commitment(self, nonce_value: int, participant_id: int) -> int:
        """
        Generate a commitment for the nonce.

        In production with EC: C = G * nonce (EC point multiplication)
        For this implementation: hash-based commitment

        Args:
            nonce_value: The nonce value
            participant_id: The participant ID

        Returns:
            Commitment value
        """
        import hashlib
        data = f"{nonce_value}:{participant_id}".encode('utf-8')
        hash_value = int(hashlib.sha256(data).hexdigest(), 16)
        return hash_value % self.prime

    def verify_commitment(self, nonce: Nonce) -> bool:
        """
        Verify that a nonce matches its commitment.

        Args:
            nonce: The nonce to verify

        Returns:
            True if commitment matches nonce value
        """
        expected_commitment = self._generate_commitment(nonce.nonce_value, nonce.participant_id)
        return expected_commitment == nonce.commitment

    def reset(self):
        """Reset the used nonces tracking (for testing only)."""
        self.used_nonces.clear()


def test_nonce_generation():
    """
    Test the nonce generation implementation.
    """
    print("=" * 60)
    print("Testing Nonce Generation")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    generator = NonceGenerator(prime)

    print(f"\n1. Generating nonces for 5 participants:")
    nonces = []
    for i in range(1, 6):
        nonce = generator.generate_nonce(i)
        nonces.append(nonce)
        print(f"   Participant {i}: nonce={nonce.nonce_value}, commitment={nonce.commitment}")

    print(f"\n2. Verifying commitments:")
    for nonce in nonces:
        is_valid = generator.verify_commitment(nonce)
        print(f"   Participant {nonce.participant_id}: {'VALID' if is_valid else 'INVALID'}")

    print(f"\n3. Testing nonce uniqueness:")
    nonce_values = [n.nonce_value for n in nonces]
    if len(set(nonce_values)) == len(nonce_values):
        print(f"   All nonces are unique")
    else:
        print(f"   ERROR: Duplicate nonces detected!")

    print(f"\n4. Testing nonce reuse prevention:")
    participant_1 = nonces[0]
    new_nonce = generator.generate_nonce(participant_1.participant_id)
    if new_nonce.nonce_value != participant_1.nonce_value:
        print(f"   New nonce generated (different from previous)")
    else:
        print(f"   ERROR: Nonce reused!")

    print("\n" + "=" * 60)
    print("Nonce Generation test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_nonce_generation()
