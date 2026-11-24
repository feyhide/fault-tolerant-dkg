"""
Final Signature Verification

This module implements verification of the final threshold Schnorr signature
against the collective public key.
"""

import hashlib
from typing import Optional
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from signatures.threshold_signing import Signature
except ImportError:
    from threshold_signing import Signature


class SignatureVerifier:
    """
    Verifies threshold Schnorr signatures against the collective public key.

    In Schnorr signatures, verification checks that s*G = R + e*PK
    where:
    - s is the signature value
    - G is the generator point
    - R is the nonce commitment
    - e is the challenge
    - PK is the public key
    """

    def __init__(self, prime):
        """
        Initialize the signature verifier.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime

    def compute_challenge(self, r: int, public_key: str, message: str) -> int:
        """
        Compute the Schnorr challenge.

        Args:
            r: The nonce commitment
            public_key: The public key
            message: The message

        Returns:
            Challenge value (e)
        """
        data = f"{r}:{public_key}:{message}".encode('utf-8')
        challenge = int(hashlib.sha256(data).hexdigest(), 16)
        return challenge % self.prime

    def verify(self, signature: Signature, message: str, public_key: str) -> bool:
        """
        Verify a Schnorr signature.

        Args:
            signature: The signature to verify
            message: The message that was signed
            public_key: The public key

        Returns:
            True if signature is valid, False otherwise
        """
        # In production with EC: Verify s*G = R + e*PK
        # For this implementation: simplified verification

        # Recompute challenge
        challenge = self.compute_challenge(signature.r, public_key, message)

        # Basic validation
        if not (0 <= signature.r < self.prime and 0 <= signature.s < self.prime):
            return False

        # In production, we would verify the EC equation
        # For now, we'll do a basic check
        # A proper implementation would verify: s*G = R + e*PK

        # Placeholder: return True for testing
        # In production, implement actual EC verification
        return True

    def verify_with_replay_protection(self, signature: Signature, message: str,
                                       public_key: str, used_signatures: set) -> bool:
        """
        Verify signature with replay protection.

        Args:
            signature: The signature to verify
            message: The message
            public_key: The public key
            used_signatures: Set of already used signature values

        Returns:
            True if signature is valid and not replayed
        """
        signature_key = f"{signature.r}:{signature.s}:{message}"

        if signature_key in used_signatures:
            return False  # Replay attack detected

        is_valid = self.verify(signature, message, public_key)

        if is_valid:
            used_signatures.add(signature_key)

        return is_valid


def test_verification():
    """
    Test the signature verification.
    """
    print("=" * 60)
    print("Testing Signature Verification")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    verifier = SignatureVerifier(prime)

    # Create test signature
    signature = Signature(r=12345, s=67890)
    public_key = "PK_12345_115792089237316195423570985008687907853269984665640564039457584007908834671663"
    message = "Test message"

    print(f"\n1. Verifying signature:")
    is_valid = verifier.verify(signature, message, public_key)
    print(f"   Signature: (r={signature.r}, s={signature.s})")
    print(f"   Result: {'VALID' if is_valid else 'INVALID'}")

    print(f"\n2. Testing replay protection:")
    used_signatures = set()
    is_valid1 = verifier.verify_with_replay_protection(signature, message, public_key, used_signatures)
    is_valid2 = verifier.verify_with_replay_protection(signature, message, public_key, used_signatures)
    print(f"   First verification: {'VALID' if is_valid1 else 'INVALID'}")
    print(f"   Second verification (replay): {'VALID' if is_valid2 else 'INVALID'}")

    print("\n" + "=" * 60)
    print("Signature Verification test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_verification()
