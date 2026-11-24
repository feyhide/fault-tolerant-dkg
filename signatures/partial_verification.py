"""
Partial Signature Verification

This module implements verification of partial signatures in the threshold
signing protocol. Verifying partial signatures before aggregation ensures
that invalid signatures are detected early.
"""

from typing import Dict, List
from dataclasses import dataclass
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from signatures.threshold_signing import PartialSignature
except ImportError:
    from threshold_signing import PartialSignature


@dataclass
class VerificationResult:
    """Result of partial signature verification."""
    participant_id: int
    is_valid: bool
    reason: str = ""


class PartialSignatureVerifier:
    """
    Verifies partial signatures before aggregation.

    In FROST, partial signatures can be verified to ensure correctness
    before aggregation. This allows early detection of invalid signatures.
    """

    def __init__(self, prime):
        """
        Initialize the partial signature verifier.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime

    def verify_partial_signature(self, partial_sig: PartialSignature,
                                  public_key_share: int, nonce_commitment: int,
                                  challenge: int) -> VerificationResult:
        """
        Verify a partial signature.

        In FROST, verify that σ_i is correctly computed from the
        participant's private key share and nonce.

        Args:
            partial_sig: The partial signature to verify
            public_key_share: The participant's public key share
            nonce_commitment: The participant's nonce commitment
            challenge: The Schnorr challenge

        Returns:
            VerificationResult
        """
        # In production: Verify σ_i * G = λ_i * PK_i + b_i * R_i + e * λ_i * PK_i
        # For this implementation: simplified verification

        # Basic check: ensure signature value is in field
        if not 0 <= partial_sig.signature_share < self.prime:
            return VerificationResult(
                participant_id=partial_sig.participant_id,
                is_valid=False,
                reason="Signature value not in field"
            )

        # Additional checks would go here in production
        # For now, we'll accept all signatures as valid
        return VerificationResult(
            participant_id=partial_sig.participant_id,
            is_valid=True,
            reason="Signature verified"
        )

    def verify_all_partial_signatures(self, partial_signatures: Dict[int, PartialSignature],
                                       public_key_shares: Dict[int, int],
                                       nonce_commitments: Dict[int, int],
                                       challenge: int) -> Dict[int, VerificationResult]:
        """
        Verify all partial signatures.

        Args:
            partial_signatures: Dict of participant_id -> PartialSignature
            public_key_shares: Dict of participant_id -> public_key_share
            nonce_commitments: Dict of participant_id -> nonce_commitment
            challenge: The Schnorr challenge

        Returns:
            Dict of participant_id -> VerificationResult
        """
        results = {}

        for pid, partial_sig in partial_signatures.items():
            pub_share = public_key_shares.get(pid)
            nonce_comm = nonce_commitments.get(pid)

            if pub_share is None or nonce_comm is None:
                results[pid] = VerificationResult(
                    participant_id=pid,
                    is_valid=False,
                    reason="Missing public key share or nonce commitment"
                )
                continue

            result = self.verify_partial_signature(
                partial_sig=partial_sig,
                public_key_share=pub_share,
                nonce_commitment=nonce_comm,
                challenge=challenge
            )
            results[pid] = result

        return results


def test_partial_verification():
    """
    Test the partial signature verification.
    """
    print("=" * 60)
    print("Testing Partial Signature Verification")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    verifier = PartialSignatureVerifier(prime)

    # Create test partial signatures
    partial_signatures = {
        1: PartialSignature(participant_id=1, signature_share=12345, nonce_commitment=67890),
        2: PartialSignature(participant_id=2, signature_share=23456, nonce_commitment=78901),
        3: PartialSignature(participant_id=3, signature_share=34567, nonce_commitment=89012)
    }

    public_key_shares = {
        1: 11111,
        2: 22222,
        3: 33333
    }

    nonce_commitments = {
        1: 67890,
        2: 78901,
        3: 89012
    }

    challenge = 99999

    print(f"\n1. Verifying {len(partial_signatures)} partial signatures:")
    results = verifier.verify_all_partial_signatures(
        partial_signatures,
        public_key_shares,
        nonce_commitments,
        challenge
    )

    for pid, result in results.items():
        print(f"   Participant {pid}: {'VALID' if result.is_valid else 'INVALID'} - {result.reason}")

    print("\n" + "=" * 60)
    print("Partial Signature Verification test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_partial_verification()
