"""
Signature Aggregation

This module implements aggregation of partial signatures into a final
threshold signature. The aggregation combines the partial signatures
from multiple participants into a single valid Schnorr signature.
"""

from typing import Dict, List
from dataclasses import dataclass
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from signatures.threshold_signing import Signature, PartialSignature
except ImportError:
    from threshold_signing import Signature, PartialSignature


@dataclass
class AggregationResult:
    """Result of signature aggregation."""
    final_signature: Signature
    participant_count: int
    aggregated_from: List[int]


class SignatureAggregator:
    """
    Aggregates partial signatures into a final threshold signature.

    In FROST, the final signature is computed by summing all valid
    partial signatures: s = Σ σ_i mod n
    """

    def __init__(self, prime):
        """
        Initialize the signature aggregator.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime

    def aggregate(self, partial_signatures: Dict[int, PartialSignature],
                  aggregate_nonce: int) -> AggregationResult:
        """
        Aggregate partial signatures into a final signature.

        Args:
            partial_signatures: Dict of participant_id -> PartialSignature
            aggregate_nonce: The aggregate nonce commitment (R)

        Returns:
            AggregationResult with final signature
        """
        # Sum all partial signatures
        final_s = sum(ps.signature_share for ps in partial_signatures.values()) % self.prime

        # Create final signature
        final_signature = Signature(r=aggregate_nonce, s=final_s)

        return AggregationResult(
            final_signature=final_signature,
            participant_count=len(partial_signatures),
            aggregated_from=list(partial_signatures.keys())
        )

    def aggregate_with_verification(self, partial_signatures: Dict[int, PartialSignature],
                                    aggregate_nonce: int, valid_participants: List[int]) -> AggregationResult:
        """
        Aggregate only valid partial signatures.

        Args:
            partial_signatures: Dict of participant_id -> PartialSignature
            aggregate_nonce: The aggregate nonce commitment (R)
            valid_participants: List of valid participant IDs

        Returns:
            AggregationResult with final signature
        """
        # Filter to only valid participants
        valid_sigs = {pid: sig for pid, sig in partial_signatures.items() if pid in valid_participants}

        # Check we have enough participants
        if len(valid_sigs) < 1:
            raise ValueError("No valid partial signatures to aggregate")

        # Aggregate
        return self.aggregate(valid_sigs, aggregate_nonce)


def test_aggregation():
    """
    Test the signature aggregation.
    """
    print("=" * 60)
    print("Testing Signature Aggregation")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    aggregator = SignatureAggregator(prime)

    # Create test partial signatures
    partial_signatures = {
        1: PartialSignature(participant_id=1, signature_share=100, nonce_commitment=500),
        2: PartialSignature(participant_id=2, signature_share=200, nonce_commitment=600),
        3: PartialSignature(participant_id=3, signature_share=300, nonce_commitment=700)
    }

    aggregate_nonce = 1000

    print(f"\n1. Aggregating {len(partial_signatures)} partial signatures:")
    result = aggregator.aggregate(partial_signatures, aggregate_nonce)

    print(f"   Final signature: (r={result.final_signature.r}, s={result.final_signature.s})")
    print(f"   Participant count: {result.participant_count}")
    print(f"   Aggregated from: {result.aggregated_from}")

    print(f"\n2. Aggregating with verification (only participants 1 and 2):")
    valid_participants = [1, 2]
    result = aggregator.aggregate_with_verification(partial_signatures, aggregate_nonce, valid_participants)

    print(f"   Final signature: (r={result.final_signature.r}, s={result.final_signature.s})")
    print(f"   Participant count: {result.participant_count}")
    print(f"   Aggregated from: {result.aggregated_from}")

    print("\n" + "=" * 60)
    print("Signature Aggregation test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_aggregation()
