"""
Invalid Partial Signature Attack Simulation

This module simulates a malicious node sending corrupted partial signatures
during threshold signing. This tests the partial signature verification.
"""

import sys
import os
from typing import Dict, List

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'signatures'))

try:
    from signatures.threshold_signing import PartialSignature
except ImportError:
    from threshold_signing import PartialSignature


class InvalidSignatureAttacker:
    """
    Simulates a malicious node that sends corrupted partial signatures.
    """

    def __init__(self, prime):
        """
        Initialize the invalid signature attacker.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime

    def generate_invalid_partial_signature(self, participant_id: int,
                                            honest_signature: int) -> PartialSignature:
        """
        Generate an invalid partial signature for a participant.

        Args:
            participant_id: ID of the participant
            honest_signature: The honest partial signature value

        Returns:
            PartialSignature with corrupted value
        """
        # Corrupt the signature (honest + 1)
        invalid_signature = (honest_signature + 1) % self.prime

        return PartialSignature(
            participant_id=participant_id,
            signature_share=invalid_signature,
            nonce_commitment=0  # Dummy commitment
        )

    def generate_zero_signature(self, participant_id: int) -> PartialSignature:
        """
        Generate a zero partial signature (invalid).

        Args:
            participant_id: ID of the participant

        Returns:
            PartialSignature with zero value
        """
        return PartialSignature(
            participant_id=participant_id,
            signature_share=0,
            nonce_commitment=0
        )

    def generate_out_of_range_signature(self, participant_id: int) -> PartialSignature:
        """
        Generate a signature value outside the field (invalid).

        Args:
            participant_id: ID of the participant

        Returns:
            PartialSignature with out-of-range value
        """
        return PartialSignature(
            participant_id=participant_id,
            signature_share=self.prime + 1,  # Out of range
            nonce_commitment=0
        )

    def simulate_attack(self, malicious_participant_id: int,
                        honest_signatures: Dict[int, int]) -> Dict[int, PartialSignature]:
        """
        Simulate a malicious participant sending invalid partial signature.

        Args:
            malicious_participant_id: ID of the malicious participant
            honest_signatures: Dict of participant_id -> honest signature

        Returns:
            Dict with corrupted signature for malicious participant
        """
        corrupted_signatures = {}

        for pid, honest_sig in honest_signatures.items():
            if pid == malicious_participant_id:
                # Corrupt this participant's signature
                corrupted_signatures[pid] = self.generate_invalid_partial_signature(pid, honest_sig)
            else:
                # Keep honest signatures
                corrupted_signatures[pid] = PartialSignature(
                    participant_id=pid,
                    signature_share=honest_sig,
                    nonce_commitment=0
                )

        return corrupted_signatures


def test_invalid_signature_attack():
    """
    Test the invalid partial signature attack simulation.
    """
    print("=" * 60)
    print("Testing Invalid Partial Signature Attack")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing
    from partial_verification import PartialSignatureVerifier

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    attacker = InvalidSignatureAttacker(prime)
    verifier = PartialSignatureVerifier(prime)

    # Simulate honest partial signatures
    honest_signatures = {
        1: 100,
        2: 200,
        3: 300
    }

    print(f"\n1. Honest partial signatures:")
    for pid, sig in honest_signatures.items():
        print(f"   Participant {pid}: {sig}")

    # Simulate malicious participant 2
    malicious_participant_id = 2

    print(f"\n2. Simulating malicious participant {malicious_participant_id}:")
    corrupted_signatures = attacker.simulate_attack(malicious_participant_id, honest_signatures)

    for pid, ps in corrupted_signatures.items():
        is_corrupted = (ps.signature_share != honest_signatures[pid])
        print(f"   Participant {pid}: {ps.signature_share} {'(CORRUPTED)' if is_corrupted else '(honest)'}")

    # Verify partial signatures
    print(f"\n3. Verifying partial signatures:")
    public_key_shares = {1: 111, 2: 222, 3: 333}
    nonce_commitments = {1: 444, 2: 555, 3: 666}
    challenge = 999

    results = verifier.verify_all_partial_signatures(
        corrupted_signatures,
        public_key_shares,
        nonce_commitments,
        challenge
    )

    for pid, result in results.items():
        print(f"   Participant {pid}: {'VALID' if result.is_valid else 'INVALID'} - {result.reason}")

    # Test zero signature
    print(f"\n4. Testing zero signature attack:")
    zero_sig = attacker.generate_zero_signature(1)
    result = verifier.verify_partial_signature(
        zero_sig,
        public_key_shares[1],
        nonce_commitments[1],
        challenge
    )
    print(f"   Zero signature: {'VALID' if result.is_valid else 'INVALID'} - {result.reason}")

    # Test out-of-range signature
    print(f"\n5. Testing out-of-range signature attack:")
    oor_sig = attacker.generate_out_of_range_signature(1)
    result = verifier.verify_partial_signature(
        oor_sig,
        public_key_shares[1],
        nonce_commitments[1],
        challenge
    )
    print(f"   Out-of-range signature: {'VALID' if result.is_valid else 'INVALID'} - {result.reason}")

    print("\n" + "=" * 60)
    print("Invalid Signature Attack test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_invalid_signature_attack()
