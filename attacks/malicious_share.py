"""
Malicious Share Distribution Attack Simulation

This module simulates a malicious node sending incorrect shares during DKG.
This tests the VSS verification and complaint mechanism.
"""

import sys
import os
from typing import Dict, List

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.polynomial import Polynomial, ShamirSecretSharing
from vss.verification import VSSVerifier


class MaliciousShareAttacker:
    """
    Simulates a malicious node that sends incorrect shares during DKG.
    """

    def __init__(self, prime):
        """
        Initialize the malicious share attacker.

        Args:
            prime: The prime defining the finite field
        """
        self.prime = prime
        self.sss = ShamirSecretSharing(threshold=3, total_shares=5, prime=prime)

    def generate_malicious_polynomial(self, honest_polynomial: Polynomial,
                                       corrupt_index: int = 1) -> Polynomial:
        """
        Generate a polynomial that sends incorrect shares to specific nodes.

        Args:
            honest_polynomial: The honest polynomial that should be used
            corrupt_index: Index of coefficient to corrupt (0 = secret, 1 = linear, etc.)

        Returns:
            Polynomial with corrupted coefficient
        """
        # Copy the honest coefficients
        corrupted_coeffs = honest_polynomial.coefficients.copy()

        # Corrupt the specified coefficient
        if corrupt_index < len(corrupted_coeffs):
            corrupted_coeffs[corrupt_index] = (corrupted_coeffs[corrupt_index] + 1) % self.prime

        return Polynomial(corrupted_coeffs, self.prime)

    def generate_incorrect_share(self, honest_polynomial: Polynomial,
                                  target_node_id: int) -> int:
        """
        Generate an incorrect share for a specific node.

        Args:
            honest_polynomial: The honest polynomial
            target_node_id: The node to send incorrect share to

        Returns:
            Incorrect share value
        """
        # Get the honest share
        honest_share = honest_polynomial.evaluate(target_node_id)

        # Return incorrect share (honest + 1)
        return (honest_share + 1) % self.prime

    def simulate_attack(self, malicious_node_id: int, target_node_ids: List[int],
                        honest_polynomial: Polynomial) -> Dict[int, int]:
        """
        Simulate a malicious node sending incorrect shares to target nodes.

        Args:
            malicious_node_id: ID of the malicious node
            target_node_ids: List of nodes to send incorrect shares to
            honest_polynomial: The honest polynomial

        Returns:
            Dict mapping target_node_id to incorrect share
        """
        incorrect_shares = {}

        for target_id in target_node_ids:
            incorrect_share = self.generate_incorrect_share(honest_polynomial, target_id)
            incorrect_shares[target_id] = incorrect_share

        return incorrect_shares


def test_malicious_share_attack():
    """
    Test the malicious share distribution attack simulation.
    """
    print("=" * 60)
    print("Testing Malicious Share Distribution Attack")
    print("=" * 60)

    from dkg.polynomial import ShamirSecretSharing

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    attacker = MaliciousShareAttacker(prime)
    verifier = VSSVerifier(total_nodes=5, threshold=3)
    sss = ShamirSecretSharing(threshold=3, total_shares=5)

    # Generate honest polynomial
    secret = 12345
    honest_polynomial = sss.generate_polynomial(secret)

    print(f"\n1. Honest polynomial coefficients: {honest_polynomial.coefficients}")
    print(f"   Honest shares:")
    for x in range(1, 6):
        y = honest_polynomial.evaluate(x)
        print(f"     Node {x}: {y}")

    # Simulate malicious node 1 sending incorrect shares
    malicious_node_id = 1
    target_nodes = [2, 3, 4, 5]

    print(f"\n2. Simulating malicious node {malicious_node_id} sending incorrect shares:")
    incorrect_shares = attacker.simulate_attack(malicious_node_id, target_nodes, honest_polynomial)

    for target_id, incorrect_share in incorrect_shares.items():
        honest_share = honest_polynomial.evaluate(target_id)
        print(f"   Node {target_id}: honest={honest_share}, incorrect={incorrect_share}")

    # Verify incorrect shares
    print(f"\n3. Verifying incorrect shares:")
    for target_id in target_nodes:
        incorrect_share = incorrect_shares[target_id]

        result = verifier.verify_share(
            verifier_id=target_id,
            dealer_id=malicious_node_id,
            share_x=target_id,
            share_value=incorrect_share,
            commitment_set=None,  # Not used in simplified verification
            polynomial_coefficients=honest_polynomial.coefficients,
            prime=prime
        )

        print(f"   Node {target_id}: {'VALID' if result.is_valid else 'INVALID'} - {result.reason}")

        if not result.is_valid:
            # File complaint
            from vss.verification import Complaint
            commitment_set = type('obj', (object,), {'commitments': []})()  # Dummy
            complaint = verifier.file_complaint(
                complainant_id=target_id,
                dealer_id=malicious_node_id,
                share_x=target_id,
                share_value=incorrect_share,
                commitment_set=commitment_set
            )

            # Validate complaint
            is_valid = verifier.validate_complaint(
                complaint=complaint,
                polynomial_coefficients=honest_polynomial.coefficients,
                prime=prime
            )
            print(f"   Complaint validated: {is_valid}")

    # Check malicious dealer status
    print(f"\n4. Malicious dealers detected: {verifier.get_malicious_dealers()}")

    if malicious_node_id in verifier.get_malicious_dealers():
        print(f"   ✓ Malicious node {malicious_node_id} correctly identified")

    verifier.print_status()

    print("\n" + "=" * 60)
    print("Malicious Share Attack test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_malicious_share_attack()
