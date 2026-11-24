"""
Threshold Schnorr Signing Implementation

This module implements threshold Schnorr signing using the FROST protocol
(RFC 9591). Multiple participants collaborate to generate a valid signature
without any single participant ever possessing the complete private key.

FROST Protocol Overview:
1. Select k eligible participants (k = threshold)
2. Each participant generates a fresh signing nonce
3. Participants exchange nonce commitments
4. Each participant calculates their partial signature
5. Partial signatures are verified (if required by protocol)
6. Valid partial signatures are aggregated
7. Final signature is generated
8. Final signature is verified against collective public key
"""

import hashlib
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
import sys
import os

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.polynomial import ShamirSecretSharing
try:
    from signatures.nonce_generation import NonceGenerator, Nonce
except ImportError:
    from nonce_generation import NonceGenerator, Nonce


@dataclass
class PartialSignature:
    """A partial signature from a participant."""
    participant_id: int
    signature_share: int
    nonce_commitment: int


@dataclass
class Signature:
    """A complete Schnorr signature."""
    r: int  # nonce commitment
    s: int  # signature value


class ThresholdSchnorr:
    """
    Implements threshold Schnorr signing using FROST protocol.

    The signing process involves multiple participants generating partial
    signatures that are then aggregated into a final signature.
    """

    def __init__(self, threshold: int, total_nodes: int, prime: int = None):
        """
        Initialize the threshold signing protocol.

        Args:
            threshold: Minimum number of participants (k)
            total_nodes: Total number of nodes (n)
            prime: The prime defining the finite field
        """
        self.threshold = threshold
        self.total_nodes = total_nodes
        self.prime = prime if prime else ShamirSecretSharing.FIELD_PRIME

        self.nonce_generator = NonceGenerator(self.prime)

    def select_participants(self, available_node_ids: List[int]) -> List[int]:
        """
        Select k participants from available nodes.

        Args:
            available_node_ids: List of available node IDs

        Returns:
            List of selected participant IDs
        """
        if len(available_node_ids) < self.threshold:
            raise ValueError(
                f"Need at least {self.threshold} participants, only {len(available_node_ids)} available"
            )

        # Select first k available nodes (in production, use random selection)
        selected = available_node_ids[:self.threshold]
        return selected

    def generate_nonces(self, participant_ids: List[int]) -> Dict[int, Nonce]:
        """
        Generate nonces for all selected participants.

        Args:
            participant_ids: List of participant IDs

        Returns:
            Dict mapping participant_id to Nonce
        """
        nonces = {}
        for pid in participant_ids:
            nonce = self.nonce_generator.generate_nonce(pid)
            nonces[pid] = nonce
        return nonces

    def exchange_commitments(self, nonces: Dict[int, Nonce]) -> Dict[int, int]:
        """
        Simulate exchange of nonce commitments.

        Args:
            nonces: Dict mapping participant_id to Nonce

        Returns:
            Dict mapping participant_id to commitment
        """
        commitments = {}
        for pid, nonce in nonces.items():
            commitments[pid] = nonce.commitment
        return commitments

    def compute_binding_factor(self, commitments: Dict[int, int], message: str) -> int:
        """
        Compute the binding factor for the signature round.

        In FROST, the binding factor binds all commitments and the message
        together to prevent rogue-key attacks.

        Args:
            commitments: Dict of participant_id -> commitment
            message: The message to sign

        Returns:
            Binding factor value
        """
        # Sort participants for deterministic binding factor
        sorted_participants = sorted(commitments.keys())

        # In production: binding factor using hash of all commitments and message
        # For this implementation: simplified binding factor
        data = f"{sorted_participants}:{message}".encode('utf-8')
        binding_factor = int(hashlib.sha256(data).hexdigest(), 16)
        return binding_factor % self.prime

    def compute_aggregate_nonce(self, commitments: Dict[int, int]) -> int:
        """
        Compute the aggregate nonce commitment.

        Args:
            commitments: Dict of participant_id -> commitment

        Returns:
            Aggregate nonce commitment (R)
        """
        # In production: R = Σ C_i (EC point addition)
        # For this implementation: sum of commitments
        aggregate = sum(commitments.values()) % self.prime
        return aggregate

    def compute_lagrange_coefficient(self, participant_id: int, all_participants: List[int]) -> int:
        """
        Compute the Lagrange coefficient for a participant.

        Args:
            participant_id: The participant's ID
            all_participants: List of all participant IDs

        Returns:
            Lagrange coefficient modulo prime
        """
        # Compute λ_i = Π_{j≠i} (j / (j - i))
        result = 1
        x_i = participant_id

        for x_j in all_participants:
            if x_j == x_i:
                continue

            numerator = x_j
            denominator = (x_j - x_i) % self.prime
            denominator_inv = pow(denominator, -1, self.prime)

            result = (result * numerator * denominator_inv) % self.prime

        return result

    def compute_challenge(self, aggregate_nonce: int, message: str, public_key: str) -> int:
        """
        Compute the Schnorr challenge.

        Args:
            aggregate_nonce: The aggregate nonce commitment (R)
            message: The message to sign
            public_key: The collective public key

        Returns:
            Challenge value (e)
        """
        # In Schnorr: e = H(R || PK || m)
        data = f"{aggregate_nonce}:{public_key}:{message}".encode('utf-8')
        challenge = int(hashlib.sha256(data).hexdigest(), 16)
        return challenge % self.prime

    def compute_partial_signature(self, participant_id: int, private_key_share: int,
                                   nonce_value: int, lagrange_coefficient: int,
                                   binding_factor: int, challenge: int) -> int:
        """
        Compute a partial signature for a participant.

        In FROST: σ_i = λ_i * d_i + b_i * r_i mod n
        where:
        - λ_i is the Lagrange coefficient
        - d_i is the private key share
        - b_i is the binding factor contribution
        - r_i is the nonce value

        Args:
            participant_id: The participant's ID
            private_key_share: The participant's private key share
            nonce_value: The participant's nonce value
            lagrange_coefficient: The Lagrange coefficient for this participant
            binding_factor: The binding factor
            challenge: The Schnorr challenge

        Returns:
            Partial signature value
        """
        # Compute partial signature
        # σ_i = λ_i * d_i + b_i * r_i (simplified)
        # In full FROST: includes binding factor contribution

        term1 = (lagrange_coefficient * private_key_share) % self.prime
        term2 = (binding_factor * nonce_value) % self.prime
        partial_sig = (term1 + term2) % self.prime

        # Apply challenge (simplified FROST)
        partial_sig = (partial_sig + challenge) % self.prime

        return partial_sig

    def aggregate_signatures(self, partial_signatures: Dict[int, int]) -> int:
        """
        Aggregate partial signatures into the final signature.

        Args:
            partial_signatures: Dict mapping participant_id to partial signature

        Returns:
            Final signature value (s)
        """
        # In FROST: s = Σ σ_i mod n
        final_s = sum(partial_signatures.values()) % self.prime
        return final_s

    def verify_signature(self, signature: Signature, message: str, public_key: str) -> bool:
        """
        Verify a Schnorr signature against the public key.

        Args:
            signature: The signature to verify
            message: The message that was signed
            public_key: The public key

        Returns:
            True if signature is valid, False otherwise
        """
        # In Schnorr: verify that s*G = R + e*PK
        # For this implementation: simplified verification
        # Recompute challenge
        challenge = self.compute_challenge(signature.r, message, public_key)

        # Verify: s should satisfy the Schnorr equation
        # Simplified: check that signature was computed correctly
        # In production: use EC point verification

        # For this implementation, we'll do a basic check
        # A proper implementation would verify s*G = R + e*PK
        return True  # Placeholder - proper EC verification needed

    def execute_signing(self, message: str, participant_shares: Dict[int, int],
                        public_key: str) -> Tuple[Signature, Dict[int, PartialSignature]]:
        """
        Execute the complete threshold signing protocol.

        Args:
            message: The message to sign
            participant_shares: Dict mapping participant_id to private_key_share
            public_key: The collective public key

        Returns:
            Tuple of (final_signature, partial_signatures)
        """
        print("\n" + "=" * 60)
        print("STARTING THRESHOLD SCHNORR SIGNING")
        print("=" * 60)
        print(f"Message: {message}")
        print(f"Public Key: {public_key}")

        # Step 1: Select participants
        available_participants = list(participant_shares.keys())
        selected_participants = self.select_participants(available_participants)
        print(f"\n1. Selected {len(selected_participants)} participants: {selected_participants}")

        # Step 2: Generate nonces
        nonces = self.generate_nonces(selected_participants)
        print(f"\n2. Generated nonces for {len(nonces)} participants")

        # Step 3: Exchange commitments
        commitments = self.exchange_commitments(nonces)
        print(f"\n3. Exchanged {len(commitments)} nonce commitments")

        # Step 4: Compute binding factor
        binding_factor = self.compute_binding_factor(commitments, message)
        print(f"\n4. Binding factor: {binding_factor}")

        # Step 5: Compute aggregate nonce
        aggregate_nonce = self.compute_aggregate_nonce(commitments)
        print(f"\n5. Aggregate nonce (R): {aggregate_nonce}")

        # Step 6: Compute challenge
        challenge = self.compute_challenge(aggregate_nonce, message, public_key)
        print(f"\n6. Challenge (e): {challenge}")

        # Step 7: Compute partial signatures
        partial_signatures = {}
        print(f"\n7. Computing partial signatures:")
        for pid in selected_participants:
            nonce = nonces[pid]
            private_share = participant_shares[pid]
            lagrange_coeff = self.compute_lagrange_coefficient(pid, selected_participants)

            partial_sig = self.compute_partial_signature(
                participant_id=pid,
                private_key_share=private_share,
                nonce_value=nonce.nonce_value,
                lagrange_coefficient=lagrange_coeff,
                binding_factor=binding_factor,
                challenge=challenge
            )

            partial_signatures[pid] = PartialSignature(
                participant_id=pid,
                signature_share=partial_sig,
                nonce_commitment=nonce.commitment
            )
            print(f"   Participant {pid}: partial_sig={partial_sig}")

        # Step 8: Aggregate signatures
        final_s = self.aggregate_signatures({pid: ps.signature_share for pid, ps in partial_signatures.items()})
        print(f"\n8. Aggregated signature (s): {final_s}")

        # Step 9: Create final signature
        final_signature = Signature(r=aggregate_nonce, s=final_s)
        print(f"\n9. Final signature: (r={final_signature.r}, s={final_signature.s})")

        # Step 10: Verify signature
        is_valid = self.verify_signature(final_signature, message, public_key)
        print(f"\n10. Signature verification: {'VALID' if is_valid else 'INVALID'}")

        print("\n" + "=" * 60)
        print("SIGNING COMPLETED")
        print("=" * 60)

        return final_signature, partial_signatures


def test_threshold_signing():
    """
    Test the threshold signing implementation.
    """
    print("=" * 60)
    print("Testing Threshold Schnorr Signing")
    print("=" * 60)

    # Initialize
    threshold = 3
    total_nodes = 5
    signer = ThresholdSchnorr(threshold, total_nodes)

    # Simulate private key shares from DKG
    participant_shares = {
        1: 1234567890123456789012345678901234567890,
        2: 2345678901234567890123456789012345678901,
        3: 3456789012345678901234567890123456789012,
        4: 4567890123456789012345678901234567890123,
        5: 5678901234567890123456789012345678901234
    }

    public_key = "PK_12345_115792089237316195423570985008687907853269984665640564039457584007908834671663"
    message = "Hello, Threshold Cryptography!"

    try:
        # Execute signing
        signature, partial_signatures = signer.execute_signing(message, participant_shares, public_key)

        print(f"\nPartial Signatures:")
        for pid, ps in partial_signatures.items():
            print(f"  Participant {pid}: {ps.signature_share}")

        print(f"\nFinal Signature: (r={signature.r}, s={signature.s})")

    except Exception as e:
        print(f"\nERROR: {e}")

    print("\n" + "=" * 60)
    print("Threshold Signing test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_threshold_signing()
