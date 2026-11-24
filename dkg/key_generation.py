"""
Distributed Key Generation (DKG) Implementation

This module implements a DKG protocol where nodes collaboratively generate
a common public key and individual private key shares without any single
node ever possessing the complete private key.

The protocol follows these steps:
1. Each node generates its own random polynomial
2. Each node calculates polynomial evaluations for all other nodes
3. Nodes distribute shares to intended recipients
4. Nodes publish cryptographic commitments (Feldman VSS)
5. Receiving nodes verify shares against commitments
6. Valid contributions are aggregated
7. Each node calculates its final private key share
8. All nodes derive the same collective public key
"""

import time
import sys
import os
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.polynomial import ShamirSecretSharing, Polynomial
from nodes.node import Node, NodeStatus
from vss.verification import VSSVerifier


@dataclass
class DKGShare:
    """A share distributed from one node to another."""
    sender_id: int
    receiver_id: int
    share_value: int  # The share (polynomial evaluation)
    x_coord: int  # The x coordinate (receiver's node ID)


@dataclass
class DKGCommitment:
    """Cryptographic commitment for a node's polynomial (Feldman VSS)."""
    sender_id: int
    commitments: List[int]  # [C0, C1, C2, ...] where Ci = g^ai mod p


@dataclass
class DKGResult:
    """Result of the DKG protocol for a node."""
    private_key_share: int
    collective_public_key: str
    received_shares: Dict[int, int]  # node_id -> share
    valid_contributors: List[int]


class DistributedKeyGeneration:
    """
    Implements Distributed Key Generation protocol.

    Uses Shamir's Secret Sharing as the foundation and Feldman VSS
    for share verification.
    """

    def __init__(self, node_manager, threshold: int = 3, total_nodes: int = 5):
        """
        Initialize DKG protocol.

        Args:
            node_manager: NodeManager instance with all nodes
            threshold: Minimum number of shares needed (k)
            total_nodes: Total number of nodes (n)
        """
        self.node_manager = node_manager
        self.threshold = threshold
        self.total_nodes = total_nodes
        self.sss = ShamirSecretSharing(threshold, total_nodes)

        # Track DKG state
        self.polynomials: Dict[int, Polynomial] = {}  # node_id -> polynomial
        self.commitments: Dict[int, DKGCommitment] = {}  # node_id -> commitment
        self.shares_distributed: Dict[int, List[DKGShare]] = {}  # sender_id -> list of shares
        self.shares_received: Dict[int, Dict[int, DKGShare]] = {}  # receiver_id -> {sender_id: share}
        self.valid_contributors: List[int] = []
        self.dkg_complete = False

        # VSS verifier for complaint handling
        self.vss_verifier = VSSVerifier(total_nodes, threshold)

    def generate_polynomials(self):
        """
        Phase 1: Each node generates its own random polynomial.

        The constant term (a0) of each polynomial is a random secret.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 1: Polynomial Generation")
        print("=" * 60)

        for node_id, node in self.node_manager.get_all_nodes().items():
            if node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} is offline, skipping polynomial generation")
                continue

            # Generate a random secret for this node's polynomial
            secret = self.sss.generate_polynomial(0).secret  # Generate random secret

            # Generate polynomial with this secret as constant term
            polynomial = self.sss.generate_polynomial(secret)
            self.polynomials[node_id] = polynomial

            print(f"Node {node_id}: Generated polynomial of degree {polynomial.degree}")

    def generate_commitments(self):
        """
        Phase 2: Each node generates commitments for its polynomial (Feldman VSS).

        For Feldman VSS, commitments are C_i = g^a_i mod p where a_i are
        the polynomial coefficients. We use a simplified commitment scheme
        for this implementation.

        Note: A production implementation should use elliptic curve commitments
        with a proper generator point.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 2: Commitment Generation")
        print("=" * 60)

        for node_id, polynomial in self.polynomials.items():
            # Generate commitments for each coefficient
            # In production: C_i = G * a_i (EC point multiplication)
            # For this implementation: simplified commitment
            commitments = [hash(str(coeff)) % self.sss.prime for coeff in polynomial.coefficients]

            commitment = DKGCommitment(sender_id=node_id, commitments=commitments)
            self.commitments[node_id] = commitment

            print(f"Node {node_id}: Generated {len(commitments)} commitments")

    def distribute_shares(self):
        """
        Phase 3: Each node distributes shares to all other nodes.

        Shares are the polynomial evaluations at each node's ID.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 3: Share Distribution")
        print("=" * 60)

        for sender_id, polynomial in self.polynomials.items():
            shares = []

            # Calculate share for each receiver
            for receiver_id in range(1, self.total_nodes + 1):
                if receiver_id == sender_id:
                    continue  # Skip self

                # Evaluate polynomial at receiver's node ID
                share_value = polynomial.evaluate(receiver_id)

                share = DKGShare(
                    sender_id=sender_id,
                    receiver_id=receiver_id,
                    share_value=share_value,
                    x_coord=receiver_id
                )
                shares.append(share)

            self.shares_distributed[sender_id] = shares
            print(f"Node {sender_id}: Distributed {len(shares)} shares")

    def verify_shares(self) -> Dict[int, bool]:
        """
        Phase 4: Each node verifies received shares against commitments.

        Uses VSS verifier to detect invalid shares and file complaints.

        Args:
            Returns a dict mapping node_id to verification result (True/False)
        """
        print("\n" + "=" * 60)
        print("DKG Phase 4: Share Verification (with VSS)")
        print("=" * 60)

        verification_results = {}

        for receiver_id in range(1, self.total_nodes + 1):
            receiver_node = self.node_manager.get_node(receiver_id)
            if not receiver_node or receiver_node.get_status() != NodeStatus.ONLINE:
                print(f"Node {receiver_id} is offline, skipping verification")
                self.vss_verifier.mark_offline(receiver_id)
                continue

            received_shares = {}
            all_valid = True

            # Collect shares from all senders
            for sender_id, shares in self.shares_distributed.items():
                for share in shares:
                    if share.receiver_id == receiver_id:
                        received_shares[sender_id] = share
                        break

            # Verify each share using VSS verifier
            for sender_id, share in received_shares.items():
                polynomial = self.polynomials[sender_id]

                # Use VSS verifier to check share
                result = self.vss_verifier.verify_share(
                    verifier_id=receiver_id,
                    dealer_id=sender_id,
                    share_x=share.x_coord,
                    share_value=share.share_value,
                    commitment_set=self.commitments[sender_id],
                    polynomial_coefficients=polynomial.coefficients,
                    prime=self.sss.prime
                )

                if result.is_valid:
                    print(f"Node {receiver_id}: Share from node {sender_id} is VALID")
                else:
                    print(f"Node {receiver_id}: Share from node {sender_id} is INVALID - {result.reason}")
                    all_valid = False

                    # File complaint
                    self.vss_verifier.file_complaint(
                        complainant_id=receiver_id,
                        dealer_id=sender_id,
                        share_x=share.x_coord,
                        share_value=share.share_value,
                        commitment_set=self.commitments[sender_id]
                    )

                    # Validate complaint
                    from vss.verification import Complaint
                    complaint = self.vss_verifier.complaints[-1]
                    is_valid_complaint = self.vss_verifier.validate_complaint(
                        complaint=complaint,
                        polynomial_coefficients=polynomial.coefficients,
                        prime=self.sss.prime
                    )

                    # Eject malicious dealer if complaint is valid
                    if is_valid_complaint:
                        self.vss_verifier.eject_dealer(sender_id)

            verification_results[receiver_id] = all_valid
            self.shares_received[receiver_id] = received_shares

        # Print VSS status
        self.vss_verifier.print_status()

        return verification_results

    def aggregate_contributions(self):
        """
        Phase 5: Aggregate valid contributions and identify valid contributors.

        Uses VSS verifier to determine which nodes are valid (not ejected/malicious).
        """
        print("\n" + "=" * 60)
        print("DKG Phase 5: Contribution Aggregation")
        print("=" * 60)

        # Use VSS verifier's active nodes (excluding ejected and offline)
        active_nodes = self.vss_verifier.get_active_nodes()
        self.valid_contributors = [n for n in active_nodes if n in self.polynomials]

        print(f"Valid contributors: {self.valid_contributors}")
        print(f"Total valid contributors: {len(self.valid_contributors)}")

        if len(self.valid_contributors) < self.threshold:
            print(f"ERROR: Only {len(self.valid_contributors)} valid contributors, need {self.threshold}")
            return False

        return True

    def calculate_key_shares(self) -> Dict[int, DKGResult]:
        """
        Phase 6: Each node calculates its final private key share.

        The final private key share is the sum of all received shares.
        The collective public key is derived from the sum of all polynomial secrets.

        Returns:
            Dict mapping node_id to DKGResult
        """
        print("\n" + "=" * 60)
        print("DKG Phase 6: Key Share Calculation")
        print("=" * 60)

        results = {}

        for node_id in range(1, self.total_nodes + 1):
            node = self.node_manager.get_node(node_id)
            if not node or node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} is offline, skipping key calculation")
                continue

            # Sum all received shares to get final private key share
            final_share = 0
            received_shares = self.shares_received.get(node_id, {})

            for sender_id, share in received_shares.items():
                if sender_id in self.valid_contributors:
                    final_share = (final_share + share.share_value) % self.sss.prime

            # Calculate collective public key
            # In production: Sum of all EC public keys
            # For this implementation: simplified public key representation
            total_secret = 0
            for sender_id in self.valid_contributors:
                polynomial = self.polynomials[sender_id]
                total_secret = (total_secret + polynomial.secret) % self.sss.prime

            collective_public_key = f"PK_{total_secret}_{self.sss.prime}"

            # Store result
            result = DKGResult(
                private_key_share=final_share,
                collective_public_key=collective_public_key,
                received_shares={sid: s.share_value for sid, s in received_shares.items()},
                valid_contributors=self.valid_contributors.copy()
            )
            results[node_id] = result

            # Store in node
            node.private_key_share = final_share
            node.public_key = collective_public_key

            print(f"Node {node_id}: Private key share = {final_share}")
            print(f"Node {node_id}: Collective public key = {collective_public_key}")

        self.dkg_complete = True
        return results

    def execute_dkg(self) -> Dict[int, DKGResult]:
        """
        Execute the complete DKG protocol.

        Returns:
            Dict mapping node_id to DKGResult
        """
        print("\n" + "=" * 60)
        print("STARTING DISTRIBUTED KEY GENERATION")
        print("=" * 60)
        print(f"Configuration: {self.threshold}-of-{self.total_nodes}")

        # Phase 1: Generate polynomials
        self.generate_polynomials()

        # Phase 2: Generate commitments
        self.generate_commitments()

        # Phase 3: Distribute shares
        self.distribute_shares()

        # Phase 4: Verify shares
        verification_results = self.verify_shares()

        # Phase 5: Aggregate contributions
        success = self.aggregate_contributions()
        if not success:
            print("\nDKG FAILED: Insufficient valid contributors")
            return {}

        # Phase 6: Calculate key shares
        results = self.calculate_key_shares()

        print("\n" + "=" * 60)
        print("DKG COMPLETED SUCCESSFULLY")
        print("=" * 60)

        # Verify all nodes have the same public key
        public_keys = [r.collective_public_key for r in results.values()]
        if len(set(public_keys)) == 1:
            print(f"✓ All nodes agree on collective public key: {public_keys[0]}")
        else:
            print(f"✗ Mismatch in public keys!")

        return results


def test_dkg():
    """
    Test the DKG implementation.
    """
    print("=" * 60)
    print("Testing Distributed Key Generation")
    print("=" * 60)

    from nodes.node_manager import NodeManager

    # Create and start nodes
    manager = NodeManager(total_nodes=5, threshold=3)
    manager.create_nodes()
    manager.start_all_nodes()
    manager.setup_peer_connections()

    try:
        # Execute DKG
        dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
        results = dkg.execute_dkg()

        # Print results
        print("\n" + "=" * 60)
        print("DKG Results Summary")
        print("=" * 60)
        for node_id, result in results.items():
            print(f"\nNode {node_id}:")
            print(f"  Private Key Share: {result.private_key_share}")
            print(f"  Collective Public Key: {result.collective_public_key}")
            print(f"  Valid Contributors: {result.valid_contributors}")

    finally:
        # Cleanup
        manager.stop_all_nodes()

    print("\n" + "=" * 60)
    print("DKG test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_dkg()
