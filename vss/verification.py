"""
VSS Verification and Complaint Mechanism

This module implements share verification and the complaint mechanism
for detecting and handling malicious dealers in the DKG protocol.

Features:
- Share verification against commitments
- Complaint generation for invalid shares
- Complaint resolution
- Malicious dealer detection
- Active node and ejected node registry
"""

import sys
import os
from typing import Dict, List, Set, Optional
from dataclasses import dataclass
from enum import Enum
import time

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class ComplaintStatus(Enum):
    """Status of a complaint."""
    PENDING = "pending"
    VALIDATED = "validated"
    REJECTED = "rejected"
    RESOLVED = "resolved"


@dataclass
class Complaint:
    """A complaint about an invalid share from a dealer."""
    complainant_id: int
    dealer_id: int
    share_x: int
    share_value: int
    commitment_set: object  # CommitmentSet
    status: ComplaintStatus = ComplaintStatus.PENDING
    timestamp: float = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = time.time()


@dataclass
class VerificationResult:
    """Result of share verification."""
    is_valid: bool
    dealer_id: int
    share_x: int
    reason: str = ""


class VSSVerifier:
    """
    Verifies shares and manages complaints for VSS protocol.

    This class handles:
    - Verifying shares against commitments
    - Generating complaints for invalid shares
    - Tracking malicious dealers
    - Maintaining active and ejected node registries
    """

    def __init__(self, total_nodes: int, threshold: int):
        """
        Initialize the VSS verifier.

        Args:
            total_nodes: Total number of nodes
            threshold: Minimum number of honest nodes needed
        """
        self.total_nodes = total_nodes
        self.threshold = threshold

        # Node registries
        self.active_nodes: Set[int] = set(range(1, total_nodes + 1))
        self.ejected_nodes: Set[int] = set()
        self.offline_nodes: Set[int] = set()

        # Complaint tracking
        self.complaints: List[Complaint] = []
        self.malicious_dealers: Set[int] = set()

        # Verification results
        self.verification_results: Dict[int, List[VerificationResult]] = {}  # node_id -> results

    def verify_share(self, verifier_id: int, dealer_id: int, share_x: int,
                     share_value: int, commitment_set, prime: int = None) -> VerificationResult:
        """
        Verify a share using only the dealer's public Feldman commitments.

        Args:
            verifier_id: ID of the node verifying the share
            dealer_id: ID of the dealer who sent the share
            share_x: The x coordinate of the share
            share_value: The share value
            commitment_set: The commitment set from the dealer
            prime: Optional scalar modulus. If provided, it must be the secp256k1
                   subgroup order; the polynomial coefficients are never required.

        Returns:
            VerificationResult with validity status
        """
        from dkg.curve import SECP256K1_N
        from vss.commitments import CommitmentSet, FeldmanVSS

        is_valid = False
        reason = "Share does not match Feldman EC commitments"
        if prime is not None and prime != SECP256K1_N:
            reason = "Scalar field does not match secp256k1 group order"
        elif isinstance(commitment_set, CommitmentSet):
            try:
                is_valid = FeldmanVSS().verify_share(share_x, share_value, commitment_set)
            except (TypeError, ValueError):
                is_valid = False
        else:
            reason = "Missing or invalid Feldman commitment set"
        if is_valid:
            reason = "Share verified against Feldman EC commitments"

        verification_result = VerificationResult(
            is_valid=is_valid,
            dealer_id=dealer_id,
            share_x=share_x,
            reason=reason
        )

        # Store result
        if verifier_id not in self.verification_results:
            self.verification_results[verifier_id] = []
        self.verification_results[verifier_id].append(verification_result)

        return verification_result

    def file_complaint(self, complainant_id: int, dealer_id: int, share_x: int,
                       share_value: int, commitment_set) -> Complaint:
        """
        File a complaint about an invalid share.

        Args:
            complainant_id: ID of the node filing the complaint
            dealer_id: ID of the dealer being complained about
            share_x: The x coordinate of the invalid share
            share_value: The invalid share value
            commitment_set: The commitment set from the dealer

        Returns:
            The filed Complaint
        """
        complaint = Complaint(
            complainant_id=complainant_id,
            dealer_id=dealer_id,
            share_x=share_x,
            share_value=share_value,
            commitment_set=commitment_set
        )

        self.complaints.append(complaint)
        print(f"COMPLAINT FILED: Node {complainant_id} complains about node {dealer_id} for invalid share at x={share_x}")

        return complaint

    def validate_complaint(self, complaint: Complaint) -> bool:
        """
        Validate a complaint by checking the complained share against public
        Feldman commitments.

        Args:
            complaint: The complaint to validate
        Returns:
            True if complaint is valid (share is actually invalid)
        """
        result = self.verify_share(
            verifier_id=complaint.complainant_id,
            dealer_id=complaint.dealer_id,
            share_x=complaint.share_x,
            share_value=complaint.share_value,
            commitment_set=complaint.commitment_set,
        )
        is_invalid = not result.is_valid

        if is_invalid:
            complaint.status = ComplaintStatus.VALIDATED
            print(f"COMPLAINT VALIDATED: Node {complaint.dealer_id} sent invalid share")
            self.malicious_dealers.add(complaint.dealer_id)
        else:
            complaint.status = ComplaintStatus.REJECTED
            print(f"COMPLAINT REJECTED: Node {complaint.dealer_id} share is actually valid")

        return is_invalid

    def eject_dealer(self, dealer_id: int):
        """
        Eject a dealer from the protocol.

        Args:
            dealer_id: ID of the dealer to eject
        """
        if dealer_id in self.active_nodes:
            self.active_nodes.remove(dealer_id)
            self.ejected_nodes.add(dealer_id)
            print(f"EJECTED: Node {dealer_id} ejected from protocol")

    def mark_offline(self, node_id: int):
        """
        Mark a node as offline (network failure, not malicious).

        Args:
            node_id: ID of the offline node
        """
        if node_id in self.active_nodes:
            self.active_nodes.remove(node_id)
            self.offline_nodes.add(node_id)
            print(f"OFFLINE: Node {node_id} marked as offline (network failure)")

    def bring_online(self, node_id: int):
        """
        Bring an offline node back online.

        Args:
            node_id: ID of the node to bring online
        """
        if node_id in self.offline_nodes:
            self.offline_nodes.remove(node_id)
            self.active_nodes.add(node_id)
            print(f"ONLINE: Node {node_id} brought back online")

    def get_active_nodes(self) -> Set[int]:
        """Get set of active node IDs."""
        return self.active_nodes.copy()

    def get_ejected_nodes(self) -> Set[int]:
        """Get set of ejected node IDs."""
        return self.ejected_nodes.copy()

    def get_offline_nodes(self) -> Set[int]:
        """Get set of offline node IDs."""
        return self.offline_nodes.copy()

    def get_malicious_dealers(self) -> Set[int]:
        """Get set of malicious dealer IDs."""
        return self.malicious_dealers.copy()

    def can_proceed(self) -> bool:
        """
        Check if protocol can proceed with current active nodes.

        Returns:
            True if at least threshold nodes are active
        """
        return len(self.active_nodes) >= self.threshold

    def print_status(self):
        """Print the current status of all nodes."""
        print("\n" + "=" * 60)
        print("VSS Verification Status")
        print("=" * 60)
        print(f"Active Nodes: {sorted(self.active_nodes)} ({len(self.active_nodes)}/{self.total_nodes})")
        print(f"Offline Nodes: {sorted(self.offline_nodes)} ({len(self.offline_nodes)})")
        print(f"Ejected Nodes: {sorted(self.ejected_nodes)} ({len(self.ejected_nodes)})")
        print(f"Malicious Dealers: {sorted(self.malicious_dealers)} ({len(self.malicious_dealers)})")
        print(f"Total Complaints: {len(self.complaints)}")
        print(f"Can Proceed: {self.can_proceed()}")
        print("=" * 60)


def test_verification():
    """
    Test the VSS verification and complaint mechanism.
    """
    print("=" * 60)
    print("Testing VSS Verification and Complaints")
    print("=" * 60)

    import sys
    import os
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from dkg.polynomial import ShamirSecretSharing, Polynomial
    from vss.commitments import FeldmanVSS, CommitmentSet

    # Initialize
    prime = ShamirSecretSharing.FIELD_PRIME
    verifier = VSSVerifier(total_nodes=5, threshold=3)
    vss = FeldmanVSS(prime)
    sss = ShamirSecretSharing(threshold=3, total_shares=5)

    # Create a valid polynomial
    secret = 12345
    valid_polynomial = sss.generate_polynomial(secret)
    valid_commitments = vss.generate_commitments(valid_polynomial.coefficients)
    valid_commitments.dealer_id = 1

    print(f"\n1. Testing valid share from node 1:")
    share_x = 2
    valid_share = valid_polynomial.evaluate(share_x)
    result = verifier.verify_share(
        verifier_id=2,
        dealer_id=1,
        share_x=share_x,
        share_value=valid_share,
        commitment_set=valid_commitments,
        prime=prime,
    )
    print(f"   Share at x={share_x}: [REDACTED]")
    print(f"   Verification: {'VALID' if result.is_valid else 'INVALID'}")
    print(f"   Reason: {result.reason}")

    # Test invalid share
    print(f"\n2. Testing invalid share from node 1:")
    invalid_share = valid_share + 1
    result = verifier.verify_share(
        verifier_id=2,
        dealer_id=1,
        share_x=share_x,
        share_value=invalid_share,
        commitment_set=valid_commitments,
        prime=prime,
    )
    print(f"   Share at x={share_x}: [REDACTED]")
    print(f"   Verification: {'VALID' if result.is_valid else 'INVALID'}")
    print(f"   Reason: {result.reason}")

    # File complaint for invalid share
    if not result.is_valid:
        complaint = verifier.file_complaint(
            complainant_id=2,
            dealer_id=1,
            share_x=share_x,
            share_value=invalid_share,
            commitment_set=valid_commitments
        )
        is_valid_complaint = verifier.validate_complaint(complaint=complaint)
        print(f"   Complaint validated: {is_valid_complaint}")

    # Eject malicious dealer
    if 1 in verifier.malicious_dealers:
        verifier.eject_dealer(1)

    # Test offline node
    print(f"\n3. Testing offline node:")
    verifier.mark_offline(3)
    verifier.print_status()

    # Test bringing node back online
    print(f"\n4. Bringing node back online:")
    verifier.bring_online(3)
    verifier.print_status()

    print("\n" + "=" * 60)
    print("VSS Verification test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_verification()
