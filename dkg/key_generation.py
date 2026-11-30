"""
Distributed Key Generation (DKG) Implementation

This module implements a DKG protocol where nodes collaboratively generate
a common public key and individual private key shares without any single
node or the controller ever possessing, accessing, or reconstructing the
complete private key.

The protocol follows these steps:
1. Each participating node generates its own non-zero random polynomial locally
2. Each node publishes secp256k1 Feldman EC commitments C_{i,m} = a_{i,m} * G
3. Each node evaluates and distributes shares to all peers and retains its self-share f_i(i)
4. Receiving nodes verify every share against public EC commitments
5. Valid contributions are aggregated (excluding offline/ejected dealers)
6. Each node calculates its final private key share x_j = sum_{i in Q} f_i(j) mod n
   and derives the collective public key Y = sum_{i in Q} C_{i,0}
"""

import sys
import os
from typing import Dict, List, Optional
from dataclasses import dataclass

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.curve import ECPoint, SECP256K1_N
from nodes.node import NodeStatus
from vss.verification import VSSVerifier


@dataclass
class DKGShare:
    """Metadata for a share distributed from one node to another."""
    sender_id: int
    receiver_id: int
    share_value: int  # Only used if an external caller constructs a share object directly
    x_coord: int


@dataclass
class DKGCommitment:
    """Public secp256k1 Feldman commitment set for a node's polynomial."""
    sender_id: int
    commitments: List[str]  # Compressed SEC1 hex points [C_0, C_1, ..., C_{k-1}]


@dataclass
class DKGResult:
    """
    Public result of the DKG protocol for a node.

    Does NOT contain the node's private key share or received shares so that
    the controller never receives private key material.
    """
    node_id: int
    collective_public_key: str
    public_key_share: str
    valid_contributors: List[int]
    has_private_share: bool = True


class DistributedKeyGeneration:
    """
    Coordinates the Distributed Key Generation protocol across independent nodes.

    Security invariant: The controller holds only public commitments, node
    identities, and public key outputs. Secret polynomials and individual
    shares remain strictly inside each Node instance.
    """

    def __init__(self, node_manager, threshold: int = 3, total_nodes: int = 5):
        """
        Initialize DKG protocol coordinator.

        Args:
            node_manager: NodeManager instance with all nodes
            threshold: Minimum number of shares needed (k)
            total_nodes: Total number of nodes (n)
        """
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")
        if total_nodes < threshold:
            raise ValueError("Total nodes must be >= threshold")

        self.node_manager = node_manager
        self.threshold = threshold
        self.total_nodes = total_nodes
        self.prime = SECP256K1_N
        # Public DKG state only (no polynomials, no private shares, no total secret)
        self.participating_nodes: List[int] = []
        self.commitments: Dict[int, DKGCommitment] = {}
        self.share_distribution_counts: Dict[int, int] = {}
        self.valid_contributors: List[int] = []
        self.collective_public_key: Optional[str] = None
        self.dkg_complete = False

        # VSS verifier for active/offline/ejected node registry
        self.vss_verifier = VSSVerifier(total_nodes, threshold)

    def generate_polynomials(self):
        """
        Phase 1: Each online node generates its own non-zero random polynomial locally.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 1: Polynomial Generation")
        print("=" * 60)

        self.participating_nodes = []
        self.commitments = {}
        self.share_distribution_counts = {}
        self.valid_contributors = []
        self.collective_public_key = None
        self.dkg_complete = False
        self.vss_verifier = VSSVerifier(self.total_nodes, self.threshold)

        for node_id, node in sorted(self.node_manager.get_all_nodes().items()):
            if node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} is offline, skipping polynomial generation")
                self.vss_verifier.mark_offline(node_id)
                continue

            degree = node.dkg_generate_polynomial(
                threshold=self.threshold,
                total_nodes=self.total_nodes,
                prime=self.prime,
            )
            self.participating_nodes.append(node_id)
            print(f"Node {node_id}: Generated local secret polynomial of degree {degree}")

    def generate_commitments(self):
        """
        Phase 2: Each participating node publishes secp256k1 Feldman commitments
        C_{i,m} = a_{i,m} * G.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 2: Commitment Generation")
        print("=" * 60)

        for node_id in self.participating_nodes:
            node = self.node_manager.get_node(node_id)
            if not node or node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} went offline before commitment publication")
                self.vss_verifier.mark_offline(node_id)
                continue

            commit_list = node.dkg_generate_commitments()
            if len(commit_list) != self.threshold:
                print(f"Node {node_id}: Invalid commitment length ({len(commit_list)} != {self.threshold})")
                self.vss_verifier.malicious_dealers.add(node_id)
                self.vss_verifier.eject_dealer(node_id)
                continue

            try:
                c0 = ECPoint.from_hex(commit_list[0])
                if c0.is_infinity():
                    print(f"Node {node_id}: Rejected zero-secret commitment (C_0 is infinity)")
                    self.vss_verifier.malicious_dealers.add(node_id)
                    self.vss_verifier.eject_dealer(node_id)
                    continue
                for c_hex in commit_list[1:]:
                    ECPoint.from_hex(c_hex)
            except ValueError as exc:
                print(f"Node {node_id}: Invalid EC commitment ({exc})")
                self.vss_verifier.malicious_dealers.add(node_id)
                self.vss_verifier.eject_dealer(node_id)
                continue

            self.commitments[node_id] = DKGCommitment(sender_id=node_id, commitments=commit_list)
            print(f"Node {node_id}: Published {len(commit_list)} secp256k1 Feldman commitments")

    def distribute_shares(self, use_tcp: bool = False):
        """
        Phase 3: Each participating node evaluates shares for all online peers
        and retains its own self-share f_i(i).

        Args:
            use_tcp: If True, shares are sent via real TCP send_message calls
                     (requires nodes to be started and peer connections set up,
                     and DKG handlers to be registered).
                     If False (default), shares are delivered via direct in-process
                     method calls — this is used by unit tests and the original
                     non-networked execution path.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 3: Share Distribution")
        print("=" * 60)

        all_nodes = self.node_manager.get_all_nodes()
        participating_ids = list(self.commitments.keys())

        for sender_id in list(self.commitments.keys()):
            sender_node = self.node_manager.get_node(sender_id)
            if not sender_node or sender_node.get_status() != NodeStatus.ONLINE:
                print(f"Node {sender_id} went offline before share distribution")
                self.vss_verifier.mark_offline(sender_id)
                continue

            if use_tcp:
                # TCP path: shares travel over the real network stack
                results = sender_node.dkg_distribute_shares_tcp(participating_ids)
                peer_count = sum(1 for rid, ok in results.items()
                                 if ok and rid != sender_id)
                failed = [rid for rid, ok in results.items() if not ok]
                if failed:
                    print(f"Node {sender_id}: WARNING — TCP share delivery failed "
                          f"for nodes {failed}")
            else:
                # Direct in-process path (unit tests, local simulation)
                peer_count = sender_node.dkg_distribute_shares(all_nodes)

            self.share_distribution_counts[sender_id] = peer_count
            mode_label = "TCP" if use_tcp else "direct"
            print(f"Node {sender_id}: Distributed {peer_count} peer shares "
                  f"(+1 local self-share) [{mode_label}]")

    def verify_shares(self) -> Dict[int, bool]:
        """
        Phase 4: Each online node verifies all received shares (including self-share)
        against the public Feldman EC commitments.

        Returns:
            Dict mapping receiver node_id to verification result (True/False)
        """
        print("\n" + "=" * 60)
        print("DKG Phase 4: Share Verification (Feldman EC VSS)")
        print("=" * 60)

        verification_results: Dict[int, bool] = {}
        missing_share_dealers = set()
        commitments_by_dealer = {
            dealer_id: comm.commitments for dealer_id, comm in self.commitments.items()
        }
        expected_dealers = list(commitments_by_dealer.keys())

        for receiver_id in range(1, self.total_nodes + 1):
            receiver_node = self.node_manager.get_node(receiver_id)
            if not receiver_node or receiver_node.get_status() != NodeStatus.ONLINE:
                print(f"Node {receiver_id} is offline, skipping verification")
                self.vss_verifier.mark_offline(receiver_id)
                continue

            per_dealer = receiver_node.dkg_verify_received_shares(
                expected_dealers=expected_dealers,
                commitments_by_dealer=commitments_by_dealer,
                threshold=self.threshold,
                prime=self.prime,
            )

            all_valid = True
            for dealer_id, (is_valid, reason) in per_dealer.items():
                if is_valid:
                    print(f"Node {receiver_id}: Share from node {dealer_id} is VALID")
                else:
                    print(f"Node {receiver_id}: Share from node {dealer_id} is INVALID - {reason}")
                    all_valid = False
                    # A missing message is an availability/delivery failure,
                    # not cryptographic evidence that the dealer is Byzantine.
                    # Exclude the dealer from this DKG round without labeling
                    # or ejecting it as malicious.
                    if reason == "Missing share from dealer":
                        missing_share_dealers.add(dealer_id)
                        continue

                    # A present but invalid share (or invalid public
                    # commitment) is verifiable protocol evidence. Eject it
                    # synchronously so no later verification result or
                    # aggregation step can include this dealer.
                    self.vss_verifier.file_complaint(
                        complainant_id=receiver_id,
                        dealer_id=dealer_id,
                        share_x=receiver_id,
                        share_value=0,  # Never expose private share in complaint registry
                        commitment_set=self.commitments.get(dealer_id),
                    )
                    self.vss_verifier.malicious_dealers.add(dealer_id)
                    self.vss_verifier.eject_dealer(dealer_id)

            verification_results[receiver_id] = all_valid

        # Apply availability exclusions after collecting all receivers' local
        # results. A later invalid-share proof must still be able to eject a
        # dealer even if an earlier receiver reported a dropped message.
        ejected_nodes = self.vss_verifier.get_ejected_nodes()
        for dealer_id in missing_share_dealers - ejected_nodes:
            self.vss_verifier.mark_offline(dealer_id)

        self.vss_verifier.print_status()
        return verification_results

    def aggregate_contributions(self) -> bool:
        """
        Phase 5: Identify qualified contributors whose commitments and shares
        passed verification and who remain online/active.
        """
        print("\n" + "=" * 60)
        print("DKG Phase 5: Contribution Aggregation")
        print("=" * 60)

        active_nodes = self.vss_verifier.get_active_nodes()
        self.valid_contributors = sorted(
            n for n in active_nodes
            if n in self.commitments and n not in self.vss_verifier.get_malicious_dealers()
        )

        print(f"Valid contributors: {self.valid_contributors}")
        print(f"Total valid contributors: {len(self.valid_contributors)}")

        if len(self.valid_contributors) < self.threshold:
            print(f"ERROR: Only {len(self.valid_contributors)} valid contributors, need {self.threshold}")
            return False

        return True

    def calculate_key_shares(self) -> Dict[int, DKGResult]:
        """
        Phase 6: Each active online node computes its private key share locally
        and derives the collective public key Y = sum_{i in Q} C_{i,0}.

        Returns:
            Dict mapping node_id to public DKGResult (no private shares exposed)
        """
        print("\n" + "=" * 60)
        print("DKG Phase 6: Key Share Calculation")
        print("=" * 60)

        if len(self.valid_contributors) < self.threshold:
            print(
                f"ERROR: Cannot finalize DKG with {len(self.valid_contributors)} "
                f"valid contributors (threshold={self.threshold})"
            )
            return {}

        commitments_by_dealer = {
            dealer_id: comm.commitments for dealer_id, comm in self.commitments.items()
        }

        # Publicly derive collective public key from C_{i,0} commitments only
        collective_point = ECPoint.infinity()
        for sender_id in self.valid_contributors:
            collective_point = collective_point + ECPoint.from_hex(commitments_by_dealer[sender_id][0])

        if collective_point.is_infinity():
            print("ERROR: Derived collective public key is the point at infinity")
            return {}

        self.collective_public_key = collective_point.to_hex()
        results: Dict[int, DKGResult] = {}

        for node_id in range(1, self.total_nodes + 1):
            node = self.node_manager.get_node(node_id)
            if not node or node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} is offline, skipping key calculation")
                continue

            if node_id not in self.valid_contributors:
                print(f"Node {node_id} is not a valid contributor, skipping key calculation")
                continue

            node_pk, node_pub_share = node.dkg_finalize_keys(
                valid_contributors=self.valid_contributors,
                commitments_by_dealer=commitments_by_dealer,
                prime=self.prime,
            )

            results[node_id] = DKGResult(
                node_id=node_id,
                collective_public_key=node_pk,
                public_key_share=node_pub_share,
                valid_contributors=self.valid_contributors.copy(),
                has_private_share=node.has_private_key_share(),
            )

            print(f"Node {node_id}: Private key share stored locally [CONFIDENTIAL]")
            print(f"Node {node_id}: Public key share = {node_pub_share}")
            print(f"Node {node_id}: Collective public key = {node_pk}")

        if len(results) < self.threshold:
            print("ERROR: Insufficient finalized nodes to meet threshold")
            return {}

        self.dkg_complete = True
        return results

    def execute_dkg(self) -> Dict[int, DKGResult]:
        """
        Execute the complete DKG protocol using direct in-process method calls.

        This is the standard path used by unit tests and local simulation.
        For the networked (TCP) path use execute_dkg_tcp().

        Returns:
            Dict mapping node_id to public DKGResult
        """
        print("\n" + "=" * 60)
        print("STARTING DISTRIBUTED KEY GENERATION")
        print("=" * 60)
        print(f"Configuration: {self.threshold}-of-{self.total_nodes}")

        self.generate_polynomials()
        self.generate_commitments()
        self.distribute_shares(use_tcp=False)
        self.verify_shares()

        success = self.aggregate_contributions()
        if not success:
            print("\nDKG FAILED: Insufficient valid contributors")
            return {}

        results = self.calculate_key_shares()
        if not results:
            print("\nDKG FAILED: Could not finalize key shares")
            return {}

        print("\n" + "=" * 60)
        print("DKG COMPLETED SUCCESSFULLY")
        print("=" * 60)

        public_keys = [r.collective_public_key for r in results.values()]
        if len(set(public_keys)) == 1:
            print(f"All nodes agree on collective public key: {public_keys[0]}")
        else:
            print("ERROR: Mismatch in public keys!")

        return results

    def execute_dkg_tcp(self) -> Dict[int, DKGResult]:
        """
        Execute the complete DKG protocol using real TCP networking.

        Requires:
          - All participating nodes are started (node.start() called)
          - Peer connections are set up (node_manager.setup_peer_connections())
          - DKG handlers registered on every node (node.register_dkg_handlers())

        Phase 2 (commitment broadcast) sends Feldman commitment arrays to all
        peers via TCP DKG_COMMITMENT messages so that receivers store them in
        node.commitments_received.

        Phase 3 (share distribution) sends each f_i(j) to peer j via TCP
        DKG_SHARE messages so that receivers store them in the name-mangled
        __dkg_received_shares dict — never accessible to the controller.

        Returns:
            Dict mapping node_id to public DKGResult
        """
        print("\n" + "=" * 60)
        print("STARTING DISTRIBUTED KEY GENERATION (TCP)")
        print("=" * 60)
        print(f"Configuration: {self.threshold}-of-{self.total_nodes}")

        # Phase 1 — same as direct path: each node generates polynomial locally
        self.generate_polynomials()

        # Phase 2 — TCP: generate commitments locally then broadcast via TCP
        self._generate_and_broadcast_commitments_tcp()

        # Phase 3 — TCP: distribute shares via TCP send_message
        self.distribute_shares(use_tcp=True)

        # Allow a short settle time for the receiver threads to process messages
        import time as _time
        _time.sleep(0.3)

        # Phases 4-6 — same as direct path
        self.verify_shares()

        success = self.aggregate_contributions()
        if not success:
            print("\nDKG FAILED (TCP): Insufficient valid contributors")
            return {}

        results = self.calculate_key_shares()
        if not results:
            print("\nDKG FAILED (TCP): Could not finalize key shares")
            return {}

        print("\n" + "=" * 60)
        print("DKG COMPLETED SUCCESSFULLY (TCP)")
        print("=" * 60)

        public_keys = [r.collective_public_key for r in results.values()]
        if len(set(public_keys)) == 1:
            print(f"All nodes agree on collective public key: {public_keys[0]}")
        else:
            print("ERROR: Mismatch in public keys!")

        return results

    def _generate_and_broadcast_commitments_tcp(self):
        """
        Phase 2 (TCP variant): Each participating node generates its Feldman
        commitments locally, broadcasts them to all peers via TCP
        DKG_COMMITMENT messages, and stores them in the controller's public
        commitment registry.

        Receiving nodes store commitments in node.commitments_received[dealer_id]
        via the registered _handle_dkg_commitment handler.
        """
        import time as _time

        print("\n" + "=" * 60)
        print("DKG Phase 2: Commitment Generation & TCP Broadcast")
        print("=" * 60)

        for node_id in self.participating_nodes:
            node = self.node_manager.get_node(node_id)
            if not node or node.get_status() != NodeStatus.ONLINE:
                print(f"Node {node_id} went offline before commitment publication")
                self.vss_verifier.mark_offline(node_id)
                continue

            commit_list = node.dkg_generate_commitments()
            if len(commit_list) != self.threshold:
                print(f"Node {node_id}: Invalid commitment length ({len(commit_list)} != {self.threshold})")
                self.vss_verifier.malicious_dealers.add(node_id)
                self.vss_verifier.eject_dealer(node_id)
                continue

            try:
                c0 = ECPoint.from_hex(commit_list[0])
                if c0.is_infinity():
                    print(f"Node {node_id}: Rejected zero-secret commitment (C_0 is infinity)")
                    self.vss_verifier.malicious_dealers.add(node_id)
                    self.vss_verifier.eject_dealer(node_id)
                    continue
                for c_hex in commit_list[1:]:
                    ECPoint.from_hex(c_hex)
            except ValueError as exc:
                print(f"Node {node_id}: Invalid EC commitment ({exc})")
                self.vss_verifier.malicious_dealers.add(node_id)
                self.vss_verifier.eject_dealer(node_id)
                continue

            # Store in controller's public registry
            self.commitments[node_id] = DKGCommitment(sender_id=node_id, commitments=commit_list)
            print(f"Node {node_id}: Published {len(commit_list)} secp256k1 Feldman commitments")

            # Broadcast to all peers via TCP
            broadcast_results = node.broadcast_commitment_tcp(commit_list)
            sent_ok = sum(1 for ok in broadcast_results.values() if ok)
            sent_fail = [pid for pid, ok in broadcast_results.items() if not ok]
            print(f"Node {node_id}: Commitment broadcast — {sent_ok} OK, "
                  f"failed={sent_fail if sent_fail else 'none'}")

        # Short settle time for receiver threads to store commitments
        _time.sleep(0.1)


def test_dkg():
    """Test the DKG implementation."""
    print("=" * 60)
    print("Testing Distributed Key Generation")
    print("=" * 60)

    from nodes.node_manager import NodeManager

    manager = NodeManager(total_nodes=5, threshold=3)
    manager.create_nodes()
    manager.start_all_nodes()
    manager.setup_peer_connections()

    try:
        dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
        results = dkg.execute_dkg()

        print("\n" + "=" * 60)
        print("DKG Results Summary")
        print("=" * 60)
        for node_id, result in results.items():
            print(f"\nNode {node_id}:")
            print(f"  Private Key Share: [CONFIDENTIAL - stored on node]")
            print(f"  Public Key Share: {result.public_key_share}")
            print(f"  Collective Public Key: {result.collective_public_key}")
            print(f"  Valid Contributors: {result.valid_contributors}")

    finally:
        manager.stop_all_nodes()

    print("\n" + "=" * 60)
    print("DKG test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_dkg()
