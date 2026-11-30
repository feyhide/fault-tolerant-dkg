"""
Node Failure Simulation

This module simulates node disconnections and failures during DKG and signing.
This tests the fault tolerance of the system.
"""

import sys
import os
from typing import List, Set

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nodes.node import NodeStatus
from nodes.node_manager import NodeManager


class NodeFailureSimulator:
    """
    Simulates node failures and disconnections.
    """

    def __init__(self, node_manager: NodeManager):
        """
        Initialize the node failure simulator.

        Args:
            node_manager: NodeManager instance
        """
        self.node_manager = node_manager
        # Only availability failures are recoverable through reconnect(). A
        # malicious classification is sticky for this simulation run.
        self.failed_nodes: Set[int] = set()
        self.malicious_nodes: Set[int] = set()

    def _require_node(self, node_id: int):
        if node_id not in self.node_manager.nodes:
            raise ValueError(f"Unknown node ID: {node_id}")

    def disconnect_node(self, node_id: int):
        """
        Simulate a node disconnection (network failure).

        Args:
            node_id: ID of the node to disconnect
        """
        self._require_node(node_id)
        if node_id in self.malicious_nodes:
            return
        self.node_manager.set_node_status(node_id, NodeStatus.DISCONNECTED)
        self.failed_nodes.add(node_id)
        print(f"Node {node_id} disconnected (network failure)")

    def mark_offline(self, node_id: int):
        """
        Mark a node as offline (planned maintenance).

        Args:
            node_id: ID of the node to mark offline
        """
        self._require_node(node_id)
        if node_id in self.malicious_nodes:
            return
        self.node_manager.set_node_status(node_id, NodeStatus.OFFLINE)
        self.failed_nodes.add(node_id)
        print(f"Node {node_id} marked offline (planned)")

    def mark_malicious(self, node_id: int):
        """
        Mark a node as malicious.

        Args:
            node_id: ID of the malicious node
        """
        self._require_node(node_id)
        self.failed_nodes.discard(node_id)
        self.malicious_nodes.add(node_id)
        self.node_manager.set_node_status(node_id, NodeStatus.MALICIOUS)
        print(f"Node {node_id} marked as malicious")

    def reconnect_node(self, node_id: int):
        """
        Reconnect a previously disconnected node.

        Args:
            node_id: ID of the node to reconnect
        """
        self._require_node(node_id)
        if node_id in self.malicious_nodes:
            return
        self.node_manager.set_node_status(node_id, NodeStatus.ONLINE)
        if node_id in self.failed_nodes:
            self.failed_nodes.remove(node_id)
        print(f"Node {node_id} reconnected")

    def disconnect_multiple(self, node_ids: List[int]):
        """
        Disconnect multiple nodes.

        Args:
            node_ids: List of node IDs to disconnect
        """
        for node_id in node_ids:
            self.disconnect_node(node_id)

    def reconnect_all(self):
        """Reconnect all failed nodes."""
        for node_id in list(self.failed_nodes):
            self.reconnect_node(node_id)

    def get_online_count(self) -> int:
        """Get count of online nodes."""
        return self.node_manager.count_online_nodes()

    def can_sign(self) -> bool:
        """Check if enough nodes are online to sign."""
        return self.node_manager.can_sign()

    def print_status(self):
        """Print current node status."""
        self.node_manager.print_status()


def test_node_failure():
    """
    Test the node failure simulation.
    """
    print("=" * 60)
    print("Testing Node Failure Simulation")
    print("=" * 60)

    # Create and start nodes
    manager = NodeManager(total_nodes=5, threshold=3)
    manager.create_nodes()
    manager.start_all_nodes()
    manager.setup_peer_connections()

    try:
        simulator = NodeFailureSimulator(manager)

        print(f"\n1. Initial status:")
        simulator.print_status()

        # Test single node disconnection
        print(f"\n2. Disconnecting node 3:")
        simulator.disconnect_node(3)
        simulator.print_status()
        print(f"   Can sign: {simulator.can_sign()}")

        # Test multiple node disconnections
        print(f"\n3. Disconnecting nodes 4 and 5:")
        simulator.disconnect_multiple([4, 5])
        simulator.print_status()
        print(f"   Can sign: {simulator.can_sign()}")

        # Test threshold failure
        print(f"\n4. Disconnecting node 2 (now only 1 online):")
        simulator.disconnect_node(2)
        simulator.print_status()
        print(f"   Can sign: {simulator.can_sign()}")

        # Test reconnection
        print(f"\n5. Reconnecting all nodes:")
        simulator.reconnect_all()
        simulator.print_status()
        print(f"   Can sign: {simulator.can_sign()}")

        # Test marking offline vs malicious
        print(f"\n6. Marking node 3 as offline (planned):")
        simulator.mark_offline(3)
        simulator.print_status()

        print(f"\n7. Marking node 4 as malicious:")
        simulator.mark_malicious(4)
        simulator.print_status()

        # Reconnect
        print(f"\n8. Reconnecting nodes:")
        simulator.reconnect_node(3)
        simulator.reconnect_node(4)
        simulator.print_status()

    finally:
        # Cleanup
        manager.stop_all_nodes()

    print("\n" + "=" * 60)
    print("Node Failure Simulation test completed!")
    print("=" * 60)


def test_fault_tolerance_requirements():
    """
    Test the fault tolerance requirements from the README.
    """
    print("=" * 60)
    print("Testing Fault Tolerance Requirements")
    print("=" * 60)

    from nodes.node_manager import NodeManager

    # Create and start nodes
    manager = NodeManager(total_nodes=5, threshold=3)
    manager.create_nodes()
    manager.start_all_nodes()
    manager.setup_peer_connections()

    try:
        simulator = NodeFailureSimulator(manager)

        # Test table from README
        test_cases = [
            (5, True, "5 nodes available"),
            (4, True, "4 nodes available"),
            (3, True, "3 nodes available"),
            (2, False, "2 nodes available"),
            (1, False, "1 node available")
        ]

        print(f"\nFault Tolerance Test Cases:")
        print(f"{'Available Nodes':<20} {'Expected Result':<20} {'Actual Result':<20} {'Status'}")
        print("-" * 80)

        all_passed = True

        for available, expected_can_sign, description in test_cases:
            # Reset all nodes
            simulator.reconnect_all()

            # Disconnect nodes to reach target count
            to_disconnect = 5 - available
            nodes_to_disconnect = list(range(1, to_disconnect + 1))
            simulator.disconnect_multiple(nodes_to_disconnect)

            # Check result
            actual_can_sign = simulator.can_sign()
            status = "✓ PASS" if actual_can_sign == expected_can_sign else "✗ FAIL"

            print(f"{available:<20} {str(expected_can_sign):<20} {str(actual_can_sign):<20} {status}")

            if actual_can_sign != expected_can_sign:
                all_passed = False

        # Reconnect all
        simulator.reconnect_all()

        print(f"\nOverall: {'All tests passed ✓' if all_passed else 'Some tests failed ✗'}")

    finally:
        # Cleanup
        manager.stop_all_nodes()

    print("\n" + "=" * 60)
    print("Fault Tolerance Requirements test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_node_failure()
    print("\n")
    test_fault_tolerance_requirements()
