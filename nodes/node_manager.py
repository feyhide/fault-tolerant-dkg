"""
Node Manager for coordinating multiple nodes in the distributed system.

The NodeManager is responsible for:
- Creating and managing multiple node instances
- Coordinating node startup and shutdown
- Facilitating inter-node communication
- Tracking node status
- Coordinating protocol phases (DKG, signing, etc.)
"""

import time
from typing import Dict, List, Optional
from nodes.node import Node, NodeConfig, NodeStatus


class NodeManager:
    """
    Manages a collection of nodes in the distributed system.

    The controller uses this to coordinate all nodes without ever
    possessing the complete private key.
    """

    def __init__(self, total_nodes: int = 5, threshold: int = 3, host: str = "127.0.0.1", base_port: int = 8000):
        """
        Initialize the NodeManager.

        Args:
            total_nodes: Total number of nodes (n)
            threshold: Minimum signing threshold (k)
            host: Host address for all nodes
            base_port: Starting port for nodes
        """
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.host = host
        self.nodes: Dict[int, Node] = {}
        self.base_port = base_port  # Starting port for nodes

    def create_nodes(self) -> Dict[int, Node]:
        """
        Create all nodes for the distributed system.

        Returns:
            Dictionary mapping node_id to Node instance
        """
        print(f"Creating {self.total_nodes} nodes...")

        for i in range(1, self.total_nodes + 1):
            config = NodeConfig(
                node_id=i,
                host=self.host,
                port=self.base_port + i - 1,  # Sequential ports
                total_nodes=self.total_nodes,
                threshold=self.threshold
            )
            node = Node(config)
            self.nodes[i] = node
            print(f"Created node {i}")

        return self.nodes

    def start_all_nodes(self) -> Dict[int, int]:
        """
        Start all nodes and return their assigned ports.

        Returns:
            Dictionary mapping node_id to actual port
        """
        print("Starting all nodes...")
        ports = {}

        for node_id, node in self.nodes.items():
            port = node.start()
            ports[node_id] = port
            time.sleep(0.1)  # Small delay between starts

        print(f"All {len(self.nodes)} nodes started")
        return ports

    def stop_all_nodes(self):
        """Stop all nodes."""
        print("Stopping all nodes...")
        for node_id, node in self.nodes.items():
            node.stop()
        print("All nodes stopped")

    def setup_peer_connections(self):
        """
        Set up peer connections between all nodes.

        Each node gets the address information of all other nodes.
        """
        print("Setting up peer connections...")

        # Collect all node addresses
        node_addresses = {}
        for node_id, node in self.nodes.items():
            node_addresses[node_id] = (node.config.host, node.config.port)

        # Add each node as a peer to all other nodes
        for node_id, node in self.nodes.items():
            for peer_id, address in node_addresses.items():
                if peer_id != node_id:
                    node.add_peer(peer_id, address[0], address[1])

        print("Peer connections established")

    def get_node(self, node_id: int) -> Optional[Node]:
        """
        Get a node by ID.

        Args:
            node_id: The node ID

        Returns:
            The Node instance or None if not found
        """
        return self.nodes.get(node_id)

    def get_all_nodes(self) -> Dict[int, Node]:
        """Get all nodes."""
        return self.nodes

    def get_online_nodes(self) -> List[Node]:
        """
        Get all nodes that are currently online.

        Returns:
            List of online Node instances
        """
        return [node for node in self.nodes.values() if node.get_status() == NodeStatus.ONLINE]

    def get_online_node_ids(self) -> List[int]:
        """
        Get IDs of all nodes that are currently online.

        Returns:
            List of online node IDs
        """
        return [node_id for node_id, node in self.nodes.items()
                if node.get_status() == NodeStatus.ONLINE]

    def set_node_status(self, node_id: int, status: NodeStatus):
        """
        Set the status of a specific node.

        Args:
            node_id: The node ID
            status: The new status
        """
        node = self.get_node(node_id)
        if node:
            node.set_status(status)

    def count_online_nodes(self) -> int:
        """
        Count the number of online nodes.

        Returns:
            Number of online nodes
        """
        return len(self.get_online_nodes())

    def can_sign(self) -> bool:
        """
        Check if there are enough online nodes to sign.

        Returns:
            True if at least threshold nodes are online
        """
        return self.count_online_nodes() >= self.threshold

    def print_status(self):
        """Print the status of all nodes."""
        print("\n" + "=" * 60)
        print("Node Status Summary")
        print("=" * 60)
        for node_id, node in self.nodes.items():
            print(f"Node {node_id}: {node.get_status().value} (port {node.config.port})")
        print(f"Total Online: {self.count_online_nodes()}/{self.total_nodes}")
        print(f"Can Sign: {self.can_sign()}")
        print("=" * 60)


def test_node_manager():
    """
    Test the NodeManager implementation.
    """
    print("=" * 60)
    print("Testing Node Manager")
    print("=" * 60)

    # Create node manager
    manager = NodeManager(total_nodes=5, threshold=3)

    # Create nodes
    print("\n1. Creating nodes...")
    manager.create_nodes()

    # Start nodes
    print("\n2. Starting nodes...")
    ports = manager.start_all_nodes()
    print(f"   Node ports: {ports}")

    # Setup peer connections
    print("\n3. Setting up peer connections...")
    manager.setup_peer_connections()

    # Print status
    print("\n4. Initial status:")
    manager.print_status()

    # Simulate node disconnection
    print("\n5. Simulating node disconnection...")
    manager.set_node_status(3, NodeStatus.DISCONNECTED)
    manager.set_node_status(5, NodeStatus.OFFLINE)

    # Print status again
    print("\n6. Status after disconnections:")
    manager.print_status()

    # Check if can sign
    print(f"\n7. Can sign with current nodes: {manager.can_sign()}")

    # Bring nodes back online
    print("\n8. Bringing nodes back online...")
    manager.set_node_status(3, NodeStatus.ONLINE)
    manager.set_node_status(5, NodeStatus.ONLINE)

    # Final status
    print("\n9. Final status:")
    manager.print_status()

    # Stop all nodes
    print("\n10. Stopping all nodes...")
    manager.stop_all_nodes()

    print("\n" + "=" * 60)
    print("Node Manager test completed!")
    print("=" * 60)


if __name__ == "__main__":
    test_node_manager()
