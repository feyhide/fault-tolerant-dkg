"""
Automated Tests: Node Failure and Availability Fault Tolerance
"""

import pytest
from nodes.node_manager import NodeManager
from attacks.node_failure import NodeFailureSimulator


class TestFaultTolerance:
    """Test system availability under node disconnections."""

    def test_availability_requirements_table(self):
        """Verify the exact availability table from README Section 6."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8400)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            simulator = NodeFailureSimulator(manager)

            # 5 nodes available -> can sign
            assert simulator.get_online_count() == 5
            assert simulator.can_sign() is True

            # 1 node disconnected (4 available) -> can sign
            simulator.disconnect_node(1)
            assert simulator.get_online_count() == 4
            assert simulator.can_sign() is True

            # 2 nodes disconnected (3 available) -> can sign
            simulator.disconnect_node(2)
            assert simulator.get_online_count() == 3
            assert simulator.can_sign() is True

            # 3 nodes disconnected (2 available) -> cannot sign
            simulator.disconnect_node(3)
            assert simulator.get_online_count() == 2
            assert simulator.can_sign() is False

            # 4 nodes disconnected (1 available) -> cannot sign
            simulator.disconnect_node(4)
            assert simulator.get_online_count() == 1
            assert simulator.can_sign() is False

            # Reconnect all -> can sign
            simulator.reconnect_all()
            assert simulator.get_online_count() == 5
            assert simulator.can_sign() is True
        finally:
            manager.stop_all_nodes()
