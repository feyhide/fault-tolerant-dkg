"""
Automated Tests: Distributed Key Generation (DKG)
"""

import pytest
from nodes.node_manager import NodeManager
from dkg.key_generation import DistributedKeyGeneration


class TestDKG:
    """Test distributed key generation protocol."""

    def test_dkg_protocol_execution(self):
        """Test full DKG execution across 5 nodes."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8300)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)

            # Phase 1: Polynomial generation
            dkg.generate_polynomials()
            assert len(dkg.polynomials) == 5
            for poly in dkg.polynomials.values():
                assert poly.degree == 2  # threshold - 1

            # Phase 2: Commitments
            dkg.generate_commitments()
            assert len(dkg.commitments) == 5

            # Phase 3: Share distribution
            dkg.distribute_shares()
            assert len(dkg.shares_distributed) == 5
            for shares in dkg.shares_distributed.values():
                assert len(shares) == 4  # sends to 4 peers

            # Phase 4: Share verification
            results = dkg.verify_shares()
            assert all(results.values())

            # Phase 5: Aggregation
            dkg.aggregate_contributions()
            assert len(dkg.valid_contributors) == 5

            # Phase 6: Key share calculation
            key_shares = dkg.calculate_key_shares()
            assert len(key_shares) == 5

            # All nodes should derive the exact same collective public key
            public_keys = set()
            for node in manager.get_all_nodes().values():
                assert node.private_key_share is not None
                assert node.public_key is not None
                public_keys.add(node.public_key)

            assert len(public_keys) == 1
        finally:
            manager.stop_all_nodes()
