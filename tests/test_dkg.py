"""
Automated Tests: Distributed Key Generation (DKG) - Phase 1 Verification
"""

import itertools
import pytest
from dkg.curve import ECPoint, G, INFINITY, SECP256K1_N
from dkg.polynomial import ShamirSecretSharing
from dkg.key_generation import DistributedKeyGeneration, DKGCommitment, DKGResult
from nodes.node import NodeStatus
from nodes.node_manager import NodeManager


def _expected_public_share_from_commitments(
    node_id: int,
    valid_contributors: list,
    commitments: dict,
) -> ECPoint:
    """Compute expected Y_j = sum_{i in Q} sum_{m=0}^{k-1} j^m * C_{i,m} from public commitments."""
    total_point = INFINITY
    for dealer_id in valid_contributors:
        dealer_commits = [ECPoint.from_hex(c) for c in commitments[dealer_id].commitments]
        dealer_eval = INFINITY
        for c_point in reversed(dealer_commits):
            dealer_eval = (node_id * dealer_eval) + c_point
        total_point = total_point + dealer_eval
    return total_point


class TestDKGPhase1:
    """Comprehensive verification of Phase 1 DKG requirements A-G."""

    def test_dkg_nonzero_contributions_self_shares_and_public_key(self):
        """
        Verify Requirements A, B, C, D:
        - Every node generates a non-zero random polynomial contribution
        - Each node receives and includes its own self-share f_i(i)
        - All nodes derive the exact same valid secp256k1 collective public key
        - Isolated threshold reconstruction from any 3 nodes yields one consistent secret S
          satisfying S * G == collective_public_key
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8300)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)

            # Phase 1: Polynomial generation
            dkg.generate_polynomials()
            assert len(dkg.participating_nodes) == 5

            # Phase 2: Commitments
            dkg.generate_commitments()
            assert len(dkg.commitments) == 5

            # A: Non-zero random polynomial contributions (C_{i,0} != infinity and distinct)
            c0_points = []
            for nid, comm in dkg.commitments.items():
                assert len(comm.commitments) == 3
                c0 = ECPoint.from_hex(comm.commitments[0])
                assert not c0.is_infinity()
                c0_points.append(c0)
            assert len(set(c0_points)) == 5

            # Phase 3: Share distribution (4 peer shares + local self-share)
            dkg.distribute_shares()
            assert all(count == 4 for count in dkg.share_distribution_counts.values())

            # B: Every node received shares from all 5 dealers INCLUDING itself
            for nid in range(1, 6):
                node = manager.get_node(nid)
                for dealer_id in range(1, 6):
                    assert node.dkg_has_share_from(dealer_id) is True

            # Phase 4: Verification against Feldman EC commitments
            v_results = dkg.verify_shares()
            assert len(v_results) == 5
            assert all(v_results.values())

            # Phase 5: Aggregation
            assert dkg.aggregate_contributions() is True
            assert dkg.valid_contributors == [1, 2, 3, 4, 5]

            # Phase 6: Finalize key shares
            results = dkg.calculate_key_shares()
            assert len(results) == 5

            # D: All nodes derive the exact same valid compressed EC collective public key
            pub_keys = {node.public_key for node in manager.get_all_nodes().values()}
            assert len(pub_keys) == 1
            collective_pk_hex = next(iter(pub_keys))
            assert collective_pk_hex == dkg.collective_public_key
            assert len(collective_pk_hex) == 66 and collective_pk_hex[:2] in ("02", "03")
            collective_pk_point = ECPoint.from_hex(collective_pk_hex)
            assert not collective_pk_point.is_infinity()

            # B (math check): Each node's private_key_share * G equals public Feldman eval
            for nid, node in manager.get_all_nodes().items():
                assert node.has_private_key_share()
                expected_y_i = _expected_public_share_from_commitments(
                    nid, dkg.valid_contributors, dkg.commitments
                )
                share = getattr(node, "_Node__private_key_share")
                assert (share * G) == expected_y_i
                assert node.public_key_share == expected_y_i.to_hex()

            # C (isolated mathematical test): All 10 subsets of 3 shares reconstruct the
            # exact same non-zero secret matching collective_public_key
            sss = ShamirSecretSharing(threshold=3, total_shares=5, prime=SECP256K1_N)
            all_node_shares = [
                (nid, getattr(manager.get_node(nid), "_Node__private_key_share")) for nid in range(1, 6)
            ]
            reconstructed_secrets = {
                sss.reconstruct_secret(list(combo))
                for combo in itertools.combinations(all_node_shares, 3)
            }
            assert len(reconstructed_secrets) == 1
            master_secret = next(iter(reconstructed_secrets))
            assert 1 <= master_secret < SECP256K1_N
            assert (master_secret * G) == collective_pk_point

            # Fewer than 3 shares cannot reconstruct
            with pytest.raises(ValueError):
                sss.reconstruct_secret(all_node_shares[:2])
        finally:
            manager.stop_all_nodes()

    def test_independent_dkg_runs_produce_different_random_keys(self):
        """Verify Requirement A: consecutive DKG runs produce fresh random keys (not fixed/zero)."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8310)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg1 = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            res1 = dkg1.execute_dkg()
            pk1 = res1[1].collective_public_key

            dkg2 = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            res2 = dkg2.execute_dkg()
            pk2 = res2[1].collective_public_key

            assert pk1 != pk2
        finally:
            manager.stop_all_nodes()

    def test_controller_isolation_and_no_private_share_printing(self, capsys):
        """
        Verify Requirements E and F:
        - Controller (DistributedKeyGeneration) has no polynomials, shares, or total secret
        - DKGResult contains no private_key_share or received_shares
        - Private key shares are never printed to terminal output
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8320)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            results = dkg.execute_dkg()
            captured = capsys.readouterr()

            # E: Controller does not hold private key material
            assert not hasattr(dkg, "polynomials")
            assert not hasattr(dkg, "shares_distributed")
            assert not hasattr(dkg, "shares_received")
            assert not hasattr(dkg, "total_secret")
            assert not hasattr(dkg, "sss")

            for res in results.values():
                assert isinstance(res, DKGResult)
                assert not hasattr(res, "private_key_share")
                assert not hasattr(res, "received_shares")
                assert res.has_private_share is True

            # F: No individual private key share appears anywhere in stdout
            for node in manager.get_all_nodes().values():
                assert not hasattr(node, "private_key_share")
                share = getattr(node, "_Node__private_key_share")
                assert share is not None
                assert str(share) not in captured.out
                assert hex(share) not in captured.out
        finally:
            manager.stop_all_nodes()

    def test_invalid_share_contribution_rejected_and_dealer_ejected(self):
        """
        Verify Requirement G:
        - A corrupted share sent by a malicious dealer fails Feldman EC verification
        - The malicious dealer is ejected and excluded from valid_contributors
        - The remaining 4 honest nodes derive a consistent collective public key
        """
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8330)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            dkg.generate_polynomials()
            dkg.generate_commitments()
            dkg.distribute_shares()

            # Corrupt the share sent from dealer 1 to node 2
            node2 = manager.get_node(2)
            node2.dkg_receive_share(sender_id=1, share_value=123456789)

            v_results = dkg.verify_shares()
            assert v_results[2] is False
            assert 1 in dkg.vss_verifier.get_ejected_nodes()
            assert 1 in dkg.vss_verifier.get_malicious_dealers()

            assert dkg.aggregate_contributions() is True
            assert 1 not in dkg.valid_contributors
            assert dkg.valid_contributors == [2, 3, 4, 5]

            results = dkg.calculate_key_shares()
            assert set(results.keys()) == {2, 3, 4, 5}
            pub_keys = {r.collective_public_key for r in results.values()}
            assert len(pub_keys) == 1

            # Verify remaining 4 nodes' shares are mathematically consistent
            sss = ShamirSecretSharing(threshold=3, total_shares=5, prime=SECP256K1_N)
            honest_shares = [
                (nid, getattr(manager.get_node(nid), "_Node__private_key_share"))
                for nid in [2, 3, 4, 5]
            ]
            secrets_set = {
                sss.reconstruct_secret(list(combo))
                for combo in itertools.combinations(honest_shares, 3)
            }
            assert len(secrets_set) == 1
            assert (next(iter(secrets_set)) * G) == ECPoint.from_hex(dkg.collective_public_key)
        finally:
            manager.stop_all_nodes()

    def test_missing_share_marks_dealer_unavailable_not_byzantine(self):
        """A dropped message excludes a dealer this round without false ejection."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8360)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            dkg.generate_polynomials()
            dkg.generate_commitments()
            dkg.distribute_shares()

            # Model a delivery failure after distribution, without changing
            # the dealer's polynomial or any received share value.
            receiver = manager.get_node(2)
            assert receiver.dkg_has_share_from(1)
            receiver._Node__dkg_received_shares.pop(1)

            results = dkg.verify_shares()

            assert results[2] is False
            assert 1 in dkg.vss_verifier.get_offline_nodes()
            assert 1 not in dkg.vss_verifier.get_ejected_nodes()
            assert 1 not in dkg.vss_verifier.get_malicious_dealers()
            assert dkg.aggregate_contributions() is True
            assert 1 not in dkg.valid_contributors
        finally:
            manager.stop_all_nodes()

    def test_zero_secret_commitment_rejected(self):
        """Verify Requirement G: zero-secret commitment (C_0 = INFINITY) is rejected."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8340)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            dkg.generate_polynomials()
            dkg.generate_commitments()
            dkg.distribute_shares()

            # Replace dealer 1's C_0 with point at infinity
            dkg.commitments[1] = DKGCommitment(
                sender_id=1,
                commitments=[INFINITY.to_hex(), dkg.commitments[1].commitments[1], dkg.commitments[1].commitments[2]],
            )

            v_results = dkg.verify_shares()
            assert all(v_results[nid] is False for nid in range(1, 6))
            assert 1 in dkg.vss_verifier.get_ejected_nodes()
        finally:
            manager.stop_all_nodes()

    def test_insufficient_nodes_rejected(self):
        """Verify Requirement G: DKG fails when fewer than threshold nodes participate."""
        manager = NodeManager(total_nodes=5, threshold=3, base_port=8350)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            # Take 3 nodes offline (leaving only 2 < threshold 3)
            manager.set_node_status(3, NodeStatus.OFFLINE)
            manager.set_node_status(4, NodeStatus.OFFLINE)
            manager.set_node_status(5, NodeStatus.OFFLINE)

            dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
            results = dkg.execute_dkg()

            assert results == {}
            assert dkg.dkg_complete is False
            assert len(dkg.valid_contributors) == 2
        finally:
            manager.stop_all_nodes()
