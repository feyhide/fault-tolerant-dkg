"""Tests for node-local two-round FROST signing over secp256k1."""

import pytest

from dkg.curve import ECPoint, G, SECP256K1_N
from dkg.key_generation import DistributedKeyGeneration
from nodes.node_manager import NodeManager
from signatures.frost import (
    compute_binding_factors,
    compute_challenge,
    compute_group_commitment,
    derive_interpolating_value,
    hash_to_scalar,
)
from signatures.nonce_generation import NonceGenerator
from signatures.threshold_signing import Signature, ThresholdSchnorr


def _dkg_nodes(total_nodes=5, threshold=3):
    manager = NodeManager(total_nodes=total_nodes, threshold=threshold, base_port=8700)
    manager.create_nodes()
    dkg = DistributedKeyGeneration(manager, threshold=threshold, total_nodes=total_nodes)
    results = dkg.execute_dkg()
    assert len(results) == total_nodes
    return manager, dkg


class TestThresholdSigning:
    def test_rfc9591_secp256k1_binding_factor_vector(self):
        """Match RFC 9591 Appendix E.5's published P1 binding factor."""
        binding_factor_input = bytes.fromhex(
            "02f37c34b66ced1fb51c34a90bdae006901f10625cc06c4f64663b0eae87d87b4f"
            "ff9b5210ffbb3c07a73a7c8935be4a8c62cf015f6cf7ade"
            "6efac09a6513540fc3f5a816aaebc2114a811a415d7a55db7c5cbc1cf27183e79dd9d"
            "ef941b5d48010000000000000000000000000000000000000000000000000000000000000001"
        )
        expected = int(
            "3e08fe561e075c653cbfd46908a10e7637c70c74f0a77d5fd45d1a750c739ec6", 16
        )
        assert hash_to_scalar(binding_factor_input, b"rho") == expected

    def test_complete_frost_signing_uses_node_local_shares(self, capsys):
        """A threshold subset signs and the resulting Schnorr equation verifies."""
        manager, dkg = _dkg_nodes()
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        message = "FROST test message"

        signature, partials = signer.execute_signing(
            message, manager.get_all_nodes(), dkg.collective_public_key
        )

        assert isinstance(signature, Signature)
        assert set(partials) == {1, 2, 3}
        assert all(0 <= p.signature_share < SECP256K1_N for p in partials.values())
        assert all(not hasattr(p, "private_key_share") for p in partials.values())
        assert all(len(p.hiding_nonce_commitment) == 66 for p in partials.values())
        assert all(len(p.binding_nonce_commitment) == 66 for p in partials.values())
        assert signer.verify_signature(signature, message, dkg.collective_public_key)
        assert len(signature.to_bytes()) == 65
        assert Signature.from_bytes(signature.to_bytes()) == signature

        public_commitments = {
            pid: (
                ECPoint.from_hex(p.hiding_nonce_commitment),
                ECPoint.from_hex(p.binding_nonce_commitment),
            )
            for pid, p in partials.items()
        }
        group_key = ECPoint.from_hex(dkg.collective_public_key)
        factors = compute_binding_factors(group_key, public_commitments, message.encode())
        aggregate_nonce = compute_group_commitment(public_commitments, factors)
        challenge = compute_challenge(aggregate_nonce, group_key, message.encode())
        for pid, partial in partials.items():
            lambda_i = derive_interpolating_value(list(partials), pid)
            public_share = ECPoint.from_hex(manager.get_node(pid).public_key_share)
            expected = (
                public_commitments[pid][0]
                + factors[pid] * public_commitments[pid][1]
                + (lambda_i * challenge) * public_share
            )
            assert partial.signature_share * G == expected

        public_key = ECPoint.from_hex(dkg.collective_public_key)
        nonce_point = ECPoint.from_hex(signature.r)
        challenge = compute_challenge(nonce_point, public_key, message.encode())
        assert signature.s * G == nonce_point + challenge * public_key
        assert all(not hasattr(node, "private_key_share") for node in manager.get_all_nodes().values())
        output = capsys.readouterr().out
        for node in manager.get_all_nodes().values():
            private_share = getattr(node, "_Node__private_key_share")
            assert str(private_share) not in output
            assert hex(private_share) not in output

    def test_signature_rejects_tampering_and_invalid_encodings(self):
        manager, dkg = _dkg_nodes()
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        signature, _ = signer.execute_signing(
            "signed message", manager.get_all_nodes(), dkg.collective_public_key
        )

        assert not signer.verify_signature(signature, "different message", dkg.collective_public_key)
        assert not signer.verify_signature(
            Signature(r=signature.r, s=(signature.s + 1) % SECP256K1_N),
            "signed message",
            dkg.collective_public_key,
        )
        assert not signer.verify_signature(Signature(r="INFINITY", s=0), "m", dkg.collective_public_key)
        assert not signer.verify_signature(signature, "signed message", "not a point")
        with pytest.raises(ValueError):
            Signature.from_bytes(b"short")
        with pytest.raises(ValueError):
            Signature(r=signature.r, s=SECP256K1_N).to_bytes()

    def test_threshold_selection_and_input_validation(self):
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        with pytest.raises(ValueError):
            signer.select_participants([1, 2])
        with pytest.raises(ValueError):
            signer.select_participants([1, 1, 2])
        with pytest.raises(ValueError):
            signer.select_participants([0, 1, 2])
        assert signer.select_participants([5, 4, 3, 2]) == [2, 3, 4]

    def test_raw_private_share_mapping_is_not_accepted(self):
        signer = ThresholdSchnorr(threshold=2, total_nodes=3)
        with pytest.raises(TypeError):
            signer.execute_signing("message", {1: 123, 2: 456}, G.to_hex())

    def test_signing_rejects_fewer_than_threshold_online_nodes(self):
        manager, dkg = _dkg_nodes()
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        with pytest.raises(ValueError):
            signer.execute_signing(
                "message",
                {1: manager.get_node(1), 2: manager.get_node(2)},
                dkg.collective_public_key,
            )

    def test_frost_lagrange_and_nonce_commitments(self):
        participants = [1, 3, 5]
        assert sum(derive_interpolating_value(participants, i) for i in participants) % SECP256K1_N == 1

        generator = NonceGenerator()
        nonce1 = generator.generate_nonce(1, secret_share=123)
        nonce2 = generator.generate_nonce(1, secret_share=123)
        assert generator.verify_commitment(nonce1)
        assert generator.verify_commitment(nonce2)
        assert nonce1.hiding_nonce != nonce2.hiding_nonce
        assert nonce1.binding_nonce != nonce2.binding_nonce
        assert "hiding_nonce=" not in repr(nonce1)
        assert "binding_nonce=" not in repr(nonce1)

        commitments = {
            1: (nonce1.hiding_commitment, nonce1.binding_commitment),
            2: (nonce2.hiding_commitment, nonce2.binding_commitment),
        }
        binding_factors = compute_binding_factors(7 * G, commitments, b"m")
        group_commitment = compute_group_commitment(commitments, binding_factors)
        assert not group_commitment.is_infinity()
        assert compute_challenge(group_commitment, 7 * G, b"m") < SECP256K1_N
