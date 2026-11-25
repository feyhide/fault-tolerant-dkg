"""Tests for FROST partial-share verification and verified aggregation."""

from dataclasses import replace

import pytest

from dkg.curve import ECPoint, SECP256K1_N
from dkg.key_generation import DistributedKeyGeneration
from nodes.node_manager import NodeManager
from signatures.aggregation import SignatureAggregator
from signatures.final_verification import SignatureVerifier
from signatures.frost import compute_binding_factors, compute_challenge, compute_group_commitment
from signatures.partial_verification import PartialSignatureVerifier
from signatures.threshold_signing import PartialSignature, ThresholdSchnorr


def _signed_frost_round():
    manager = NodeManager(total_nodes=5, threshold=3, base_port=8800)
    manager.create_nodes()
    dkg = DistributedKeyGeneration(manager, threshold=3, total_nodes=5)
    dkg.execute_dkg()
    message = "Phase 5 aggregation verification"
    signer = ThresholdSchnorr(threshold=3, total_nodes=5)
    signature, partials = signer.execute_signing(
        message, manager.get_all_nodes(), dkg.collective_public_key
    )
    commitments = {pid: partial.nonce_commitment for pid, partial in partials.items()}
    public_shares = {
        pid: manager.get_node(pid).public_key_share for pid in partials
    }
    return manager, dkg, message, signature, partials, commitments, public_shares


class TestFrostPartialVerificationAndAggregation:
    def test_valid_partial_shares_aggregate_to_verified_signature(self):
        manager, dkg, message, signature, partials, commitments, public_shares = _signed_frost_round()
        verifier = PartialSignatureVerifier()
        results = verifier.verify_all_partial_signatures(
            partials,
            public_shares,
            commitments,
            dkg.collective_public_key,
            message,
            threshold=3,
        )
        assert set(results) == set(partials)
        assert all(result.is_valid for result in results.values())

        aggregator = SignatureAggregator(threshold=3, total_nodes=5)
        aggregate = aggregator.aggregate(
            partials,
            commitments,
            public_shares,
            dkg.collective_public_key,
            message,
        )
        assert aggregate.final_signature == signature
        assert aggregate.participant_count == 3
        assert aggregate.aggregated_from == [1, 2, 3]
        assert all(result.is_valid for result in aggregate.verification_results.values())
        assert SignatureVerifier().verify(signature, message, dkg.collective_public_key)

    def test_corrupted_partial_is_rejected_and_cannot_be_aggregated(self):
        _, dkg, message, _, partials, commitments, public_shares = _signed_frost_round()
        corrupted = dict(partials)
        pid = next(iter(corrupted))
        corrupted[pid] = replace(
            corrupted[pid],
            signature_share=(corrupted[pid].signature_share + 1) % SECP256K1_N,
        )

        results = PartialSignatureVerifier().verify_all_partial_signatures(
            corrupted, public_shares, commitments, dkg.collective_public_key, message, 3
        )
        assert not results[pid].is_valid

        point_commitments = {
            identifier: (
                ECPoint.from_hex(pair[0]),
                ECPoint.from_hex(pair[1]),
            )
            for identifier, pair in commitments.items()
        }
        group_key = ECPoint.from_hex(dkg.collective_public_key)
        factors = compute_binding_factors(group_key, point_commitments, message.encode())
        group_commitment = compute_group_commitment(point_commitments, factors)
        correct_challenge = compute_challenge(group_commitment, group_key, message.encode())
        challenge_result = PartialSignatureVerifier().verify_partial_signature(
            partials[pid],
            public_key_share=public_shares[pid],
            nonce_commitment=commitments[pid],
            challenge=(correct_challenge + 1) % SECP256K1_N,
            commitment_list=commitments,
            group_public_key=dkg.collective_public_key,
            message=message,
            threshold=3,
        )
        assert not challenge_result.is_valid
        with pytest.raises(ValueError, match="verification failed"):
            SignatureAggregator(3, 5).aggregate(
                corrupted, commitments, public_shares, dkg.collective_public_key, message
            )

    def test_missing_mismatched_and_out_of_range_share_inputs_fail_closed(self):
        _, dkg, message, _, partials, commitments, public_shares = _signed_frost_round()
        verifier = PartialSignatureVerifier()
        pid = next(iter(partials))

        missing_key_results = verifier.verify_all_partial_signatures(
            partials,
            {key: value for key, value in public_shares.items() if key != pid},
            commitments,
            dkg.collective_public_key,
            message,
            3,
        )
        assert not missing_key_results[pid].is_valid

        malformed = dict(partials)
        malformed[pid] = PartialSignature(pid, SECP256K1_N, nonce_commitment=commitments[pid])
        assert not verifier.verify_all_partial_signatures(
            malformed, public_shares, commitments, dkg.collective_public_key, message, 3
        )[pid].is_valid

        changed_commitments = dict(commitments)
        changed_commitments[pid] = commitments[(pid % 3) + 1]
        assert not verifier.verify_all_partial_signatures(
            partials, public_shares, changed_commitments, dkg.collective_public_key, message, 3
        )[pid].is_valid

    def test_below_threshold_aggregation_and_signature_tampering_fail(self):
        _, dkg, message, signature, partials, commitments, public_shares = _signed_frost_round()
        two_partials = {pid: partial for pid, partial in list(partials.items())[:2]}
        two_commitments = {pid: commitments[pid] for pid in two_partials}
        two_public_shares = {pid: public_shares[pid] for pid in two_partials}
        with pytest.raises(ValueError, match="threshold"):
            SignatureAggregator(3, 5).aggregate(
                two_partials,
                two_commitments,
                two_public_shares,
                dkg.collective_public_key,
                message,
            )

        verifier = SignatureVerifier()
        assert not verifier.verify(replace(signature, s=(signature.s + 1) % SECP256K1_N), message, dkg.collective_public_key)
        used = set()
        assert verifier.verify_with_replay_protection(signature, message, dkg.collective_public_key, used)
        assert not verifier.verify_with_replay_protection(signature, message, dkg.collective_public_key, used)

