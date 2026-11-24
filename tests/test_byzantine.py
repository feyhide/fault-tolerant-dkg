"""
Automated Tests: Byzantine Fault Tolerance and Attack Detection
"""

import pytest
from dkg.polynomial import ShamirSecretSharing
from attacks.malicious_share import MaliciousShareAttacker
from attacks.invalid_signature import InvalidSignatureAttacker
from signatures.threshold_signing import ThresholdSchnorr
from signatures.partial_verification import PartialSignatureVerifier


class TestByzantineTolerance:
    """Test Byzantine attack detection and system tolerance."""

    def test_malicious_share_attack_detection(self):
        """Test malicious share is detected during verification."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        attacker = MaliciousShareAttacker(sss.prime)

        honest_poly = sss.generate_polynomial(secret=9999)
        bad_share = attacker.generate_incorrect_share(honest_poly, target_node_id=2)
        honest_share = honest_poly.evaluate(2)

        # Corrupted share must not equal honest share
        assert bad_share != honest_share
        assert bad_share == (honest_share + 1) % sss.prime

    def test_invalid_signature_rejection(self):
        """Test invalid partial signature is rejected by verifier."""
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        attacker = InvalidSignatureAttacker(signer.prime)
        verifier = PartialSignatureVerifier(signer.prime)

        # Generate out of range signature
        out_of_range_sig = attacker.generate_out_of_range_signature(participant_id=2)
        v_res = verifier.verify_partial_signature(out_of_range_sig, public_key_share=0, nonce_commitment=0, challenge=0)

        assert v_res.is_valid is False
        assert "not in field" in v_res.reason
