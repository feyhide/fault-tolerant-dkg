"""
Automated Tests: Threshold Schnorr Signing and Aggregation
"""

import pytest
from signatures.threshold_signing import ThresholdSchnorr, Signature
from signatures.final_verification import SignatureVerifier


class TestThresholdSigning:
    """Test threshold Schnorr signing and aggregation."""

    def test_threshold_signing_protocol(self):
        """Test complete FROST-based threshold signing round."""
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)
        verifier = SignatureVerifier(signer.prime)

        shares = {i: (i * 0x7654321) % signer.prime for i in range(1, 6)}
        public_key = "PK_TEST_KEY_12345"
        message = "Test Threshold Schnorr Message"

        signature, partials = signer.execute_signing(message, shares, public_key)

        assert isinstance(signature, Signature)
        assert len(partials) >= 3
        assert verifier.verify(signature, message, public_key) is True

    def test_threshold_bounds(self):
        """Test participant selection fails when fewer than threshold nodes."""
        signer = ThresholdSchnorr(threshold=3, total_nodes=5)

        # 2 participants should fail
        with pytest.raises(ValueError):
            signer.select_participants([1, 2])

        # 3 participants should succeed
        selected = signer.select_participants([1, 2, 3])
        assert len(selected) == 3
