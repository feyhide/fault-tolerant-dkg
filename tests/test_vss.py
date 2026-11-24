"""
Automated Tests: Verifiable Secret Sharing (VSS) and Complaint Handling
"""

import pytest
from dkg.polynomial import ShamirSecretSharing
from vss.commitments import FeldmanVSS
from vss.verification import VSSVerifier, ComplaintStatus


class TestVSS:
    """Test verifiable secret sharing and complaint mechanisms."""

    def test_feldman_commitments(self):
        """Test Feldman commitment generation and verification."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        vss = FeldmanVSS(sss.prime)

        poly = sss.generate_polynomial(secret=12345)
        commitment_set = vss.generate_commitments(poly.coefficients)
        assert len(commitment_set.commitments) == 3

        # Evaluate honest share
        share_val = poly.evaluate(2)
        assert vss.verify_polynomial_consistency(2, share_val, poly.coefficients, sss.prime)

    def test_complaint_and_dealer_ejection(self):
        """Test detecting invalid shares and ejecting malicious dealers."""
        verifier = VSSVerifier(total_nodes=5, threshold=3)

        assert 1 in verifier.get_active_nodes()

        # Simulate receiving an invalid share from dealer 1
        complaint = verifier.file_complaint(
            complainant_id=2,
            dealer_id=1,
            share_x=2,
            share_value=99999999999999,
            commitment_set=None
        )
        assert complaint.status == ComplaintStatus.PENDING

        # Validate complaint against honest polynomial that gave different share
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        honest_poly = sss.generate_polynomial(secret=12345)
        is_valid = verifier.validate_complaint(complaint, honest_poly.coefficients, sss.prime)
        assert is_valid is True
        assert complaint.status == ComplaintStatus.VALIDATED

        # Dealer should be ejected
        verifier.eject_dealer(1)
        assert 1 not in verifier.get_active_nodes()
        assert 1 in verifier.get_ejected_nodes()
        assert verifier.can_proceed() is True  # 4 active >= threshold 3
