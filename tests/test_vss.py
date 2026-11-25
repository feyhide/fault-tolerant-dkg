"""
Automated Tests: Verifiable Secret Sharing (VSS) and Complaint Handling
"""

import pytest
from dkg.curve import ECPoint, G, INFINITY, SECP256K1_N, SECP256K1_P
from dkg.polynomial import ShamirSecretSharing
from vss.commitments import Commitment, CommitmentSet, FeldmanVSS
from vss.verification import VSSVerifier, ComplaintStatus


class TestVSS:
    """Test verifiable secret sharing and complaint mechanisms."""

    def test_feldman_commitments(self):
        """Honest shares pass both CommitmentSet and SEC1-list verification."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        vss = FeldmanVSS(sss.prime)

        poly = sss.generate_polynomial(secret=12345)
        commitment_set = vss.generate_commitments(poly.coefficients)
        assert len(commitment_set.commitments) == 3

        # Evaluate honest share
        for x in range(1, 6):
            share_val = poly.evaluate(x)
            assert vss.verify_share(x, share_val, commitment_set)
            assert vss.verify_share_from_hex_list(
                x, share_val, commitment_set.to_ec_hex_list()
            )
            assert vss.verify_polynomial_consistency(x, share_val, poly.coefficients, sss.prime)

        assert all(
            ECPoint.from_hex(c.commitment_hex) == coeff * G
            for c, coeff in zip(commitment_set.commitments, poly.coefficients)
        )

    def test_corrupted_shares_and_malformed_commitments_are_rejected(self):
        """Corrupt shares and malformed or incomplete EC commitments fail closed."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        vss = FeldmanVSS()
        poly = sss.generate_polynomial(secret=12345)
        cset = vss.generate_commitments(poly.coefficients)
        honest = poly.evaluate(2)

        assert not vss.verify_share(2, (honest + 1) % SECP256K1_N, cset)
        assert not vss.verify_share(2, -1, cset)
        assert not vss.verify_share(2, SECP256K1_N, cset)
        assert not vss.verify_share(0, honest, cset)
        assert not vss.verify_share(SECP256K1_N, honest, cset)
        assert not vss.verify_share(2, honest, CommitmentSet(1, []))
        assert not vss.verify_share(2, honest, CommitmentSet(1, [
            Commitment(1, cset.commitments[0].commitment_hex)
        ]))
        assert not vss.verify_share_from_hex_list(2, honest, ["not a point"])
        assert not vss.verify_share_from_hex_list(2, honest, [INFINITY.to_hex()])

    def test_scalar_field_and_coefficient_ranges_are_enforced(self):
        """VSS uses the curve subgroup order and rejects invalid coefficient inputs."""
        with pytest.raises(ValueError):
            FeldmanVSS(SECP256K1_P)

        vss = FeldmanVSS(SECP256K1_N)
        for coefficients in ([], [-1], [SECP256K1_N], [True], [1.5]):
            with pytest.raises(ValueError):
                vss.generate_commitments(coefficients)

    def test_complaint_and_dealer_ejection(self):
        """Test detecting invalid shares and ejecting malicious dealers."""
        verifier = VSSVerifier(total_nodes=5, threshold=3)

        assert 1 in verifier.get_active_nodes()

        # Simulate receiving an invalid share from dealer 1
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        honest_poly = sss.generate_polynomial(secret=12345)
        vss = FeldmanVSS()
        commitments = vss.generate_commitments(honest_poly.coefficients)
        bad_share = (honest_poly.evaluate(2) + 1) % SECP256K1_N
        verified = verifier.verify_share(
            verifier_id=2,
            dealer_id=1,
            share_x=2,
            share_value=bad_share,
            commitment_set=commitments,
        )
        assert verified.is_valid is False
        assert not hasattr(verified, "share_value")
        assert verifier.verify_share(
            verifier_id=2,
            dealer_id=1,
            share_x=2,
            share_value=honest_poly.evaluate(2),
            commitment_set=commitments,
        ).is_valid is True
        assert verifier.verify_share(
            verifier_id=2,
            dealer_id=1,
            share_x=2,
            share_value=bad_share,
            commitment_set=commitments,
            prime=SECP256K1_P,
        ).is_valid is False

        complaint = verifier.file_complaint(
            complainant_id=2,
            dealer_id=1,
            share_x=2,
            share_value=bad_share,
            commitment_set=commitments,
        )
        assert complaint.status == ComplaintStatus.PENDING

        # Validate complaint using only public EC commitments.
        is_valid = verifier.validate_complaint(complaint)
        assert is_valid is True
        assert complaint.status == ComplaintStatus.VALIDATED

        false_complaint = verifier.file_complaint(
            complainant_id=2,
            dealer_id=1,
            share_x=2,
            share_value=honest_poly.evaluate(2),
            commitment_set=commitments,
        )
        assert verifier.validate_complaint(false_complaint) is False
        assert false_complaint.status == ComplaintStatus.REJECTED

        # Dealer should be ejected
        verifier.eject_dealer(1)
        assert 1 not in verifier.get_active_nodes()
        assert 1 in verifier.get_ejected_nodes()
        assert verifier.can_proceed() is True  # 4 active >= threshold 3
