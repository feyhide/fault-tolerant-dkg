"""
Automated Tests: Mathematical Correctness and Shamir's Secret Sharing
"""

import pytest
import itertools
from dkg.polynomial import Polynomial, ShamirSecretSharing


class TestShamirSecretSharing:
    """Test mathematical foundation of secret sharing."""

    def test_polynomial_evaluation(self):
        """Test Horner's method polynomial evaluation."""
        prime = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        # P(x) = 5 + 3x + 2x^2
        poly = Polynomial([5, 3, 2], prime)
        assert poly.evaluate(0) == 5
        assert poly.evaluate(1) == (5 + 3 + 2) % prime
        assert poly.evaluate(2) == (5 + 6 + 8) % prime

    def test_3_of_5_reconstruction(self):
        """Test exact threshold reconstruction."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 12345678901234567890
        shares = sss.generate_shares(secret)
        assert len(shares) == 5

        # Reconstruct with exactly 3 shares
        reconstructed = sss.reconstruct_secret(shares[:3])
        assert reconstructed == secret

    def test_all_combinations_reconstruct(self):
        """Test all 10 possible 3-share combinations reconstruct the secret."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 9876543210987654321
        shares = sss.generate_shares(secret)

        for combo in itertools.combinations(shares, 3):
            reconstructed = sss.reconstruct_secret(list(combo))
            assert reconstructed == secret

    def test_more_than_threshold_reconstruct(self):
        """Test 4 and 5 shares reconstruct the secret."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 5555555555555555555
        shares = sss.generate_shares(secret)

        assert sss.reconstruct_secret(shares[:4]) == secret
        assert sss.reconstruct_secret(shares) == secret

    def test_insufficient_shares_fail(self):
        """Test fewer than threshold shares cannot reconstruct secret."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 4242424242424242
        shares = sss.generate_shares(secret)

        # 2 shares should raise ValueError
        with pytest.raises(ValueError):
            sss.reconstruct_secret(shares[:2])
