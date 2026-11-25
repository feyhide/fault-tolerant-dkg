"""
Automated Tests: Mathematical Correctness and Shamir's Secret Sharing
"""

import pytest
import itertools
from dkg.curve import ECPoint, G, INFINITY, SECP256K1_N, SECP256K1_P
from dkg.polynomial import Polynomial, ShamirSecretSharing


class TestCurveAndFieldCompatibility:
    """Test secp256k1 elliptic-curve group and scalar field compatibility."""

    def test_group_order_modulus(self):
        """Verify ShamirSecretSharing defaults to secp256k1 group order n, not base field p."""
        assert ShamirSecretSharing.GROUP_ORDER == SECP256K1_N
        assert ShamirSecretSharing.FIELD_PRIME == SECP256K1_N
        assert SECP256K1_N != SECP256K1_P

        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        assert sss.prime == SECP256K1_N

    def test_secp256k1_group_laws(self):
        """Verify generator G has order n and point serialization round-trips."""
        assert G.is_on_curve()
        assert not G.is_infinity()
        assert (SECP256K1_N * G).is_infinity()
        assert ((SECP256K1_N - 1) * G) == -G
        assert (2 * G + 3 * G) == (5 * G)

        hex_g = G.to_hex()
        assert len(hex_g) == 66 and hex_g[:2] in ("02", "03")
        assert ECPoint.from_hex(hex_g) == G


class TestShamirSecretSharing:
    """Test mathematical foundation of secret sharing."""

    def test_polynomial_evaluation(self):
        """Test Horner's method polynomial evaluation."""
        prime = SECP256K1_N
        # P(x) = 5 + 3x + 2x^2
        poly = Polynomial([5, 3, 2], prime)
        assert poly.evaluate(0) == 5
        assert poly.evaluate(1) == (5 + 3 + 2) % prime
        assert poly.evaluate(2) == (5 + 6 + 8) % prime

    def test_csprng_random_scalars_and_polynomial_coefficients(self):
        """Verify cryptographically random scalars and non-zero polynomial coefficients."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        scalars = {sss.generate_random_scalar(allow_zero=False) for _ in range(10)}
        assert len(scalars) == 10
        assert all(1 <= s < SECP256K1_N for s in scalars)

        poly = sss.generate_polynomial(secret=sss.generate_random_scalar())
        assert poly.degree == 2
        assert all(1 <= c < SECP256K1_N for c in poly.coefficients)

    def test_3_of_5_reconstruction(self):
        """Test exact threshold reconstruction."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 12345678901234567890
        shares = sss.generate_shares(secret)
        assert len(shares) == 5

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

    def test_insufficient_or_duplicate_shares_fail(self):
        """Test fewer than threshold shares or duplicate x-coordinates fail."""
        sss = ShamirSecretSharing(threshold=3, total_shares=5)
        secret = 4242424242424242
        shares = sss.generate_shares(secret)

        with pytest.raises(ValueError):
            sss.reconstruct_secret(shares[:2])

        with pytest.raises(ValueError):
            sss.reconstruct_secret([shares[0], shares[0], shares[1]])
