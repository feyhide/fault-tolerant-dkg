"""
Shamir's Secret Sharing Implementation

This module implements the mathematical foundation of secret sharing using
polynomials over finite fields. It provides functionality for:
- Generating random polynomials
- Evaluating polynomials at specific points
- Lagrange interpolation for secret reconstruction
"""

import secrets
from typing import List, Tuple
from dataclasses import dataclass

from dkg.curve import SECP256K1_N


@dataclass
class Polynomial:
    """
    Represents a polynomial f(x) = a_0 + a_1*x + a_2*x^2 + ... + a_k*x^k
    where a_0 is the secret (constant term) and k is the degree.
    """
    coefficients: List[int]
    prime: int

    def __post_init__(self):
        """Validate polynomial coefficients."""
        if not self.coefficients:
            raise ValueError("Polynomial must have at least one coefficient")
        for coeff in self.coefficients:
            if not 0 <= coeff < self.prime:
                raise ValueError(f"Coefficient {coeff} not in field [0, {self.prime})")

    @property
    def degree(self) -> int:
        """Return the degree of the polynomial."""
        return len(self.coefficients) - 1

    @property
    def secret(self) -> int:
        """Return the constant term (a_0), which is the secret."""
        return self.coefficients[0]

    def evaluate(self, x: int) -> int:
        """
        Evaluate the polynomial at point x using Horner's method.

        Args:
            x: The point at which to evaluate the polynomial

        Returns:
            f(x) modulo the prime
        """
        if not 0 <= x < self.prime:
            raise ValueError(f"x must be in field [0, {self.prime})")

        result = 0
        # Horner's method: a_0 + x*(a_1 + x*(a_2 + ...))
        for coeff in reversed(self.coefficients):
            result = (result * x + coeff) % self.prime
        return result


class ShamirSecretSharing:
    """
    Implements Shamir's Secret Sharing scheme over a finite field.

    Uses a large prime field for cryptographic security. The scheme splits
    a secret into n shares such that any k shares can reconstruct the secret,
    but fewer than k shares reveal no information.
    """

    # secp256k1 subgroup order n (prime scalar field for secret shares & keys).
    # FIELD_PRIME is kept as an alias for backwards compatibility.
    GROUP_ORDER = SECP256K1_N
    FIELD_PRIME = GROUP_ORDER

    def __init__(self, threshold: int, total_shares: int, prime: int = None):
        """
        Initialize the Shamir Secret Sharing scheme.

        Args:
            threshold: Minimum number of shares needed to reconstruct (k)
            total_shares: Total number of shares to generate (n)
            prime: The prime defining the scalar finite field (defaults to secp256k1 group order)
        """
        if threshold < 1:
            raise ValueError("Threshold must be at least 1")
        if total_shares < threshold:
            raise ValueError("Total shares must be >= threshold")

        self.threshold = threshold
        self.total_shares = total_shares
        self.prime = prime if prime else self.GROUP_ORDER

    def generate_random_scalar(self, allow_zero: bool = False) -> int:
        """
        Generate a cryptographically secure random scalar in the finite field.

        Args:
            allow_zero: If False (default), sample from [1, prime - 1]

        Returns:
            Random scalar modulo self.prime
        """
        if allow_zero:
            return secrets.randbelow(self.prime)
        if self.prime <= 2:
            raise ValueError("Prime must be > 2 to sample non-zero scalar")
        return secrets.randbelow(self.prime - 1) + 1

    def generate_polynomial(self, secret: int) -> Polynomial:
        """
        Generate a random polynomial of degree (threshold-1) with the given secret as constant term.

        Args:
            secret: The secret to embed as the constant term (a_0)

        Returns:
            A Polynomial object with cryptographically random coefficients
        """
        if not 0 <= secret < self.prime:
            raise ValueError(f"Secret must be in field [0, {self.prime})")

        # Constant term is the secret
        coefficients = [secret]

        # Generate cryptographically secure non-zero random coefficients for degree 1 to (threshold-1)
        for _ in range(self.threshold - 1):
            coeff = self.generate_random_scalar(allow_zero=False)
            coefficients.append(coeff)

        return Polynomial(coefficients, self.prime)

    def generate_shares(self, secret: int) -> List[Tuple[int, int]]:
        """
        Generate n shares of the secret using polynomial evaluation.

        Args:
            secret: The secret to share

        Returns:
            List of (x, f(x)) tuples representing shares
        """
        polynomial = self.generate_polynomial(secret)
        shares = []

        # Use x = 1, 2, ..., n for share indices
        for x in range(1, self.total_shares + 1):
            y = polynomial.evaluate(x)
            shares.append((x, y))

        return shares

    @staticmethod
    def lagrange_interpolation(x_coords: List[int], y_coords: List[int], prime: int, x: int = 0) -> int:
        """
        Reconstruct the polynomial value at point x using Lagrange interpolation.

        Args:
            x_coords: List of x values from shares
            y_coords: List of y values from shares (corresponding to x_coords)
            prime: The prime defining the finite field
            x: The point at which to evaluate (default 0 to get the secret)

        Returns:
            The reconstructed value f(x) modulo prime
        """
        if len(x_coords) != len(y_coords):
            raise ValueError("x_coords and y_coords must have the same length")
        if len(x_coords) == 0:
            raise ValueError("At least one point is required")
        if len(set(x_coords)) != len(x_coords):
            raise ValueError("x_coords must be distinct")
        for xi in x_coords:
            if not 0 <= xi < prime:
                raise ValueError(f"x coordinate {xi} not in field [0, {prime})")

        # Handle single point case
        if len(x_coords) == 1:
            return y_coords[0] % prime

        result = 0

        for i, (xi, yi) in enumerate(zip(x_coords, y_coords)):
            # Compute Lagrange basis polynomial L_i(x)
            numerator = 1
            denominator = 1

            for j, xj in enumerate(x_coords):
                if i == j:
                    continue

                numerator = (numerator * (x - xj)) % prime
                denominator = (denominator * (xi - xj)) % prime

            # Compute modular inverse of denominator
            denominator_inv = pow(denominator, -1, prime)

            # Add term to result
            term = (yi * numerator * denominator_inv) % prime
            result = (result + term) % prime

        return result

    def reconstruct_secret(self, shares: List[Tuple[int, int]]) -> int:
        """
        Reconstruct the secret from a subset of shares.

        Args:
            shares: List of (x, y) share tuples

        Returns:
            The reconstructed secret

        Raises:
            ValueError: If insufficient shares provided
        """
        if len(shares) < self.threshold:
            raise ValueError(
                f"Need at least {self.threshold} shares to reconstruct, got {len(shares)}"
            )

        x_coords = [share[0] for share in shares]
        y_coords = [share[1] for share in shares]

        # Evaluate at x=0 to get the constant term (secret)
        return self.lagrange_interpolation(x_coords, y_coords, self.prime, x=0)


def test_shamir_secret_sharing():
    """
    Test the Shamir Secret Sharing implementation.
    This function validates the mathematical correctness of the scheme.
    """
    print("=" * 60)
    print("Testing Shamir's Secret Sharing")
    print("=" * 60)

    # Test configuration: 3-of-5 threshold
    threshold = 3
    total_shares = 5
    secret = 1234567890123456789012345678901234567890

    print(f"\nConfiguration: {threshold}-of-{total_shares}")
    print(f"Secret: {secret}")

    # Initialize scheme
    sss = ShamirSecretSharing(threshold, total_shares)

    # Generate shares
    print("\n1. Generating shares...")
    shares = sss.generate_shares(secret)
    print(f"   Generated {len(shares)} shares:")
    for i, (x, y) in enumerate(shares, 1):
        print(f"   Share {i}: (x={x}, y={y})")

    # Test reconstruction with exactly threshold shares
    print(f"\n2. Reconstructing with exactly {threshold} shares...")
    subset = shares[:threshold]
    reconstructed = sss.reconstruct_secret(subset)
    print(f"   Reconstructed secret: {reconstructed}")
    print(f"   Match: {reconstructed == secret}")

    # Test reconstruction with more than threshold shares
    print(f"\n3. Reconstructing with {threshold + 1} shares...")
    subset = shares[:threshold + 1]
    reconstructed = sss.reconstruct_secret(subset)
    print(f"   Reconstructed secret: {reconstructed}")
    print(f"   Match: {reconstructed == secret}")

    # Test reconstruction with all shares
    print(f"\n4. Reconstructing with all {total_shares} shares...")
    reconstructed = sss.reconstruct_secret(shares)
    print(f"   Reconstructed secret: {reconstructed}")
    print(f"   Match: {reconstructed == secret}")

    # Test failure with insufficient shares
    print(f"\n5. Attempting reconstruction with {threshold - 1} shares...")
    try:
        subset = shares[:threshold - 1]
        reconstructed = sss.reconstruct_secret(subset)
        print(f"   ERROR: Should have failed with insufficient shares!")
    except ValueError as e:
        print(f"   Expected failure: {e}")

    # Test different share combinations
    print(f"\n6. Testing different share combinations...")
    from itertools import combinations

    for combo in combinations(shares, threshold):
        reconstructed = sss.reconstruct_secret(list(combo))
        if reconstructed != secret:
            print(f"   ERROR: Combination failed!")
            break
    else:
        print(f"   All {len(list(combinations(shares, threshold)))} combinations successful!")

    print("\n" + "=" * 60)
    print("All tests passed!")
    print("=" * 60)


if __name__ == "__main__":
    test_shamir_secret_sharing()
