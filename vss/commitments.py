"""
Verifiable Secret Sharing (VSS) Commitments — Feldman EC VSS

This module implements Feldman's Verifiable Secret Sharing using secp256k1
elliptic-curve commitments.

Feldman VSS (EC variant):
  - Dealer publishes commitments  C_m = a_m * G  for each polynomial coefficient a_m
  - Verifier checks that  share * G == Σ_{m=0}^{k-1} x^m * C_m
  - Verification uses only the public commitment points (no secret coefficients exposed)
  - Provides cryptographic verifiability: a corrupt share cannot pass verification
    without breaking the discrete-log assumption on secp256k1

Note: Feldman VSS is computationally binding but not perfectly hiding — the
commitments C_m = a_m * G reveal the EC public key of each coefficient.
For applications requiring hiding, use Pedersen VSS instead.
"""

import sys
import os
from typing import List
from dataclasses import dataclass

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.curve import ECPoint, G, SECP256K1_N


@dataclass
class Commitment:
    """
    A single Feldman commitment for one polynomial coefficient.

    commitment_hex: compressed SEC1 hex of  a_m * G  (66 hex characters)
    coefficient_index: m (position in polynomial, 0 = constant term / secret)
    """
    coefficient_index: int
    commitment_hex: str                # C_m = a_m * G encoded as SEC1 compressed hex


@dataclass
class CommitmentSet:
    """Set of Feldman EC commitments for a dealer's polynomial."""
    dealer_id: int
    commitments: List[Commitment]

    def to_ec_hex_list(self) -> List[str]:
        """Return commitments as an ordered list of SEC1 hex strings [C_0, C_1, ...]."""
        return [c.commitment_hex for c in sorted(self.commitments,
                                                  key=lambda c: c.coefficient_index)]

    def to_list(self) -> List[str]:
        """Alias for to_ec_hex_list() — backward-compatible name."""
        return self.to_ec_hex_list()

    def get_commitment(self, index: int) -> str:
        """Get the commitment hex string at a specific coefficient index."""
        for c in self.commitments:
            if c.coefficient_index == index:
                return c.commitment_hex
        raise ValueError(f"No commitment at index {index}")


class FeldmanVSS:
    """
    Feldman Verifiable Secret Sharing using secp256k1 elliptic-curve commitments.

    Every commitment is an EC point  C_m = a_m * G  encoded as a 33-byte (66 hex-char)
    SEC1 compressed public key.

    Share verification checks the discrete-log identity:
        share * G  ==  Σ_{m=0}^{k-1}  x^m * C_m

    This is mathematically equivalent to checking:
        (Σ a_m * x^m) * G  ==  Σ a_m * x^m * G
    without ever revealing the secret scalar Σ a_m * x^m.
    """

    def __init__(self, prime: int = SECP256K1_N):
        """
        Initialise VSS.

        Args:
            prime: Scalar field modulus; must equal SECP256K1_N.
        """
        if prime != SECP256K1_N:
            raise ValueError("Feldman VSS scalar field must equal secp256k1 group order n")
        self.prime = SECP256K1_N

    # ------------------------------------------------------------------
    # Commitment generation
    # ------------------------------------------------------------------

    def generate_commitments(self, coefficients: List[int]) -> CommitmentSet:
        """
        Generate Feldman EC commitments for polynomial coefficients.

        For each coefficient a_m computes  C_m = a_m * G  and encodes it as
        a compressed SEC1 hex string.

        Args:
            coefficients: Polynomial coefficients [a_0, a_1, ..., a_{k-1}]
                          where a_0 is the secret (constant term).

        Returns:
            CommitmentSet with one Commitment per coefficient.
        """
        if not coefficients:
            raise ValueError("Cannot generate commitments for an empty coefficient list")

        commitments = []
        for m, a_m in enumerate(coefficients):
            if isinstance(a_m, bool) or not isinstance(a_m, int) or not 0 <= a_m < self.prime:
                raise ValueError(f"Coefficient {m} must be an integer in [0, n)")
            point = a_m * G             # C_m = a_m * G
            hex_str = point.to_hex()   # 66-character SEC1 compressed hex
            commitments.append(Commitment(coefficient_index=m, commitment_hex=hex_str))

        return CommitmentSet(dealer_id=0, commitments=commitments)

    # ------------------------------------------------------------------
    # Share verification
    # ------------------------------------------------------------------

    def verify_share(self, x: int, share: int, commitments: CommitmentSet) -> bool:
        """
        Verify a Shamir share against Feldman EC commitments.

        Checks the discrete-log identity:
            share * G  ==  Σ_{m=0}^{k-1}  x^m * C_m

        where C_m = a_m * G are the dealer's public commitment points.

        Args:
            x:           Node ID (x-coordinate of the share; must be ≥ 1)
            share:       Share value s = f(x) = Σ a_m * x^m  mod n
            commitments: CommitmentSet published by the dealer

        Returns:
            True  if the share is consistent with all commitments.
            False if the share is invalid or any commitment is malformed.
        """
        if not isinstance(commitments, CommitmentSet) or not commitments.commitments:
            return False

        try:
            ordered = sorted(commitments.commitments, key=lambda c: c.coefficient_index)
            if [c.coefficient_index for c in ordered] != list(range(len(ordered))):
                return False
            commit_points = [ECPoint.from_hex(c.commitment_hex) for c in ordered]
        except (ValueError, AttributeError, TypeError):
            return False

        if not self._valid_share_coordinates(x, share) or commit_points[0].is_infinity():
            return False

        return self._check_share_equation(x, share, commit_points)

    def verify_share_from_hex_list(self, x: int, share: int,
                                    hex_commitments: List[str]) -> bool:
        """
        Verify a share against a plain list of SEC1 hex commitment strings.

        This is the interface used by Node.dkg_verify_received_shares() and
        DKG key_generation.py, which store commitments as List[str] rather
        than CommitmentSet objects.

        Args:
            x:               Node ID (x-coordinate)
            share:           Share value s = f(x) mod n
            hex_commitments: [C_0_hex, C_1_hex, ..., C_{k-1}_hex]

        Returns:
            True if the share passes EC commitment verification.
        """
        if not isinstance(hex_commitments, list) or not hex_commitments:
            return False

        if not self._valid_share_coordinates(x, share):
            return False

        try:
            commit_points = [ECPoint.from_hex(h) for h in hex_commitments]
        except (ValueError, AttributeError, TypeError):
            return False

        if commit_points[0].is_infinity():
            return False

        return self._check_share_equation(x, share, commit_points)

    def _valid_share_coordinates(self, x: int, share: int) -> bool:
        """Reject non-integer, out-of-field or invalid participant coordinates."""
        return (
            isinstance(x, int) and not isinstance(x, bool) and 1 <= x < self.prime
            and isinstance(share, int) and not isinstance(share, bool)
            and 0 <= share < self.prime
        )

    @staticmethod
    def _check_share_equation(x: int, share: int, commit_points: List[ECPoint]) -> bool:
        """Evaluate the Feldman equation using Horner's method in the EC group."""
        lhs = share * G
        rhs = ECPoint.infinity()
        for c_point in reversed(commit_points):
            rhs = (x * rhs) + c_point
        return lhs == rhs

    # ------------------------------------------------------------------
    # Legacy helper (kept for backward compatibility)
    # ------------------------------------------------------------------

    def verify_polynomial_consistency(self, x: int, share: int,
                                       coefficients: List[int], prime: int) -> bool:
        """
        Direct polynomial evaluation check (requires the dealer's private coefficients).

        This is NOT cryptographic VSS verification — it is only valid when the
        verifier has access to the secret coefficients (e.g. in unit tests).

        In production, use verify_share() or verify_share_from_hex_list() instead.
        """
        result = 0
        for coeff in reversed(coefficients):
            result = (result * x + coeff) % prime
        return result == share


# ---------------------------------------------------------------------------
# Self-test (python vss/commitments.py)
# ---------------------------------------------------------------------------

def test_commitments():
    """Self-test for the EC Feldman VSS implementation."""
    print("=" * 60)
    print("Testing EC Feldman VSS Commitments")
    print("=" * 60)

    from dkg.polynomial import ShamirSecretSharing

    sss = ShamirSecretSharing(threshold=3, total_shares=5)
    vss = FeldmanVSS()
    secret = 12345
    poly = sss.generate_polynomial(secret)

    print(f"\nPolynomial degree: {poly.degree}")
    print("Coefficients: [REDACTED]")

    # Generate EC commitments
    cset = vss.generate_commitments(poly.coefficients)
    cset.dealer_id = 1
    print(f"\nGenerated {len(cset.commitments)} EC Feldman commitments:")
    for c in cset.commitments:
        print(f"  C_{c.coefficient_index} = {c.commitment_hex}")

    # Verify honest shares
    print("\nVerifying honest shares:")
    all_ok = True
    for x in range(1, 6):
        share = poly.evaluate(x)
        ok = vss.verify_share(x, share, cset)
        print(f"  Node {x}: share=[REDACTED], valid={ok}")
        if not ok:
            all_ok = False

    # Verify that a corrupted share fails
    print("\nVerifying corrupted share (should be INVALID):")
    bad_share = (poly.evaluate(1) + 1) % SECP256K1_N
    ok_bad = vss.verify_share(1, bad_share, cset)
    print(f"  Corrupted share at x=1: valid={ok_bad}  (expected False)")

    print("\nAll honest shares valid:", all_ok)
    print("Corrupted share rejected:", not ok_bad)
    print("=" * 60)


if __name__ == "__main__":
    test_commitments()
