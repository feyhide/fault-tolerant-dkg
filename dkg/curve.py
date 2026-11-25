"""
Elliptic Curve Arithmetic for secp256k1

Provides pure-Python secp256k1 group operations over the base field F_p
with prime subgroup order n, used for Feldman commitments and collective
public key derivation in DKG.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

# secp256k1 domain parameters (SEC 2)
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _jacobian_double(p: Tuple[int, int, int]) -> Tuple[int, int, int]:
    """Double a point in Jacobian coordinates on secp256k1 (a = 0)."""
    x, y, z = p
    if y == 0 or z == 0:
        return (0, 1, 0)

    ysq = (y * y) % SECP256K1_P
    s = (4 * x * ysq) % SECP256K1_P
    m = (3 * x * x) % SECP256K1_P
    nx = (m * m - 2 * s) % SECP256K1_P
    ny = (m * (s - nx) - 8 * ysq * ysq) % SECP256K1_P
    nz = (2 * y * z) % SECP256K1_P
    return (nx, ny, nz)


def _jacobian_add(p: Tuple[int, int, int], q: Tuple[int, int, int]) -> Tuple[int, int, int]:
    """Add two points in Jacobian coordinates on secp256k1."""
    x1, y1, z1 = p
    x2, y2, z2 = q

    if z1 == 0:
        return q
    if z2 == 0:
        return p

    z1sq = (z1 * z1) % SECP256K1_P
    z2sq = (z2 * z2) % SECP256K1_P
    u1 = (x1 * z2sq) % SECP256K1_P
    u2 = (x2 * z1sq) % SECP256K1_P
    s1 = (y1 * z2 * z2sq) % SECP256K1_P
    s2 = (y2 * z1 * z1sq) % SECP256K1_P

    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p)

    h = (u2 - u1) % SECP256K1_P
    r = (s2 - s1) % SECP256K1_P
    h2 = (h * h) % SECP256K1_P
    h3 = (h * h2) % SECP256K1_P
    u1h2 = (u1 * h2) % SECP256K1_P

    nx = (r * r - h3 - 2 * u1h2) % SECP256K1_P
    ny = (r * (u1h2 - nx) - s1 * h3) % SECP256K1_P
    nz = (h * z1 * z2) % SECP256K1_P
    return (nx, ny, nz)


def _to_affine(p: Tuple[int, int, int]) -> Optional[Tuple[int, int]]:
    """Convert Jacobian point back to affine coordinates, or None for infinity."""
    x, y, z = p
    if z == 0:
        return None
    z_inv = pow(z, -1, SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % SECP256K1_P
    z_inv3 = (z_inv2 * z_inv) % SECP256K1_P
    return ((x * z_inv2) % SECP256K1_P, (y * z_inv3) % SECP256K1_P)


@dataclass(frozen=True)
class ECPoint:
    """
    Immutable point on the secp256k1 elliptic curve.

    Point at infinity is represented by x=None, y=None.
    """
    x: Optional[int]
    y: Optional[int]

    def __post_init__(self):
        if (self.x is None) != (self.y is None):
            raise ValueError("Both coordinates must be None for infinity, or both ints")
        if self.x is not None and not self.is_on_curve():
            raise ValueError("Point is not on the secp256k1 curve")

    @classmethod
    def infinity(cls) -> "ECPoint":
        """Return the point at infinity (group identity)."""
        return cls(None, None)

    def is_infinity(self) -> bool:
        """Return True if this point is the group identity."""
        return self.x is None

    def is_on_curve(self) -> bool:
        """Verify y^2 == x^3 + 7 (mod p) and coordinate bounds."""
        if self.x is None or self.y is None:
            return True
        if not (0 <= self.x < SECP256K1_P and 0 <= self.y < SECP256K1_P):
            return False
        lhs = (self.y * self.y) % SECP256K1_P
        rhs = (pow(self.x, 3, SECP256K1_P) + 7) % SECP256K1_P
        return lhs == rhs

    def __neg__(self) -> "ECPoint":
        if self.is_infinity():
            return self
        return ECPoint(self.x, (-self.y) % SECP256K1_P)

    def __add__(self, other: "ECPoint") -> "ECPoint":
        if not isinstance(other, ECPoint):
            return NotImplemented
        if self.is_infinity():
            return other
        if other.is_infinity():
            return self
        res = _to_affine(_jacobian_add((self.x, self.y, 1), (other.x, other.y, 1)))
        return ECPoint.infinity() if res is None else ECPoint(res[0], res[1])

    def __rmul__(self, scalar: int) -> "ECPoint":
        if not isinstance(scalar, int):
            return NotImplemented
        k = scalar % SECP256K1_N
        if k == 0 or self.is_infinity():
            return ECPoint.infinity()

        acc = (0, 1, 0)
        addend = (self.x, self.y, 1)
        while k:
            if k & 1:
                acc = _jacobian_add(acc, addend)
            addend = _jacobian_double(addend)
            k >>= 1

        res = _to_affine(acc)
        return ECPoint.infinity() if res is None else ECPoint(res[0], res[1])

    def to_hex(self) -> str:
        """Serialize as 33-byte SEC1 compressed hex string (or 'INFINITY')."""
        if self.is_infinity():
            return "INFINITY"
        prefix = "02" if (self.y & 1) == 0 else "03"
        return f"{prefix}{self.x:064x}"

    @classmethod
    def from_hex(cls, hex_str: str) -> "ECPoint":
        """Deserialize a SEC1 compressed hex string and verify curve membership."""
        if hex_str == "INFINITY":
            return cls.infinity()
        if not isinstance(hex_str, str) or len(hex_str) != 66:
            raise ValueError("Invalid compressed EC point hex length")
        prefix = hex_str[:2]
        if prefix not in ("02", "03"):
            raise ValueError("Invalid compressed EC point prefix")
        x = int(hex_str[2:], 16)
        if not (0 <= x < SECP256K1_P):
            raise ValueError("x-coordinate out of field range")

        y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
        # Since SECP256K1_P % 4 == 3, modular square root is y_sq^((p+1)//4) mod p
        y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
        if (y * y) % SECP256K1_P != y_sq:
            raise ValueError("x-coordinate has no valid point on secp256k1")

        want_odd = (prefix == "03")
        if bool(y & 1) != want_odd:
            y = SECP256K1_P - y
        return cls(x, y)


G = ECPoint(SECP256K1_GX, SECP256K1_GY)
INFINITY = ECPoint.infinity()
