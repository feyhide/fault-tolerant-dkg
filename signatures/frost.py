"""RFC 9591 ciphersuite primitives for FROST(secp256k1, SHA-256)."""

import hashlib
from typing import Dict, Tuple

from dkg.curve import ECPoint, INFINITY, SECP256K1_N


CONTEXT_STRING = b"FROST-secp256k1-SHA256-v1"
ELEMENT_BYTES = 33
SCALAR_BYTES = 32


def serialize_scalar(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < SECP256K1_N:
        raise ValueError("FROST scalar must be in [0, n)")
    return value.to_bytes(SCALAR_BYTES, "big")


def serialize_element(point: ECPoint) -> bytes:
    if not isinstance(point, ECPoint) or point.is_infinity() or not point.is_on_curve():
        raise ValueError("FROST element must be a non-identity secp256k1 point")
    return bytes.fromhex(point.to_hex())


def expand_message_xmd_sha256(message: bytes, dst: bytes, output_length: int) -> bytes:
    """RFC 9380 expand_message_xmd instantiated with SHA-256."""
    if not isinstance(message, bytes) or not isinstance(dst, bytes):
        raise TypeError("message and DST must be bytes")
    if not 0 <= output_length <= 255 * hashlib.sha256().digest_size:
        raise ValueError("invalid XMD output length")
    if len(dst) > 255:
        dst = hashlib.sha256(b"H2C-OVERSIZE-DST-" + dst).digest()

    hash_len = hashlib.sha256().digest_size
    block_len = 64
    ell = (output_length + hash_len - 1) // hash_len
    if ell > 255:
        raise ValueError("XMD requires at most 255 digest blocks")

    dst_prime = dst + bytes([len(dst)])
    b0 = hashlib.sha256(
        bytes(block_len) + message + output_length.to_bytes(2, "big") + b"\x00" + dst_prime
    ).digest()
    blocks = [hashlib.sha256(b0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        mixed = bytes(a ^ b for a, b in zip(b0, blocks[-1]))
        blocks.append(hashlib.sha256(mixed + bytes([i]) + dst_prime).digest())
    return b"".join(blocks)[:output_length]


def hash_to_scalar(message: bytes, domain: bytes) -> int:
    """FROST H1/H2/H3 using RFC 9380 wide reduction to the scalar field."""
    uniform = expand_message_xmd_sha256(message, CONTEXT_STRING + domain, 48)
    return int.from_bytes(uniform, "big") % SECP256K1_N


def hash_message(message: bytes) -> bytes:
    return hashlib.sha256(CONTEXT_STRING + b"msg" + message).digest()


def hash_commitment_list(commitments: Dict[int, Tuple[ECPoint, ECPoint]]) -> bytes:
    encoded = bytearray()
    for identifier in sorted(commitments):
        hiding, binding = commitments[identifier]
        encoded.extend(serialize_scalar(identifier))
        encoded.extend(serialize_element(hiding))
        encoded.extend(serialize_element(binding))
    return hashlib.sha256(CONTEXT_STRING + b"com" + bytes(encoded)).digest()


def compute_binding_factors(
    public_key: ECPoint,
    commitments: Dict[int, Tuple[ECPoint, ECPoint]],
    message: bytes,
) -> Dict[int, int]:
    if not commitments:
        raise ValueError("FROST needs at least one participant commitment")
    if len(set(commitments)) != len(commitments):
        raise ValueError("participant identifiers must be unique")
    prefix = serialize_element(public_key) + hash_message(message) + hash_commitment_list(commitments)
    return {
        identifier: hash_to_scalar(prefix + serialize_scalar(identifier), b"rho")
        for identifier in sorted(commitments)
    }


def compute_group_commitment(
    commitments: Dict[int, Tuple[ECPoint, ECPoint]], binding_factors: Dict[int, int]
) -> ECPoint:
    if set(commitments) != set(binding_factors):
        raise ValueError("binding factors do not match commitment participants")
    group_commitment = INFINITY
    for identifier in sorted(commitments):
        hiding, binding = commitments[identifier]
        group_commitment += hiding + binding_factors[identifier] * binding
    if group_commitment.is_infinity():
        raise ValueError("FROST group commitment is the identity point")
    return group_commitment


def compute_challenge(group_commitment: ECPoint, public_key: ECPoint, message: bytes) -> int:
    challenge_input = serialize_element(group_commitment) + serialize_element(public_key) + message
    return hash_to_scalar(challenge_input, b"chal")


def derive_interpolating_value(participants: list[int], identifier: int) -> int:
    """Return the Lagrange coefficient at zero for one participant ID."""
    if not participants or identifier not in participants or len(set(participants)) != len(participants):
        raise ValueError("participant IDs must be distinct and include the requested identifier")
    if any(isinstance(i, bool) or not isinstance(i, int) or not 1 <= i < SECP256K1_N for i in participants):
        raise ValueError("participant IDs must be non-zero scalar values")

    numerator = 1
    denominator = 1
    for other in participants:
        if other == identifier:
            continue
        numerator = numerator * other % SECP256K1_N
        denominator = denominator * (other - identifier) % SECP256K1_N
    return numerator * pow(denominator, -1, SECP256K1_N) % SECP256K1_N
