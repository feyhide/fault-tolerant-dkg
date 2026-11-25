"""FROST signature-share verification for secp256k1."""

from dataclasses import dataclass
from typing import Dict, Optional, Tuple, Union

from dkg.curve import ECPoint, G, SECP256K1_N
from signatures.frost import (
    compute_binding_factors,
    compute_challenge,
    compute_group_commitment,
    derive_interpolating_value,
)
from signatures.threshold_signing import PartialSignature


@dataclass(frozen=True)
class VerificationResult:
    """Public result of checking one FROST signature share."""

    participant_id: int
    is_valid: bool
    reason: str = ""


class PartialSignatureVerifier:
    """Verify ``z_i*G = D_i + rho_i*E_i + lambda_i*c*Y_i``."""

    def __init__(self, prime: int = SECP256K1_N):
        if prime != SECP256K1_N:
            raise ValueError("FROST scalar modulus must equal secp256k1 group order n")
        self.prime = SECP256K1_N

    @staticmethod
    def _invalid(participant_id: int, reason: str) -> VerificationResult:
        return VerificationResult(participant_id=participant_id, is_valid=False, reason=reason)

    def verify_partial_signature(
        self,
        partial_sig: PartialSignature,
        public_key_share=None,
        nonce_commitment=None,
        challenge: Optional[int] = None,
        *,
        commitment_list: Optional[Dict[int, Tuple[str, str]]] = None,
        group_public_key: Optional[str] = None,
        message: Optional[Union[str, bytes]] = None,
        threshold: Optional[int] = None,
    ) -> VerificationResult:
        """Verify a share using public key shares and the complete signing package.

        The legacy scalar-only arguments are accepted for compatibility with
        attack fixtures, but without the full package they fail closed.
        """
        pid = getattr(partial_sig, "participant_id", -1)
        z = getattr(partial_sig, "signature_share", None)
        if (isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid < self.prime):
            return self._invalid(pid, "Invalid participant identifier")
        if isinstance(z, bool) or not isinstance(z, int) or not 0 <= z < self.prime:
            return self._invalid(pid, "Signature value not in field [0, n)")
        if (commitment_list is None or group_public_key is None or message is None
                or threshold is None or public_key_share is None):
            return self._invalid(pid, "Missing FROST verification package")

        try:
            if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
                return self._invalid(pid, "Invalid signing threshold")
            if not isinstance(commitment_list, dict) or not threshold <= len(commitment_list) < self.prime:
                return self._invalid(pid, "Commitment list is below threshold or malformed")
            if pid not in commitment_list:
                return self._invalid(pid, "Signer is absent from commitment list")
            if isinstance(message, str):
                message_bytes = message.encode("utf-8")
            elif isinstance(message, bytes):
                message_bytes = message
            else:
                return self._invalid(pid, "Message must be str or bytes")

            if not isinstance(public_key_share, str):
                return self._invalid(pid, "Public key share must be a compressed EC point")
            public_share_point = ECPoint.from_hex(public_key_share)
            group_key_point = ECPoint.from_hex(group_public_key)
            if public_share_point.is_infinity() or group_key_point.is_infinity():
                return self._invalid(pid, "Public keys cannot be the identity point")

            points: Dict[int, Tuple[ECPoint, ECPoint]] = {}
            for identifier, pair in commitment_list.items():
                if (isinstance(identifier, bool) or not isinstance(identifier, int)
                        or not 1 <= identifier < self.prime or not isinstance(pair, (tuple, list))
                        or len(pair) != 2):
                    return self._invalid(pid, "Malformed participant commitment")
                hiding = ECPoint.from_hex(pair[0])
                binding = ECPoint.from_hex(pair[1])
                if hiding.is_infinity() or binding.is_infinity():
                    return self._invalid(pid, "Nonce commitment cannot be the identity point")
                points[identifier] = (hiding, binding)

            if nonce_commitment is not None:
                if (not isinstance(nonce_commitment, (tuple, list)) or len(nonce_commitment) != 2
                        or tuple(nonce_commitment) != tuple(commitment_list[pid])):
                    return self._invalid(pid, "Partial signature nonce commitments do not match package")

            factors = compute_binding_factors(group_key_point, points, message_bytes)
            group_commitment = compute_group_commitment(points, factors)
            challenge_value = compute_challenge(group_commitment, group_key_point, message_bytes)
            if challenge is not None and (
                isinstance(challenge, bool) or not isinstance(challenge, int)
                or not 0 <= challenge < self.prime or challenge != challenge_value
            ):
                return self._invalid(pid, "Challenge does not match the FROST signing package")
            lagrange = derive_interpolating_value(sorted(points), pid)
            hiding, binding = points[pid]
            nonce_share = hiding + factors[pid] * binding
            expected = nonce_share + (lagrange * challenge_value) * public_share_point
            is_valid = z * G == expected
            return VerificationResult(
                participant_id=pid,
                is_valid=is_valid,
                reason="Signature share verified" if is_valid else "FROST signature share equation failed",
            )
        except (TypeError, ValueError, OverflowError):
            return self._invalid(pid, "Malformed FROST verification input")

    def verify_all_partial_signatures(
        self,
        partial_signatures: Dict[int, PartialSignature],
        public_key_shares: Dict[int, str],
        commitment_list: Dict[int, Tuple[str, str]],
        group_public_key: str,
        message: Union[str, bytes],
        threshold: int,
    ) -> Dict[int, VerificationResult]:
        """Check every supplied share against the common FROST signing package."""
        results: Dict[int, VerificationResult] = {}
        if not isinstance(partial_signatures, dict):
            raise TypeError("partial_signatures must be a mapping")
        for pid, partial in partial_signatures.items():
            if isinstance(pid, bool) or not isinstance(pid, int):
                results[pid] = self._invalid(pid, "Invalid participant mapping identifier")
                continue
            if getattr(partial, "participant_id", None) != pid:
                results[pid] = self._invalid(pid, "Mapping ID does not match partial signer ID")
                continue
            public_share = public_key_shares.get(pid) if isinstance(public_key_shares, dict) else None
            commitments = getattr(partial, "nonce_commitment", None)
            results[pid] = self.verify_partial_signature(
                partial,
                public_key_share=public_share,
                nonce_commitment=commitments,
                commitment_list=commitment_list,
                group_public_key=group_public_key,
                message=message,
                threshold=threshold,
            )
        return results
