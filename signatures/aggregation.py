"""Verified FROST signature-share aggregation for secp256k1."""

from dataclasses import dataclass
from typing import Dict, List, Tuple, Union

from dkg.curve import ECPoint, SECP256K1_N
from signatures.frost import compute_binding_factors, compute_group_commitment
from signatures.partial_verification import PartialSignatureVerifier, VerificationResult
from signatures.threshold_signing import PartialSignature, Signature, ThresholdSchnorr


@dataclass(frozen=True)
class AggregationResult:
    """A verified aggregate signature and the public participants that made it."""

    final_signature: Signature
    participant_count: int
    aggregated_from: List[int]
    verification_results: Dict[int, VerificationResult]


class SignatureAggregator:
    """Verify each partial equation before forming and verifying the final signature."""

    def __init__(self, threshold: int, total_nodes: int, prime: int = SECP256K1_N):
        if threshold < 1 or total_nodes < threshold:
            raise ValueError("Require 1 <= threshold <= total_nodes")
        if prime != SECP256K1_N:
            raise ValueError("FROST scalar modulus must equal secp256k1 group order n")
        self.threshold = threshold
        self.total_nodes = total_nodes
        self.prime = SECP256K1_N
        self.share_verifier = PartialSignatureVerifier(self.prime)
        self.final_verifier = ThresholdSchnorr(threshold, total_nodes, self.prime)

    def aggregate(
        self,
        partial_signatures: Dict[int, PartialSignature],
        commitment_list: Dict[int, Tuple[str, str]],
        public_key_shares: Dict[int, str],
        group_public_key: str,
        message: Union[str, bytes],
    ) -> AggregationResult:
        """Verify all FROST shares, then aggregate the complete signing package.

        Invalid, missing, duplicate, or below-threshold contributions abort the
        operation. Removing a signer would require a fresh signing round because
        the remaining shares are bound to the original commitment list.
        """
        if not isinstance(partial_signatures, dict) or not isinstance(commitment_list, dict):
            raise TypeError("FROST shares and commitments must be mappings")
        if any(
            isinstance(pid, bool) or not isinstance(pid, int) or not 1 <= pid <= self.total_nodes
            for pid in partial_signatures
        ):
            raise ValueError("FROST participant IDs must be configured non-zero node IDs")
        participant_ids = sorted(partial_signatures)
        if len(participant_ids) < self.threshold:
            raise ValueError("Insufficient valid FROST signature shares: below threshold")
        if set(participant_ids) != set(commitment_list):
            raise ValueError("Signature shares must match the complete commitment participant set")

        results = self.share_verifier.verify_all_partial_signatures(
            partial_signatures=partial_signatures,
            public_key_shares=public_key_shares,
            commitment_list=commitment_list,
            group_public_key=group_public_key,
            message=message,
            threshold=self.threshold,
        )
        invalid_ids = sorted(pid for pid, result in results.items() if not result.is_valid)
        if invalid_ids:
            reasons = ", ".join(f"{pid}: {results[pid].reason}" for pid in invalid_ids)
            raise ValueError(f"FROST signature-share verification failed ({reasons})")

        message_bytes = message.encode("utf-8") if isinstance(message, str) else message
        group_key = ECPoint.from_hex(group_public_key)
        commitments = {
            pid: (ECPoint.from_hex(pair[0]), ECPoint.from_hex(pair[1]))
            for pid, pair in commitment_list.items()
        }
        binding_factors = compute_binding_factors(group_key, commitments, message_bytes)
        group_commitment = compute_group_commitment(commitments, binding_factors)
        aggregate_s = sum(partial_signatures[pid].signature_share for pid in participant_ids) % self.prime
        final_signature = Signature(r=group_commitment.to_hex(), s=aggregate_s)
        if not self.final_verifier.verify_signature(final_signature, message_bytes, group_public_key):
            raise ValueError("Aggregated FROST signature failed Schnorr verification")

        return AggregationResult(
            final_signature=final_signature,
            participant_count=len(participant_ids),
            aggregated_from=participant_ids,
            verification_results=results,
        )

    def aggregate_with_verification(
        self,
        partial_signatures: Dict[int, PartialSignature],
        commitment_list: Dict[int, Tuple[str, str]],
        public_key_shares: Dict[int, str],
        group_public_key: str,
        message: Union[str, bytes],
    ) -> AggregationResult:
        """Explicitly named alias for the verified aggregation path."""
        return self.aggregate(
            partial_signatures=partial_signatures,
            commitment_list=commitment_list,
            public_key_shares=public_key_shares,
            group_public_key=group_public_key,
            message=message,
        )
