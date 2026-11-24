"""
Threshold Signing Performance Benchmarking

This module benchmarks the threshold Schnorr signing protocol performance
across different participant counts and configurations with multiple trials,
detailed timing breakdown, and communication overhead analysis.
"""

import time
import sys
import os
import statistics
from typing import Dict, List
from dataclasses import dataclass, asdict

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'signatures'))

from threshold_signing import ThresholdSchnorr, PartialSignature, Signature
from final_verification import SignatureVerifier


@dataclass
class SigningPerformanceMetrics:
    """Performance metrics for threshold signing execution."""
    participant_count: int
    execution_time_ms: float
    execution_time_std_ms: float
    nonce_generation_time_ms: float
    commitment_exchange_time_ms: float
    binding_factor_time_ms: float
    aggregate_nonce_time_ms: float
    challenge_time_ms: float
    partial_signature_time_ms: float
    aggregation_time_ms: float
    verification_time_ms: float
    total_messages: int
    total_bytes: int
    trials: int
    success: bool

    def to_dict(self) -> Dict:
        """Convert metrics to dictionary."""
        return asdict(self)


class SigningBenchmark:
    """
    Benchmarks threshold signing protocol performance.
    """

    def __init__(self):
        """Initialize the signing benchmark."""
        self.results: List[SigningPerformanceMetrics] = []

    def _execute_single_trial(self, participant_count: int, total_nodes: int = 10) -> Dict:
        """Execute a single signing trial and return timings."""
        signer = ThresholdSchnorr(threshold=3, total_nodes=total_nodes)
        verifier = SignatureVerifier(signer.prime)

        # Generate mock private key shares
        participant_shares = {i: (i * 0x1234567890ABCDEF) % signer.prime for i in range(1, total_nodes + 1)}
        public_key = "PK_12345_115792089237316195423570985008687907853269984665640564039457584007908834671663"
        message = "Fault-Tolerant Distributed Key Generation Benchmark Message"

        start_time = time.perf_counter()

        # Step 1: Select participants
        available_participants = list(participant_shares.keys())[:participant_count]
        selected_participants = signer.select_participants(available_participants)

        # Step 2: Nonce generation
        t_start = time.perf_counter()
        nonces = signer.generate_nonces(selected_participants)
        nonce_time = (time.perf_counter() - t_start) * 1000

        # Step 3: Commitment exchange
        t_start = time.perf_counter()
        commitments = signer.exchange_commitments(nonces)
        exchange_time = (time.perf_counter() - t_start) * 1000

        # Step 4: Binding factor
        t_start = time.perf_counter()
        binding_factor = signer.compute_binding_factor(commitments, message)
        binding_time = (time.perf_counter() - t_start) * 1000

        # Step 5: Aggregate nonce
        t_start = time.perf_counter()
        aggregate_nonce = signer.compute_aggregate_nonce(commitments)
        agg_nonce_time = (time.perf_counter() - t_start) * 1000

        # Step 6: Challenge
        t_start = time.perf_counter()
        challenge = signer.compute_challenge(aggregate_nonce, message, public_key)
        challenge_time = (time.perf_counter() - t_start) * 1000

        # Step 7: Partial signatures
        t_start = time.perf_counter()
        partial_signatures = {}
        for pid in selected_participants:
            nonce = nonces[pid]
            private_share = participant_shares[pid]
            lagrange_coeff = signer.compute_lagrange_coefficient(pid, selected_participants)

            sig_share = signer.compute_partial_signature(
                participant_id=pid,
                private_key_share=private_share,
                nonce_value=nonce.nonce_value,
                lagrange_coefficient=lagrange_coeff,
                binding_factor=binding_factor,
                challenge=challenge
            )
            partial_signatures[pid] = PartialSignature(
                participant_id=pid,
                signature_share=sig_share,
                nonce_commitment=nonce.commitment
            )
        partial_time = (time.perf_counter() - t_start) * 1000

        # Step 8: Aggregation
        t_start = time.perf_counter()
        final_s = signer.aggregate_signatures({pid: ps.signature_share for pid, ps in partial_signatures.items()})
        agg_time = (time.perf_counter() - t_start) * 1000

        # Total signing time (excluding independent verification)
        signing_time = (time.perf_counter() - start_time) * 1000

        # Step 9: Independent Verification
        t_start = time.perf_counter()
        signature = Signature(r=aggregate_nonce, s=final_s)
        is_valid = verifier.verify(signature, message, public_key)
        verify_time = (time.perf_counter() - t_start) * 1000

        success = is_valid and (len(partial_signatures) >= 3)

        return {
            "total_time": signing_time,
            "nonce_time": nonce_time,
            "exchange_time": exchange_time,
            "binding_time": binding_time,
            "agg_nonce_time": agg_nonce_time,
            "challenge_time": challenge_time,
            "partial_time": partial_time,
            "agg_time": agg_time,
            "verify_time": verify_time,
            "success": success
        }

    def benchmark_configuration(self, participant_count: int, total_nodes: int = 10, trials: int = 10) -> SigningPerformanceMetrics:
        """
        Benchmark signing for a specific participant count over multiple trials.

        Args:
            participant_count: Number of participants in signing
            total_nodes: Total number of nodes in system
            trials: Number of trials to run

        Returns:
            SigningPerformanceMetrics
        """
        print(f"\nBenchmarking Signing: {participant_count} participants ({trials} trials)...")

        trial_totals = []
        trial_nonces = []
        trial_exchanges = []
        trial_bindings = []
        trial_agg_nonces = []
        trial_challenges = []
        trial_partials = []
        trial_aggs = []
        trial_verifies = []
        trial_successes = []

        for _ in range(trials):
            res = self._execute_single_trial(participant_count, total_nodes)
            trial_totals.append(res["total_time"])
            trial_nonces.append(res["nonce_time"])
            trial_exchanges.append(res["exchange_time"])
            trial_bindings.append(res["binding_time"])
            trial_agg_nonces.append(res["agg_nonce_time"])
            trial_challenges.append(res["challenge_time"])
            trial_partials.append(res["partial_time"])
            trial_aggs.append(res["agg_time"])
            trial_verifies.append(res["verify_time"])
            trial_successes.append(res["success"])

        mean_total = statistics.mean(trial_totals)
        std_total = statistics.stdev(trial_totals) if len(trial_totals) > 1 else 0.0

        # Communication overhead calculation:
        # Round 1: Commitments sent to coordinator (p) + broadcast to all (p) = 2p messages
        # Round 2: Partial signatures sent to aggregator (p) + final signature broadcast (1) = p + 1 messages
        # Total messages = 3p + 1
        total_messages = (3 * participant_count) + 1
        avg_commit_size = 128
        avg_partial_size = 160
        final_sig_size = 192
        total_bytes = (2 * participant_count * avg_commit_size) + (participant_count * avg_partial_size) + final_sig_size

        all_success = all(trial_successes)

        metrics = SigningPerformanceMetrics(
            participant_count=participant_count,
            execution_time_ms=round(mean_total, 3),
            execution_time_std_ms=round(std_total, 3),
            nonce_generation_time_ms=round(statistics.mean(trial_nonces), 3),
            commitment_exchange_time_ms=round(statistics.mean(trial_exchanges), 3),
            binding_factor_time_ms=round(statistics.mean(trial_bindings), 3),
            aggregate_nonce_time_ms=round(statistics.mean(trial_agg_nonces), 3),
            challenge_time_ms=round(statistics.mean(trial_challenges), 3),
            partial_signature_time_ms=round(statistics.mean(trial_partials), 3),
            aggregation_time_ms=round(statistics.mean(trial_aggs), 3),
            verification_time_ms=round(statistics.mean(trial_verifies), 3),
            total_messages=total_messages,
            total_bytes=total_bytes,
            trials=trials,
            success=all_success
        )

        self.results.append(metrics)
        print(f"  Mean Time: {mean_total:.3f} ms (+/- {std_total:.3f} ms) | Verify Time: {metrics.verification_time_ms:.3f} ms | Success: {all_success}")
        return metrics

    def benchmark_participant_scaling(self, participant_counts: List[int] = None, trials: int = 10) -> List[SigningPerformanceMetrics]:
        """
        Benchmark signing across different participant counts.

        Args:
            participant_counts: List of participant counts to test
            trials: Number of trials per configuration

        Returns:
            List of SigningPerformanceMetrics
        """
        if participant_counts is None:
            participant_counts = [3, 4, 5, 6, 7]

        print("=" * 70)
        print("Threshold Signing Participant Scaling Benchmark")
        print("=" * 70)

        results = []
        for count in participant_counts:
            metrics = self.benchmark_configuration(count, total_nodes=max(participant_counts) + 1, trials=trials)
            results.append(metrics)

        return results

    def print_summary(self):
        """Print summary of all benchmark results."""
        print("\n" + "=" * 80)
        print("Signing Benchmark Summary")
        print("=" * 80)
        print(f"{'Participants':<14} {'Signing (ms)':<14} {'Verify (ms)':<13} {'Messages':<10} {'Bytes':<10} {'Success':<8}")
        print("-" * 80)

        for r in self.results:
            print(f"{r.participant_count:<14} {r.execution_time_ms:<14.3f} {r.verification_time_ms:<13.3f} {r.total_messages:<10} {r.total_bytes:<10} {str(r.success):<8}")

        print("=" * 80)


def benchmark_signing():
    """Run signing benchmarks."""
    benchmark = SigningBenchmark()
    benchmark.benchmark_participant_scaling([3, 4, 5, 6, 7], trials=10)
    benchmark.print_summary()


if __name__ == "__main__":
    benchmark_signing()
