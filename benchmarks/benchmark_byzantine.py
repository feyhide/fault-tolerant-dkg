"""
Byzantine Fault Tolerance Performance Benchmarking

This module benchmarks the threshold cryptographic system under simulated
Byzantine attacks (e.g., invalid partial signatures). It measures the signing
success rate, detection latency, and exclusion mechanics as the number of
Byzantine nodes increases.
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
from partial_verification import PartialSignatureVerifier
from attacks.invalid_signature import InvalidSignatureAttacker
from final_verification import SignatureVerifier


@dataclass
class ByzantineBenchmarkMetrics:
    """Metrics for Byzantine attack benchmarks."""
    byzantine_count: int
    honest_count: int
    total_nodes: int
    threshold: int
    success_rate: float
    detection_time_ms: float
    total_trials: int
    successful_signings: int
    failed_signings: int

    def to_dict(self) -> Dict:
        """Convert metrics to dictionary."""
        return asdict(self)


class ByzantineBenchmark:
    """
    Benchmarks system resilience against varying numbers of Byzantine nodes.
    """

    def __init__(self, total_nodes: int = 5, threshold: int = 3):
        """
        Initialize the benchmark.

        Args:
            total_nodes: Total nodes in the system (default 5)
            threshold: Signing threshold (default 3)
        """
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.results: List[ByzantineBenchmarkMetrics] = []

    def benchmark_byzantine_count(self, byzantine_count: int, trials: int = 20) -> ByzantineBenchmarkMetrics:
        """
        Benchmark performance with a specific number of Byzantine nodes.

        Args:
            byzantine_count: Number of Byzantine participants (0 to total_nodes)
            trials: Number of trials to run

        Returns:
            ByzantineBenchmarkMetrics
        """
        print(f"\nBenchmarking Byzantine Tolerance: {byzantine_count} Byzantine nodes out of {self.total_nodes} (k={self.threshold}, {trials} trials)...")

        signer = ThresholdSchnorr(threshold=self.threshold, total_nodes=self.total_nodes)
        verifier = PartialSignatureVerifier(signer.prime)
        final_verifier = SignatureVerifier(signer.prime)
        attacker = InvalidSignatureAttacker(signer.prime)

        participant_shares = {i: (i * 0xABCDEF123456) % signer.prime for i in range(1, self.total_nodes + 1)}
        public_key = "PK_12345_115792089237316195423570985008687907853269984665640564039457584007908834671663"
        message = "Byzantine Fault Tolerance Benchmark Verification"

        successful_signings = 0
        failed_signings = 0
        detection_times = []

        honest_count = self.total_nodes - byzantine_count

        for _ in range(trials):
            # All available nodes participate in initial round
            all_pids = list(range(1, self.total_nodes + 1))
            nonces = signer.generate_nonces(all_pids)
            commitments = signer.exchange_commitments(nonces)
            binding_factor = signer.compute_binding_factor(commitments, message)
            aggregate_nonce = signer.compute_aggregate_nonce(commitments)
            challenge = signer.compute_challenge(aggregate_nonce, message, public_key)

            # Generate partial signatures
            partial_sigs: Dict[int, PartialSignature] = {}
            # Designate the first `byzantine_count` nodes as Byzantine
            byzantine_pids = set(all_pids[:byzantine_count])

            for pid in all_pids:
                if pid in byzantine_pids:
                    # Byzantine node sends out-of-range / invalid signature
                    partial_sigs[pid] = attacker.generate_out_of_range_signature(pid)
                else:
                    nonce = nonces[pid]
                    sig_share = signer.compute_partial_signature(
                        participant_id=pid,
                        private_key_share=participant_shares[pid],
                        nonce_value=nonce.nonce_value,
                        lagrange_coefficient=signer.compute_lagrange_coefficient(pid, all_pids),
                        binding_factor=binding_factor,
                        challenge=challenge
                    )
                    partial_sigs[pid] = PartialSignature(
                        participant_id=pid,
                        signature_share=sig_share,
                        nonce_commitment=nonce.commitment
                    )

            # Detection Phase: verify partial signatures
            t_detect_start = time.perf_counter()
            valid_pids = []
            for pid, ps in partial_sigs.items():
                v_res = verifier.verify_partial_signature(ps, public_key_share=0, nonce_commitment=ps.nonce_commitment, challenge=challenge)
                if v_res.is_valid:
                    valid_pids.append(pid)
            detect_time = (time.perf_counter() - t_detect_start) * 1000
            detection_times.append(detect_time)

            # Check if threshold number of valid participants remain
            if len(valid_pids) >= self.threshold:
                # Sign with valid participants
                selected_honest = valid_pids[:self.threshold]
                # Re-compute Lagrange coefficients for chosen subset
                honest_sigs = {}
                for pid in selected_honest:
                    nonce = nonces[pid]
                    sig_val = signer.compute_partial_signature(
                        participant_id=pid,
                        private_key_share=participant_shares[pid],
                        nonce_value=nonce.nonce_value,
                        lagrange_coefficient=signer.compute_lagrange_coefficient(pid, selected_honest),
                        binding_factor=binding_factor,
                        challenge=challenge
                    )
                    honest_sigs[pid] = sig_val

                final_s = signer.aggregate_signatures(honest_sigs)
                sig = Signature(r=aggregate_nonce, s=final_s)
                if final_verifier.verify(sig, message, public_key):
                    successful_signings += 1
                else:
                    failed_signings += 1
            else:
                failed_signings += 1

        success_rate = successful_signings / trials
        mean_detect_time = statistics.mean(detection_times)

        metrics = ByzantineBenchmarkMetrics(
            byzantine_count=byzantine_count,
            honest_count=honest_count,
            total_nodes=self.total_nodes,
            threshold=self.threshold,
            success_rate=round(success_rate, 3),
            detection_time_ms=round(mean_detect_time, 4),
            total_trials=trials,
            successful_signings=successful_signings,
            failed_signings=failed_signings
        )

        self.results.append(metrics)
        print(f"  Success Rate: {success_rate * 100:.1f}% ({successful_signings}/{trials}) | Detection Time: {mean_detect_time:.4f} ms")
        return metrics

    def benchmark_byzantine_scaling(self, byzantine_counts: List[int] = None, trials: int = 20) -> List[ByzantineBenchmarkMetrics]:
        """
        Benchmark across multiple Byzantine counts.

        Args:
            byzantine_counts: List of Byzantine counts (default [0, 1, 2, 3])
            trials: Trials per configuration

        Returns:
            List of ByzantineBenchmarkMetrics
        """
        if byzantine_counts is None:
            byzantine_counts = [0, 1, 2, 3]

        print("=" * 70)
        print(f"Byzantine Fault Tolerance Benchmark (n={self.total_nodes}, k={self.threshold})")
        print("=" * 70)

        results = []
        for b in byzantine_counts:
            metrics = self.benchmark_byzantine_count(b, trials=trials)
            results.append(metrics)

        return results

    def print_summary(self):
        """Print summary of Byzantine benchmark results."""
        print("\n" + "=" * 80)
        print("Byzantine Fault Tolerance Summary")
        print("=" * 80)
        print(f"{'Byzantine':<12} {'Honest':<10} {'Success Rate':<15} {'Detection (ms)':<16} {'Trials':<8}")
        print("-" * 80)

        for r in self.results:
            print(f"{r.byzantine_count:<12} {r.honest_count:<10} {f'{r.success_rate * 100:.1f}%':<15} {r.detection_time_ms:<16.4f} {r.total_trials:<8}")

        print("=" * 80)


def benchmark_byzantine():
    """Run Byzantine benchmarks."""
    benchmark = ByzantineBenchmark(total_nodes=5, threshold=3)
    benchmark.benchmark_byzantine_scaling([0, 1, 2, 3], trials=20)
    benchmark.print_summary()


if __name__ == "__main__":
    benchmark_byzantine()
