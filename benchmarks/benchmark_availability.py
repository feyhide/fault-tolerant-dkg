"""
Node Availability and Fault Tolerance Benchmarking

This module benchmarks the threshold cryptographic system under varying numbers
of available (online) nodes. It verifies that the system satisfies the fault
tolerance requirements specified in the project specification:
  - k or more nodes available -> Signing succeeds
  - fewer than k nodes available -> Signing fails gracefully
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

from threshold_signing import ThresholdSchnorr, Signature
from final_verification import SignatureVerifier


@dataclass
class AvailabilityBenchmarkMetrics:
    """Metrics for node availability benchmarks."""
    available_nodes: int
    offline_nodes: int
    total_nodes: int
    threshold: int
    success_rate: float
    execution_time_ms: float
    total_trials: int
    successful_signings: int
    failed_signings: int

    def to_dict(self) -> Dict:
        """Convert metrics to dictionary."""
        return asdict(self)


class AvailabilityBenchmark:
    """
    Benchmarks system signing success under varying available node counts.
    """

    def __init__(self, total_nodes: int = 5, threshold: int = 3):
        """
        Initialize the availability benchmark.

        Args:
            total_nodes: Total system nodes (default 5)
            threshold: Minimum signing threshold k (default 3)
        """
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.results: List[AvailabilityBenchmarkMetrics] = []

    def benchmark_available_count(self, available_count: int, trials: int = 20) -> AvailabilityBenchmarkMetrics:
        """
        Benchmark performance with a specific number of available nodes.

        Args:
            available_count: Number of online/available nodes (1 to total_nodes)
            trials: Number of trials to run

        Returns:
            AvailabilityBenchmarkMetrics
        """
        print(f"\nBenchmarking Availability: {available_count} available nodes out of {self.total_nodes} (k={self.threshold}, {trials} trials)...")

        signer = ThresholdSchnorr(threshold=self.threshold, total_nodes=self.total_nodes)
        verifier = SignatureVerifier(signer.prime)

        participant_shares = {i: (i * 0x9876543210FEDC) % signer.prime for i in range(1, self.total_nodes + 1)}
        public_key = "PK_12345_115792089237316195423570985008687907853269984665640564039457584007908834671663"
        message = "Fault Tolerance Availability Benchmark"

        successful_signings = 0
        failed_signings = 0
        execution_times = []

        offline_count = self.total_nodes - available_count

        for _ in range(trials):
            start_time = time.perf_counter()

            # Active participants
            available_pids = list(range(1, available_count + 1))

            if len(available_pids) < self.threshold:
                # Cannot reach threshold: protocol terminates early
                failed_signings += 1
                elapsed = (time.perf_counter() - start_time) * 1000
                execution_times.append(elapsed)
                continue

            try:
                # Select threshold participants
                selected = signer.select_participants(available_pids)
                nonces = signer.generate_nonces(selected)
                commitments = signer.exchange_commitments(nonces)
                binding_factor = signer.compute_binding_factor(commitments, message)
                aggregate_nonce = signer.compute_aggregate_nonce(commitments)
                challenge = signer.compute_challenge(aggregate_nonce, message, public_key)

                partial_sigs = {}
                for pid in selected:
                    nonce = nonces[pid]
                    sig_share = signer.compute_partial_signature(
                        participant_id=pid,
                        private_key_share=participant_shares[pid],
                        nonce_value=nonce.nonce_value,
                        lagrange_coefficient=signer.compute_lagrange_coefficient(pid, selected),
                        binding_factor=binding_factor,
                        challenge=challenge
                    )
                    partial_sigs[pid] = sig_share

                final_s = signer.aggregate_signatures(partial_sigs)
                sig = Signature(r=aggregate_nonce, s=final_s)

                if verifier.verify(sig, message, public_key):
                    successful_signings += 1
                else:
                    failed_signings += 1
            except Exception:
                failed_signings += 1

            elapsed = (time.perf_counter() - start_time) * 1000
            execution_times.append(elapsed)

        success_rate = successful_signings / trials
        mean_time = statistics.mean(execution_times)

        metrics = AvailabilityBenchmarkMetrics(
            available_nodes=available_count,
            offline_nodes=offline_count,
            total_nodes=self.total_nodes,
            threshold=self.threshold,
            success_rate=round(success_rate, 3),
            execution_time_ms=round(mean_time, 4),
            total_trials=trials,
            successful_signings=successful_signings,
            failed_signings=failed_signings
        )

        self.results.append(metrics)
        print(f"  Success Rate: {success_rate * 100:.1f}% ({successful_signings}/{trials}) | Elapsed: {mean_time:.4f} ms")
        return metrics

    def benchmark_availability_scaling(self, available_counts: List[int] = None, trials: int = 20) -> List[AvailabilityBenchmarkMetrics]:
        """
        Benchmark across multiple available node counts.

        Args:
            available_counts: List of available node counts (default [1, 2, 3, 4, 5])
            trials: Trials per configuration

        Returns:
            List of AvailabilityBenchmarkMetrics
        """
        if available_counts is None:
            available_counts = [1, 2, 3, 4, 5]

        print("=" * 70)
        print(f"Node Availability Fault Tolerance Benchmark (n={self.total_nodes}, k={self.threshold})")
        print("=" * 70)

        results = []
        for a in available_counts:
            metrics = self.benchmark_available_count(a, trials=trials)
            results.append(metrics)

        return results

    def print_summary(self):
        """Print summary of availability benchmark results."""
        print("\n" + "=" * 80)
        print("Node Availability Fault Tolerance Summary")
        print("=" * 80)
        print(f"{'Available Nodes':<18} {'Offline Nodes':<15} {'Success Rate':<15} {'Time (ms)':<12} {'Trials':<8}")
        print("-" * 80)

        for r in self.results:
            print(f"{r.available_nodes:<18} {r.offline_nodes:<15} {f'{r.success_rate * 100:.1f}%':<15} {r.execution_time_ms:<12.4f} {r.total_trials:<8}")

        print("=" * 80)


def benchmark_availability():
    """Run availability benchmarks."""
    benchmark = AvailabilityBenchmark(total_nodes=5, threshold=3)
    benchmark.benchmark_availability_scaling([1, 2, 3, 4, 5], trials=20)
    benchmark.print_summary()


if __name__ == "__main__":
    benchmark_availability()
