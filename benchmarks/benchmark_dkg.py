"""
DKG Performance Benchmarking

This module benchmarks the Distributed Key Generation protocol performance
across different node counts and configurations, supporting multiple trials,
detailed timing breakdown, and communication overhead analysis.
"""

import time
import sys
import os
import io
import contextlib
import statistics
from typing import Dict, List, Tuple
from dataclasses import dataclass, asdict

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.key_generation import DistributedKeyGeneration
from nodes.node_manager import NodeManager


@dataclass
class DKGPerformanceMetrics:
    """Performance metrics for DKG execution."""
    total_nodes: int
    threshold: int
    execution_time_ms: float
    execution_time_std_ms: float
    polynomial_generation_time_ms: float
    commitment_generation_time_ms: float
    share_distribution_time_ms: float
    share_verification_time_ms: float
    contribution_aggregation_time_ms: float
    key_calculation_time_ms: float
    total_messages: int
    total_bytes: int
    trials: int
    success: bool
    communication_measurement: str = "estimated logical payload; DKG benchmark uses direct in-process calls"

    def to_dict(self) -> Dict:
        """Convert metrics to dictionary."""
        return asdict(self)


class DKGBenchmark:
    """
    Benchmarks DKG protocol performance.
    """

    def __init__(self, base_port: int = 8100, quiet: bool = True):
        """
        Initialize the DKG benchmark.

        Args:
            base_port: Starting base port for node networks
            quiet: If True, suppress verbose node logging during benchmarks
        """
        self.results: List[DKGPerformanceMetrics] = []
        self.base_port = base_port
        self.quiet = quiet

    def _execute_single_trial(self, total_nodes: int, threshold: int, port: int) -> Dict:
        """Execute a single DKG protocol run and return timings."""
        manager = NodeManager(total_nodes=total_nodes, threshold=threshold, base_port=port)
        manager.create_nodes()
        manager.start_all_nodes()
        manager.setup_peer_connections()

        try:
            dkg = DistributedKeyGeneration(manager, threshold, total_nodes)
            start_time = time.perf_counter()

            # Phase 1: Polynomial generation
            p1_start = time.perf_counter()
            dkg.generate_polynomials()
            poly_time = (time.perf_counter() - p1_start) * 1000

            # Phase 2: Commitment generation
            p2_start = time.perf_counter()
            dkg.generate_commitments()
            commit_time = (time.perf_counter() - p2_start) * 1000

            # Phase 3: Share distribution
            p3_start = time.perf_counter()
            dkg.distribute_shares()
            dist_time = (time.perf_counter() - p3_start) * 1000

            # Phase 4: Share verification
            p4_start = time.perf_counter()
            dkg.verify_shares()
            verify_time = (time.perf_counter() - p4_start) * 1000

            # Phase 5: Contribution aggregation
            p5_start = time.perf_counter()
            dkg.aggregate_contributions()
            agg_time = (time.perf_counter() - p5_start) * 1000

            # Phase 6: Key calculation
            p6_start = time.perf_counter()
            results = dkg.calculate_key_shares()
            calc_time = (time.perf_counter() - p6_start) * 1000

            total_time = (time.perf_counter() - start_time) * 1000
            success = len(results) >= threshold

            return {
                "total_time": total_time,
                "poly_time": poly_time,
                "commit_time": commit_time,
                "dist_time": dist_time,
                "verify_time": verify_time,
                "agg_time": agg_time,
                "calc_time": calc_time,
                "success": success
            }
        finally:
            manager.stop_all_nodes()

    def benchmark_configuration(self, total_nodes: int, threshold: int, trials: int = 5) -> DKGPerformanceMetrics:
        """
        Benchmark DKG for a specific configuration over multiple trials.

        Args:
            total_nodes: Total number of nodes (n)
            threshold: Signing threshold (k)
            trials: Number of trials to run

        Returns:
            DKGPerformanceMetrics
        """
        if total_nodes < 2 or not 2 <= threshold <= total_nodes or trials < 1:
            raise ValueError("Require total_nodes >= threshold >= 2 and positive trials")
        print(f"\nBenchmarking in-process DKG: {threshold}-of-{total_nodes} ({trials} trials)...")

        trial_totals = []
        trial_polys = []
        trial_commits = []
        trial_dists = []
        trial_verifies = []
        trial_aggs = []
        trial_calcs = []
        trial_successes = []

        port_offset = (total_nodes * 10) % 500

        for trial in range(trials):
            current_port = self.base_port + port_offset + (trial * (total_nodes + 2))
            if self.quiet:
                with contextlib.redirect_stdout(io.StringIO()):
                    t_res = self._execute_single_trial(total_nodes, threshold, current_port)
            else:
                t_res = self._execute_single_trial(total_nodes, threshold, current_port)

            trial_totals.append(t_res["total_time"])
            trial_polys.append(t_res["poly_time"])
            trial_commits.append(t_res["commit_time"])
            trial_dists.append(t_res["dist_time"])
            trial_verifies.append(t_res["verify_time"])
            trial_aggs.append(t_res["agg_time"])
            trial_calcs.append(t_res["calc_time"])
            trial_successes.append(t_res["success"])

        mean_total = statistics.mean(trial_totals)
        std_total = statistics.stdev(trial_totals) if len(trial_totals) > 1 else 0.0

        # Message and byte calculations:
        # Each node sends 1 share to all (n-1) peers: n * (n - 1)
        # Each node broadcasts commitments to all (n-1) peers: n * (n - 1)
        total_messages = 2 * total_nodes * (total_nodes - 1)
        # Compact cryptographic payload estimate: one 32-byte scalar share and
        # `threshold` compressed 33-byte EC commitment points per directed pair.
        # Identifiers, JSON, framing, acknowledgments, and TCP headers are omitted.
        total_bytes = total_nodes * (total_nodes - 1) * (32 + 33 * threshold)

        all_success = all(trial_successes)

        metrics = DKGPerformanceMetrics(
            total_nodes=total_nodes,
            threshold=threshold,
            execution_time_ms=round(mean_total, 3),
            execution_time_std_ms=round(std_total, 3),
            polynomial_generation_time_ms=round(statistics.mean(trial_polys), 3),
            commitment_generation_time_ms=round(statistics.mean(trial_commits), 3),
            share_distribution_time_ms=round(statistics.mean(trial_dists), 3),
            share_verification_time_ms=round(statistics.mean(trial_verifies), 3),
            contribution_aggregation_time_ms=round(statistics.mean(trial_aggs), 3),
            key_calculation_time_ms=round(statistics.mean(trial_calcs), 3),
            total_messages=total_messages,
            total_bytes=total_bytes,
            trials=trials,
            success=all_success
        )

        self.results.append(metrics)
        print(f"  Mean Time: {mean_total:.2f} ms (+/- {std_total:.2f} ms) | Messages: {total_messages} | Success: {all_success}")
        return metrics

    def benchmark_node_scaling(self, node_counts: List[int] = None, threshold_ratio: float = 0.6, trials: int = 5) -> List[DKGPerformanceMetrics]:
        """
        Benchmark DKG across different node counts.

        Args:
            node_counts: List of node counts to test (default [3, 5, 7, 9])
            threshold_ratio: Ratio of threshold to total nodes
            trials: Number of trials per configuration

        Returns:
            List of DKGPerformanceMetrics
        """
        if node_counts is None:
            node_counts = [3, 5, 7, 9]

        print("=" * 70)
        print("DKG Node Scaling Benchmark")
        print("=" * 70)

        results = []
        for n in node_counts:
            k = max(2, int(n * threshold_ratio))
            metrics = self.benchmark_configuration(n, k, trials=trials)
            results.append(metrics)

        return results

    def print_summary(self):
        """Print summary of all benchmark results."""
        print("\n" + "=" * 80)
        print("DKG Benchmark Summary")
        print("=" * 80)
        print(f"{'Nodes':<8} {'Threshold':<11} {'Mean (ms)':<12} {'StdDev (ms)':<13} {'Messages':<10} {'Bytes':<10} {'Success':<8}")
        print("-" * 80)

        for r in self.results:
            print(f"{r.total_nodes:<8} {r.threshold:<11} {r.execution_time_ms:<12.2f} {r.execution_time_std_ms:<13.2f} {r.total_messages:<10} {r.total_bytes:<10} {str(r.success):<8}")

        print("=" * 80)


def benchmark_dkg():
    """Run DKG benchmarks."""
    benchmark = DKGBenchmark(base_port=8200, quiet=True)
    benchmark.benchmark_node_scaling([3, 5, 7, 9], trials=5)
    benchmark.print_summary()


if __name__ == "__main__":
    benchmark_dkg()
