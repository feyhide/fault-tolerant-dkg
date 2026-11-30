"""Availability benchmark using the production node-local FROST coordinator."""

import os
import statistics
import sys
import time
import contextlib
import io
from dataclasses import asdict, dataclass
from typing import Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.key_generation import DistributedKeyGeneration
from nodes.node import NodeStatus
from nodes.node_manager import NodeManager
from signatures.threshold_signing import ThresholdSchnorr


@dataclass
class AvailabilityBenchmarkMetrics:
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
        return asdict(self)


class AvailabilityBenchmark:
    """Measure threshold signing success as online membership changes."""

    def __init__(self, total_nodes: int = 5, threshold: int = 3):
        if not 1 <= threshold <= total_nodes:
            raise ValueError("Require 1 <= threshold <= total_nodes")
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.results: List[AvailabilityBenchmarkMetrics] = []

    def benchmark_available_count(self, available_count: int, trials: int = 20):
        if not 0 <= available_count <= self.total_nodes or trials < 1:
            raise ValueError("available_count must be valid and trials positive")
        manager = NodeManager(total_nodes=self.total_nodes, threshold=self.threshold)
        manager.create_nodes()
        dkg_results = DistributedKeyGeneration(
            manager, self.threshold, self.total_nodes
        ).execute_dkg()
        if len(dkg_results) != self.total_nodes:
            raise RuntimeError("DKG did not initialize every availability participant")

        for node_id, node in manager.nodes.items():
            node.set_status(NodeStatus.ONLINE if node_id <= available_count else NodeStatus.OFFLINE)

        signer = ThresholdSchnorr(self.threshold, self.total_nodes)
        key = dkg_results[1].collective_public_key
        successes, times = 0, []
        for _ in range(trials):
            start = time.perf_counter()
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    signer.execute_signing(b"availability benchmark", manager.nodes, key)
                successes += 1
            except ValueError:
                # The production coordinator rejects below-threshold availability.
                pass
            times.append((time.perf_counter() - start) * 1000)

        result = AvailabilityBenchmarkMetrics(
            available_nodes=available_count,
            offline_nodes=self.total_nodes - available_count,
            total_nodes=self.total_nodes,
            threshold=self.threshold,
            success_rate=round(successes / trials, 3),
            execution_time_ms=round(statistics.mean(times), 4),
            total_trials=trials,
            successful_signings=successes,
            failed_signings=trials - successes,
        )
        self.results.append(result)
        return result

    def benchmark_availability_scaling(self, available_counts=None, trials: int = 20):
        if available_counts is None:
            available_counts = range(1, self.total_nodes + 1)
        return [self.benchmark_available_count(count, trials) for count in available_counts]

    def print_summary(self):
        for r in self.results:
            print(f"Online {r.available_nodes}/{r.total_nodes}: {r.successful_signings}/{r.total_trials} successful, mean {r.execution_time_ms:.4f} ms")


def benchmark_availability():
    benchmark = AvailabilityBenchmark()
    benchmark.benchmark_availability_scaling(trials=20)
    benchmark.print_summary()


if __name__ == "__main__":
    benchmark_availability()
