"""Benchmark the production node-local FROST signing path.

Timing covers in-process coordination and curve arithmetic. Message and byte
counts are protocol-level payload estimates; signing is not transported over
TCP in this implementation.
"""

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
from nodes.node_manager import NodeManager
from signatures.final_verification import SignatureVerifier
from signatures.threshold_signing import ThresholdSchnorr


@dataclass
class SigningPerformanceMetrics:
    participant_count: int
    execution_time_ms: float
    execution_time_std_ms: float
    verification_time_ms: float
    total_messages: int
    total_bytes: int
    trials: int
    success: bool
    communication_measurement: str = "logical protocol estimate; no signing TCP traffic"

    def to_dict(self) -> Dict:
        return asdict(self)


class SigningBenchmark:
    """Measure valid FROST rounds using DKG-created node shares."""

    def __init__(self):
        self.results: List[SigningPerformanceMetrics] = []

    def benchmark_configuration(
        self, participant_count: int, total_nodes: int = 7, trials: int = 10
    ) -> SigningPerformanceMetrics:
        if trials < 1:
            raise ValueError("trials must be positive")
        if not 3 <= participant_count <= total_nodes:
            raise ValueError("participant_count must be between 3 and total_nodes")
        # Each benchmark configuration uses an actual matching DKG threshold;
        # Node enforces that the signing package threshold match its setup.
        manager = NodeManager(total_nodes=total_nodes, threshold=participant_count)
        manager.create_nodes()
        dkg = DistributedKeyGeneration(manager, threshold=participant_count, total_nodes=total_nodes)
        with contextlib.redirect_stdout(io.StringIO()):
            dkg_results = dkg.execute_dkg()
        if len(dkg_results) != total_nodes:
            raise RuntimeError("DKG did not initialize every benchmark signer")

        signer = ThresholdSchnorr(threshold=participant_count, total_nodes=total_nodes)
        nodes = manager.get_all_nodes()
        public_key = dkg.collective_public_key
        message = b"Fault-tolerant DKG production FROST benchmark"
        totals, verifies = [], []
        for _ in range(trials):
            start = time.perf_counter()
            with contextlib.redirect_stdout(io.StringIO()):
                signature, _partials = signer.execute_signing(message, nodes, public_key)
            totals.append((time.perf_counter() - start) * 1000)
            verify_start = time.perf_counter()
            valid = SignatureVerifier().verify(signature, message, public_key)
            verifies.append((time.perf_counter() - verify_start) * 1000)
            if not valid:
                raise RuntimeError("production FROST signature failed independent verification")

        # Logical coordinator topology: p commitment submissions, p deliveries
        # of the complete package, p partial submissions, and one final result.
        # Encoded payload estimate omits JSON/TCP framing and transport headers.
        messages = 3 * participant_count + 1
        payload_bytes = 66 * participant_count + 66 * participant_count**2 + 32 * participant_count + 65
        metric = SigningPerformanceMetrics(
            participant_count=participant_count,
            execution_time_ms=round(statistics.mean(totals), 3),
            execution_time_std_ms=round(statistics.stdev(totals), 3) if len(totals) > 1 else 0.0,
            verification_time_ms=round(statistics.mean(verifies), 3),
            total_messages=messages,
            total_bytes=payload_bytes,
            trials=trials,
            success=True,
        )
        self.results.append(metric)
        print(f"FROST {participant_count}-of-{total_nodes}: {metric.execution_time_ms:.3f} ms, {trials} valid trials")
        return metric

    def benchmark_participant_scaling(self, participant_counts=None, trials: int = 10):
        if participant_counts is None:
            participant_counts = [3, 4, 5, 6, 7]
        counts = list(participant_counts)
        if not counts:
            return []
        total_nodes = max(counts)
        return [self.benchmark_configuration(p, total_nodes, trials) for p in counts]

    def print_summary(self):
        print("Participants | FROST round ms | Verify ms | Estimated messages | Payload bytes | Trials")
        for r in self.results:
            print(f"{r.participant_count:12} | {r.execution_time_ms:14.3f} | {r.verification_time_ms:9.3f} | {r.total_messages:18} | {r.total_bytes:12} | {r.trials}")


def benchmark_signing():
    bench = SigningBenchmark()
    bench.benchmark_participant_scaling([3, 4, 5, 6, 7], trials=10)
    bench.print_summary()


if __name__ == "__main__":
    benchmark_signing()
