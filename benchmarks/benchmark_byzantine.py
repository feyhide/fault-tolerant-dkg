"""Measure FROST share detection and fresh-round availability after faults.

The fault injection changes public partial-signature scalars after honest
nodes produce them. This measures verifier rejection, not real Byzantine
consensus or attribution of a network participant.
"""

import os
import statistics
import sys
import time
import contextlib
import io
from dataclasses import asdict, dataclass, replace
from typing import Dict, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.key_generation import DistributedKeyGeneration
from nodes.node_manager import NodeManager
from signatures.partial_verification import PartialSignatureVerifier
from signatures.threshold_signing import ThresholdSchnorr


@dataclass
class ByzantineBenchmarkMetrics:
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
        return asdict(self)


class ByzantineBenchmark:
    def __init__(self, total_nodes: int = 5, threshold: int = 3):
        if not 1 <= threshold <= total_nodes:
            raise ValueError("Require 1 <= threshold <= total_nodes")
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.results: List[ByzantineBenchmarkMetrics] = []

    def benchmark_byzantine_count(self, byzantine_count: int, trials: int = 20):
        if not 0 <= byzantine_count <= self.total_nodes or trials < 1:
            raise ValueError("Invalid Byzantine count or trial count")
        manager = NodeManager(self.total_nodes, self.threshold)
        manager.create_nodes()
        dkg_results = DistributedKeyGeneration(
            manager, self.threshold, self.total_nodes
        ).execute_dkg()
        if len(dkg_results) != self.total_nodes:
            raise RuntimeError("DKG did not initialize every Byzantine benchmark node")

        all_nodes = manager.nodes
        honest_ids = list(range(byzantine_count + 1, self.total_nodes + 1))
        attacker_ids = set(range(1, byzantine_count + 1))
        signer = ThresholdSchnorr(self.threshold, self.total_nodes)
        verifier = PartialSignatureVerifier()
        group_key = dkg_results[1].collective_public_key
        detection_times, successes = [], 0

        for _ in range(trials):
            # Produce a valid package, then model byzantine participants
            # corrupting their published scalar shares in that package.
            with contextlib.redirect_stdout(io.StringIO()):
                _signature, partials = signer.execute_signing(
                    b"Byzantine verifier benchmark", all_nodes, group_key
                )
            changed = dict(partials)
            for pid in attacker_ids:
                changed[pid] = replace(
                    changed[pid],
                    signature_share=(changed[pid].signature_share + 1)
                    % signer.prime,
                )
            commitments = {pid: partial.nonce_commitment for pid, partial in changed.items()}
            public_shares = {pid: all_nodes[pid].public_key_share for pid in changed}
            start = time.perf_counter()
            results = verifier.verify_all_partial_signatures(
                changed, public_shares, commitments, group_key,
                b"Byzantine verifier benchmark", self.threshold,
            )
            detection_times.append((time.perf_counter() - start) * 1000)
            detected = {pid for pid, result in results.items() if not result.is_valid}
            if detected != attacker_ids:
                raise RuntimeError(f"Expected to reject injected shares {attacker_ids}; got {detected}")

            # Invalid shares are not dropped into the same signing package.
            # A fresh honest-only round succeeds iff enough honest nodes remain.
            if len(honest_ids) >= self.threshold:
                fresh_signer = ThresholdSchnorr(self.threshold, self.total_nodes)
                fresh_nodes = {pid: all_nodes[pid] for pid in honest_ids}
                with contextlib.redirect_stdout(io.StringIO()):
                    fresh_sig, _ = fresh_signer.execute_signing(
                        b"Byzantine fresh-round benchmark", fresh_nodes, group_key
                    )
                if fresh_signer.verify_signature(
                    fresh_sig, b"Byzantine fresh-round benchmark", group_key
                ):
                    successes += 1

        metric = ByzantineBenchmarkMetrics(
            byzantine_count=byzantine_count,
            honest_count=len(honest_ids),
            total_nodes=self.total_nodes,
            threshold=self.threshold,
            success_rate=round(successes / trials, 3),
            detection_time_ms=round(statistics.mean(detection_times), 4),
            total_trials=trials,
            successful_signings=successes,
            failed_signings=trials - successes,
        )
        self.results.append(metric)
        return metric

    def benchmark_byzantine_scaling(self, byzantine_counts=None, trials: int = 20):
        if byzantine_counts is None:
            byzantine_counts = range(self.total_nodes + 1)
        return [self.benchmark_byzantine_count(b, trials) for b in byzantine_counts]

    def print_summary(self):
        for r in self.results:
            print(f"Faulty shares {r.byzantine_count}: fresh-round success {r.success_rate:.1%}; detection {r.detection_time_ms:.4f} ms")


def benchmark_byzantine():
    bench = ByzantineBenchmark()
    bench.benchmark_byzantine_scaling([0, 1, 2, 3], trials=20)
    bench.print_summary()


if __name__ == "__main__":
    benchmark_byzantine()
