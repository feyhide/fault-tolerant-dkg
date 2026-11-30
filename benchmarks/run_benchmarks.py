"""
Unified Benchmark Runner and Graph Generator

This script runs the full experimental benchmark suite required by the project
specification:
  1. DKG Node Scaling (Execution time vs. number of nodes)
  2. Signing Participant Scaling (Signing and verification time vs. participant count)
  3. Network Communication Overhead (Messages and bytes vs. participant count)
  4. Byzantine Fault Tolerance (Signing success rate and detection latency vs. Byzantine nodes)
  5. Node Availability Fault Tolerance (Signing success rate vs. online nodes)

All empirical measurements are saved to 'benchmarks/benchmark_results.json' and
rendered into publication-quality IEEE-standard graphs in 'benchmarks/*.png'.
"""

import sys
import os
import json
import time
import platform
from datetime import datetime

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from benchmarks.benchmark_dkg import DKGBenchmark
from benchmarks.benchmark_signing import SigningBenchmark
from benchmarks.benchmark_byzantine import ByzantineBenchmark
from benchmarks.benchmark_availability import AvailabilityBenchmark
from benchmarks.generate_graphs import GraphGenerator, MATPLOTLIB_AVAILABLE


def run_all_benchmarks(output_file: str = "benchmarks/benchmark_results.json") -> dict:
    """
    Execute all benchmark experiments and record comprehensive empirical data.

    Args:
        output_file: Path to save structured JSON benchmark results

    Returns:
        Dictionary of all experimental benchmark metrics
    """
    print("=" * 80)
    print("      FAULT-TOLERANT DKG & THRESHOLD SIGNATURES: BENCHMARK SUITE")
    print("=" * 80)
    print(f"Timestamp: {datetime.now().isoformat()}")
    print(f"OS: {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"Python: {platform.python_version()} ({platform.python_implementation()})")
    print("=" * 80)

    start_suite_time = time.time()

    # 1. DKG Node Scaling Benchmark
    print("\n[Phase 8.1] Running DKG Node Scaling Benchmark (3, 5, 7, 9 nodes)...")
    dkg_runner = DKGBenchmark(base_port=8200, quiet=True)
    dkg_metrics = dkg_runner.benchmark_node_scaling(node_counts=[3, 5, 7, 9], threshold_ratio=0.6, trials=5)
    dkg_runner.print_summary()

    # 2. Signing Participant Scaling Benchmark
    print("\n[Phase 8.2] Running Signing Participant Scaling Benchmark (3, 4, 5, 6, 7 participants)...")
    signing_runner = SigningBenchmark()
    signing_metrics = signing_runner.benchmark_participant_scaling(participant_counts=[3, 4, 5, 6, 7], trials=10)
    signing_runner.print_summary()

    # 3. Byzantine Attack Benchmark
    print("\n[Phase 8.3] Running Byzantine Fault Tolerance Benchmark (0, 1, 2, 3 Byzantine nodes)...")
    byzantine_runner = ByzantineBenchmark(total_nodes=5, threshold=3)
    byzantine_metrics = byzantine_runner.benchmark_byzantine_scaling(byzantine_counts=[0, 1, 2, 3], trials=20)
    byzantine_runner.print_summary()

    # 4. Node Availability Benchmark
    print("\n[Phase 8.4] Running Node Availability Benchmark (1, 2, 3, 4, 5 available nodes)...")
    availability_runner = AvailabilityBenchmark(total_nodes=5, threshold=3)
    availability_metrics = availability_runner.benchmark_availability_scaling(available_counts=[1, 2, 3, 4, 5], trials=20)
    availability_runner.print_summary()

    total_suite_time = time.time() - start_suite_time

    # Compile unified benchmark dataset
    benchmark_dataset = {
        "metadata": {
            "title": "Fault-Tolerant Distributed Key Generation and Threshold Schnorr Signatures Benchmark",
            "timestamp": datetime.now().isoformat(),
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "python_version": platform.python_version(),
            "total_benchmark_time_seconds": round(total_suite_time, 2),
            "measurement_scope": {
                "timings": "in-process Python execution; excludes TCP startup and remote-host latency",
                "communication": "logical payload estimates; not packet captures or measured wire bytes",
                "signing": "production node-local FROST API with DKG-generated shares",
                "fault_injection": "invalid partial scalars rejected by the production verifier; fresh round uses honest nodes",
                "networked_mode": "separate-process mutual-TLS DKG/FROST exists and is integration-tested; excluded from timings"
            }
        },
        "dkg": {
            "node_scaling": [m.to_dict() for m in dkg_metrics]
        },
        "signing": {
            "participant_scaling": [m.to_dict() for m in signing_metrics]
        },
        "byzantine": [m.to_dict() for m in byzantine_metrics],
        "availability": [m.to_dict() for m in availability_metrics]
    }

    # Save dataset to JSON
    os.makedirs(os.path.dirname(output_file), exist_ok=True)
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(benchmark_dataset, f, indent=2)

    print(f"\n[OK] Raw benchmark results saved to: {output_file}")

    # 5. Generate Graphs
    if MATPLOTLIB_AVAILABLE:
        print("\n[Phase 8.5] Generating publication-quality IEEE benchmark graphs...")
        generator = GraphGenerator(output_dir="benchmarks")
        generator.generate_all_from_results(benchmark_dataset)
    else:
        print("\n[WARNING] matplotlib is not installed. Skipping graph generation.")

    print("\n" + "=" * 80)
    print(f"BENCHMARK SUITE COMPLETED SUCCESSFULLY IN {total_suite_time:.2f} SECONDS")
    print("=" * 80)

    return benchmark_dataset


if __name__ == "__main__":
    run_all_benchmarks()
