"""
Graph Generation for Benchmark Results

This module generates publication-quality performance graphs from empirical
benchmark results using matplotlib. All figures are formatted according to
IEEE publication standards with 300 DPI resolution, professional color palettes,
and explicit error bars and data labels.
"""

import sys
import os
import json
from typing import Dict, List, Optional

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import matplotlib.pyplot as plt
    import matplotlib
    matplotlib.use('Agg')  # Headless non-interactive backend
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False
    print("Warning: matplotlib not available. Graphs will not be generated.")


# Professional color palette (IEEE compliant)
PRIMARY_BLUE = "#1f77b4"
SECONDARY_GREEN = "#2ca02c"
ALERT_RED = "#d62728"
ACCENT_ORANGE = "#ff7f0e"
ACCENT_PURPLE = "#9467bd"
GRID_COLOR = "#e0e0e0"


class GraphGenerator:
    """
    Generates IEEE-format performance graphs from empirical benchmark data.
    """

    def __init__(self, output_dir: str = "benchmarks"):
        """
        Initialize the graph generator.

        Args:
            output_dir: Directory where graphs will be saved
        """
        if not MATPLOTLIB_AVAILABLE:
            raise ImportError("matplotlib is required for graph generation")
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self._setup_style()

    def _setup_style(self):
        """Apply clean scientific plotting style."""
        plt.rcParams.update({
            'font.family': 'sans-serif',
            'font.size': 11,
            'axes.labelsize': 12,
            'axes.titlesize': 13,
            'axes.titleweight': 'bold',
            'xtick.labelsize': 10,
            'ytick.labelsize': 10,
            'legend.fontsize': 10,
            'figure.titlesize': 14,
            'figure.dpi': 300,
            'savefig.dpi': 300
        })

    def plot_dkg_node_scaling(self, node_counts: List[int], execution_times: List[float],
                               std_devs: Optional[List[float]] = None,
                               output_file: Optional[str] = None):
        """
        Graph 1: Number of nodes vs. DKG execution time.
        """
        if output_file is None:
            output_file = os.path.join(self.output_dir, "dkg_node_scaling.png")

        fig, ax = plt.subplots(figsize=(7, 4.5))

        if std_devs:
            ax.errorbar(node_counts, execution_times, yerr=std_devs, fmt='-o',
                        color=PRIMARY_BLUE, ecolor='black', capsize=4, elinewidth=1.2,
                        linewidth=2, markersize=7, label="DKG Protocol Latency")
        else:
            ax.plot(node_counts, execution_times, marker='o', linewidth=2,
                    markersize=7, color=PRIMARY_BLUE, label="DKG Protocol Latency")

        for x, y in zip(node_counts, execution_times):
            ax.annotate(f"{y:.2f} ms", (x, y), textcoords="offset points",
                        xytext=(0, 10), ha='center', fontsize=9, fontweight='semibold')

        ax.set_xlabel("Total Network Nodes (n)", fontweight='bold')
        ax.set_ylabel("DKG Execution Time (ms)", fontweight='bold')
        ax.set_title("Number of Nodes vs. DKG Execution Time", pad=12)
        ax.set_xticks(node_counts)
        ax.grid(True, linestyle='--', alpha=0.6, color=GRID_COLOR)
        ax.legend(loc="upper left", frameon=True)

        plt.tight_layout()
        plt.savefig(output_file, bbox_inches='tight')
        plt.close()
        print(f"Graph 1 saved: {output_file}")

    def plot_signing_participant_scaling(self, participant_counts: List[int],
                                         signing_times: List[float],
                                         verification_times: Optional[List[float]] = None,
                                         output_file: Optional[str] = None):
        """
        Graph 2: Number of participants vs. threshold signing time.
        """
        if output_file is None:
            output_file = os.path.join(self.output_dir, "signing_participant_scaling.png")

        fig, ax = plt.subplots(figsize=(7, 4.5))

        ax.plot(participant_counts, signing_times, marker='s', linewidth=2,
                markersize=7, color=SECONDARY_GREEN, label="Signing Execution Time")

        if verification_times:
            ax.plot(participant_counts, verification_times, marker='^', linewidth=2,
                    linestyle='--', markersize=7, color=ACCENT_ORANGE, label="Signature Verification Time")

        for x, y in zip(participant_counts, signing_times):
            ax.annotate(f"{y:.2f} ms", (x, y), textcoords="offset points",
                        xytext=(0, 10), ha='center', fontsize=9, fontweight='semibold')

        ax.set_xlabel("Number of Signing Participants", fontweight='bold')
        ax.set_ylabel("Execution Time (ms)", fontweight='bold')
        ax.set_title("Participants vs. Threshold Signing & Verification Time", pad=12)
        ax.set_xticks(participant_counts)
        ax.grid(True, linestyle='--', alpha=0.6, color=GRID_COLOR)
        ax.legend(loc="upper left", frameon=True)

        plt.tight_layout()
        plt.savefig(output_file, bbox_inches='tight')
        plt.close()
        print(f"Graph 2 saved: {output_file}")

    def plot_communication_overhead(self, participant_counts: List[int],
                                     message_counts: List[int],
                                     byte_counts: Optional[List[int]] = None,
                                     output_file: Optional[str] = None):
        """
        Graph 3: Number of participants vs. network communication overhead.
        """
        if output_file is None:
            output_file = os.path.join(self.output_dir, "communication_overhead.png")

        fig, ax1 = plt.subplots(figsize=(7, 4.5))

        color_msg = ACCENT_ORANGE
        ax1.set_xlabel("Number of Participants", fontweight='bold')
        ax1.set_ylabel("Total Network Messages", color=color_msg, fontweight='bold')
        line1 = ax1.plot(participant_counts, message_counts, marker='^', linewidth=2,
                         markersize=7, color=color_msg, label="Message Count")
        ax1.tick_params(axis='y', labelcolor=color_msg)
        ax1.set_xticks(participant_counts)
        ax1.grid(True, linestyle='--', alpha=0.6, color=GRID_COLOR)

        for x, y in zip(participant_counts, message_counts):
            ax1.annotate(f"{y} msgs", (x, y), textcoords="offset points",
                         xytext=(0, 8), ha='center', fontsize=9, color=color_msg, fontweight='semibold')

        lines = line1
        labels = [l.get_label() for l in line1]

        if byte_counts:
            ax2 = ax1.twinx()
            color_bytes = PRIMARY_BLUE
            ax2.set_ylabel("Total Communication (Bytes)", color=color_bytes, fontweight='bold')
            line2 = ax2.plot(participant_counts, byte_counts, marker='d', linewidth=2,
                             linestyle='--', markersize=7, color=color_bytes, label="Data Volume (Bytes)")
            ax2.tick_params(axis='y', labelcolor=color_bytes)
            lines = line1 + line2
            labels = [l.get_label() for l in lines]

        ax1.set_title("Participants vs. Network Communication Overhead", pad=12)
        ax1.legend(lines, labels, loc="upper left", frameon=True)

        plt.tight_layout()
        plt.savefig(output_file, bbox_inches='tight')
        plt.close()
        print(f"Graph 3 saved: {output_file}")

    def plot_byzantine_success_rate(self, byzantine_counts: List[int],
                                     success_rates: List[float],
                                     output_file: Optional[str] = None):
        """
        Graph 4: Number of Byzantine nodes vs. signing success rate.
        """
        if output_file is None:
            output_file = os.path.join(self.output_dir, "byzantine_success_rate.png")

        fig, ax = plt.subplots(figsize=(7, 4.5))

        percent_rates = [r * 100 if r <= 1.0 else r for r in success_rates]
        ax.plot(byzantine_counts, percent_rates, marker='x', linewidth=2.5,
                markersize=9, markeredgewidth=2.5, color=ALERT_RED, label="Observed Signing Success Rate")

        # Threshold limit line (for 3-of-5, can tolerate up to 2 Byzantine participants)
        ax.axvline(x=2, color='gray', linestyle=':', linewidth=1.8, label="Tolerance Limit (B = n - k = 2)")

        for x, y in zip(byzantine_counts, percent_rates):
            ax.annotate(f"{y:.0f}%", (x, y), textcoords="offset points",
                        xytext=(0, 10), ha='center', fontsize=10, fontweight='bold', color=ALERT_RED)

        ax.set_xlabel("Number of Byzantine Nodes", fontweight='bold')
        ax.set_ylabel("Signing Success Rate (%)", fontweight='bold')
        ax.set_title("Byzantine Nodes vs. Signing Success Rate (3-of-5 Scheme)", pad=12)
        ax.set_xticks(byzantine_counts)
        ax.set_ylim(-5, 115)
        ax.grid(True, linestyle='--', alpha=0.6, color=GRID_COLOR)
        ax.legend(loc="lower left", frameon=True)

        plt.tight_layout()
        plt.savefig(output_file, bbox_inches='tight')
        plt.close()
        print(f"Graph 4 saved: {output_file}")

    def plot_availability_success_rate(self, available_counts: List[int],
                                        success_rates: List[float],
                                        output_file: Optional[str] = None):
        """
        Graph 5: Number of available nodes vs. signing success rate.
        """
        if output_file is None:
            output_file = os.path.join(self.output_dir, "availability_success_rate.png")

        fig, ax = plt.subplots(figsize=(7, 4.5))

        percent_rates = [r * 100 if r <= 1.0 else r for r in success_rates]
        ax.plot(available_counts, percent_rates, marker='d', linewidth=2.5,
                markersize=8, color=ACCENT_PURPLE, label="Observed Signing Success Rate")

        # Threshold required line
        ax.axvline(x=3, color='gray', linestyle=':', linewidth=1.8, label="Minimum Threshold (k = 3)")

        for x, y in zip(available_counts, percent_rates):
            ax.annotate(f"{y:.0f}%", (x, y), textcoords="offset points",
                        xytext=(0, 10), ha='center', fontsize=10, fontweight='bold', color=ACCENT_PURPLE)

        ax.set_xlabel("Number of Available (Online) Nodes", fontweight='bold')
        ax.set_ylabel("Signing Success Rate (%)", fontweight='bold')
        ax.set_title("Available Nodes vs. Signing Success Rate (3-of-5 Scheme)", pad=12)
        ax.set_xticks(available_counts)
        ax.set_ylim(-5, 115)
        ax.grid(True, linestyle='--', alpha=0.6, color=GRID_COLOR)
        ax.legend(loc="lower right", frameon=True)

        plt.tight_layout()
        plt.savefig(output_file, bbox_inches='tight')
        plt.close()
        print(f"Graph 5 saved: {output_file}")

    def generate_all_from_results(self, results: Dict):
        """
        Generate all 5 benchmark graphs from real results dict.

        Args:
            results: Dictionary containing 'dkg', 'signing', 'byzantine', 'availability' data
        """
        print("\n" + "=" * 60)
        print("Generating Benchmark Graphs from Empirical Data")
        print("=" * 60)

        # 1. DKG Node Scaling
        if "dkg" in results and "node_scaling" in results["dkg"]:
            dkg_data = results["dkg"]["node_scaling"]
            nodes = [item["total_nodes"] for item in dkg_data]
            times = [item["execution_time_ms"] for item in dkg_data]
            stds = [item.get("execution_time_std_ms", 0.0) for item in dkg_data]
            self.plot_dkg_node_scaling(nodes, times, stds)

        # 2. Signing Participant Scaling
        if "signing" in results and "participant_scaling" in results["signing"]:
            signing_data = results["signing"]["participant_scaling"]
            participants = [item["participant_count"] for item in signing_data]
            times = [item["execution_time_ms"] for item in signing_data]
            verifies = [item["verification_time_ms"] for item in signing_data]
            self.plot_signing_participant_scaling(participants, times, verifies)

            # 3. Communication Overhead
            messages = [item["total_messages"] for item in signing_data]
            bytes_list = [item["total_bytes"] for item in signing_data]
            self.plot_communication_overhead(participants, messages, bytes_list)

        # 4. Byzantine Success Rate
        if "byzantine" in results:
            byz_data = results["byzantine"]
            byz_counts = [item["byzantine_count"] for item in byz_data]
            byz_rates = [item["success_rate"] for item in byz_data]
            self.plot_byzantine_success_rate(byz_counts, byz_rates)

        # 5. Availability Success Rate
        if "availability" in results:
            avail_data = results["availability"]
            avail_counts = [item["available_nodes"] for item in avail_data]
            avail_rates = [item["success_rate"] for item in avail_data]
            self.plot_availability_success_rate(avail_counts, avail_rates)

        print("=" * 60)
        print("All 5 benchmark graphs generated successfully!")
        print("=" * 60)


def generate_graphs(results_file: str = "benchmarks/benchmark_results.json"):
    """
    Generate all graphs from benchmark results file.
    """
    if not MATPLOTLIB_AVAILABLE:
        print("Error: matplotlib is required. Please install it with 'pip install matplotlib'.")
        return

    if not os.path.exists(results_file):
        print(f"Error: Results file not found: {results_file}")
        print("Run 'python benchmarks/run_benchmarks.py' first.")
        return

    with open(results_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    generator = GraphGenerator()
    generator.generate_all_from_results(data)


if __name__ == "__main__":
    generate_graphs()
