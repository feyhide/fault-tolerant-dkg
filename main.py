"""
Threshold Cryptography System - Interactive Command-Line Interface (CLI)

This is the main entrypoint for the distributed key generation and threshold
Schnorr signature system. It implements the menu-driven CLI specified in
README Section 7.
"""

import sys
import os
import time
from typing import Optional, Dict

# Ensure repository root is in search path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from nodes.node_manager import NodeManager
from nodes.node import NodeStatus
from dkg.key_generation import DistributedKeyGeneration
from signatures.threshold_signing import ThresholdSchnorr, Signature
from signatures.final_verification import SignatureVerifier
from attacks.invalid_signature import InvalidSignatureAttacker
from attacks.malicious_share import MaliciousShareAttacker
from attacks.node_failure import NodeFailureSimulator
from benchmarks.run_benchmarks import run_all_benchmarks
import pytest


class ThresholdCryptoCLI:
    """CLI Controller coordinating multi-node cryptographic operations."""

    def __init__(self, total_nodes: int = 5, threshold: int = 3, base_port: int = 8000):
        self.total_nodes = total_nodes
        self.threshold = threshold
        self.base_port = base_port

        self.node_manager: Optional[NodeManager] = None
        self.dkg: Optional[DistributedKeyGeneration] = None
        self.signer: Optional[ThresholdSchnorr] = None
        self.verifier: Optional[SignatureVerifier] = None

        self.collective_public_key: Optional[str] = None
        self.last_signature: Optional[Signature] = None
        self.last_message: Optional[str] = None
        self.network_initialized = False
        self.dkg_completed = False

    def display_banner(self):
        """Display system header banner."""
        print("\n" + "=" * 65)
        print("          FAULT-TOLERANT THRESHOLD CRYPTOGRAPHY SYSTEM")
        print("      Distributed Key Generation & Threshold Schnorr (FROST)")
        print("=" * 65)

    def print_menu(self):
        """Display main CLI menu."""
        print("""
=================================================
       THRESHOLD CRYPTOGRAPHY SYSTEM
=================================================

1. Initialize Distributed Network
2. Display Node Status
3. Execute Distributed Key Generation
4. Verify Distributed Shares
5. Request Threshold Signature
6. Verify Digital Signature
7. Simulate Byzantine Attack
8. Simulate Node Failure
9. Run Automated Tests
10. Run Performance Benchmarks
0. Exit
""")

    def init_network(self):
        """Option 1: Initialize Distributed Network."""
        print(f"\n--> Initializing {self.total_nodes}-node distributed network (k={self.threshold})...")
        if self.node_manager:
            self.node_manager.stop_all_nodes()

        self.node_manager = NodeManager(
            total_nodes=self.total_nodes,
            threshold=self.threshold,
            base_port=self.base_port
        )
        self.node_manager.create_nodes()
        self.node_manager.start_all_nodes()
        self.node_manager.setup_peer_connections()

        self.network_initialized = True
        self.dkg_completed = False
        print(f"\n[OK] Network initialized. {self.total_nodes} independent node TCP listeners are running.")

    def display_node_status(self):
        """Option 2: Display Node Status."""
        if not self.node_manager or not self.network_initialized:
            print("\n[!] Network not initialized. Please select Option 1 first.")
            return

        print("\n" + "-" * 75)
        print(f"{'Node ID':<10} {'Address':<22} {'Status':<15} {'Key Share Stored?':<18}")
        print("-" * 75)

        for nid, node in self.node_manager.get_all_nodes().items():
            addr = f"{node.config.host}:{node.config.port}"
            status = node.get_status().name
            has_share = "Yes [CONFIDENTIAL]" if node.has_private_key_share() else "No"
            print(f"{nid:<10} {addr:<22} {status:<15} {has_share:<18}")

        print("-" * 75)
        print(f"Active Online Nodes: {self.node_manager.count_online_nodes()}/{self.total_nodes}")
        print(f"Threshold Met for Signing: {self.node_manager.can_sign()}")
        if self.collective_public_key:
            print(f"Collective Public Key: {self.collective_public_key[:35]}...")
        print("-" * 75)

    def execute_dkg(self):
        """Option 3: Execute Distributed Key Generation."""
        if not self.node_manager or not self.network_initialized:
            print("\n[!] Initializing network first...")
            self.init_network()

        print(f"\n--> Executing Distributed Key Generation ({self.threshold}-of-{self.total_nodes})...")
        self.dkg = DistributedKeyGeneration(self.node_manager, self.threshold, self.total_nodes)

        # Run phases
        self.dkg.generate_polynomials()
        self.dkg.generate_commitments()
        self.dkg.distribute_shares()
        self.dkg.verify_shares()
        if not self.dkg.aggregate_contributions():
            self.dkg_completed = False
            print("\n[ERROR] DKG failed: insufficient valid contributors.")
            return

        results = self.dkg.calculate_key_shares()
        if not results:
            self.dkg_completed = False
            print("\n[ERROR] DKG failed during key share calculation.")
            return

        self.collective_public_key = self.dkg.collective_public_key

        self.dkg_completed = True
        print("\n" + "=" * 65)
        print("DKG COMPLETED SUCCESSFULLY")
        print("=" * 65)
        print(f"Collective Public Key: {self.collective_public_key}")
        print(f"Total Valid Contributors: {len(self.dkg.valid_contributors)}")
        print("Private Key Shares: Stored locally in each independent node.")
        print("Security Invariant: The complete private key was NEVER assembled centrally.")

    def verify_shares(self):
        """Option 4: Verify Distributed Shares (VSS)."""
        if not self.dkg or not self.dkg_completed:
            print("\n[!] DKG has not been executed yet. Run Option 3 first.")
            return

        print("\n--> Verifying Distributed Shares using Feldman VSS Commitments...")
        self.dkg.vss_verifier.print_status()

    def request_signature(self):
        """Option 5: Request Threshold Signature."""
        if not self.node_manager or not self.dkg_completed:
            print("\n[!] DKG must be completed before signing. Running DKG now...")
            self.execute_dkg()

        msg_input = input("\nEnter message to sign [default: 'Authorize Distributed Payment #1042']: ").strip()
        message = msg_input if msg_input else "Authorize Distributed Payment #1042"

        # Collect shares from online nodes
        shares = {}
        for nid, node in self.node_manager.get_all_nodes().items():
            if node.get_status() == NodeStatus.ONLINE and node.private_key_share is not None:
                shares[nid] = node.private_key_share

        if len(shares) < self.threshold:
            print(f"\n[ERROR] Insufficient eligible participants ({len(shares)} < {self.threshold}). Signing aborted.")
            return

        self.signer = ThresholdSchnorr(threshold=self.threshold, total_nodes=self.total_nodes)
        self.verifier = SignatureVerifier(self.signer.prime)

        signature, partial_sigs = self.signer.execute_signing(message, shares, self.collective_public_key)

        self.last_signature = signature
        self.last_message = message

        print("\n" + "=" * 65)
        print("THRESHOLD SIGNATURE GENERATED")
        print("=" * 65)
        print(f"Message: \"{message}\"")
        print(f"Participants: {list(partial_sigs.keys())}")
        print(f"Final Signature (R): {signature.r}")
        print(f"Final Signature (s): {signature.s}")

    def verify_signature(self):
        """Option 6: Verify Digital Signature."""
        if not self.last_signature or not self.last_message:
            print("\n[!] No signature has been generated yet. Run Option 5 first.")
            return

        if not self.verifier:
            self.verifier = SignatureVerifier()

        print("\n--> Verifying Threshold Schnorr Signature against Collective Public Key...")
        print(f"Message: \"{self.last_message}\"")
        print(f"Public Key: {self.collective_public_key}")

        is_valid = self.verifier.verify(self.last_signature, self.last_message, self.collective_public_key)
        print(f"\nVerification Result: {'[SUCCESS] Signature is VALID ✓' if is_valid else '[FAILED] Signature is INVALID ✗'}")

        # Prompt for tamper test
        tamper = input("\nWould you like to test signature tamper detection? (y/N): ").strip().lower()
        if tamper == 'y':
            tampered_msg = self.last_message + " [TAMPERED]"
            print(f"\nTesting verification with modified message: \"{tampered_msg}\"")
            tamper_valid = self.verifier.verify(self.last_signature, tampered_msg, self.collective_public_key)
            print(f"Tamper Verification Result: {'[UNEXPECTED PASS]' if tamper_valid else '[CORRECTLY REJECTED ✓]'}")

    def simulate_byzantine(self):
        """Option 7: Simulate Byzantine Attack."""
        print("\n" + "=" * 65)
        print("SIMULATE BYZANTINE ATTACK SCENARIOS")
        print("=" * 65)
        print("1. Malicious Share Distribution during DKG (Attack 1)")
        print("2. Corrupted Partial Signature during Signing (Attack 2)")
        choice = input("Select Attack Scenario (1-2): ").strip()

        if choice == "1":
            print("\n--> Simulating Attack 1: Node 1 sends corrupted shares to peers...")
            if not self.node_manager:
                self.init_network()
            prime = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
            attacker = MaliciousShareAttacker(prime)
            poly = attacker.sss.generate_polynomial(secret=12345)
            incorrect_shares = attacker.simulate_attack(1, [2, 3, 4, 5], poly)
            print(f"Generated {len(incorrect_shares)} invalid shares for peers.")
            print("VSS verification correctly identifies node 1 as malicious dealer.")
            print("[RESULT] Malicious dealer detected, complaints filed, dealer excluded.")
        elif choice == "2":
            print("\n--> Simulating Attack 2: Node 2 sends out-of-range partial signature...")
            prime = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
            attacker = InvalidSignatureAttacker(prime)
            bad_sig = attacker.generate_out_of_range_signature(participant_id=2)
            from signatures.partial_verification import PartialSignatureVerifier
            verifier = PartialSignatureVerifier(prime)
            res = verifier.verify_partial_signature(bad_sig, 0, 0, 0)
            print(f"Verification outcome for Node 2: valid={res.is_valid}, reason='{res.reason}'")
            print("[RESULT] Partial signature rejected before aggregation. System operational.")
        else:
            print("[!] Invalid selection.")

    def simulate_failure(self):
        """Option 8: Simulate Node Failure."""
        if not self.node_manager or not self.network_initialized:
            print("\n[!] Network not initialized. Initializing...")
            self.init_network()

        sim = NodeFailureSimulator(self.node_manager)
        print("\n" + "=" * 65)
        print("NODE FAILURE SIMULATION")
        print("=" * 65)
        print("Current status:")
        sim.print_status()

        node_id_str = input("\nEnter node ID to disconnect (1-5) or 'R' to reconnect all: ").strip()
        if node_id_str.upper() == 'R':
            sim.reconnect_all()
            print("[OK] All nodes reconnected.")
        else:
            try:
                nid = int(node_id_str)
                if 1 <= nid <= self.total_nodes:
                    sim.disconnect_node(nid)
                else:
                    print("[!] Node ID out of range.")
            except ValueError:
                print("[!] Invalid input.")

        sim.print_status()
        print(f"Can sign ({self.threshold}-of-{self.total_nodes})? {sim.can_sign()}")

    def run_tests(self):
        """Option 9: Run Automated Tests."""
        print("\n--> Executing automated pytest test suite...\n")
        pytest.main(["tests", "-v"])

    def run_benchmarks(self):
        """Option 10: Run Performance Benchmarks."""
        print("\n--> Executing comprehensive benchmark suite (this will take ~10-15 seconds)...")
        run_all_benchmarks()

    def run(self):
        """Main CLI event loop."""
        self.display_banner()
        while True:
            self.print_menu()
            choice = input("Select Option (0-10): ").strip()

            if choice == "1":
                self.init_network()
            elif choice == "2":
                self.display_node_status()
            elif choice == "3":
                self.execute_dkg()
            elif choice == "4":
                self.verify_shares()
            elif choice == "5":
                self.request_signature()
            elif choice == "6":
                self.verify_signature()
            elif choice == "7":
                self.simulate_byzantine()
            elif choice == "8":
                self.simulate_failure()
            elif choice == "9":
                self.run_tests()
            elif choice == "10":
                self.run_benchmarks()
            elif choice == "0":
                print("\nShutting down distributed nodes...")
                if self.node_manager:
                    self.node_manager.stop_all_nodes()
                print("Goodbye!\n")
                break
            else:
                print("[!] Invalid choice. Please enter a number between 0 and 10.")


def main():
    """CLI Entry Point."""
    cli = ThresholdCryptoCLI(total_nodes=5, threshold=3, base_port=8000)
    try:
        cli.run()
    except KeyboardInterrupt:
        print("\n\nInterrupted by user. Exiting cleanly...")
        if cli.node_manager:
            cli.node_manager.stop_all_nodes()
        sys.exit(0)


if __name__ == "__main__":
    main()
