"""Run a one-shot DKG and FROST signing round with separate TLS node processes."""

import argparse
from pathlib import Path

from dkg.key_generation import DistributedKeyGeneration
from nodes.process_manager import NodeProcessManager
from nodes.secure_transport import TLSIdentity
from signatures.final_verification import SignatureVerifier
from signatures.threshold_signing import ThresholdSchnorr


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run DKG and one FROST signature using mutually authenticated TLS nodes"
    )
    parser.add_argument("--ca", required=True, help="PEM CA certificate trusted by all peers")
    parser.add_argument("--controller-cert", required=True)
    parser.add_argument("--controller-key", required=True)
    parser.add_argument("--node-cert-dir", required=True,
                        help="Contains node-<id>.crt and node-<id>.key files")
    parser.add_argument("--total-nodes", type=int, default=5)
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--base-port", type=int, default=8000)
    parser.add_argument("--message", required=True)
    args = parser.parse_args(argv)

    controller = TLSIdentity(args.controller_cert, args.controller_key, args.ca)
    cert_dir = Path(args.node_cert_dir)
    identities = {
        node_id: TLSIdentity(
            str(cert_dir / f"node-{node_id}.crt"),
            str(cert_dir / f"node-{node_id}.key"),
            args.ca,
        )
        for node_id in range(1, args.total_nodes + 1)
    }
    manager = NodeProcessManager(
        total_nodes=args.total_nodes,
        threshold=args.threshold,
        controller_identity=controller,
        node_identities=identities,
        host=args.host,
        base_port=args.base_port,
    )
    manager.create_nodes()
    try:
        manager.start_all_nodes()
        manager.setup_peer_connections()
        dkg = DistributedKeyGeneration(manager, args.threshold, args.total_nodes)
        results = dkg.execute_dkg_tcp()
        if len(results) < args.threshold:
            raise RuntimeError("DKG did not finalize enough node shares")

        public_key = dkg.collective_public_key
        signer = ThresholdSchnorr(args.threshold, args.total_nodes)
        message = args.message.encode("utf-8")
        signature, _partials = signer.execute_signing(
            message, manager.get_all_nodes(), public_key
        )
        if not SignatureVerifier().verify(signature, message, public_key):
            raise RuntimeError("Final FROST signature did not verify")
        print(f"Group public key: {public_key}")
        print(f"Signature (65-byte RFC 9591 encoding): {signature.to_bytes().hex()}")
        print("Signature verified.")
        return 0
    finally:
        manager.stop_all_nodes()


if __name__ == "__main__":
    raise SystemExit(main())
