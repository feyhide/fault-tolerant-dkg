"""Run one independently keyed participant process."""

import argparse
import signal
import threading

from nodes.node import Node, NodeConfig
from nodes.secure_transport import TLSIdentity


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run a fault-tolerant DKG node")
    parser.add_argument("--node-id", type=int, required=True)
    parser.add_argument("--total-nodes", type=int, required=True)
    parser.add_argument("--threshold", type=int, required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--certificate", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--ca", required=True)
    args = parser.parse_args(argv)

    node = Node(NodeConfig(
        node_id=args.node_id,
        host=args.host,
        port=args.port,
        total_nodes=args.total_nodes,
        threshold=args.threshold,
        tls_identity=TLSIdentity(args.certificate, args.private_key, args.ca),
    ))
    node.register_dkg_handlers()
    node.register_controller_rpc()
    node.start()

    stopped = threading.Event()

    def stop(_signum, _frame):
        stopped.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print(f"NODE_READY {args.node_id} {args.host}:{args.port}", flush=True)
    try:
        stopped.wait()
    finally:
        node.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
