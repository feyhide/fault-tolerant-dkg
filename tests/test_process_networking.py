"""End-to-end separate-process DKG and FROST over mutual TLS."""

import shutil
from pathlib import Path
import os

import pytest

from dkg.key_generation import DistributedKeyGeneration
from nodes.dev_pki import generate_development_pki
from nodes.process_manager import NodeProcessManager
from nodes.rpc_client import NodeRPCClient
from nodes.secure_transport import TLSIdentity
from signatures.final_verification import SignatureVerifier
from signatures.threshold_signing import ThresholdSchnorr


OPENSSL = shutil.which("openssl")
if OPENSSL is None:
    candidate = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    OPENSSL = str(candidate) if candidate.exists() else None


@pytest.mark.skipif(OPENSSL is None, reason="OpenSSL is required to create ephemeral test certificates")
def test_process_dkg_and_frost_use_mutual_tls(tmp_path):
    generate_development_pki(tmp_path, total_nodes=3, days=2)
    ca_cert = tmp_path / "ca.crt"
    controller_identity = TLSIdentity(
        str(tmp_path / "controller.crt"),
        str(tmp_path / "controller.key"),
        str(ca_cert),
    )
    node_identities = {
        node_id: TLSIdentity(
            str(tmp_path / f"node-{node_id}.crt"),
            str(tmp_path / f"node-{node_id}.key"),
            str(ca_cert),
        )
        for node_id in range(1, 4)
    }

    manager = NodeProcessManager(
        total_nodes=3,
        threshold=2,
        controller_identity=controller_identity,
        node_identities=node_identities,
        base_port=18000 + os.getpid() % 5000,
    )
    manager.create_nodes()
    manager.start_all_nodes()
    try:
        manager.setup_peer_connections()
        dkg = DistributedKeyGeneration(manager, threshold=2, total_nodes=3)
        results = dkg.execute_dkg_tcp()
        assert len(results) == 3
        assert len({result.collective_public_key for result in results.values()}) == 1

        # A node certificate cannot impersonate the separate controller role.
        spoofed_controller = NodeRPCClient(
            node_id=2,
            host="127.0.0.1",
            port=manager.nodes[2].config.port,
            tls_identity=node_identities[1],
        )
        with pytest.raises((OSError, RuntimeError)):
            spoofed_controller.call("get_status")

        message = b"separate process FROST integration"
        signer = ThresholdSchnorr(threshold=2, total_nodes=3)
        signature, partials = signer.execute_signing(
            message, manager.nodes, dkg.collective_public_key
        )
        assert len(partials) == 2
        assert SignatureVerifier().verify(signature, message, dkg.collective_public_key)
    finally:
        manager.stop_all_nodes()
