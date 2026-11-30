"""Mutual TLS helpers for node-to-node and controller-to-node transport."""

from dataclasses import dataclass
import ssl
from typing import Any


@dataclass(frozen=True)
class TLSIdentity:
    """PEM identity and trust bundle used by one transport participant."""

    certificate_file: str
    private_key_file: str
    ca_file: str

    def validate(self) -> None:
        if not self.certificate_file or not self.private_key_file or not self.ca_file:
            raise ValueError("Mutual TLS requires a certificate, private key, and CA bundle")

    def server_context(self) -> ssl.SSLContext:
        self.validate()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(self.certificate_file, self.private_key_file)
        context.load_verify_locations(cafile=self.ca_file)
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def client_context(self) -> ssl.SSLContext:
        self.validate()
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False  # Identity is pinned to the certificate CN below.
        context.load_cert_chain(self.certificate_file, self.private_key_file)
        return context


def certificate_common_name(peer_certificate: dict[str, Any]) -> str | None:
    """Return the peer certificate CN without accepting a missing identity."""
    for rdn in peer_certificate.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def require_certificate_identity(peer_certificate: dict[str, Any], expected: str) -> None:
    actual = certificate_common_name(peer_certificate)
    if not actual or actual != expected:
        raise ssl.SSLError(f"Peer certificate identity mismatch (expected {expected})")
