"""Create and load files for the TLS teaching server's pinned certificate."""

import json
from pathlib import Path

from backend.crypto.RSA.rsa import generate_keys
from backend.crypto.TLS.certificates import create_self_signed_certificate


def create_identity(server_name="localhost"):
    """Generate an RSA key pair and its self-signed learning certificate."""
    public_key, private_key = generate_keys()
    certificate = create_self_signed_certificate(server_name, public_key, private_key)
    identity = {
        "certificate": certificate,
        "private_key": {"d": str(private_key[0]), "n": str(private_key[1])},
    }
    return identity


def save_identity(identity, identity_path, trusted_certificate_path):
    """Save server credentials and the public certificate to pin on the client."""
    identity_path = Path(identity_path)
    trusted_certificate_path = Path(trusted_certificate_path)
    identity_path.write_text(json.dumps(identity, indent=2), encoding="utf-8")
    certificate = identity["certificate"]
    trusted_certificate_path.write_text(json.dumps(certificate, indent=2), encoding="utf-8")


def load_server_identity(path):
    """Load the server certificate and its private (d, n) values."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    key_data = data["private_key"]
    return data["certificate"], (int(key_data["d"]), int(key_data["n"]))


def load_trusted_certificate(path):
    """Load the certificate whose fingerprint the client trusts."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
