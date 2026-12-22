"""Simple self-signed certificate helpers for the TLS teaching protocol."""

import json

from backend.crypto.RSA.rsa_pss import sign, verify
from backend.crypto.SHA256.sha256 import sha256_bytes


def canonical_json(value):
    """Serialize fields consistently so signatures and fingerprints match."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_self_signed_certificate(server_name, public_key, private_key):
    """Create a small JSON certificate signed by its own RSA private key."""
    public_exponent, modulus = public_key
    certificate = {
        "version": 1,
        "subject": server_name,
        "public_key": {
            "algorithm": "RSA-PSS-SHA256",
            "e": str(public_exponent),
            "n": str(modulus),
        },
    }
    signature = sign(canonical_json(certificate), private_key)
    certificate["signature"] = signature.hex()
    return certificate


def certificate_fingerprint(certificate):
    """Return the SHA-256 fingerprint to compare with a trusted pin."""
    return sha256_bytes(canonical_json(certificate)).hex()


def verify_self_signed_certificate(certificate):
    """Check a certificate's self-signature and return its RSA public key."""
    if not isinstance(certificate, dict) or certificate.get("version") != 1:
        raise ValueError("Unsupported certificate format")
    try:
        fields = {key: value for key, value in certificate.items() if key != "signature"}
        key_info = fields["public_key"]
        if key_info["algorithm"] != "RSA-PSS-SHA256":
            raise ValueError("Certificate uses an unsupported signature algorithm")
        public_key = (int(key_info["e"]), int(key_info["n"]))
        signature = bytes.fromhex(certificate["signature"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Certificate is malformed") from error

    if not verify(canonical_json(fields), signature, public_key):
        raise ValueError("Certificate self-signature is invalid")
    return public_key
