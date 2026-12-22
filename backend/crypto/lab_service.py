"""Small, authenticated demo bridge to this project's handwritten algorithms.

The private RSA key exists only in backend memory. This service is for a
learning screen, not for private chat or production security.
"""

import base64
import json
from functools import lru_cache

from backend.crypto.RSA.hybrid_encryption import decrypt_message, encrypt_message
from backend.crypto.RSA.rsa import generate_keys
from backend.crypto.RSA.rsa_pss import sign, verify


@lru_cache(maxsize=1)
def _demo_keys():
    return generate_keys(2048)


def run_round_trip(message: str, aes_algorithm: str, mode: str) -> dict:
    """Encrypt then decrypt text with the project's AES/RSA code and verify PSS."""
    public_key, private_key = _demo_keys()
    package = encrypt_message(message, public_key, aes_algorithm, mode)

    signed_data = json.dumps(package, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = sign(signed_data, private_key)
    package["rsa_pss_sha256_signature"] = base64.b64encode(signature).decode("ascii")

    supplied_signature = base64.b64decode(package.pop("rsa_pss_sha256_signature"), validate=True)
    signature_valid = verify(signed_data, supplied_signature, public_key)
    package["rsa_pss_sha256_signature"] = base64.b64encode(supplied_signature).decode("ascii")
    if not signature_valid:
        raise ValueError("The RSA-PSS signature did not verify")

    recovered = decrypt_message(package, private_key).decode("utf-8")
    return {
        "package": package,
        "recovered_text": recovered,
        "signature_verified": signature_valid,
        "algorithms": [aes_algorithm, mode, "RSA-2048", "RSA-PSS/SHA-256"],
        "server_processed_plaintext": True,
    }
