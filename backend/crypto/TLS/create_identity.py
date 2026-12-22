"""Generate a teaching server identity and a certificate to pin on the client."""

from pathlib import Path

from backend.crypto.TLS.certificates import certificate_fingerprint
from backend.crypto.TLS.credentials import create_identity, save_identity


HERE = Path(__file__).resolve().parent
IDENTITY_FILE = HERE / "server_identity.json"
TRUST_FILE = HERE / "trusted_server_certificate.json"


def main():
    identity = create_identity("localhost")
    save_identity(identity, IDENTITY_FILE, TRUST_FILE)
    print("Created the server's private identity file:", IDENTITY_FILE)
    print("Created the client trust file:", TRUST_FILE)
    print("Certificate SHA-256 fingerprint:")
    print(certificate_fingerprint(identity["certificate"]))
    print("Keep server_identity.json private. It contains the RSA private key.")


if __name__ == "__main__":
    main()
