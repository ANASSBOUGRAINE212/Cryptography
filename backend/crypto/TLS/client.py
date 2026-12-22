"""Run a client for the local TLS teaching server."""

import socket
from pathlib import Path

from backend.crypto.TLS.tls import client_handshake
from backend.crypto.TLS.certificates import certificate_fingerprint
from backend.crypto.TLS.credentials import load_trusted_certificate


SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5000
TRUST_FILE = Path(__file__).resolve().with_name("trusted_server_certificate.json")


def main():
    if not TRUST_FILE.exists():
        raise SystemExit("Run `python -m backend.crypto.TLS.create_identity` first to create the client trust file.")
    trusted_certificate = load_trusted_certificate(TRUST_FILE)
    print("Pinned server certificate:", certificate_fingerprint(trusted_certificate))
    print("\nChoose the AES-GCM key size:")
    print("0: AES-128-GCM")
    print("1: AES-192-GCM")
    print("2: AES-256-GCM")
    aes_choices = {"0": 128, "1": 192, "2": 256}
    choice = input("Select a size: ").strip()
    if choice not in aes_choices:
        raise SystemExit("Choose 0, 1, or 2.")
    aes_bits = aes_choices[choice]
    with socket.create_connection((SERVER_HOST, SERVER_PORT)) as connection:
        secure = client_handshake(
            connection, trusted_certificate, expected_server_name="localhost", aes_bits=aes_bits
        )
        print(f"Handshake complete using AES-{secure.aes_bits}-GCM. Type a message, or /quit to exit.")
        while True:
            message = input("You: ")
            if message == "/quit":
                break
            secure.send(message)
            reply = secure.receive().decode("utf-8", errors="replace")
            print(reply)


if __name__ == "__main__":
    main()
