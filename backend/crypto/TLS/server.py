"""Run a one-client local server for the TLS teaching protocol."""

import socket
from pathlib import Path

from backend.crypto.TLS.tls import server_handshake
from backend.crypto.TLS.credentials import load_server_identity


HOST = "127.0.0.1"
PORT = 5000
IDENTITY_FILE = Path(__file__).resolve().with_name("server_identity.json")


def main():
    if not IDENTITY_FILE.exists():
        raise SystemExit("Run `python -m backend.crypto.TLS.create_identity` first to make the server identity.")
    certificate, private_key = load_server_identity(IDENTITY_FILE)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORT))
        listener.listen(1)
        print(f"Teaching server listening on {HOST}:{PORT}")
        client_socket, address = listener.accept()
        print("Connected:", address)

        with client_socket:
            secure = server_handshake(client_socket, certificate, private_key)
            print(f"Handshake complete using AES-{secure.aes_bits}-GCM. Waiting for messages.")
            while True:
                try:
                    message = secure.receive().decode("utf-8", errors="replace")
                except ConnectionError:
                    break
                print("Client:", message)
                secure.send("Server received: " + message)
        print("Client disconnected.")


if __name__ == "__main__":
    main()
