"""Menu for running the TLS learning demo without changing algorithm_manager."""

import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
TLS_FOLDER = Path(__file__).resolve().parent / "TLS"
IDENTITY_FILE = TLS_FOLDER / "server_identity.json"
TRUST_FILE = TLS_FOLDER / "trusted_server_certificate.json"


def run_tls_module(module_name):
    """Run one TLS helper module using the same Python interpreter."""
    subprocess.run([sys.executable, "-m", module_name], cwd=PROJECT_ROOT, check=False)


def prepare_demo_identity():
    """Create the local demo identity once, without replacing an existing key."""
    if IDENTITY_FILE.exists() and TRUST_FILE.exists():
        print("TLS demo identity and trusted certificate already exist.")
        return True
    if IDENTITY_FILE.exists() or TRUST_FILE.exists():
        print("Only part of the TLS demo credentials is present; refusing to replace files.")
        print("Restore the matching server_identity.json and trusted_server_certificate.json files.")
        return False

    print("Creating a new RSA key and TLS demo certificate. This may take a little time.")
    run_tls_module("backend.crypto.TLS.create_identity")
    return IDENTITY_FILE.exists() and TRUST_FILE.exists()


def main():
    while True:
        print("\nTLS learning demo")
        print("1: Create the demo identity and trusted certificate")
        print("2: Start the TLS demo server")
        print("3: Connect as a TLS demo client")
        print("q: Quit")
        choice = input("Choose an option: ").strip().lower()

        if choice == "q":
            break
        if choice == "1":
            prepare_demo_identity()
        elif choice == "2":
            if not IDENTITY_FILE.exists():
                print("No server identity found. Creating the local demo identity first.")
                if not prepare_demo_identity():
                    continue
            if IDENTITY_FILE.exists():
                run_tls_module("backend.crypto.TLS.server")
        elif choice == "3":
            if not TRUST_FILE.exists():
                if IDENTITY_FILE.exists():
                    print("No client trust file found. Copy the server's public trusted_server_certificate.json here.")
                    continue
                print("No trusted certificate found. Creating a local demo identity for the local demo.")
                if not prepare_demo_identity():
                    continue
            if TRUST_FILE.exists():
                run_tls_module("backend.crypto.TLS.client")
        else:
            print("Choose 1, 2, 3, or q.")


if __name__ == "__main__":
    main()
