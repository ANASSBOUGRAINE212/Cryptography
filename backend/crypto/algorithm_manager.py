"""AES/raw-RSA hybrid demo. Educational use only."""

import json
import threading
import time
from pathlib import Path

from backend.crypto.RSA.rsa import generate_keys
from backend.crypto.RSA.hybrid_encryption import encrypt_message, decrypt_message

AES_ORDER = ["AES-128", "AES-192", "AES-256"]
active = "AES-128"
active_lock = threading.Lock()
signal_file = Path(__file__).with_name("attack_signal.txt")
public_key, private_key = generate_keys()
signal_file.write_text("0", encoding="utf-8")


def watch_for_attack():
    global active
    while True:
        try:
            signal = signal_file.read_text(encoding="utf-8").strip().lower()
            if signal in ("1", "2", "mild", "severe"):
                signal_file.write_text("0", encoding="utf-8")
                with active_lock:
                    active = AES_ORDER[2 if signal in ("2", "severe") else 1]
                    print(f"\n[ALERT] {signal.title()} threat signal received. Active cipher switched to {active}.")
        except FileNotFoundError:
            signal_file.write_text("0", encoding="utf-8")
        time.sleep(0.25)


def parse_public_key(text):
    if not text.strip():
        return public_key
    data = json.loads(text)
    return int(data["e"]), int(data["n"])


threading.Thread(target=watch_for_attack, daemon=True).start()
print("=" * 62)
print("AES + RAW RSA HYBRID ENCRYPTION")
print("Your public key (share this with senders):")
print(json.dumps({"e": str(public_key[0]), "n": str(public_key[1])}))
print("Your private key stays in memory; decrypt before quitting.")
print("=" * 62)

while True:
    choice = input("\n[e] Encrypt  [d] Decrypt package  [q] Quit: ").strip().lower()

    if choice == "q":
        break

    if choice == "e":
        recipient_text = input("Recipient public-key JSON (blank = your own key): ")
        print("\nChoose a mode:")
        print("0: CBC")
        print("1: GCM")
        print("2: CMAC")
        mode_choice = input("Select a mode: ").strip()
        modes = {"0": "CBC", "1": "GCM", "2": "CMAC"}
        if mode_choice not in modes:
            print("Choose 0, 1, or 2.")
            continue
        mode = modes[mode_choice]
        message_text = input("Message to encrypt: ")
        if message_text == "":
            print("Message is empty; please try again.")
            continue
        try:
            recipient_key = parse_public_key(recipient_text)
            with active_lock:
                algorithm = active
            package = encrypt_message(message_text, recipient_key, algorithm, mode)
            action = "Authenticated" if mode == "CMAC" else "Encrypted"
            print(f"\n{action} with {algorithm} and {mode}. Send this complete JSON package:")
            print(json.dumps(package))
        except (ValueError, KeyError, json.JSONDecodeError) as error:
            print("Could not encrypt message:", error)
        continue

    if choice == "d":
        package_text = input("Paste the complete JSON package: ")
        try:
            plaintext = decrypt_message(package_text, private_key)
            print("\nPackage authentication/integrity check: PASSED")
            print("Decrypted message:", plaintext.decode("utf-8", errors="replace"))
        except (ValueError, KeyError, json.JSONDecodeError) as error:
            print("Could not decrypt package:", error)
        continue

    print("Choose e, d, or q.")
