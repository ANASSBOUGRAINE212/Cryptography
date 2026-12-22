"""Compatibility launcher for the cryptography attack-signal demo."""

import runpy


if __name__ == "__main__":
    runpy.run_module("backend.crypto.send_attack_signal", run_name="__main__")
