"""Compatibility launcher for the TLS learning demo menu."""

import runpy


if __name__ == "__main__":
    runpy.run_module("backend.crypto.tls_manager", run_name="__main__")
