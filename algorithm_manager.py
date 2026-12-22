"""Compatibility launcher for the existing cryptography demo manager."""

import runpy


if __name__ == "__main__":
    runpy.run_module("backend.crypto.algorithm_manager", run_name="__main__")
