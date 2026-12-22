"""Run the CryptoShield services locally without requiring Docker Desktop."""

import os
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SERVICES = [
    ("identity", "backend.services.identity.main:app", 8101),
    ("contacts", "backend.services.contacts.main:app", 8102),
    ("messaging", "backend.services.messaging.main:app", 8103),
    ("security", "backend.services.security.main:app", 8104),
    ("monitor", "backend.services.monitor.main:app", 8105),
    ("gateway", "backend.services.gateway:app", int(os.environ.get("CRYPTOSHIELD_GATEWAY_PORT", "8080"))),
]


def wait_until_ready(name: str, port: int, process: subprocess.Popen) -> None:
    url = f"http://127.0.0.1:{port}/health" if name == "gateway" else f"http://127.0.0.1:{port}/_health"
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{name} stopped during startup (exit {process.returncode})")
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                payload = json.loads(response.read())
                expected_service = "cryptoshield-gateway" if name == "gateway" else name
                if response.status == 200 and payload.get("service") == expected_service:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(0.5)
    raise TimeoutError(f"{name} did not become ready at {url}")


def main() -> int:
    environment = os.environ.copy()
    processes: list[tuple[str, subprocess.Popen]] = []
    return_code = 0
    try:
        for name, application, port in SERVICES:
            command = [
                sys.executable, "-m", "uvicorn", application,
                "--host", "0.0.0.0" if name == "gateway" else "127.0.0.1",
                "--port", str(port), "--log-level", "warning",
            ]
            process = subprocess.Popen(command, cwd=ROOT, env=environment)
            processes.append((name, process))
            wait_until_ready(name, port, process)
            print(f"{name.title()} service ready on port {port}", flush=True)
        print("CryptoShield microservices are running. Press Ctrl+C to stop all services.", flush=True)
        while True:
            for name, process in processes:
                if process.poll() is not None:
                    raise RuntimeError(f"{name} stopped (exit {process.returncode})")
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping CryptoShield services...", flush=True)
    except Exception as error:
        print(f"Could not run all services: {error}", file=sys.stderr, flush=True)
        return_code = 1
    finally:
        for _, process in reversed(processes):
            if process.poll() is None:
                process.terminate()
        for _, process in reversed(processes):
            if process.poll() is None:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
    return return_code


if __name__ == "__main__":
    raise SystemExit(main())
