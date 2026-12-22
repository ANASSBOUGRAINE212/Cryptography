#!/usr/bin/env bash
# Launch the TLS learning menu from the project folder.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -m backend.crypto.tls_manager
