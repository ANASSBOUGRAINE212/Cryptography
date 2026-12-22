"""Protected web dashboard and crypto activity monitor service."""

from backend.services.factory import create_service

app = create_service("monitor", lambda path: path == "/monitor" or path.startswith("/monitor/"))
