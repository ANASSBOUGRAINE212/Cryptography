"""Chat history, encrypted media, and WebSocket notifications service."""

from backend.services.factory import create_service

app = create_service(
    "messaging",
    lambda path: path == "/messages"
    or path.startswith("/messages/")
    or path == "/groups"
    or path.startswith("/groups/")
    or path == "/ws",
)
