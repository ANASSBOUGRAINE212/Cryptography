"""Account registration and authentication microservice."""

from backend.services.factory import create_service

app = create_service("identity", lambda path: path.startswith("/auth/"))
