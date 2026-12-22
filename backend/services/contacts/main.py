"""Users, contact requests, and accepted-contact microservice."""

from backend.services.factory import create_service

app = create_service(
    "contacts",
    lambda path: path == "/users"
    or path == "/contacts"
    or path.startswith("/contacts/")
    or path == "/friend-requests"
    or path == "/pins"
    or path.startswith("/pins/")
    or path.startswith("/safety/"),
)
