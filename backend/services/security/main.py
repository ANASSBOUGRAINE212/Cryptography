"""Threat profile and cryptographic policy microservice."""

from typing import Literal

from fastapi import Query

from backend.app.main import _security_profile
from backend.services.factory import create_service

app = create_service("security", lambda path: path.startswith("/security/"))


@app.get("/_internal/profile")
def internal_profile(
    preferred_algorithm: Literal["AES-128", "AES-192", "AES-256"] = Query("AES-128"),
):
    """Internal profile API used by messaging before encrypting new content."""
    return _security_profile(preferred_algorithm)
