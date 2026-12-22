"""Build small FastAPI services from the existing domain route handlers."""

from fastapi import FastAPI

from backend.app import main as domain


def create_service(name: str, owns_path) -> FastAPI:
    """Expose only the routes owned by one service process."""
    service = FastAPI(title=f"CryptoShield {name} service", docs_url=None, redoc_url=None)
    service.router.routes.extend(
        route
        for route in domain.app.router.routes
        if getattr(route, "path", "") not in {
            "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc", "/health"
        }
        and owns_path(getattr(route, "path", ""))
    )

    @service.get("/_health")
    def health():
        return {"status": "ok", "service": name}

    return service
