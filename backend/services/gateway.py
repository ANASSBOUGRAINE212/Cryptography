"""Public API gateway for the independently running domain services."""

import asyncio
import os

import httpx
import websockets
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response


SERVICE_URLS = {
    "identity": os.environ.get("IDENTITY_SERVICE_URL", "http://127.0.0.1:8101"),
    "contacts": os.environ.get("CONTACTS_SERVICE_URL", "http://127.0.0.1:8102"),
    "messaging": os.environ.get("MESSAGING_SERVICE_URL", "http://127.0.0.1:8103"),
    "security": os.environ.get("SECURITY_SERVICE_URL", "http://127.0.0.1:8104"),
    "monitor": os.environ.get("MONITOR_SERVICE_URL", "http://127.0.0.1:8105"),
}

app = FastAPI(title="CryptoShield API Gateway", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


def _service_for(path: str) -> str | None:
    if path.startswith("/auth/"):
        return "identity"
    if path == "/users" or path == "/contacts" or path.startswith("/contacts/") or path == "/friend-requests":
        return "contacts"
    if path == "/pins" or path.startswith("/pins/") or path.startswith("/safety/"):
        return "contacts"
    if path == "/messages" or path.startswith("/messages/"):
        return "messaging"
    if path == "/groups" or path.startswith("/groups/"):
        return "messaging"
    if path.startswith("/security/"):
        return "security"
    if path == "/monitor" or path.startswith("/monitor/"):
        return "monitor"
    return None


@app.get("/health")
async def health():
    async with httpx.AsyncClient(timeout=2) as client:
        checks = await asyncio.gather(
            *(
                client.get(f"{service_url}/_health")
                for service_url in SERVICE_URLS.values()
            ),
            return_exceptions=True,
        )
    services = {
        name: "ok" if not isinstance(check, Exception) and check.is_success else "unavailable"
        for name, check in zip(SERVICE_URLS, checks)
    }
    status = "ok" if all(value == "ok" for value in services.values()) else "degraded"
    return JSONResponse({"status": status, "service": "cryptoshield-gateway", "services": services})


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"], include_in_schema=False)
async def proxy_http(path: str, request: Request):
    service = _service_for("/" + path)
    if service is None:
        return JSONResponse({"detail": "Route not found"}, status_code=404)
    url = f"{SERVICE_URLS[service]}/{path}"
    if request.url.query:
        url += f"?{request.url.query}"
    headers = {
        key: value
        for key, value in request.headers.items()
        if key.lower() not in {"host", "connection", "content-length", "transfer-encoding"}
    }
    try:
        async with httpx.AsyncClient(timeout=150) as client:
            upstream = await client.request(
                request.method, url, headers=headers, content=await request.body()
            )
        response_headers = {
            key: value
            for key, value in upstream.headers.items()
            if key.lower() not in {"connection", "transfer-encoding", "content-length"}
        }
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=response_headers,
        )
    except httpx.HTTPError as error:
        return JSONResponse(
            {"detail": f"{service.title()} service is unavailable: {error}"},
            status_code=502,
        )


@app.websocket("/ws")
async def proxy_websocket(client_socket: WebSocket):
    upstream_url = f"{SERVICE_URLS['messaging'].replace('http://', 'ws://').replace('https://', 'wss://')}/ws"
    await client_socket.accept()
    try:
        async with websockets.connect(upstream_url, max_size=2 * 1024 * 1024) as service_socket:
            async def client_to_service():
                while True:
                    message = await client_socket.receive()
                    if message["type"] == "websocket.disconnect":
                        break
                    if message.get("text") is not None:
                        await service_socket.send(message["text"])
                    elif message.get("bytes") is not None:
                        await service_socket.send(message["bytes"])

            async def service_to_client():
                async for message in service_socket:
                    if isinstance(message, bytes):
                        await client_socket.send_bytes(message)
                    else:
                        await client_socket.send_text(message)

            tasks = [
                asyncio.create_task(client_to_service()),
                asyncio.create_task(service_to_client()),
            ]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await client_socket.close(code=1011, reason="Messaging service unavailable")
        except RuntimeError:
            pass
