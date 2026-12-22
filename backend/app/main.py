"""Shared route handlers and storage for the CryptoShield learning services."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, Header, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
import httpx

from backend.crypto.RSA.hybrid_encryption import (
    decrypt_attachment,
    decrypt_message,
    encrypt_attachment,
    encrypt_message,
)
from backend.crypto.RSA.rsa import generate_keys
from backend.crypto.RSA.rsa_pss import sign as rsa_pss_sign, verify as rsa_pss_verify
from backend.crypto.SHA256.sha256 import sha256_bytes
from backend.crypto.TLS.certificates import certificate_fingerprint, verify_self_signed_certificate


APP_DIR = Path(__file__).resolve().parent
DATABASE_PATH = Path(os.environ.get("CRYPTOSHIELD_DB", APP_DIR / "cryptoshield.sqlite3"))
TOKEN_SECRET = os.environ.get(
    "CRYPTOSHIELD_TOKEN_SECRET", "local-development-secret-change-before-deploy"
).encode("utf-8")
PBKDF2_ROUNDS = 310_000
TOKEN_LIFETIME_SECONDS = 12 * 60 * 60
USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,24}$")
MONITOR_PASSWORD = os.environ.get("CRYPTOSHIELD_MONITOR_PASSWORD", "")
MONITOR_PAGE = APP_DIR / "static" / "monitor.html"
ATTACK_SIGNAL_PATH = Path(os.environ.get(
    "CRYPTOSHIELD_ATTACK_SIGNAL", APP_DIR.parent / "crypto" / "attack_signal.txt"
))
SECURITY_SERVICE_URL = os.environ.get("SECURITY_SERVICE_URL", "http://127.0.0.1:8104")


app = FastAPI(
    title="CryptoShield API",
    description="Development API for CryptoShield encrypted messaging.",
    version="0.2.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Development default; restrict to app origins when deployed.
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=10, max_length=256)


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=1, max_length=256)


class ChatSendRequest(BaseModel):
    recipient: str = Field(min_length=3, max_length=24)
    message: str = Field(min_length=1, max_length=2000)
    aes_algorithm: Literal["AES-128", "AES-192", "AES-256"] = "AES-128"
    mode: Literal["CBC", "CBC-CMAC", "GCM"] = "CBC"


class ContactRequest(BaseModel):
    recipient: str = Field(min_length=3, max_length=24)


class ThreatSignalRequest(BaseModel):
    severity: Literal["normal", "mild", "severe"]


class EditMessageRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class GroupCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    members: list[str] = Field(min_length=1, max_length=24)


class GroupMemberRequest(BaseModel):
    username: str = Field(min_length=3, max_length=24)


class UserReportRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def _connect_db():
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _initialize_db():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                password_salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                x25519_public_key TEXT NOT NULL,
                ed25519_public_key TEXT NOT NULL,
                rsa_public_e TEXT,
                rsa_public_n TEXT,
                rsa_private_d TEXT,
                rsa_private_n TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                sender TEXT NOT NULL REFERENCES users(username),
                recipient TEXT NOT NULL REFERENCES users(username),
                envelope_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS messages_pair_time
                ON messages(sender, recipient, created_at);
            CREATE INDEX IF NOT EXISTS messages_recipient_time
                ON messages(recipient, created_at);
            CREATE TABLE IF NOT EXISTS friendships (
                user_a TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                user_b TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                requested_by TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                status TEXT NOT NULL CHECK(status IN ('pending', 'accepted')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(user_a, user_b),
                CHECK(user_a < user_b)
            );
            CREATE TABLE IF NOT EXISTS message_receipts (
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                status TEXT NOT NULL CHECK(status IN ('delivered', 'read')),
                updated_at TEXT NOT NULL,
                PRIMARY KEY(message_id, username)
            );
            CREATE TABLE IF NOT EXISTS message_edits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                envelope_json TEXT NOT NULL,
                edited_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS chat_pins (
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                peer_username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(username, peer_username)
            );
            CREATE TABLE IF NOT EXISTS blocked_users (
                blocker TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                blocked TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(blocker, blocked),
                CHECK(blocker != blocked)
            );
            CREATE TABLE IF NOT EXISTS user_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                reported TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS groups (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                owner TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS group_members (
                group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
                username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
                role TEXT NOT NULL CHECK(role IN ('admin', 'member')),
                joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(group_id, username)
            );
            CREATE TABLE IF NOT EXISTS presence (
                username TEXT PRIMARY KEY REFERENCES users(username) ON DELETE CASCADE,
                online INTEGER NOT NULL DEFAULT 0,
                last_seen TEXT NOT NULL
            );
            """
        )
        message_columns = {row["name"] for row in db.execute("PRAGMA table_info(messages)")}
        for column, definition in (
            ("edited_at", "TEXT"),
            ("deleted_at", "TEXT"),
            ("group_id", "TEXT"),
            ("group_message_id", "TEXT"),
        ):
            if column not in message_columns:
                db.execute(f"ALTER TABLE messages ADD COLUMN {column} {definition}")
        existing_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        for column in ("rsa_public_e", "rsa_public_n", "rsa_private_d", "rsa_private_n"):
            if column not in existing_columns:
                db.execute(f"ALTER TABLE users ADD COLUMN {column} TEXT")


_initialize_db()


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _issue_token(username: str) -> str:
    expires_at = int(time.time()) + TOKEN_LIFETIME_SECONDS
    payload = _b64url(f"{username}|{expires_at}".encode("utf-8"))
    signature = hmac.new(TOKEN_SECRET, payload.encode("ascii"), hashlib.sha256).digest()
    return payload + "." + _b64url(signature)


def _username_from_token(token: str) -> str:
    try:
        payload, supplied_signature = token.split(".", 1)
        expected_signature = _b64url(
            hmac.new(TOKEN_SECRET, payload.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise ValueError("Bad token signature")
        padded_payload = payload + "=" * (-len(payload) % 4)
        username, expiry_text = base64.urlsafe_b64decode(padded_payload).decode("utf-8").split("|", 1)
        if int(expiry_text) <= int(time.time()):
            raise ValueError("Expired token")
    except (ValueError, TypeError, UnicodeDecodeError) as error:
        raise HTTPException(status_code=401, detail="Invalid or expired session") from error

    with _connect_db() as db:
        user = db.execute("SELECT username FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="Account no longer exists")
    return user["username"]


def _http_user(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Sign in to continue")
    return _username_from_token(authorization[7:].strip())


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_recent(timestamp: str) -> bool:
    try:
        last_seen = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        return datetime.now(timezone.utc) - last_seen < timedelta(seconds=45)
    except (TypeError, ValueError):
        return False


def _rsa_keys_for(username: str):
    """Load this account's server-side educational RSA key pair."""
    with _connect_db() as db:
        row = db.execute(
            "SELECT rsa_public_e, rsa_public_n, rsa_private_d, rsa_private_n "
            "FROM users WHERE username = ? COLLATE NOCASE", (username,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="User not found")
        if row["rsa_public_e"] is None or row["rsa_private_d"] is None:
            public_key, private_key = generate_keys(2048)
            db.execute(
                "UPDATE users SET rsa_public_e=?, rsa_public_n=?, rsa_private_d=?, rsa_private_n=? "
                "WHERE username=? COLLATE NOCASE",
                (str(public_key[0]), str(public_key[1]), str(private_key[0]), str(private_key[1]), username),
            )
            return public_key, private_key
    return (int(row["rsa_public_e"]), int(row["rsa_public_n"])), (
        int(row["rsa_private_d"]), int(row["rsa_private_n"])
    )


def _verify_signature(envelope: dict):
    """Verify the sender's RSA-PSS signature over the complete stored envelope."""
    sender = envelope["sender"]
    sender_public, _ = _rsa_keys_for(sender)
    signature_text = envelope.get("signature", "")
    signed_package = dict(envelope)
    signed_package.pop("signature", None)
    message_bytes = json.dumps(signed_package, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signature = base64.b64decode(signature_text, validate=True)
    if not rsa_pss_verify(message_bytes, signature, sender_public):
        raise ValueError("RSA-PSS signature verification failed")
    return signed_package


def _verify_and_decrypt_bytes(envelope: dict, recipient: str):
    """Verify sender RSA-PSS and decrypt with recipient's server-held RSA key."""
    _verify_signature(envelope)
    _, recipient_private = _rsa_keys_for(recipient)
    package = dict(envelope)
    package.pop("signature", None)
    return decrypt_message(package, recipient_private)


def _verify_and_decrypt_attachment(envelope: dict, recipient: str):
    """Verify the signed envelope, then decrypt large media with native AES."""
    _verify_signature(envelope)
    _, recipient_private = _rsa_keys_for(recipient)
    package = dict(envelope)
    package.pop("signature", None)
    return decrypt_attachment(package, recipient_private)


def _verify_and_decrypt(envelope: dict, recipient: str):
    return _verify_and_decrypt_bytes(envelope, recipient).decode("utf-8")


def _contact_pair(first: str, second: str):
    return tuple(sorted((first.lower(), second.lower())))


def _require_contact(first: str, second: str):
    user_a, user_b = _contact_pair(first, second)
    with _connect_db() as db:
        blocked = db.execute(
            "SELECT 1 FROM blocked_users WHERE (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE) "
            "OR (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE)",
            (first, second, second, first),
        ).fetchone()
        if blocked:
            raise HTTPException(status_code=403, detail="Messaging is unavailable for this contact")
        row = db.execute(
            "SELECT status FROM friendships WHERE user_a = ? COLLATE NOCASE AND user_b = ? COLLATE NOCASE",
            (user_a, user_b),
        ).fetchone()
    if row is None or row["status"] != "accepted":
        raise HTTPException(status_code=403, detail="Add each other as contacts before chatting")


def _security_profile(preferred_algorithm: str = "AES-128"):
    try:
        signal = ATTACK_SIGNAL_PATH.read_text(encoding="utf-8").strip().lower()
    except FileNotFoundError:
        signal = "0"

    if signal in ("2", "severe"):
        return {
            "severity": "severe",
            "label": "High threat",
            "aes_algorithm": "AES-256",
            "mode": "GCM",
            "explanation": "AES-256-GCM encrypts and authenticates each message or attachment.",
        }
    if signal in ("1", "mild"):
        return {
            "severity": "mild",
            "label": "Elevated threat",
            "aes_algorithm": "AES-192",
            "mode": "CBC-CMAC",
            "explanation": "AES-192-CBC encrypts; a separate derived AES-CMAC key authenticates the IV and ciphertext.",
        }
    if preferred_algorithm not in ("AES-128", "AES-192", "AES-256"):
        preferred_algorithm = "AES-128"
    return {
        "severity": "normal",
        "label": "Normal",
        "aes_algorithm": preferred_algorithm,
        "mode": "CBC",
        "explanation": "AES-CBC encrypts; the sender's RSA-PSS signature protects the stored envelope.",
    }


async def _security_profile_from_service(preferred_algorithm: str):
    """Ask the security microservice which profile new content should use."""
    async with httpx.AsyncClient(timeout=5) as client:
        response = await client.get(
            f"{SECURITY_SERVICE_URL}/_internal/profile",
            params={"preferred_algorithm": preferred_algorithm},
        )
        response.raise_for_status()
        return response.json()


def _require_monitor(authorization: str | None):
    """Protect the admin monitor with a password separate from chat accounts."""
    challenge = {"WWW-Authenticate": 'Basic realm="CryptoShield Monitor"'}
    if not MONITOR_PASSWORD:
        raise HTTPException(status_code=503, detail="Set CRYPTOSHIELD_MONITOR_PASSWORD to enable the monitor")
    if not authorization or not authorization.startswith("Basic "):
        raise HTTPException(status_code=401, detail="Monitor login required", headers=challenge)
    try:
        credentials = base64.b64decode(authorization[6:], validate=True).decode("utf-8")
        username, password = credentials.split(":", 1)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=401, detail="Invalid monitor login", headers=challenge)
    if username != "admin" or not secrets.compare_digest(password, MONITOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid monitor login", headers=challenge)


def _new_account(username: str, password: str):
    username = username.strip().lower()
    if not USERNAME_PATTERN.fullmatch(username):
        raise HTTPException(
            status_code=422,
            detail="Username must be 3-24 letters, numbers, dots, dashes or underscores",
        )
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    rsa_public, rsa_private = generate_keys(2048)
    try:
        with _connect_db() as db:
            db.execute(
                "INSERT INTO users(username, password_salt, password_hash, x25519_public_key, ed25519_public_key, "
                "rsa_public_e, rsa_public_n, rsa_private_d, rsa_private_n) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (username, salt, password_hash, "", "",
                 str(rsa_public[0]), str(rsa_public[1]), str(rsa_private[0]), str(rsa_private[1])),
            )
    except sqlite3.IntegrityError as error:
        raise HTTPException(status_code=409, detail="That username is already registered") from error
    return username


def _login(username: str, password: str) -> str:
    with _connect_db() as db:
        user = db.execute(
            "SELECT username, password_salt, password_hash FROM users WHERE username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="Username or password is incorrect")
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), user["password_salt"], PBKDF2_ROUNDS
    )
    if not hmac.compare_digest(candidate, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Username or password is incorrect")
    return user["username"]


class ConnectionRegistry:
    """Track live WebSocket connections for local message notifications."""

    def __init__(self):
        self.connections: dict[str, set[WebSocket]] = {}

    async def connect(self, username: str, websocket: WebSocket):
        was_offline = not self.connections.get(username)
        self.connections.setdefault(username, set()).add(websocket)
        with _connect_db() as db:
            db.execute(
                "INSERT INTO presence(username, online, last_seen) VALUES (?, 1, ?) "
                "ON CONFLICT(username) DO UPDATE SET online = 1, last_seen = excluded.last_seen",
                (username, _utc_now()),
            )
        if was_offline:
            await self.notify_contacts(username, {"type": "presence", "username": username, "online": True})

    async def disconnect(self, username: str, websocket: WebSocket):
        user_connections = self.connections.get(username)
        if user_connections is not None:
            user_connections.discard(websocket)
            if not user_connections:
                self.connections.pop(username, None)
                with _connect_db() as db:
                    db.execute(
                        "INSERT INTO presence(username, online, last_seen) VALUES (?, 0, ?) "
                        "ON CONFLICT(username) DO UPDATE SET online = 0, last_seen = excluded.last_seen",
                        (username, _utc_now()),
                    )
                await self.notify_contacts(
                    username, {"type": "presence", "username": username, "online": False}
                )

    async def notify_contacts(self, username: str, event: dict):
        user_a = username.lower()
        with _connect_db() as db:
            rows = db.execute(
                "SELECT user_a, user_b FROM friendships WHERE status = 'accepted' "
                "AND (user_a = ? COLLATE NOCASE OR user_b = ? COLLATE NOCASE)",
                (username, username),
            ).fetchall()
        recipients = [row["user_b"] if row["user_a"].lower() == user_a else row["user_a"] for row in rows]
        for recipient in recipients:
            with _connect_db() as db:
                blocked = db.execute(
                    "SELECT 1 FROM blocked_users WHERE (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE) "
                    "OR (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE)",
                    (username, recipient, recipient, username),
                ).fetchone()
            if blocked:
                continue
            for socket in list(self.connections.get(recipient, ())):
                try:
                    await socket.send_json(event)
                except Exception:
                    await self.disconnect(recipient, socket)

    async def send_to_user(self, username: str, event: dict):
        for socket in list(self.connections.get(username, ())):
            try:
                await socket.send_json(event)
            except Exception:
                await self.disconnect(username, socket)

    async def notify(self, username: str, message_id: str, sender: str, group_id: str | None = None):
        for websocket in list(self.connections.get(username, ())):
            try:
                event = {"type": "new_message", "id": message_id, "sender": sender}
                if group_id:
                    event["group_id"] = group_id
                await websocket.send_json(event)
            except Exception:
                await self.disconnect(username, websocket)


connections = ConnectionRegistry()


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "cryptoshield-backend"}


@app.get("/monitor")
def monitor_page(authorization: str | None = Header(default=None)):
    _require_monitor(authorization)
    return FileResponse(MONITOR_PAGE, media_type="text/html")


@app.get("/monitor/api/state")
def monitor_state(authorization: str | None = Header(default=None)):
    _require_monitor(authorization)
    with _connect_db() as db:
        user_rows = db.execute(
            "SELECT username, created_at "
            "FROM users ORDER BY username COLLATE NOCASE"
        ).fetchall()
        message_rows = db.execute(
            "SELECT envelope_json FROM messages ORDER BY rowid DESC LIMIT 100"
        ).fetchall()
        group_rows = db.execute(
            "SELECT g.id, g.name, g.owner, g.created_at, "
            "COUNT(m.username) AS member_count, "
            "GROUP_CONCAT(m.username, ', ') AS members "
            "FROM groups g LEFT JOIN group_members m ON m.group_id = g.id "
            "GROUP BY g.id ORDER BY g.created_at DESC LIMIT 100"
        ).fetchall()

    users = []
    for row in user_rows:
        rsa_public, rsa_private = _rsa_keys_for(row["username"])
        rsa_fingerprint = sha256_bytes(f"{rsa_public[0]}:{rsa_public[1]}".encode("ascii")).hex()
        users.append({
            "username": row["username"],
            "created_at": row["created_at"],
            "rsa_public_e": str(rsa_public[0]),
            "rsa_public_n": str(rsa_public[1]),
            "rsa_fingerprint": rsa_fingerprint,
            "rsa_key_bits": rsa_public[1].bit_length(),
            "private_key_location": "backend database; used internally only",
            "private_key_loaded": rsa_private is not None,
            "online": bool(connections.connections.get(row["username"])),
        })

    messages = []
    for row in message_rows:
        envelope = json.loads(row["envelope_json"])
        try:
            ciphertext = bytes.fromhex(envelope.get("ciphertext", ""))
        except ValueError:
            ciphertext = b""
        envelope["ciphertext_bytes"] = len(ciphertext)
        envelope["ciphertext_sha256"] = sha256_bytes(ciphertext).hex()
        if envelope.get("kind") == "attachment":
            envelope.pop("ciphertext", None)
            envelope.pop("message", None)
        messages.append(envelope)

    return {
        "users": users,
        "messages": messages,
        "groups": [dict(row) for row in group_rows],
        "message_limit": 100,
    }


@app.get("/monitor/api/messages/{message_id}")
def monitor_message_detail(message_id: str, authorization: str | None = Header(default=None)):
    _require_monitor(authorization)
    with _connect_db() as db:
        row = db.execute("SELECT envelope_json FROM messages WHERE id = ?", (message_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Message not found")
    envelope = json.loads(row["envelope_json"])
    try:
        if envelope.get("kind") == "attachment":
            _verify_and_decrypt_bytes(envelope, envelope["recipient"])
            envelope["plaintext"] = f"[Attachment: {envelope.get('attachment', {}).get('filename', 'file')}]"
        else:
            envelope["plaintext"] = _verify_and_decrypt(envelope, envelope["recipient"])
        envelope["signature_verified"] = True
    except (ValueError, KeyError, TypeError) as error:
        envelope["plaintext"] = f"Unable to verify/decrypt: {error}"
        envelope["signature_verified"] = False
    return envelope


@app.get("/security/status")
def security_status(
    aes_bits: int = Query(default=128),
    authorization: str | None = Header(default=None),
):
    _http_user(authorization)
    if aes_bits not in (128, 192, 256):
        raise HTTPException(status_code=422, detail="AES key size must be 128, 192, or 256 bits")
    return _security_profile(f"AES-{aes_bits}")


@app.get("/security/certificate")
def tls_server_certificate(authorization: str | None = Header(default=None)):
    _http_user(authorization)
    certificate_path = APP_DIR.parent / "crypto" / "TLS" / "trusted_server_certificate.json"
    try:
        certificate = json.loads(certificate_path.read_text(encoding="utf-8"))
        verify_self_signed_certificate(certificate)
    except FileNotFoundError as error:
        raise HTTPException(status_code=404, detail="No TLS server certificate is configured") from error
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        raise HTTPException(status_code=500, detail="The TLS server certificate is invalid") from error
    return {
        "subject": certificate.get("subject", "Unknown"),
        "algorithm": certificate.get("public_key", {}).get("algorithm", "unknown"),
        "fingerprint": certificate_fingerprint(certificate),
        "self_signature_valid": True,
    }


@app.post("/security/threat")
def set_threat_signal(
    request: ThreatSignalRequest,
    authorization: str | None = Header(default=None),
):
    _http_user(authorization)
    signal = {"normal": "0", "mild": "1", "severe": "2"}[request.severity]
    ATTACK_SIGNAL_PATH.parent.mkdir(parents=True, exist_ok=True)
    ATTACK_SIGNAL_PATH.write_text(signal, encoding="utf-8")
    return _security_profile()


@app.post("/auth/register")
def register(request: RegisterRequest):
    username = _new_account(
        request.username,
        request.password,
    )
    with _connect_db() as db:
        user = db.execute("SELECT rsa_public_e, rsa_public_n "
                          "FROM users WHERE username = ?", (username,)).fetchone()
    return {
        "username": username,
        "token": _issue_token(username),
        "rsa_public_e": user["rsa_public_e"],
        "rsa_public_n": user["rsa_public_n"],
    }


@app.post("/auth/login")
def login(request: LoginRequest):
    username = _login(request.username, request.password)
    with _connect_db() as db:
        user = db.execute("SELECT rsa_public_e, rsa_public_n "
                          "FROM users WHERE username = ?", (username,)).fetchone()
    if user["rsa_public_e"] is None:
        public_key, _ = _rsa_keys_for(username)
        rsa_public_e, rsa_public_n = str(public_key[0]), str(public_key[1])
    else:
        rsa_public_e, rsa_public_n = user["rsa_public_e"], user["rsa_public_n"]
    return {
        "username": username,
        "token": _issue_token(username),
        "rsa_public_e": rsa_public_e,
        "rsa_public_n": rsa_public_n,
    }


@app.get("/users")
def list_users(authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        users = db.execute(
            "SELECT u.username, u.rsa_public_e, u.rsa_public_n, f.status, f.requested_by "
            "FROM users u LEFT JOIN friendships f ON "
            "(f.user_a = u.username COLLATE NOCASE AND f.user_b = ? COLLATE NOCASE) OR "
            "(f.user_b = u.username COLLATE NOCASE AND f.user_a = ? COLLATE NOCASE) "
            "WHERE u.username != ? COLLATE NOCASE ORDER BY u.username COLLATE NOCASE",
            (current_user, current_user, current_user),
        ).fetchall()
    result = []
    for row in users:
        public_key, _ = _rsa_keys_for(row["username"])
        relation = row["status"] or "none"
        if relation == "pending":
            relation = "incoming" if row["requested_by"].lower() != current_user.lower() else "outgoing"
        with _connect_db() as db:
            presence = db.execute(
                "SELECT online, last_seen FROM presence WHERE username = ? COLLATE NOCASE",
                (row["username"],),
            ).fetchone()
            pinned = db.execute(
                "SELECT 1 FROM chat_pins WHERE username = ? COLLATE NOCASE AND peer_username = ? COLLATE NOCASE",
                (current_user, row["username"]),
            ).fetchone() is not None
            blocked = db.execute(
                "SELECT 1 FROM blocked_users WHERE (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE) "
                "OR (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE)",
                (current_user, row["username"], row["username"], current_user),
            ).fetchone() is not None
        if blocked:
            continue
        online = bool(presence and presence["online"] and _is_recent(presence["last_seen"]))
        result.append({"username": row["username"], "rsa_public_e": str(public_key[0]),
                       "rsa_public_n": str(public_key[1]), "status": relation,
                       "online": online, "pinned": pinned})
    return result


@app.get("/contacts")
def list_contacts(authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        rows = db.execute(
            "SELECT user_a, user_b, requested_by, status FROM friendships "
            "WHERE user_a = ? COLLATE NOCASE OR user_b = ? COLLATE NOCASE",
            (current_user, current_user),
        ).fetchall()
    friends, incoming, outgoing = [], [], []
    for row in rows:
        other = row["user_b"] if row["user_a"].lower() == current_user.lower() else row["user_a"]
        if row["status"] == "accepted":
            friends.append(other)
        elif row["requested_by"].lower() == current_user.lower():
            outgoing.append(other)
        else:
            incoming.append(other)
    return {"friends": friends, "incoming": incoming, "outgoing": outgoing}


@app.get("/pins")
def list_pinned_chats(authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    with _connect_db() as db:
        rows = db.execute(
            "SELECT peer_username FROM chat_pins WHERE username = ? COLLATE NOCASE ORDER BY created_at DESC",
            (username,),
        ).fetchall()
    return {"items": [row["peer_username"] for row in rows]}


@app.post("/pins/{peer_username}")
def pin_chat(peer_username: str, authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    _require_contact(username, peer_username)
    with _connect_db() as db:
        db.execute("INSERT OR IGNORE INTO chat_pins(username, peer_username) VALUES (?, ?)", (username, peer_username))
    return {"status": "pinned", "username": peer_username}


@app.delete("/pins/{peer_username}")
def unpin_chat(peer_username: str, authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    with _connect_db() as db:
        db.execute("DELETE FROM chat_pins WHERE username = ? COLLATE NOCASE AND peer_username = ? COLLATE NOCASE",
                   (username, peer_username))
    return {"status": "unpinned", "username": peer_username}


@app.get("/contacts/{username}/keys")
def contact_keys(username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    _require_contact(current_user, username)
    public_key, _ = _rsa_keys_for(username)
    fingerprint = sha256_bytes(f"{public_key[0]}:{public_key[1]}".encode("ascii")).hex()
    return {"username": username, "algorithm": "RSA-2048", "signature_algorithm": "RSA-PSS-SHA256",
            "public_exponent": str(public_key[0]), "public_modulus": str(public_key[1]),
            "fingerprint": fingerprint}


@app.get("/safety/blocked")
def blocked_users(authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        rows = db.execute("SELECT blocked FROM blocked_users WHERE blocker = ? COLLATE NOCASE ORDER BY created_at DESC",
                          (current_user,)).fetchall()
    return {"items": [row["blocked"] for row in rows]}


@app.post("/safety/block/{username}")
def block_user(username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    username = username.strip().lower()
    if username == current_user.lower():
        raise HTTPException(status_code=422, detail="You cannot block yourself")
    with _connect_db() as db:
        if db.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="User not found")
        # Keep existing friendship and pin records so an unblock can restore the relationship.
        db.execute("INSERT OR IGNORE INTO blocked_users(blocker, blocked) VALUES (?, ?)", (current_user, username))
    return {"status": "blocked", "username": username}


@app.delete("/safety/block/{username}")
def unblock_user(username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        db.execute("DELETE FROM blocked_users WHERE blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE",
                   (current_user, username))
    return {"status": "unblocked", "username": username}


@app.post("/safety/report/{username}", status_code=201)
def report_user(username: str, request: UserReportRequest,
                authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    username = username.strip().lower()
    if username == current_user.lower():
        raise HTTPException(status_code=422, detail="You cannot report yourself")
    with _connect_db() as db:
        if db.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone() is None:
            raise HTTPException(status_code=404, detail="User not found")
        db.execute("INSERT INTO user_reports(reporter, reported, reason) VALUES (?, ?, ?)",
                   (current_user, username, request.reason.strip()))
    return {"status": "reported"}


@app.post("/friend-requests", status_code=201)
def send_friend_request(request: ContactRequest, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    recipient = request.recipient.strip().lower()
    if not USERNAME_PATTERN.fullmatch(recipient) or recipient == current_user.lower():
        raise HTTPException(status_code=422, detail="Choose a valid username other than your own")
    user_a, user_b = _contact_pair(current_user, recipient)
    with _connect_db() as db:
        if db.execute(
            "SELECT 1 FROM blocked_users WHERE (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE) "
            "OR (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE)",
            (current_user, recipient, recipient, current_user),
        ).fetchone():
            raise HTTPException(status_code=403, detail="A contact request cannot be sent for this account")
        exists = db.execute("SELECT username FROM users WHERE username = ? COLLATE NOCASE", (recipient,)).fetchone()
        if exists is None:
            raise HTTPException(status_code=404, detail="That account was not found")
        current = db.execute(
            "SELECT status, requested_by FROM friendships WHERE user_a = ? COLLATE NOCASE AND user_b = ? COLLATE NOCASE",
            (user_a, user_b),
        ).fetchone()
        if current and current["status"] == "accepted":
            raise HTTPException(status_code=409, detail="You are already contacts")
        if current and current["requested_by"].lower() != current_user.lower():
            raise HTTPException(status_code=409, detail="They already sent you a request; accept it from Contacts")
        if current:
            raise HTTPException(status_code=409, detail="Friend request already sent")
        db.execute(
            "INSERT INTO friendships(user_a, user_b, requested_by, status) VALUES (?, ?, ?, 'pending')",
            (user_a, user_b, current_user),
        )
    return {"status": "pending", "recipient": recipient}


@app.post("/contacts/{username}/accept")
def accept_friend_request(username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    user_a, user_b = _contact_pair(current_user, username)
    with _connect_db() as db:
        row = db.execute(
            "SELECT requested_by, status FROM friendships WHERE user_a = ? COLLATE NOCASE AND user_b = ? COLLATE NOCASE",
            (user_a, user_b),
        ).fetchone()
        if row is None or row["status"] != "pending" or row["requested_by"].lower() == current_user.lower():
            raise HTTPException(status_code=404, detail="Incoming friend request not found")
        db.execute(
            "UPDATE friendships SET status = 'accepted' WHERE user_a = ? COLLATE NOCASE AND user_b = ? COLLATE NOCASE",
            (user_a, user_b),
        )
    return {"status": "accepted", "username": username}


@app.delete("/contacts/{username}")
def remove_contact(username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    user_a, user_b = _contact_pair(current_user, username)
    with _connect_db() as db:
        result = db.execute(
            "DELETE FROM friendships WHERE user_a = ? COLLATE NOCASE AND user_b = ? COLLATE NOCASE",
            (user_a, user_b),
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Contact or request not found")
    return {"status": "removed"}


@app.get("/messages/search")
def search_messages(q: str = Query(min_length=2, max_length=100),
                   authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    term = q.casefold()
    with _connect_db() as db:
        rows = db.execute(
            "SELECT * FROM messages WHERE (sender = ? COLLATE NOCASE OR recipient = ? COLLATE NOCASE) "
            "AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1000",
            (current_user, current_user),
        ).fetchall()
    results = []
    seen = set()
    for row in rows:
        envelope = json.loads(row["envelope_json"])
        if envelope.get("kind") == "attachment" or envelope.get("deleted"):
            continue
        if row["group_id"]:
            try:
                _require_group_member(row["group_id"], current_user)
            except HTTPException:
                continue
            conversation = envelope.get("group_name", "Group")
            unique_id = row["group_message_id"] or row["id"]
        else:
            peer = row["recipient"] if row["sender"].lower() == current_user.lower() else row["sender"]
            try:
                _require_contact(current_user, peer)
            except HTTPException:
                continue
            conversation = peer
            unique_id = row["id"]
        if unique_id in seen:
            continue
        try:
            plaintext = _verify_and_decrypt(envelope, envelope["recipient"])
        except (ValueError, KeyError, TypeError):
            continue
        if term not in plaintext.casefold():
            continue
        seen.add(unique_id)
        results.append({"id": row["id"], "group_id": row["group_id"],
                        "conversation": conversation, "sender": row["sender"],
                        "created_at": row["created_at"], "message": plaintext})
    return {"items": results}


@app.get("/messages/{peer_username}")
def get_messages(peer_username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    _require_contact(current_user, peer_username)
    with _connect_db() as db:
        peer = db.execute("SELECT username FROM users WHERE username = ? COLLATE NOCASE", (peer_username,)).fetchone()
        if peer is None:
            raise HTTPException(status_code=404, detail="User not found")
        messages = db.execute(
            "SELECT envelope_json FROM messages "
            "WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)) "
            "AND group_id IS NULL "
            "ORDER BY created_at, rowid",
            (current_user, peer["username"], peer["username"], current_user),
        ).fetchall()
        now = _utc_now()
        db.execute(
            "INSERT INTO message_receipts(message_id, username, status, updated_at) "
            "SELECT id, ?, 'delivered', ? FROM messages WHERE sender = ? COLLATE NOCASE "
            "AND recipient = ? COLLATE NOCASE AND group_id IS NULL AND deleted_at IS NULL "
            "ON CONFLICT(message_id, username) DO UPDATE SET "
            "status = CASE WHEN message_receipts.status = 'read' THEN 'read' ELSE 'delivered' END, "
            "updated_at = excluded.updated_at",
            (current_user, now, peer["username"], current_user),
        )
    output = []
    for row in messages:
        envelope = json.loads(row["envelope_json"])
        if envelope.get("deleted"):
            envelope.update({"plaintext": "This message was deleted", "signature_verified": True})
            output.append(envelope)
            continue
        try:
            if envelope.get("kind") == "attachment":
                _verify_signature(envelope)
                envelope = {
                    key: envelope[key]
                    for key in ("id", "sender", "recipient", "created_at", "signature_algorithm",
                                "kind", "attachment", "aes_algorithm", "mode")
                    if key in envelope
                }
                envelope["plaintext"] = ""
            else:
                envelope["plaintext"] = _verify_and_decrypt(envelope, envelope["recipient"])
            envelope["signature_verified"] = True
        except (ValueError, KeyError, TypeError) as error:
            envelope["plaintext"] = f"Could not verify or decrypt message: {error}"
            envelope["signature_verified"] = False
        with _connect_db() as db:
            receipt = db.execute(
                "SELECT status FROM message_receipts WHERE message_id = ? AND username = ? COLLATE NOCASE",
                (envelope["id"], envelope["recipient"]),
            ).fetchone()
            edits = db.execute("SELECT COUNT(*) AS count FROM message_edits WHERE message_id = ?",
                               (envelope["id"],)).fetchone()["count"]
        envelope["delivery_status"] = receipt["status"] if receipt else "sent"
        envelope["edit_count"] = edits
        if envelope.get("edited_at"):
            envelope["edited"] = True
        output.append(envelope)
    return output


@app.post("/messages/read/{peer_username}")
async def mark_messages_read(peer_username: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    _require_contact(current_user, peer_username)
    with _connect_db() as db:
        message_ids = [row["id"] for row in db.execute(
            "SELECT m.id FROM messages m LEFT JOIN message_receipts r "
            "ON r.message_id = m.id AND r.username = ? COLLATE NOCASE "
            "WHERE m.sender = ? COLLATE NOCASE AND m.recipient = ? COLLATE NOCASE "
            "AND m.group_id IS NULL AND m.deleted_at IS NULL AND (r.status IS NULL OR r.status != 'read')",
            (current_user, peer_username, current_user),
        ).fetchall()]
        now = _utc_now()
        db.executemany(
            "INSERT INTO message_receipts(message_id, username, status, updated_at) VALUES (?, ?, 'read', ?) "
            "ON CONFLICT(message_id, username) DO UPDATE SET status = 'read', updated_at = excluded.updated_at",
            [(message_id, current_user, now) for message_id in message_ids],
        )
    for message_id in message_ids:
        await connections.send_to_user(peer_username, {"type": "receipt", "id": message_id,
                                                       "status": "read", "username": current_user})
    return {"status": "read", "count": len(message_ids)}


@app.post("/messages", status_code=202)
async def send_message(request: ChatSendRequest, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    _require_contact(current_user, request.recipient)
    if current_user.lower() == request.recipient.lower():
        raise HTTPException(status_code=422, detail="Choose another user as the recipient")
    recipient = request.recipient.strip().lower()
    if not USERNAME_PATTERN.fullmatch(recipient):
        raise HTTPException(status_code=422, detail="Invalid recipient username")
    recipient_public, _ = _rsa_keys_for(recipient)
    _, sender_private = _rsa_keys_for(current_user)
    profile = await _security_profile_from_service(request.aes_algorithm)
    message_id = secrets.token_urlsafe(18)
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        package = encrypt_message(request.message, recipient_public, profile["aes_algorithm"], profile["mode"])
        envelope = {
            **package,
            "id": message_id,
            "sender": current_user,
            "recipient": recipient,
            "created_at": created_at,
            "signature_algorithm": "RSA-PSS-SHA256",
        }
        unsigned_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
        envelope["signature"] = base64.b64encode(rsa_pss_sign(unsigned_bytes, sender_private)).decode("ascii")
    except (ValueError, TypeError) as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    serialized = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    delivered = bool(connections.connections.get(recipient))
    try:
        with _connect_db() as db:
            db.execute(
                "INSERT INTO messages(id, sender, recipient, envelope_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (message_id, current_user, recipient, serialized, created_at),
            )
            if delivered:
                db.execute("INSERT INTO message_receipts(message_id, username, status, updated_at) "
                           "VALUES (?, ?, 'delivered', ?)", (message_id, recipient, _utc_now()))
    except sqlite3.IntegrityError as error:
        raise HTTPException(status_code=404, detail="Recipient not found or message ID already used") from error

    await connections.notify(recipient, message_id, current_user)
    return {"status": "accepted", "id": message_id,
            "delivery_status": "delivered" if delivered else "sent", **profile, "signature_verified": True}


@app.put("/messages/{message_id}")
async def edit_message(message_id: str, request: EditMessageRequest,
                       authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        row = db.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
    if row is None or row["sender"].lower() != current_user.lower():
        raise HTTPException(status_code=404, detail="Message not found")
    old_envelope = json.loads(row["envelope_json"])
    if old_envelope.get("deleted"):
        raise HTTPException(status_code=409, detail="A deleted message cannot be edited")
    if old_envelope.get("kind") == "attachment":
        raise HTTPException(status_code=422, detail="Attachments cannot be edited")
    recipient = row["recipient"]
    _require_contact(current_user, recipient)
    recipient_public, _ = _rsa_keys_for(recipient)
    _, sender_private = _rsa_keys_for(current_user)
    profile = await _security_profile_from_service(old_envelope.get("aes_algorithm", "AES-128"))
    edited_at = _utc_now()
    envelope = {
        **encrypt_message(request.message, recipient_public, profile["aes_algorithm"], profile["mode"]),
        "id": message_id, "sender": current_user, "recipient": recipient,
        "created_at": row["created_at"], "edited_at": edited_at,
        "signature_algorithm": "RSA-PSS-SHA256",
    }
    signed_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["signature"] = base64.b64encode(rsa_pss_sign(signed_bytes, sender_private)).decode("ascii")
    with _connect_db() as db:
        previous_version_at = old_envelope.get("edited_at") or row["created_at"]
        db.execute("INSERT INTO message_edits(message_id, envelope_json, edited_at) VALUES (?, ?, ?)",
                   (message_id, row["envelope_json"], previous_version_at))
        db.execute("UPDATE messages SET envelope_json = ?, edited_at = ? WHERE id = ?",
                   (json.dumps(envelope, sort_keys=True, separators=(",", ":")), edited_at, message_id))
    await connections.send_to_user(recipient, {"type": "message_edited", "id": message_id, "sender": current_user})
    return {"status": "edited", "id": message_id, "edited_at": edited_at}


@app.delete("/messages/{message_id}")
async def delete_message(message_id: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        row = db.execute("SELECT sender, recipient, created_at, envelope_json FROM messages WHERE id = ?",
                         (message_id,)).fetchone()
        if row is None or row["sender"].lower() != current_user.lower():
            raise HTTPException(status_code=404, detail="Message not found")
        old_envelope = json.loads(row["envelope_json"])
        if old_envelope.get("deleted"):
            return {"status": "deleted", "id": message_id}
        deleted_at = _utc_now()
        tombstone = {"id": message_id, "sender": row["sender"], "recipient": row["recipient"],
                     "created_at": row["created_at"], "deleted": True, "deleted_at": deleted_at}
        db.execute("UPDATE messages SET envelope_json = ?, deleted_at = ? WHERE id = ?",
                   (json.dumps(tombstone, separators=(",", ":")), deleted_at, message_id))
    await connections.send_to_user(row["recipient"], {"type": "message_deleted", "id": message_id})
    return {"status": "deleted", "id": message_id, "deleted_at": deleted_at}


@app.get("/messages/{message_id}/versions")
def message_versions(message_id: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        row = db.execute("SELECT sender, recipient, deleted_at FROM messages WHERE id = ?", (message_id,)).fetchone()
        if row is None or current_user.lower() not in (row["sender"].lower(), row["recipient"].lower()):
            raise HTTPException(status_code=404, detail="Message not found")
        if row["deleted_at"]:
            return {"items": []}
        versions = db.execute("SELECT envelope_json, edited_at FROM message_edits WHERE message_id = ? ORDER BY id",
                              (message_id,)).fetchall()
    result = []
    for version in versions:
        envelope = json.loads(version["envelope_json"])
        try:
            plaintext = _verify_and_decrypt(envelope, envelope["recipient"])
        except (ValueError, KeyError, TypeError):
            plaintext = "Unable to verify this older version"
        result.append({"message": plaintext, "edited_at": version["edited_at"]})
    return {"items": result}


MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024


@app.post("/messages/media", status_code=202)
async def send_media(
    recipient: str = Form(..., min_length=3, max_length=24),
    aes_algorithm: Literal["AES-128", "AES-192", "AES-256"] = Form("AES-128"),
    file: UploadFile = File(...),
    authorization: str | None = Header(default=None),
):
    current_user = _http_user(authorization)
    _require_contact(current_user, recipient)
    recipient = recipient.strip().lower()
    if recipient == current_user.lower():
        raise HTTPException(status_code=422, detail="Choose another user as the recipient")
    filename = re.sub(r"[^A-Za-z0-9._ -]", "_", Path(file.filename or "attachment").name)[:180]
    filename = filename.strip() or "attachment"
    content_type = file.content_type or "application/octet-stream"
    if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", content_type):
        content_type = "application/octet-stream"
    content = await file.read(MAX_ATTACHMENT_BYTES + 1)
    await file.close()
    if not content:
        raise HTTPException(status_code=422, detail="Choose a non-empty file")
    if len(content) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(status_code=413, detail="Attachments are limited to 5 MB for this educational AES implementation")
    recipient_public, _ = _rsa_keys_for(recipient)
    _, sender_private = _rsa_keys_for(current_user)
    profile = await _security_profile_from_service(aes_algorithm)
    message_id = secrets.token_urlsafe(18)
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    package = encrypt_attachment(content, recipient_public, profile["aes_algorithm"], profile["mode"])
    envelope = {
        **package,
        "id": message_id,
        "sender": current_user,
        "recipient": recipient,
        "created_at": created_at,
        "signature_algorithm": "RSA-PSS-SHA256",
        "kind": "attachment",
        "attachment": {
            "filename": filename,
            "content_type": content_type,
            "size": len(content),
        },
    }
    unsigned_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    envelope["signature"] = base64.b64encode(rsa_pss_sign(unsigned_bytes, sender_private)).decode("ascii")
    serialized = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
    delivered = bool(connections.connections.get(recipient))
    with _connect_db() as db:
        db.execute(
            "INSERT INTO messages(id, sender, recipient, envelope_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (message_id, current_user, recipient, serialized, created_at),
        )
        if delivered:
            db.execute("INSERT INTO message_receipts(message_id, username, status, updated_at) "
                       "VALUES (?, ?, 'delivered', ?)", (message_id, recipient, _utc_now()))
    await connections.notify(recipient, message_id, current_user)
    return {"status": "accepted", "id": message_id, "kind": "attachment", **profile,
            "delivery_status": "delivered" if delivered else "sent", "signature_verified": True}


@app.get("/messages/{message_id}/attachment")
def download_attachment(message_id: str, authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    with _connect_db() as db:
        row = db.execute("SELECT sender, recipient, envelope_json FROM messages WHERE id = ?", (message_id,)).fetchone()
    if row is None or current_user.lower() not in (row["sender"].lower(), row["recipient"].lower()):
        raise HTTPException(status_code=404, detail="Attachment not found")
    _require_contact(row["sender"], row["recipient"])
    envelope = json.loads(row["envelope_json"])
    if envelope.get("kind") != "attachment":
        raise HTTPException(status_code=404, detail="Attachment not found")
    try:
        content = _verify_and_decrypt_attachment(envelope, envelope["recipient"])
    except (ValueError, KeyError, TypeError) as error:
        raise HTTPException(status_code=422, detail="Attachment failed signature or integrity verification") from error
    attachment = envelope.get("attachment", {})
    return Response(
        content=content,
        media_type=attachment.get("content_type", "application/octet-stream"),
        headers={"Content-Disposition": f'attachment; filename="{Path(attachment.get("filename", "file")).name}"'},
    )


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        auth_message = await websocket.receive_json()
        if auth_message.get("type") != "auth" or not isinstance(auth_message.get("token"), str):
            raise HTTPException(status_code=401, detail="Authentication required")
        username = _username_from_token(auth_message["token"])
    except (HTTPException, ValueError):
        await websocket.close(code=4401, reason="Invalid or expired session")
        return
    try:
        await websocket.send_json({"type": "ready"})
        await connections.connect(username, websocket)
        while True:
            event = await websocket.receive_json()
            if event.get("type") == "typing":
                recipient = event.get("recipient")
                if isinstance(recipient, str):
                    try:
                        _require_contact(username, recipient)
                    except HTTPException:
                        continue
                    await connections.send_to_user(
                        recipient,
                        {"type": "typing", "username": username, "is_typing": bool(event.get("is_typing"))},
                    )
    except WebSocketDisconnect:
        await connections.disconnect(username, websocket)


def _require_group_member(group_id: str, username: str):
    with _connect_db() as db:
        row = db.execute("SELECT role FROM group_members WHERE group_id = ? AND username = ? COLLATE NOCASE",
                         (group_id, username)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Group not found")
    return row["role"]


@app.get("/groups")
def list_groups(authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    with _connect_db() as db:
        rows = db.execute(
            "SELECT g.id, g.name, g.owner, g.created_at, "
            "(SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id) AS member_count "
            "FROM groups g JOIN group_members mine ON mine.group_id = g.id "
            "WHERE mine.username = ? COLLATE NOCASE ORDER BY g.created_at DESC", (username,),
        ).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.get("/groups/{group_id}/members")
def list_group_members(group_id: str, authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    _require_group_member(group_id, username)
    with _connect_db() as db:
        rows = db.execute("SELECT username, role, joined_at FROM group_members WHERE group_id = ? "
                          "ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, joined_at", (group_id,)).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.post("/groups", status_code=201)
async def create_group(request: GroupCreateRequest, authorization: str | None = Header(default=None)):
    owner = _http_user(authorization)
    members = list(dict.fromkeys(name.strip().lower() for name in request.members if name.strip()))
    if owner.lower() in members:
        members.remove(owner.lower())
    if not members:
        raise HTTPException(status_code=422, detail="Add at least one other group member")
    for member in members:
        _require_contact(owner, member)
    group_id = secrets.token_urlsafe(12)
    with _connect_db() as db:
        db.execute("INSERT INTO groups(id, name, owner) VALUES (?, ?, ?)", (group_id, request.name.strip(), owner))
        db.execute("INSERT INTO group_members(group_id, username, role) VALUES (?, ?, 'admin')", (group_id, owner))
        db.executemany("INSERT INTO group_members(group_id, username, role) VALUES (?, ?, 'member')",
                       [(group_id, member) for member in members])
    for member in members:
        await connections.send_to_user(member, {"type": "group_updated", "group_id": group_id})
    return {"id": group_id, "name": request.name.strip(), "owner": owner,
            "member_count": len(members) + 1}


@app.post("/groups/{group_id}/members", status_code=201)
async def add_group_member(group_id: str, request: GroupMemberRequest,
                           authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    if _require_group_member(group_id, current_user) != "admin":
        raise HTTPException(status_code=403, detail="Only group admins can invite members")
    username = request.username.strip().lower()
    _require_contact(current_user, username)
    with _connect_db() as db:
        if db.execute("SELECT 1 FROM group_members WHERE group_id = ? AND username = ? COLLATE NOCASE",
                      (group_id, username)).fetchone():
            raise HTTPException(status_code=409, detail="This user is already a group member")
        db.execute("INSERT INTO group_members(group_id, username, role) VALUES (?, ?, 'member')",
                   (group_id, username))
    await connections.send_to_user(username, {"type": "group_updated", "group_id": group_id})
    return {"status": "added", "username": username}


@app.delete("/groups/{group_id}/members/{username}")
async def remove_group_member(group_id: str, username: str,
                              authorization: str | None = Header(default=None)):
    current_user = _http_user(authorization)
    role = _require_group_member(group_id, current_user)
    username = username.strip().lower()
    if role != "admin" and current_user.lower() != username:
        raise HTTPException(status_code=403, detail="Only admins can remove other members")
    if role == "admin" and current_user.lower() == username:
        raise HTTPException(status_code=409, detail="Transfer admin access before leaving this group")
    with _connect_db() as db:
        db.execute("DELETE FROM group_members WHERE group_id = ? AND username = ? COLLATE NOCASE",
                   (group_id, username))
    await connections.send_to_user(username, {"type": "group_removed", "group_id": group_id})
    return {"status": "removed", "username": username}


@app.post("/groups/{group_id}/messages", status_code=202)
async def send_group_message(group_id: str, request: EditMessageRequest,
                             authorization: str | None = Header(default=None)):
    sender = _http_user(authorization)
    _require_group_member(group_id, sender)
    with _connect_db() as db:
        group = db.execute("SELECT name FROM groups WHERE id = ?", (group_id,)).fetchone()
        members = db.execute("SELECT username FROM group_members WHERE group_id = ?", (group_id,)).fetchall()
    recipients = [row["username"] for row in members if row["username"].lower() != sender.lower()]
    recipients = [recipient for recipient in recipients if not _is_blocked(sender, recipient)]
    if not recipients:
        raise HTTPException(status_code=409, detail="No group members can receive this message")
    profile = await _security_profile_from_service("AES-128")
    shared_id = secrets.token_urlsafe(18)
    created_at = _utc_now()
    _, sender_private = _rsa_keys_for(sender)
    notifications = []
    with _connect_db() as db:
        for recipient in recipients:
            public_key, _ = _rsa_keys_for(recipient)
            message_id = secrets.token_urlsafe(18)
            envelope = {
                **encrypt_message(request.message, public_key, profile["aes_algorithm"], profile["mode"]),
                "id": message_id, "group_message_id": shared_id, "group_id": group_id,
                "group_name": group["name"], "sender": sender, "recipient": recipient,
                "created_at": created_at, "signature_algorithm": "RSA-PSS-SHA256",
            }
            signed_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
            envelope["signature"] = base64.b64encode(rsa_pss_sign(signed_bytes, sender_private)).decode("ascii")
            db.execute("INSERT INTO messages(id, sender, recipient, envelope_json, created_at, group_id, group_message_id) "
                       "VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (message_id, sender, recipient, json.dumps(envelope, sort_keys=True, separators=(",", ":")),
                        created_at, group_id, shared_id))
            if connections.connections.get(recipient):
                db.execute("INSERT INTO message_receipts(message_id, username, status, updated_at) "
                           "VALUES (?, ?, 'delivered', ?)", (message_id, recipient, _utc_now()))
            notifications.append((recipient, message_id))
    for recipient, message_id in notifications:
        await connections.notify(recipient, message_id, sender, group_id)
    return {"status": "accepted", "id": shared_id, "group_id": group_id, **profile}


@app.get("/groups/{group_id}/messages")
def get_group_messages(group_id: str, authorization: str | None = Header(default=None)):
    username = _http_user(authorization)
    _require_group_member(group_id, username)
    with _connect_db() as db:
        rows = db.execute(
            "SELECT * FROM messages WHERE group_id = ? AND (recipient = ? COLLATE NOCASE OR sender = ?) "
            "ORDER BY created_at, rowid", (group_id, username, username),
        ).fetchall()
        incoming = [row["id"] for row in rows if row["recipient"].lower() == username.lower()]
        db.executemany(
            "INSERT INTO message_receipts(message_id, username, status, updated_at) VALUES (?, ?, 'read', ?) "
            "ON CONFLICT(message_id, username) DO UPDATE SET status='read', updated_at=excluded.updated_at",
            [(message_id, username, _utc_now()) for message_id in incoming],
        )
    result = {}
    for row in rows:
        envelope = json.loads(row["envelope_json"])
        shared_id = row["group_message_id"] or row["id"]
        if shared_id in result:
            continue
        try:
            envelope["plaintext"] = _verify_and_decrypt(envelope, envelope["recipient"])
            envelope["signature_verified"] = True
        except (ValueError, KeyError, TypeError) as error:
            envelope["plaintext"] = f"Could not verify or decrypt message: {error}"
            envelope["signature_verified"] = False
        if row["sender"].lower() == username.lower():
            with _connect_db() as db:
                receipts = db.execute("SELECT status FROM message_receipts WHERE message_id IN "
                                      "(SELECT id FROM messages WHERE group_message_id = ?)", (shared_id,)).fetchall()
            envelope["delivery_status"] = "read" if receipts and all(r["status"] == "read" for r in receipts) else (
                "delivered" if receipts else "sent")
        else:
            envelope["delivery_status"] = "read"
        result[shared_id] = envelope
    return list(result.values())


def _is_blocked(first: str, second: str) -> bool:
    with _connect_db() as db:
        return db.execute(
            "SELECT 1 FROM blocked_users WHERE (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE) "
            "OR (blocker = ? COLLATE NOCASE AND blocked = ? COLLATE NOCASE)",
            (first, second, second, first),
        ).fetchone() is not None
