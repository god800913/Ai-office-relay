"""AI Office Relay server.

FastAPI relay between the web dashboard (Na / the user), the meta-agent "Muse"
and Pickle AI.

Design notes
------------
* Everything is configured through environment variables; no secret, e-mail
  address or Google client id is hard-coded here.
* Google ID token verification goes through the injectable dependency
  ``get_id_token_verifier`` (production implementation: Google tokeninfo
  endpoint). Tests override it with ``app.dependency_overrides``.
* Sessions are HMAC-SHA256 signed tokens (valid 24h by default).
* State lives in a single JSON file (atomic replace) so a free Render instance
  survives restarts, and can optionally be mirrored to a GitHub gist.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Literal, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, field_validator

# --------------------------------------------------------------------------
# Configuration helpers (read lazily so tests can monkeypatch the environment)
# --------------------------------------------------------------------------

DEFAULT_STATE_FILE = "/tmp/ai_office_relay_state.json"
MAX_ITEMS = 100
SOURCE_VALUES = ("web", "agent-room", "pickle")
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"

_EPHEMERAL_SESSION_SECRET = secrets.token_urlsafe(48)


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _parse_list(raw: str) -> List[str]:
    return [part.strip() for part in (raw or "").split(",") if part.strip()]


def relay_shared_key() -> str:
    """The shared key for X-API-Key. Never logged, never returned."""
    return _env("RELAY_SHARED_KEY")


def google_client_id() -> str:
    return _env("GOOGLE_CLIENT_ID")


def allowed_emails() -> List[str]:
    return [e.lower() for e in _parse_list(_env("ALLOWED_EMAILS"))]


def allowed_origins() -> List[str]:
    origins = _parse_list(_env("ALLOWED_ORIGINS"))
    return origins or ["*"]


def session_secret() -> bytes:
    raw = _env("SESSION_SECRET")
    if raw:
        return raw.encode("utf-8")
    # Free instances may start without a configured secret; use an ephemeral
    # one so tokens still cannot be forged (restart invalidates sessions).
    return _EPHEMERAL_SESSION_SECRET.encode("utf-8")


def session_ttl_seconds() -> int:
    return _env_int("SESSION_TTL_SECONDS", 24 * 60 * 60)


def rate_limit_per_minute() -> int:
    return _env_int("RATE_LIMIT_PER_MINUTE", 120)


def state_file_path() -> str:
    return _env("STATE_FILE") or DEFAULT_STATE_FILE


def _now() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return _now().isoformat(timespec="microseconds")


# --------------------------------------------------------------------------
# Session tokens (HMAC-SHA256, 24h)
# --------------------------------------------------------------------------


class SessionTokenError(ValueError):
    """Raised when a session token is malformed, forged or expired."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padding = "=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding)


def _sign(payload_b64: str) -> str:
    digest = hmac.new(
        session_secret(), payload_b64.encode("ascii"), hashlib.sha256
    ).digest()
    return _b64url_encode(digest)


def create_session(
    user: Dict[str, Any], ttl_seconds: Optional[int] = None
) -> Dict[str, Any]:
    """Create a signed session token for a verified user."""
    ttl = session_ttl_seconds() if ttl_seconds is None else int(ttl_seconds)
    issued = _now()
    expires = issued + timedelta(seconds=ttl)
    payload = {
        "sub": user.get("email") or "",
        "email": user.get("email") or "",
        "name": user.get("name") or "",
        "picture": user.get("picture") or "",
        "iat": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": uuid.uuid4().hex,
    }
    payload_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    return {
        "token": f"{payload_b64}.{_sign(payload_b64)}",
        "expires_at": expires.isoformat(timespec="seconds"),
        "payload": payload,
    }


def decode_session_token(token: str) -> Dict[str, Any]:
    if not isinstance(token, str) or token.count(".") != 1:
        raise SessionTokenError("malformed token")
    payload_b64, signature = token.split(".", 1)
    if not payload_b64 or not signature:
        raise SessionTokenError("malformed token")
    if not hmac.compare_digest(signature, _sign(payload_b64)):
        raise SessionTokenError("bad signature")
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:  # noqa: BLE001 - any decode error means bad token
        raise SessionTokenError("bad payload") from exc
    if not isinstance(payload, dict):
        raise SessionTokenError("bad payload")
    try:
        expires_at = int(payload.get("exp", 0))
    except (TypeError, ValueError) as exc:
        raise SessionTokenError("bad expiry") from exc
    if expires_at <= int(time.time()):
        raise SessionTokenError("expired")
    return payload


# --------------------------------------------------------------------------
# Google ID token verification
# --------------------------------------------------------------------------


class GoogleTokenError(Exception):
    """Raised when the Google ID token cannot be verified."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


def verify_google_id_token(id_token: str) -> Dict[str, Any]:
    """Verify an ID token with Google's tokeninfo endpoint (production path)."""
    url = f"{GOOGLE_TOKENINFO_URL}?{urllib.parse.urlencode({'id_token': id_token})}"
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise GoogleTokenError(
            f"Google rejected the ID token (HTTP {exc.code})", status_code=401
        ) from exc
    except Exception as exc:  # noqa: BLE001 - network failure
        raise GoogleTokenError(
            f"could not reach Google tokeninfo: {exc}", status_code=502
        ) from exc
    try:
        info = json.loads(body)
    except ValueError as exc:
        raise GoogleTokenError("Google tokeninfo returned invalid JSON") from exc
    if not isinstance(info, dict):
        raise GoogleTokenError("Google tokeninfo returned an unexpected payload")
    return info


def get_id_token_verifier() -> Callable[[str], Dict[str, Any]]:
    """FastAPI dependency so tests can inject a fake verifier."""
    return verify_google_id_token


# --------------------------------------------------------------------------
# State store
# --------------------------------------------------------------------------


def _new_item(
    message: str,
    source: str = "web",
    *,
    meeting_id: Optional[str] = None,
    topic: Optional[str] = None,
    turn_index: int = 1,
    max_turns: int = 1,
    turns_left: int = 0,
) -> Dict[str, Any]:
    return {
        "id": f"item_{uuid.uuid4().hex[:16]}",
        "message": message,
        "source": source,
        "status": "pending",
        "reply": None,
        "created_at": now_iso(),
        "replied_at": None,
        "acked": False,
        "meeting_id": meeting_id,
        "topic": topic,
        "turn_index": int(turn_index),
        "max_turns": int(max_turns),
        "turns_left": int(turns_left),
    }


def _is_protected(item: Dict[str, Any]) -> bool:
    """Items that must never be pruned: pending work or un-acked replies."""
    return item.get("status") == "pending" or not bool(item.get("acked", True))


class StateStore:
    """JSON-file backed item store with atomic saves and size pruning."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.RLock()
        self._items: Optional[List[Dict[str, Any]]] = None

    # -- loading ---------------------------------------------------------
    def _read_locked(self) -> List[Dict[str, Any]]:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return []
        except Exception as exc:  # noqa: BLE001 - corrupt file: start clean
            print(f"[ai-office-relay] could not read state file: {exc}", flush=True)
            return []
        items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return []
        return [item for item in items if isinstance(item, dict) and item.get("id")]

    def _ensure_locked(self) -> List[Dict[str, Any]]:
        if self._items is None:
            self._items = self._read_locked()
        return self._items

    # -- public reads ----------------------------------------------------
    def all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._ensure_locked()]

    def get(self, item_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for item in self._ensure_locked():
                if item.get("id") == item_id:
                    return dict(item)
        return None

    # -- writes ----------------------------------------------------------
    def add(self, item: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._ensure_locked().append(dict(item))
            self.save_locked()
            return dict(item)

    def add_many(self, items: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._ensure_locked().extend(dict(i) for i in items)
            self.save_locked()

    def set_acked(self, item_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            for item in self._ensure_locked():
                if item.get("id") == item_id:
                    item["acked"] = True
                    self.save_locked()
                    return dict(item)
        return None

    def apply_reply(
        self, item_id: str, reply_text: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
        """Mark an item done and (maybe) create the next meeting turn.

        Returns ``(item, next_item, result)`` where result is one of
        ``ok``, ``already_done``, ``pending_turn_exists``, ``not_found``.
        """
        with self._lock:
            items = self._ensure_locked()
            target = None
            for item in items:
                if item.get("id") == item_id:
                    target = item
                    break
            if target is None:
                return None, None, "not_found"

            # Guard #2: only a pending -> done transition may create a turn.
            if target.get("status") != "pending":
                return dict(target), None, "already_done"

            target["status"] = "done"
            target["reply"] = reply_text
            target["replied_at"] = now_iso()

            next_item: Optional[Dict[str, Any]] = None
            meeting_id = target.get("meeting_id")
            turns_left = int(target.get("turns_left") or 0)
            turn_index = int(target.get("turn_index") or 1)
            max_turns = int(target.get("max_turns") or 1)

            if meeting_id and turns_left > 0 and turn_index < max_turns:
                # Guard #3: never stack a second pending turn on a meeting.
                if any(
                    other is not target
                    and other.get("meeting_id") == meeting_id
                    and other.get("status") == "pending"
                    for other in items
                ):
                    self.save_locked()
                    return dict(target), None, "pending_turn_exists"

                previous_source = target.get("source")
                next_source = (
                    "pickle"
                    if previous_source in ("web", "agent-room")
                    else "agent-room"
                )
                next_turn_index = turn_index + 1
                topic = target.get("topic") or ""
                next_item = _new_item(
                    message=(
                        f"[자동 회의 {next_turn_index}/{max_turns}] {topic}"
                        f"\n\n[직전 답변]\n{reply_text}"
                    ),
                    source=next_source,
                    meeting_id=meeting_id,
                    topic=target.get("topic"),
                    turn_index=next_turn_index,
                    max_turns=max_turns,
                    turns_left=turns_left - 1,
                )
                items.append(next_item)

            self.save_locked()
            return dict(target), (dict(next_item) if next_item else None), "ok"

    # -- persistence -----------------------------------------------------
    def _prune_locked(self) -> None:
        items = self._ensure_locked()
        if len(items) <= MAX_ITEMS:
            return
        protected = {idx for idx, item in enumerate(items) if _is_protected(item)}
        remaining = max(0, MAX_ITEMS - len(protected))
        others = [idx for idx in range(len(items)) if idx not in protected]
        keep_others = set(others[-remaining:]) if remaining else set()
        keep = sorted(protected | keep_others)
        self._items = [items[idx] for idx in keep]

    def save_locked(self) -> None:
        with self._lock:
            self._prune_locked()
            payload = {
                "version": 1,
                "saved_at": now_iso(),
                "items": self._items or [],
            }
            text = json.dumps(payload, ensure_ascii=False, indent=2)
            directory = os.path.dirname(os.path.abspath(self.path)) or "."
            os.makedirs(directory, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(
                prefix=".ai-office-relay-", suffix=".tmp", dir=directory
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(text)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_path, self.path)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            _snapshot_to_gist_async(text)

    def save(self) -> None:
        self.save_locked()


_STORES: Dict[str, StateStore] = {}
_STORES_LOCK = threading.Lock()


def get_store(path: Optional[str] = None) -> StateStore:
    target = path or state_file_path()
    with _STORES_LOCK:
        store = _STORES.get(target)
        if store is None:
            store = StateStore(target)
            _STORES[target] = store
        return store


# --------------------------------------------------------------------------
# Optional gist snapshot (Render free disk is ephemeral)
# --------------------------------------------------------------------------


def _snapshot_to_gist_async(text: str) -> None:
    gist_id = _env("SNAPSHOT_GIST_ID")
    token = _env("GITHUB_TOKEN")
    if not gist_id or not token:
        return

    def _push() -> None:
        body = json.dumps(
            {"files": {"ai_office_relay_state.json": {"content": text}}}
        ).encode("utf-8")
        request = urllib.request.Request(
            f"https://api.github.com/gists/{gist_id}",
            data=body,
            method="PATCH",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "ai-office-relay",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                response.read()
        except Exception:  # noqa: BLE001 - snapshot is best effort
            pass

    threading.Thread(target=_push, daemon=True, name="relay-gist-snapshot").start()


# --------------------------------------------------------------------------
# Rate limiting (per API key / bearer token / IP, per minute)
# --------------------------------------------------------------------------


class RateLimiter:
    def __init__(self) -> None:
        self._hits: Dict[str, deque] = {}
        self._lock = threading.Lock()

    def check(
        self, identity: str, limit: int, window_seconds: int = 60
    ) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            hits = self._hits.setdefault(identity, deque())
            while hits and now - hits[0] >= window_seconds:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = int(window_seconds - (now - hits[0])) + 1
                return False, max(1, retry_after)
            hits.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


def _extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return None
    return value.strip() or None


def _rate_identity(request: Request) -> str:
    api_key = request.headers.get("x-api-key")
    if api_key:
        return "key:" + hashlib.sha256(api_key.strip().encode()).hexdigest()[:24]
    bearer = _extract_bearer(request.headers.get("authorization"))
    if bearer:
        return "bearer:" + hashlib.sha256(bearer.encode()).hexdigest()[:24]
    host = request.client.host if request.client else "unknown"
    return f"ip:{host}"


# --------------------------------------------------------------------------
# App and middleware
# --------------------------------------------------------------------------

app = FastAPI(
    title="AI Office Relay",
    description="Relay between the AI office web dashboard, Muse and Pickle AI.",
    version="1.0.0",
)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and request.method != "OPTIONS":
        limit = rate_limit_per_minute()
        if limit > 0:
            allowed, retry_after = rate_limiter.check(
                _rate_identity(request), limit
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "detail": "rate limit exceeded, slow down",
                        "retry_after": retry_after,
                    },
                    headers={"Retry-After": str(retry_after)},
                )
    return await call_next(request)


def _origin_allowed(origin: str, origins: List[str]) -> bool:
    return "*" in origins or origin in origins


@app.middleware("http")
async def cors_middleware(request: Request, call_next):
    origin = request.headers.get("origin")
    origins = allowed_origins()
    if request.method == "OPTIONS" and origin is not None:
        response = Response(status_code=204)
        if _origin_allowed(origin, origins):
            response.headers["Access-Control-Allow-Origin"] = (
                "*" if "*" in origins else origin
            )
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = (
            "Authorization, Content-Type, X-API-Key"
        )
        response.headers["Access-Control-Max-Age"] = "600"
        response.headers["Vary"] = "Origin"
        return response

    response = await call_next(request)
    if origin is not None and _origin_allowed(origin, origins):
        response.headers["Access-Control-Allow-Origin"] = (
            "*" if "*" in origins else origin
        )
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Expose-Headers"] = "Retry-After"
    return response


# --------------------------------------------------------------------------
# Auth dependencies
# --------------------------------------------------------------------------


async def require_web_auth(
    authorization: Optional[str] = Header(default=None),
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Session bearer token OR the shared X-API-Key."""
    shared_key = relay_shared_key()
    if x_api_key is not None:
        candidate = x_api_key.strip()
        if shared_key and candidate and hmac.compare_digest(candidate, shared_key):
            return {"via": "api_key"}
        raise HTTPException(status_code=401, detail="invalid X-API-Key")

    bearer = _extract_bearer(authorization)
    if bearer is None:
        if authorization:
            raise HTTPException(
                status_code=401, detail="unsupported authorization scheme, use Bearer"
            )
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        payload = decode_session_token(bearer)
    except SessionTokenError as exc:
        raise HTTPException(
            status_code=401, detail=f"invalid or expired session token: {exc}"
        ) from exc
    return {
        "via": "session",
        "email": payload.get("email"),
        "name": payload.get("name"),
        "payload": payload,
    }


async def require_agent_key(
    x_api_key: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    """Agent endpoints always need the shared X-API-Key."""
    shared_key = relay_shared_key()
    if not shared_key:
        raise HTTPException(
            status_code=503, detail="server misconfigured: RELAY_SHARED_KEY is not set"
        )
    if x_api_key is None or not x_api_key.strip():
        raise HTTPException(status_code=401, detail="missing X-API-Key")
    if not hmac.compare_digest(x_api_key.strip(), shared_key):
        raise HTTPException(status_code=403, detail="invalid X-API-Key")
    return {"via": "api_key"}


# --------------------------------------------------------------------------
# Models
# --------------------------------------------------------------------------


class GoogleAuthRequest(BaseModel):
    id_token: Optional[str] = None
    credential: Optional[str] = None


class SendRequest(BaseModel):
    message: str
    source: Literal["web", "agent-room", "pickle"] = "web"
    meeting_turns: int = Field(default=1, ge=1, le=10)

    @field_validator("message")
    @classmethod
    def _message_not_blank(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("message must not be empty")
        return value.strip()


class ReplyRequest(BaseModel):
    id: str
    reply: str

    @field_validator("id")
    @classmethod
    def _id_not_blank(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("id must not be empty")
        return value.strip()


class AckRequest(BaseModel):
    id: str

    @field_validator("id")
    @classmethod
    def _id_not_blank(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("id must not be empty")
        return value.strip()


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------


@app.get("/")
def root() -> Dict[str, Any]:
    return {
        "name": "ai-office-relay",
        "version": app.version,
        "health": "/health",
        "docs": "/docs",
    }


@app.get("/health")
def health() -> Dict[str, Any]:
    return {"ok": True, "service": "ai-office-relay", "time": now_iso()}


@app.post("/api/auth/google")
def auth_google(
    payload: GoogleAuthRequest,
    verifier: Callable[[str], Dict[str, Any]] = Depends(get_id_token_verifier),
) -> Dict[str, Any]:
    token = (payload.id_token or payload.credential or "").strip()
    if not token:
        raise HTTPException(
            status_code=422, detail="id_token or credential is required"
        )

    try:
        info = verifier(token) or {}
    except GoogleTokenError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - any verifier failure is a 401
        raise HTTPException(
            status_code=401, detail="Google ID token verification failed"
        ) from exc

    if not isinstance(info, dict):
        raise HTTPException(status_code=401, detail="invalid Google ID token payload")

    client_id = google_client_id()
    if not client_id:
        raise HTTPException(
            status_code=500, detail="server misconfigured: GOOGLE_CLIENT_ID is not set"
        )
    if str(info.get("aud", "")) != client_id:
        raise HTTPException(status_code=401, detail="ID token audience mismatch")

    verified_flag = info.get("email_verified")
    if verified_flag not in (None, True, 1, "1", "true", "True"):
        raise HTTPException(
            status_code=401, detail="Google account e-mail is not verified"
        )

    email = str(info.get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=401, detail="ID token carries no e-mail")

    allowed = allowed_emails()
    if email not in allowed:
        raise HTTPException(status_code=403, detail="e-mail is not allowed")

    name = str(info.get("name") or "").strip() or email.split("@")[0]
    picture = str(info.get("picture") or "").strip()
    user = {"email": email, "name": name, "picture": picture}

    session = create_session(user)
    return {
        "token": session["token"],
        "expires_at": session["expires_at"],
        "user": user,
    }


@app.post("/api/muse-chat/send", status_code=201)
def send_message(
    payload: SendRequest, auth: Dict[str, Any] = Depends(require_web_auth)
) -> Dict[str, Any]:
    store = get_store()
    if payload.meeting_turns >= 2:
        meeting_id = f"mtg_{uuid.uuid4().hex[:12]}"
        topic = payload.message
        item = _new_item(
            message=f"[자동 회의 1/{payload.meeting_turns}] {topic}",
            source="agent-room",
            meeting_id=meeting_id,
            topic=topic,
            turn_index=1,
            max_turns=payload.meeting_turns,
            turns_left=payload.meeting_turns - 1,
        )
    else:
        item = _new_item(message=payload.message, source=payload.source)
    store.add(item)
    return {"item": item}


@app.get("/api/muse-chat/signal")
def get_signal(auth: Dict[str, Any] = Depends(require_web_auth)) -> Dict[str, Any]:
    items = get_store().all()
    pending = [item for item in items if item.get("status") == "pending"]
    pickle_pending = sum(1 for item in pending if item.get("source") == "pickle")
    muse_pending = sum(
        1 for item in pending if item.get("source") in ("web", "agent-room")
    )
    return {
        "has_pending": bool(pending),
        "pending_count": len(pending),
        "pickle_pending": pickle_pending,
        "muse_pending": muse_pending,
    }


@app.get("/api/muse-chat/pending")
def get_pending(
    source: Optional[str] = Query(default=None),
    auth: Dict[str, Any] = Depends(require_agent_key),
) -> Dict[str, Any]:
    items = [
        item
        for item in get_store().all()
        if item.get("status") == "pending"
        and (source is None or item.get("source") == source)
    ]
    items.sort(key=lambda item: (item.get("created_at") or "", item.get("id") or ""))
    return {"items": items}


@app.post("/api/muse-chat/reply")
def reply_message(
    payload: ReplyRequest, auth: Dict[str, Any] = Depends(require_agent_key)
) -> Dict[str, Any]:
    item, next_item, result = get_store().apply_reply(payload.id, payload.reply)
    if result == "not_found":
        raise HTTPException(status_code=404, detail=f"item not found: {payload.id}")
    return {
        "item": item,
        "next_turn": next_item,
        "result": result,
        "meeting_finished": bool(
            item
            and item.get("meeting_id")
            and next_item is None
            and result == "ok"
        ),
    }


@app.get("/api/muse-chat/replies")
def get_replies(
    source: Optional[str] = Query(default=None),
    include_acked: bool = Query(default=False),
    auth: Dict[str, Any] = Depends(require_web_auth),
) -> Dict[str, Any]:
    items = [
        item
        for item in get_store().all()
        if item.get("status") == "done"
        and (include_acked or not item.get("acked"))
        and (source is None or item.get("source") == source)
    ]
    items.sort(
        key=lambda item: (
            item.get("replied_at") or item.get("created_at") or "",
            item.get("id") or "",
        )
    )
    return {"items": items}


@app.post("/api/muse-chat/ack")
def ack_message(
    payload: AckRequest, auth: Dict[str, Any] = Depends(require_web_auth)
) -> Dict[str, Any]:
    item = get_store().set_acked(payload.id)
    if item is None:
        raise HTTPException(status_code=404, detail=f"item not found: {payload.id}")
    return {"item": item, "acked": True}


@app.get("/api/agent-chat/feed")
def get_feed(auth: Dict[str, Any] = Depends(require_web_auth)) -> Dict[str, Any]:
    items = get_store().all()
    items.sort(key=lambda item: (item.get("created_at") or "", item.get("id") or ""))
    return {"items": items}


if __name__ == "__main__":  # pragma: no cover - manual launch helper
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8000")),
        reload=False,
    )
