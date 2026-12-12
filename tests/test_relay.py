"""Full pytest suite for the AI Office Relay.

Everything runs against a throw-away state file, a dummy shared key
("test-...") and a fake Google verifier, so no real secret is ever needed.
"""

from __future__ import annotations

import json
import pathlib
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import main as relay  # noqa: E402
import muse_relay  # noqa: E402

TEST_KEY = "test-shared-key-do-not-use"
TEST_CLIENT_ID = "test-client-id.apps.googleusercontent.com"
TEST_SECRET = "test-session-secret"
ALLOWED_EMAIL = "allowed@example.com"
OTHER_ALLOWED_EMAIL = "boss@example.com"

GOOD_TOKENS = {"good-token", "credential-token"}


def fake_verifier(id_token: str):
    """Stand-in for Google tokeninfo, keyed by the token string."""
    if id_token in GOOD_TOKENS:
        return {
            "aud": TEST_CLIENT_ID,
            "email": ALLOWED_EMAIL,
            "email_verified": "true",
            "name": "Dongjin Kim",
            "picture": "https://example.com/avatar.png",
        }
    if id_token == "credential-token":
        return {
            "aud": TEST_CLIENT_ID,
            "email": ALLOWED_EMAIL,
            "name": "Dongjin Kim",
        }
    if id_token == "unlisted-email":
        return {
            "aud": TEST_CLIENT_ID,
            "email": "stranger@example.com",
            "email_verified": "true",
        }
    if id_token == "bad-aud":
        return {
            "aud": "someone-elses-client-id.apps.googleusercontent.com",
            "email": ALLOWED_EMAIL,
            "email_verified": "true",
        }
    if id_token == "unverified":
        return {
            "aud": TEST_CLIENT_ID,
            "email": ALLOWED_EMAIL,
            "email_verified": "false",
        }
    raise relay.GoogleTokenError("Google rejected the ID token (HTTP 400)")


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("RELAY_SHARED_KEY", TEST_KEY)
    monkeypatch.setenv("GOOGLE_CLIENT_ID", TEST_CLIENT_ID)
    monkeypatch.setenv(
        "ALLOWED_EMAILS", f"{ALLOWED_EMAIL}, {OTHER_ALLOWED_EMAIL}"
    )
    monkeypatch.setenv("ALLOWED_ORIGINS", "*")
    monkeypatch.setenv("SESSION_SECRET", TEST_SECRET)
    monkeypatch.setenv("STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2000")
    monkeypatch.delenv("SNAPSHOT_GIST_ID", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    relay.app.dependency_overrides[relay.get_id_token_verifier] = (
        lambda: fake_verifier
    )
    relay.rate_limiter.reset()
    yield relay
    relay.app.dependency_overrides.clear()
    relay.rate_limiter.reset()


@pytest.fixture()
def client(env):
    return TestClient(relay.app)


@pytest.fixture()
def key_headers():
    return {"X-API-Key": TEST_KEY}


def login(client) -> str:
    response = client.post("/api/auth/google", json={"id_token": "good-token"})
    assert response.status_code == 200, response.text
    return response.json()["token"]


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def send_meeting(client, turns: int, message: str = "주말 출사 계획 회의"):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": message, "meeting_turns": turns},
        headers=bearer(token),
    )
    assert response.status_code == 201, response.text
    return response.json()["item"], bearer(token)


# --------------------------------------------------------------------------
# Health / root
# --------------------------------------------------------------------------


def test_health_needs_no_auth(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["ok"] is True

    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["name"] == "ai-office-relay"


# --------------------------------------------------------------------------
# Google login
# --------------------------------------------------------------------------


def test_login_success_returns_24h_session(client):
    response = client.post("/api/auth/google", json={"id_token": "good-token"})
    assert response.status_code == 200, response.text
    body = response.json()

    assert set(body) == {"token", "expires_at", "user"}
    assert body["token"].count(".") == 1
    assert body["user"]["email"] == ALLOWED_EMAIL
    assert body["user"]["name"] == "Dongjin Kim"
    assert body["user"]["picture"].startswith("https://")

    expires_at = datetime.fromisoformat(body["expires_at"])
    now = datetime.now(timezone.utc)
    assert now + timedelta(hours=23, minutes=59) < expires_at
    assert expires_at < now + timedelta(hours=24, minutes=1)


def test_login_accepts_credential_field(client):
    response = client.post(
        "/api/auth/google", json={"credential": "credential-token"}
    )
    assert response.status_code == 200, response.text
    assert response.json()["user"]["email"] == ALLOWED_EMAIL


def test_login_rejects_unlisted_email(client):
    response = client.post(
        "/api/auth/google", json={"id_token": "unlisted-email"}
    )
    assert response.status_code == 403
    assert "not allowed" in response.json()["detail"]


def test_login_rejects_audience_mismatch(client):
    response = client.post("/api/auth/google", json={"id_token": "bad-aud"})
    assert response.status_code == 401
    assert "audience" in response.json()["detail"]


def test_login_rejects_unverified_email(client):
    response = client.post("/api/auth/google", json={"id_token": "unverified"})
    assert response.status_code == 401


def test_login_rejects_failed_google_verification(client):
    response = client.post("/api/auth/google", json={"id_token": "boom"})
    assert response.status_code == 401


def test_login_requires_a_token(client):
    assert client.post("/api/auth/google", json={}).status_code == 422
    assert (
        client.post("/api/auth/google", json={"id_token": "  "}).status_code == 422
    )


# --------------------------------------------------------------------------
# Endpoint authentication
# --------------------------------------------------------------------------


def test_web_endpoint_accepts_api_key(client, key_headers):
    response = client.get("/api/muse-chat/signal", headers=key_headers)
    assert response.status_code == 200
    assert response.json()["pending_count"] == 0


def test_web_endpoint_requires_auth(client):
    assert client.get("/api/muse-chat/signal").status_code == 401
    assert (
        client.get(
            "/api/muse-chat/signal",
            headers={"Authorization": "Bearer not-a-real-token"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/muse-chat/signal",
            headers={"Authorization": "Basic abc123"},
        ).status_code
        == 401
    )
    assert (
        client.get("/api/muse-chat/signal", headers={"X-API-Key": "wrong"}).status_code
        == 401
    )


def test_expired_session_token_rejected(client, env):
    expired = env.create_session({"email": ALLOWED_EMAIL}, ttl_seconds=-5)["token"]
    response = client.get("/api/muse-chat/signal", headers=bearer(expired))
    assert response.status_code == 401
    assert "expired" in response.json()["detail"]


def test_forged_session_token_rejected(client, env):
    token = login(client)
    payload_b64, _signature = token.split(".", 1)
    forged_payload = relay._b64url_encode(
        json.dumps(
            {
                "email": ALLOWED_EMAIL,
                "exp": int(time.time()) + 3600,
            }
        ).encode()
    )
    # Keep the original signature but swap the payload.
    forged = f"{forged_payload}.{token.split('.', 1)[1]}"
    response = client.get("/api/muse-chat/signal", headers=bearer(forged))
    assert response.status_code == 401
    assert payload_b64  # sanity: original payload existed


def test_agent_endpoints_require_api_key(client):
    assert client.get("/api/muse-chat/pending").status_code == 401
    assert (
        client.get("/api/muse-chat/pending", headers={"X-API-Key": "nope"}).status_code
        == 403
    )
    assert client.get("/api/muse-chat/pending", headers={"X-API-Key": TEST_KEY}).status_code == 200

    assert (
        client.post(
            "/api/muse-chat/reply", json={"id": "x", "reply": "y"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/muse-chat/reply",
            json={"id": "x", "reply": "y"},
            headers={"X-API-Key": "nope"},
        ).status_code
        == 403
    )
    # Session tokens are not accepted on agent endpoints.
    token = login(client)
    assert (
        client.get("/api/muse-chat/pending", headers=bearer(token)).status_code == 401
    )


# --------------------------------------------------------------------------
# Sending questions and input validation
# --------------------------------------------------------------------------


def test_send_single_question(client):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": "내일 코엑스 행사 알려줘"},
        headers=bearer(token),
    )
    assert response.status_code == 201, response.text
    item = response.json()["item"]

    assert item["message"] == "내일 코엑스 행사 알려줘"
    assert item["source"] == "web"
    assert item["status"] == "pending"
    assert item["reply"] is None
    assert item["replied_at"] is None
    assert item["acked"] is False
    assert item["meeting_id"] is None
    assert item["topic"] is None
    assert item["turn_index"] == 1
    assert item["max_turns"] == 1
    assert item["turns_left"] == 0
    assert item["id"].startswith("item_")


def test_send_allows_pickle_source(client):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": "피클아 확인해줘", "source": "pickle"},
        headers=bearer(token),
    )
    assert response.status_code == 201
    assert response.json()["item"]["source"] == "pickle"


def test_send_blank_message_is_422(client):
    token = login(client)
    for body in ({"message": ""}, {"message": "   "}, {}):
        response = client.post(
            "/api/muse-chat/send", json=body, headers=bearer(token)
        )
        assert response.status_code == 422, (body, response.text)


def test_send_meeting_turns_out_of_range_is_422(client):
    token = login(client)
    for turns in (0, 11, -1, 100):
        response = client.post(
            "/api/muse-chat/send",
            json={"message": "회의", "meeting_turns": turns},
            headers=bearer(token),
        )
        assert response.status_code == 422, (turns, response.text)


def test_send_invalid_source_is_422(client):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": "회의", "source": "muse"},
        headers=bearer(token),
    )
    assert response.status_code == 422


# --------------------------------------------------------------------------
# Automatic meeting: 4 turns then stop
# --------------------------------------------------------------------------


def test_auto_meeting_runs_four_turns_and_stops(client, key_headers):
    topic = "주말 서울 출사 코스 회의"
    first, auth = send_meeting(client, turns=4, message=topic)

    assert first["source"] == "agent-room"
    assert first["meeting_id"].startswith("mtg_")
    assert first["topic"] == topic
    assert first["turn_index"] == 1
    assert first["max_turns"] == 4
    assert first["turns_left"] == 3
    assert first["message"] == f"[자동 회의 1/4] {topic}"
    assert first["status"] == "pending"

    # Only one pending turn at a time.
    pending = client.get("/api/muse-chat/pending", headers=key_headers).json()["items"]
    assert [item["id"] for item in pending] == [first["id"]]

    expected = [
        (2, "pickle", 2),
        (3, "agent-room", 1),
        (4, "pickle", 0),
    ]
    previous = first
    turns_seen = [first]

    for turn_index, source, turns_left in expected:
        response = client.post(
            "/api/muse-chat/reply",
            json={"id": previous["id"], "reply": f"답변 {turn_index - 1}"},
            headers=key_headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["result"] == "ok"
        assert body["meeting_finished"] is False

        nxt = body["next_turn"]
        assert nxt is not None, f"turn {turn_index} was not created"
        assert nxt["source"] == source
        assert nxt["turn_index"] == turn_index
        assert nxt["max_turns"] == 4
        assert nxt["turns_left"] == turns_left
        assert nxt["meeting_id"] == first["meeting_id"]
        assert nxt["topic"] == topic
        assert nxt["status"] == "pending"
        assert nxt["message"].startswith(f"[자동 회의 {turn_index}/4] {topic}")
        assert "[직전 답변]" in nxt["message"]
        assert f"답변 {turn_index - 1}" in nxt["message"]

        pending = client.get(
            "/api/muse-chat/pending", headers=key_headers
        ).json()["items"]
        assert [item["id"] for item in pending] == [nxt["id"]]

        previous = nxt
        turns_seen.append(nxt)

    # The 4th reply ends the meeting: turns_left == 0, nothing new.
    final = client.post(
        "/api/muse-chat/reply",
        json={"id": previous["id"], "reply": "답변 4"},
        headers=key_headers,
    )
    assert final.status_code == 200, final.text
    final_body = final.json()
    assert final_body["next_turn"] is None
    assert final_body["meeting_finished"] is True
    assert final_body["item"]["status"] == "done"
    assert final_body["item"]["turns_left"] == 0

    assert client.get("/api/muse-chat/pending", headers=key_headers).json()["items"] == []
    signal = client.get("/api/muse-chat/signal", headers=auth).json()
    assert signal == {
        "has_pending": False,
        "pending_count": 0,
        "pickle_pending": 0,
        "muse_pending": 0,
    }

    feed = client.get("/api/agent-chat/feed", headers=auth).json()["items"]
    assert [item["turn_index"] for item in feed] == [1, 2, 3, 4]
    assert all(item["status"] == "done" for item in feed)
    assert all(item["reply"] for item in feed)
    assert all(item["acked"] is False for item in feed)
    assert len({item["meeting_id"] for item in feed}) == 1

    replies = client.get("/api/muse-chat/replies", headers=auth).json()["items"]
    assert len(replies) == 4
    assert {item["reply"] for item in replies} == {
        "답변 1",
        "답변 2",
        "답변 3",
        "답변 4",
    }


def test_duplicate_reply_does_not_create_another_turn(client, key_headers):
    first, auth = send_meeting(client, turns=4)
    turn_one_reply = client.post(
        "/api/muse-chat/reply",
        json={"id": first["id"], "reply": "첫 답변"},
        headers=key_headers,
    ).json()
    assert turn_one_reply["next_turn"]["turn_index"] == 2

    count_before = len(
        client.get("/api/agent-chat/feed", headers=auth).json()["items"]
    )

    again = client.post(
        "/api/muse-chat/reply",
        json={"id": first["id"], "reply": "중복 답변"},
        headers=key_headers,
    )
    assert again.status_code == 200, again.text
    body = again.json()
    assert body["result"] == "already_done"
    assert body["next_turn"] is None
    assert body["item"]["reply"] == "첫 답변"  # original answer kept

    count_after = len(
        client.get("/api/agent-chat/feed", headers=auth).json()["items"]
    )
    assert count_after == count_before == 2


def test_meeting_never_gets_two_pending_turns(client, env, key_headers):
    first, auth = send_meeting(client, turns=4, message="중복 방지 회의")

    store = env.get_store()
    duplicate = env._new_item(
        message="[자동 회의 2/4] 중복 방지 회의",
        source="pickle",
        meeting_id=first["meeting_id"],
        topic=first["topic"],
        turn_index=2,
        max_turns=4,
        turns_left=2,
    )
    store.add(duplicate)

    response = client.post(
        "/api/muse-chat/reply",
        json={"id": first["id"], "reply": "첫 답변"},
        headers=key_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["result"] == "pending_turn_exists"
    assert body["next_turn"] is None

    feed = client.get("/api/agent-chat/feed", headers=auth).json()["items"]
    assert len(feed) == 2
    pending = client.get("/api/muse-chat/pending", headers=key_headers).json()["items"]
    assert [item["id"] for item in pending] == [duplicate["id"]]


def test_meeting_turns_one_is_a_single_question(client):
    token = login(client)
    response = client.post(
        "/api/muse-chat/send",
        json={"message": "한 번만 물어보기", "meeting_turns": 1, "source": "pickle"},
        headers=bearer(token),
    )
    assert response.status_code == 201
    item = response.json()["item"]
    assert item["meeting_id"] is None
    assert item["source"] == "pickle"
    assert item["max_turns"] == 1
    assert item["turns_left"] == 0


# --------------------------------------------------------------------------
# Pending / signal / replies / ack / feed
# --------------------------------------------------------------------------


def test_pending_filter_by_source(client, key_headers):
    token = login(client)
    for source, message in (("web", "웹 질문"), ("pickle", "피클 질문")):
        client.post(
            "/api/muse-chat/send",
            json={"message": message, "source": source},
            headers=bearer(token),
        )

    all_pending = client.get("/api/muse-chat/pending", headers=key_headers).json()
    assert len(all_pending["items"]) == 2

    pickle_only = client.get(
        "/api/muse-chat/pending?source=pickle", headers=key_headers
    ).json()
    assert [item["message"] for item in pickle_only["items"]] == ["피클 질문"]

    none = client.get(
        "/api/muse-chat/pending?source=agent-room", headers=key_headers
    ).json()
    assert none["items"] == []


def test_signal_counts(client, key_headers, env):
    token = login(client)
    send_meeting(client, turns=4)  # one pending agent-room turn
    client.post(
        "/api/muse-chat/send",
        json={"message": "피클 몫", "source": "pickle"},
        headers=bearer(token),
    )

    signal = client.get("/api/muse-chat/signal", headers=bearer(token)).json()
    assert signal == {
        "has_pending": True,
        "pending_count": 2,
        "pickle_pending": 1,
        "muse_pending": 1,
    }


def test_ack_marks_item_and_hides_it_from_replies(client, key_headers):
    token = login(client)
    sent = client.post(
        "/api/muse-chat/send",
        json={"message": "답장 확인용"},
        headers=bearer(token),
    ).json()["item"]

    client.post(
        "/api/muse-chat/reply",
        json={"id": sent["id"], "reply": "답변입니다"},
        headers=key_headers,
    )
    replies = client.get("/api/muse-chat/replies", headers=bearer(token)).json()
    assert [item["id"] for item in replies["items"]] == [sent["id"]]

    ack = client.post(
        "/api/muse-chat/ack", json={"id": sent["id"]}, headers=bearer(token)
    )
    assert ack.status_code == 200
    assert ack.json()["item"]["acked"] is True

    replies_after = client.get(
        "/api/muse-chat/replies", headers=bearer(token)
    ).json()
    assert replies_after["items"] == []

    with_acked = client.get(
        "/api/muse-chat/replies?include_acked=true", headers=bearer(token)
    ).json()
    assert len(with_acked["items"]) == 1
    assert with_acked["items"][0]["reply"] == "답변입니다"


def test_reply_and_ack_unknown_id_is_404(client, key_headers):
    assert (
        client.post(
            "/api/muse-chat/reply",
            json={"id": "item_missing", "reply": "x"},
            headers=key_headers,
        ).status_code
        == 404
    )
    token = login(client)
    assert (
        client.post(
            "/api/muse-chat/ack", json={"id": "item_missing"}, headers=bearer(token)
        ).status_code
        == 404
    )


def test_feed_is_chronological_oldest_first(client):
    token = login(client)
    for message in ("첫 번째", "두 번째", "세 번째"):
        client.post(
            "/api/muse-chat/send",
            json={"message": message},
            headers=bearer(token),
        )
        time.sleep(0.01)

    feed = client.get("/api/agent-chat/feed", headers=bearer(token)).json()["items"]
    assert [item["message"] for item in feed] == ["첫 번째", "두 번째", "세 번째"]
    timestamps = [item["created_at"] for item in feed]
    assert timestamps == sorted(timestamps)


# --------------------------------------------------------------------------
# Rate limit
# --------------------------------------------------------------------------


def test_rate_limit_returns_429_with_retry_after(client, key_headers, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "3")
    relay.rate_limiter.reset()

    for _ in range(3):
        assert (
            client.get("/api/muse-chat/signal", headers=key_headers).status_code
            == 200
        )

    blocked = client.get("/api/muse-chat/signal", headers=key_headers)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert int(blocked.headers["Retry-After"]) >= 1
    assert blocked.json()["retry_after"] >= 1

    # A different identity (IP) has its own bucket.
    other = client.get(
        "/api/muse-chat/signal", headers={"Authorization": "Bearer whatever"}
    )
    assert other.status_code != 429


# --------------------------------------------------------------------------
# State file
# --------------------------------------------------------------------------


def test_state_file_is_atomic_json_without_secret(client, env, tmp_path):
    token = login(client)
    client.post(
        "/api/muse-chat/send", json={"message": "상태 저장"}, headers=bearer(token)
    )

    state_path = pathlib.Path(env.state_file_path())
    assert state_path.exists()
    raw = state_path.read_text(encoding="utf-8")
    data = json.loads(raw)

    assert data["version"] == 1
    assert data["items"][0]["message"] == "상태 저장"
    assert TEST_KEY not in raw
    assert TEST_SECRET not in raw
    assert not list(state_path.parent.glob(".ai-office-relay-*.tmp"))


def test_state_survives_a_fresh_store(client, env):
    token = login(client)
    sent = client.post(
        "/api/muse-chat/send", json={"message": "재시작 후에도"}, headers=bearer(token)
    ).json()["item"]

    fresh = env.StateStore(env.state_file_path())
    loaded = fresh.all()
    assert [item["id"] for item in loaded] == [sent["id"]]


def test_pruning_keeps_pending_and_unacked_items(env):
    store = env.get_store()
    old_pending = env._new_item(message="오래된 대기", source="pickle")
    store.add(old_pending)

    old_unacked = env._new_item(message="오래된 미확인 답변", source="web")
    old_unacked["status"] = "done"
    old_unacked["reply"] = "답"
    old_unacked["acked"] = False
    store.add(old_unacked)

    for index in range(120):
        done = env._new_item(message=f"오래된 완료 {index}", source="web")
        done["status"] = "done"
        done["reply"] = "답"
        done["acked"] = True
        store.add(done)

    items = store.all()
    ids = {item["id"] for item in items}
    assert len(items) <= env.MAX_ITEMS
    assert old_pending["id"] in ids
    assert old_unacked["id"] in ids

    persisted = json.loads(
        pathlib.Path(env.state_file_path()).read_text(encoding="utf-8")
    )
    assert len(persisted["items"]) <= env.MAX_ITEMS
    assert old_pending["id"] in {item["id"] for item in persisted["items"]}


# --------------------------------------------------------------------------
# CORS
# --------------------------------------------------------------------------


def test_cors_default_allows_any_origin(client):
    preflight = client.options(
        "/api/muse-chat/send",
        headers={
            "Origin": "https://someone.github.io",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert preflight.status_code == 204
    assert preflight.headers["access-control-allow-origin"] == "*"
    assert "x-api-key" in preflight.headers["access-control-allow-headers"].lower()

    token = login(client)
    simple = client.get(
        "/api/muse-chat/signal",
        headers={**bearer(token), "Origin": "https://someone.github.io"},
    )
    assert simple.headers["access-control-allow-origin"] == "*"


def test_cors_respects_configured_origins(client, monkeypatch):
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://allowed.github.io, https://b.example")
    ok = client.get(
        "/api/muse-chat/signal",
        headers={
            "Origin": "https://allowed.github.io",
            "X-API-Key": TEST_KEY,
        },
    )
    assert ok.status_code == 200
    assert ok.headers["access-control-allow-origin"] == "https://allowed.github.io"

    denied = client.get(
        "/api/muse-chat/signal",
        headers={"Origin": "https://evil.example", "X-API-Key": TEST_KEY},
    )
    assert "access-control-allow-origin" not in denied.headers


# --------------------------------------------------------------------------
# muse_relay.py helper
# --------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_muse_relay_signal_uses_env_key(monkeypatch):
    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com/")
    monkeypatch.setenv("RELAY_SHARED_KEY", TEST_KEY)
    captured = {}

    def fake_urlopen(request, timeout=None):
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        captured["method"] = request.get_method()
        return _FakeResponse(
            json.dumps(
                {
                    "has_pending": True,
                    "pending_count": 2,
                    "pickle_pending": 1,
                    "muse_pending": 1,
                }
            ).encode()
        )

    monkeypatch.setattr(muse_relay.urllib.request, "urlopen", fake_urlopen)
    result = muse_relay.request("GET", "/api/muse-chat/signal")

    assert result["pending_count"] == 2
    assert captured["url"] == "https://relay.example.com/api/muse-chat/signal"
    assert captured["method"] == "GET"
    assert TEST_KEY in captured["headers"].values()


def test_muse_relay_reply_posts_json(monkeypatch):
    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com")
    monkeypatch.setenv("RELAY_SHARED_KEY", TEST_KEY)
    captured = {}

    def fake_urlopen(request, timeout=None):
        captured["url"] = request.full_url
        captured["data"] = json.loads(request.data.decode("utf-8"))
        captured["method"] = request.get_method()
        return _FakeResponse(json.dumps({"result": "ok"}).encode())

    monkeypatch.setattr(muse_relay.urllib.request, "urlopen", fake_urlopen)
    exit_code = muse_relay.main(["reply", "item_123", "좋습니다", "진행해요"])

    assert exit_code == 0
    assert captured["url"] == "https://relay.example.com/api/muse-chat/reply"
    assert captured["method"] == "POST"
    assert captured["data"] == {"id": "item_123", "reply": "좋습니다 진행해요"}


def test_muse_relay_requires_env(monkeypatch):
    monkeypatch.delenv("RELAY_BASE_URL", raising=False)
    with pytest.raises(SystemExit):
        muse_relay.base_url()
    monkeypatch.setenv("RELAY_BASE_URL", "https://relay.example.com")
    monkeypatch.delenv("RELAY_SHARED_KEY", raising=False)
    with pytest.raises(SystemExit):
        muse_relay.api_key()


# --------------------------------------------------------------------------
# Deployment files
# --------------------------------------------------------------------------


def test_render_yaml_defines_free_web_service():
    import yaml

    config = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    service = config["services"][0]
    assert service["type"] == "web"
    assert service["plan"] == "free"
    assert "app.main:app" in service["startCommand"]

    keys = {entry["key"] for entry in service["envVars"]}
    for required in (
        "RELAY_SHARED_KEY",
        "GOOGLE_CLIENT_ID",
        "ALLOWED_EMAILS",
        "ALLOWED_ORIGINS",
        "SESSION_SECRET",
    ):
        assert required in keys

    for entry in service["envVars"]:
        if entry["key"] in {
            "RELAY_SHARED_KEY",
            "GOOGLE_CLIENT_ID",
            "ALLOWED_EMAILS",
            "ALLOWED_ORIGINS",
            "SESSION_SECRET",
        }:
            assert entry.get("sync") is False
            assert "value" not in entry


def test_env_example_has_no_values():
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    values = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key] = value
    for key in (
        "RELAY_SHARED_KEY",
        "GOOGLE_CLIENT_ID",
        "ALLOWED_EMAILS",
        "SESSION_SECRET",
    ):
        assert values.get(key) == "", f"{key} must stay empty in .env.example"
    assert "apps.googleusercontent.com" not in (ROOT / ".env.example").read_text()


def test_no_hardcoded_secrets_in_source():
    suspicious = []
    for path in list((ROOT / "app").glob("*.py")) + [ROOT / "muse_relay.py"]:
        text = path.read_text(encoding="utf-8")
        if "apps.googleusercontent.com" in text or "@gmail.com" in text:
            suspicious.append(path.name)
    assert suspicious == []
