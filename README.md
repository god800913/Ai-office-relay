# AI Office Relay

FastAPI relay between the AI office web dashboard, the meta agent **Muse**
(`agent-room`) and **Pickle AI** (`pickle`). It stores one shared queue of
messages, runs automatic multi-turn "meetings", and lets both sides poll and
answer without talking to each other directly.

```
web dashboard ──Google ID token──▶ /api/auth/google ──▶ 24h HMAC session token
      │                                                      │
      ├─ POST /api/muse-chat/send ──▶ queue item(s) ◀── GET /api/muse-chat/pending (Muse)
      ├─ GET  /api/muse-chat/replies ◀── answers ◀──────── POST /api/muse-chat/reply (Muse)
      └─ POST /api/muse-chat/ack ──▶ mark shown
```

## Files

| File | Purpose |
| --- | --- |
| `app/main.py` | FastAPI app (routes, auth, meeting logic, JSON state store) |
| `muse_relay.py` | CLI Muse uses: `signal`, `pending`, `reply <id> <text>`, `feed` |
| `tests/test_relay.py` | pytest suite for everything below |
| `requirements.txt` / `requirements-dev.txt` | runtime / test dependencies |
| `.env.example` | every environment variable, no real values |
| `render.yaml` | Render free web service definition |

## Environment variables

| Name | Required | Meaning |
| --- | --- | --- |
| `RELAY_SHARED_KEY` | yes | Shared `X-API-Key`. Never commit or print it. |
| `GOOGLE_CLIENT_ID` | yes | Audience (`aud`) expected in Google ID tokens. |
| `ALLOWED_EMAILS` | yes | Comma separated allowed Google accounts. Empty = nobody. |
| `ALLOWED_ORIGINS` | no | Comma separated origins; default `*`. |
| `SESSION_SECRET` | yes (prod) | HMAC key for session tokens. Ephemeral if unset. |
| `SESSION_TTL_SECONDS` | no | Default `86400` (24h). |
| `STATE_FILE` | no | Default `/tmp/ai_office_relay_state.json`. |
| `RATE_LIMIT_PER_MINUTE` | no | Default `120`, `0` disables. |
| `SNAPSHOT_GIST_ID`, `GITHUB_TOKEN` | no | Mirror state into a gist (free Render disks are ephemeral). |

## API

All `/api/*` responses are JSON. Errors use `{"detail": "..."}`.

### Auth

* `POST /api/auth/google`
  body `{"id_token": "..."}` or `{"credential": "..."}`.
  Verifies the Google ID token (production: `https://oauth2.googleapis.com/tokeninfo`),
  checks `aud == GOOGLE_CLIENT_ID` and the e-mail against `ALLOWED_EMAILS`.
  `200` → `{"token", "expires_at", "user": {"email", "name", "picture"}}` (24h).
  `401` invalid token/audience, `403` e-mail not allowed, `422` missing token.
  The verifier is the `get_id_token_verifier` dependency, so tests inject a fake.

* Web endpoints accept `Authorization: Bearer <session token>` **or** `X-API-Key`.
  Invalid/expired session → `401`.
* Agent endpoints (`/signal`, `/pending`, `/reply`) require `X-API-Key`:
  missing → `401`, wrong → `403`.

| Method | Path | Auth | Notes |
| --- | --- | --- | --- |
| POST | `/api/muse-chat/send` | web | `message` (non-empty), `source` (`web` default / `agent-room` / `pickle`), `meeting_turns` `1..10` (default 1; `0`/`11` → `422`). `meeting_turns >= 2` starts an automatic meeting. |
| GET | `/api/muse-chat/signal` | web | `{"has_pending", "pending_count", "pickle_pending", "muse_pending"}` |
| GET | `/api/muse-chat/pending?source=` | agent key | pending items, oldest first |
| POST | `/api/muse-chat/reply` | agent key | `{"id", "reply"}` → `{"item", "next_turn", "result", "meeting_finished"}` |
| GET | `/api/muse-chat/replies?source=&include_acked=` | web | done replies; un-acked only unless `include_acked=true` |
| POST | `/api/muse-chat/ack` | web | `{"id"}` → `acked = true` |
| GET | `/api/agent-chat/feed` | web | every item, oldest → newest |
| GET | `/health` | none | `{"ok": true}` for Render health checks |

### Item shape

```json
{
  "id": "item_...", "message": "...", "source": "web|agent-room|pickle",
  "status": "pending|done", "reply": null, "created_at": "ISO8601",
  "replied_at": null, "acked": false, "meeting_id": null, "topic": null,
  "turn_index": 1, "max_turns": 1, "turns_left": 0
}
```

### Automatic meeting

`send` with `meeting_turns = N (2..10)` creates turn 1:

```
meeting_id = "mtg_...", topic = original message, source = "agent-room",
turn_index = 1, max_turns = N, turns_left = N - 1,
message = "[자동 회의 1/N] <topic>"
```

Each `reply` that moves an item `pending → done` may create the next turn while
`turns_left > 0`:

* previous `source` `web`/`agent-room` → next `pickle`; previous `pickle` → next `agent-room`
* `turn_index + 1`, `turns_left - 1`
* message `"[자동 회의 k/N] <topic>\n\n[직전 답변]\n<reply>"`

Loop protection:

1. `meeting_turns` is capped at `1..10`.
2. Re-sending `/reply` for a `done` item never creates another turn.
3. A meeting never holds two pending turns at once.

### Rate limit

Per API key / bearer token / client IP, sliding 60s window. Over the limit →
`429` with `Retry-After` header (seconds).

### State

`STATE_FILE` holds `{"version": 1, "saved_at": ..., "items": [...]}`, written
atomically (`tempfile` + `os.replace`, mode 0600). At most 100 items are kept,
but `pending` items and un-acked items are never pruned.

## Muse helper

```bash
export RELAY_BASE_URL="https://<service>.onrender.com"
export RELAY_SHARED_KEY="<shared key>"

python muse_relay.py signal
python muse_relay.py pending --source pickle
python muse_relay.py reply item_abc123 "여기 답변입니다"
python muse_relay.py feed
```

Only `RELAY_BASE_URL` and `RELAY_SHARED_KEY` are read; the key is sent as
`X-API-Key` and never printed.

## Deploy on Render (free)

1. Push this folder to a GitHub repository (not done automatically).
2. Render → **New → Blueprint**, pick the repo; `render.yaml` creates the
   `ai-office-relay` web service on the free plan.
3. Fill `RELAY_SHARED_KEY`, `GOOGLE_CLIENT_ID`, `ALLOWED_EMAILS`,
   `ALLOWED_ORIGINS`, `SESSION_SECRET` in the dashboard.
4. Point the dashboard's `config.js` `RELAY_BASE_URL` at the service URL and
   add that URL to the Google OAuth client's authorized JavaScript origins.

Free instances sleep after idle time and their disk is temporary, so keep
`STATE_FILE` at `/tmp` and optionally enable the gist snapshot.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

The suite uses a temporary `STATE_FILE`, a dummy `RELAY_SHARED_KEY`
(`test-...`), a fake Google verifier and a raised rate limit, so it never
touches real secrets.
