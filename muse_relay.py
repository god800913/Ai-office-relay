#!/usr/bin/env python3
"""Muse <-> AI Office Relay helper.

Only two environment variables are read:

    RELAY_BASE_URL   e.g. https://ai-office-relay.onrender.com
    RELAY_SHARED_KEY the shared X-API-Key value

Usage:
    python muse_relay.py signal
    python muse_relay.py pending [--source web|agent-room|pickle]
    python muse_relay.py reply <item_id> <reply text...>
    python muse_relay.py feed
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

DEFAULT_TIMEOUT = 15


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def base_url() -> str:
    value = _env("RELAY_BASE_URL")
    if not value:
        sys.exit("RELAY_BASE_URL is not set")
    return value.rstrip("/")


def api_key() -> str:
    value = _env("RELAY_SHARED_KEY")
    if not value:
        sys.exit("RELAY_SHARED_KEY is not set")
    return value


def request(
    method: str,
    path: str,
    payload: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> Dict[str, Any]:
    """Call the relay and return the decoded JSON body."""
    url = base_url() + path
    if params:
        cleaned = {k: v for k, v in params.items() if v is not None}
        if cleaned:
            url += "?" + urllib.parse.urlencode(cleaned)

    data = None
    headers = {"X-API-Key": api_key(), "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        retry_after = exc.headers.get("Retry-After") if exc.headers else None
        suffix = f" (retry after {retry_after}s)" if retry_after else ""
        sys.exit(f"relay error {exc.code}{suffix}: {detail}")
    except urllib.error.URLError as exc:
        sys.exit(f"cannot reach relay at {base_url()}: {exc.reason}")

    if not body:
        return {}
    try:
        return json.loads(body)
    except ValueError:
        sys.exit(f"relay returned non-JSON body: {body[:200]}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse_relay.py",
        description="Talk to the AI Office Relay (Muse side).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("signal", help="pending counts")
    pending = subparsers.add_parser("pending", help="list pending items")
    pending.add_argument("--source", choices=["web", "agent-room", "pickle"])
    reply = subparsers.add_parser("reply", help="answer a pending item")
    reply.add_argument("id", help="item id")
    reply.add_argument("text", nargs="+", help="reply text")
    subparsers.add_parser("feed", help="full agent chat feed")
    return parser


def main(argv: Optional[list] = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "signal":
        result = request("GET", "/api/muse-chat/signal")
    elif args.command == "pending":
        result = request(
            "GET", "/api/muse-chat/pending", params={"source": args.source}
        )
    elif args.command == "reply":
        result = request(
            "POST",
            "/api/muse-chat/reply",
            payload={"id": args.id, "reply": " ".join(args.text)},
        )
    elif args.command == "feed":
        result = request("GET", "/api/agent-chat/feed")
    else:  # pragma: no cover - argparse guarantees a command
        return 2

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
