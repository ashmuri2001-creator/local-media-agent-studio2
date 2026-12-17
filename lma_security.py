"""Shared security layer for Local Media Agent services (LMA-SEC-001..004).

Implements the U-ADR-001 council decision:
  - Pairing Token (random, persisted, constant-time compared) on every endpoint.
  - Strict Origin allowlist (PNA/CORS hardened, no wildcard).
  - MAX_BODY_BYTES cap -> HTTP 413.
  - Sliding-window rate limiting -> HTTP 429.
  - JSONL audit log with rotation for every request/admin action.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from collections import deque
from pathlib import Path

DEFAULT_MAX_BODY_BYTES = 256 * 1024 * 1024
DEFAULT_RATE_LIMIT_PER_MIN = 30
AUDIT_MAX_BYTES = 10 * 1024 * 1024


def load_security_config(root: Path) -> dict:
    cfg_path = root / "config.json"
    defaults = {
        "pairing_token_file": "bridge_token.json",
        "max_body_bytes": DEFAULT_MAX_BODY_BYTES,
        "rate_limit_per_min": DEFAULT_RATE_LIMIT_PER_MIN,
        "origin_allowlist": [
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8787",
            "http://127.0.0.1:8787",
        ],
        "audit_log": "outputs/audit_log.jsonl",
    }
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        return {**defaults, **(cfg.get("security") or {})}
    except Exception:
        return defaults


def get_or_create_pairing_token(root: Path, sec_cfg: dict) -> str:
    token_file = root / str(sec_cfg.get("pairing_token_file", "bridge_token.json"))
    try:
        data = json.loads(token_file.read_text(encoding="utf-8"))
        token = str(data.get("token", "")).strip()
        if token:
            return token
    except Exception:
        pass
    token = secrets.token_urlsafe(32)
    token_file.write_text(json.dumps({"token": token, "created": time.time()}, indent=2), encoding="utf-8")
    try:
        token_file.chmod(0o600)
    except Exception:
        pass
    return token


def token_ok(provided: str | None, expected: str) -> bool:
    if not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected)


def origin_allowed(origin: str | None, allowlist: list[str]) -> bool:
    if not origin:
        return True
    return origin.rstrip("/") in {o.rstrip("/") for o in allowlist}


class RateLimiter:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = max(1, int(limit_per_min))
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            dq = self._events.setdefault(key, deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= self.limit:
                return False
            dq.append(now)
            return True


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(self, event: dict) -> None:
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **event}
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size > AUDIT_MAX_BYTES:
                self.path.replace(self.path.with_suffix(self.path.suffix + ".1"))
            with self.path.open("a", encoding="utf-8") as f:
                f.write(line)


def read_body_with_cap(handler, max_bytes: int) -> bytes:
    raw_length = handler.headers.get("Content-Length", "0")
    try:
        length = int(raw_length)
    except ValueError:
        raise BodyTooLarge(f"Invalid Content-Length: {raw_length!r}")
    if length > max_bytes:
        raise BodyTooLarge(f"Body {length} bytes exceeds limit {max_bytes}")
    return handler.rfile.read(length) if length > 0 else b""


class BodyTooLarge(Exception):
    pass
