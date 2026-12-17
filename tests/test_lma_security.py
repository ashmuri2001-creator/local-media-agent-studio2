import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lma_security as sec


def test_pairing_token_persisted_and_reused(tmp_path):
    cfg = sec.load_security_config(tmp_path)
    t1 = sec.get_or_create_pairing_token(tmp_path, cfg)
    t2 = sec.get_or_create_pairing_token(tmp_path, cfg)
    assert t1 == t2
    assert len(t1) >= 32


def test_token_ok_constant_time_semantics():
    assert sec.token_ok("abc", "abc")
    assert not sec.token_ok("abd", "abc")
    assert not sec.token_ok(None, "abc")
    assert not sec.token_ok("", "abc")


def test_origin_allowlist():
    allow = ["http://localhost:3000", "http://127.0.0.1:3000"]
    assert sec.origin_allowed(None, allow)
    assert sec.origin_allowed("http://localhost:3000", allow)
    assert not sec.origin_allowed("http://evil.example", allow)
    assert sec.origin_allowed("http://localhost:3000/", allow)


def test_rate_limiter_window():
    rl = sec.RateLimiter(3)
    assert rl.allow("ip1")
    assert rl.allow("ip1")
    assert rl.allow("ip1")
    assert not rl.allow("ip1")
    assert rl.allow("ip2")


def test_audit_log_rotation(tmp_path):
    import local_studio_server  # noqa: F401  (ensures module importable)
    from lma_security import AuditLog

    log_path = tmp_path / "audit.jsonl"
    log_path.write_bytes(b"x" * (sec.AUDIT_MAX_BYTES + 1))
    audit = AuditLog(log_path)
    audit.record({"action": "test"})
    assert log_path.stat().st_size < sec.AUDIT_MAX_BYTES
    rotated = tmp_path / "audit.jsonl.1"
    assert rotated.exists()


def test_body_cap():
    import io

    class FakeHandler:
        def __init__(self, length, payload=b""):
            self.headers = {"Content-Length": str(length)}
            self.rfile = io.BytesIO(payload)

    h = FakeHandler(10, b"1234567890")
    assert sec.read_body_with_cap(h, 100) == b"1234567890"
    with pytest.raises(sec.BodyTooLarge):
        sec.read_body_with_cap(FakeHandler(1000), 100)
