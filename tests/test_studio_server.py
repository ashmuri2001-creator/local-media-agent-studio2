import json
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

import local_studio_server as srv


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("lma_root")
    srv.OUT_DIR = tmp / "outputs"
    srv.JOBS_DIR = tmp / "jobs"
    srv.ROOT = tmp
    srv.AUDIT = srv.AuditLog(tmp / "outputs" / "audit_log.jsonl")
    srv.ensure_folders()
    token = "test-token-123"
    srv.PAIRING_TOKEN = token
    srv.GENERAL_LIMITER = srv.RateLimiter(1000)
    srv.PRODUCE_LIMITER = srv.RateLimiter(1000)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.StudioBridgeHandler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}", token, tmp
    httpd.shutdown()


def request(base, path, token=None, origin=None, data=None, headers_extra=None, method=None):
    url = f"{base}{path}"
    headers = {}
    if token:
        headers["X-Studio-Token"] = token
    if origin:
        headers["Origin"] = origin
    if headers_extra:
        headers.update(headers_extra)
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method or ("POST" if body else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def complete_like_real(job_id, payload):
    job = srv.JOBS[job_id]
    try:
        picked = srv.pick_manifest_output(job_id, payload.get("outputType", "video"))
        if picked:
            media_path, media_sha = picked
            job["status"] = "done"
            job["sha256"] = media_sha
            job["filename"] = media_path.name
        else:
            job["status"] = "error"
            job["error"] = "no manifest output"
    except Exception as exc:
        job["status"] = "error"
        job["error"] = str(exc)


def wait_job(base, token, job_id, want, timeout=10):
    deadline = time.time() + timeout
    job = {}
    while time.time() < deadline:
        _, body, _ = request(base, f"/api/job/{job_id}", token=token)
        job = json.loads(body)
        if job.get("status") in ("done", "error"):
            break
        time.sleep(0.2)
    return job


def test_health_requires_token(server):
    base, _, _ = server
    code, body, _ = request(base, "/api/health")
    assert code == 401


def test_health_with_token(server):
    base, token, _ = server
    code, body, _ = request(base, "/api/health", token=token)
    assert code == 200
    assert json.loads(body)["ok"] is True


def test_bad_token_rejected(server):
    base, _, _ = server
    code, _, _ = request(base, "/api/health", token="wrong")
    assert code == 401


def test_disallowed_origin_403(server):
    base, token, _ = server
    code, body, _ = request(base, "/api/health", token=token, origin="https://evil.example.com")
    assert code == 403


def test_produce_without_token_401(server):
    base, _, _ = server
    code, _, _ = request(base, "/api/produce", data={"outputType": "image"})
    assert code == 401


def test_produce_body_cap_413(server):
    base, token, _ = server
    srv.MAX_BODY_BYTES = 100
    try:
        code, _, _ = request(base, "/api/produce", token=token, data={"x": "y" * 5000})
        assert code == 413
    finally:
        srv.MAX_BODY_BYTES = 256 * 1024 * 1024


def test_produce_invalid_json_400(server):
    base, token, _ = server
    req = urllib.request.Request(
        f"{base}/api/produce",
        data=b"not-json",
        headers={"X-Studio-Token": token, "Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=5)
        assert False
    except urllib.error.HTTPError as e:
        assert e.code == 400


def test_produce_job_isolation_and_manifest(server, monkeypatch):
    base, token, tmp = server
    manifest_dir = srv.OUT_DIR / "manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)

    def fake_job(job_id, payload):
        srv.build_job_workspace(job_id, payload)
        out_file = srv.OUT_DIR / "final" / f"studio_{job_id}.mp4"
        out_file.write_bytes(b"video-bytes-" + job_id.encode())
        manifest = {
            "files": [{"kind": "video", "path": str(out_file), "sha256": srv.sha256_of(out_file), "bytes": out_file.stat().st_size}],
            "primary_output": {"path": str(out_file), "sha256": srv.sha256_of(out_file)},
        }
        (manifest_dir / f"{job_id}.json").write_text(json.dumps(manifest))
        complete_like_real(job_id, payload)

    monkeypatch.setattr(srv, "run_production_job", fake_job)
    code, body, _ = request(base, "/api/produce", token=token, data={"outputType": "video", "prompt": "test"})
    assert code == 200
    job_id = json.loads(body)["job_id"]
    job = wait_job(base, token, job_id, "done")
    assert job["status"] == "done"
    assert job["sha256"]
    assert (tmp / "jobs" / job_id / "config.json").exists()
    assert (tmp / "jobs" / job_id / "scenes_plan.json").exists()


def test_manifest_sha_mismatch_rejected(server, monkeypatch):
    base, token, _ = server
    manifest_dir = srv.OUT_DIR / "manifests"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    out_file = srv.OUT_DIR / "final" / "studio_tamper.mp4"
    out_file.write_bytes(b"original")

    def fake_job(job_id, payload):
        manifest = {
            "files": [{"kind": "video", "path": str(out_file), "sha256": "0" * 64, "bytes": 8}],
            "primary_output": {"path": str(out_file), "sha256": "0" * 64},
        }
        (manifest_dir / f"{job_id}.json").write_text(json.dumps(manifest))
        complete_like_real(job_id, payload)

    monkeypatch.setattr(srv, "run_production_job", fake_job)
    code, body, _ = request(base, "/api/produce", token=token, data={"outputType": "video"})
    job_id = json.loads(body)["job_id"]
    job = wait_job(base, token, job_id, "error")
    assert job["status"] == "error"
    assert "SHA-256" in job["error"]


def test_media_path_traversal_blocked(server):
    base, token, _ = server
    code, _, _ = request(base, "/api/media/..%2F..%2Fetc%2Fpasswd", token=token)
    assert code in (403, 404)


def test_media_range_request(server):
    base, token, tmp = server
    media = tmp / "outputs" / "images"
    media.mkdir(parents=True, exist_ok=True)
    f = media / "sample.png"
    f.write_bytes(b"0123456789" * 10)
    import urllib.parse
    rel = urllib.parse.quote("images/sample.png")
    req = urllib.request.Request(
        f"{base}/api/media/{rel}",
        headers={"X-Studio-Token": token, "Range": "bytes=0-9"},
    )
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 206
        assert r.read() == b"0123456789" * 1
        assert r.headers["Content-Range"] == "bytes 0-9/100"


def test_media_token_via_query_param(server):
    base, token, tmp = server
    media = tmp / "outputs" / "images"
    media.mkdir(parents=True, exist_ok=True)
    f = media / "sample2.png"
    f.write_bytes(b"imgdata")
    import urllib.parse
    rel = urllib.parse.quote("images/sample2.png")
    url = f"{base}/api/media/{rel}?token={urllib.parse.quote(token)}"
    with urllib.request.urlopen(url, timeout=5) as r:
        assert r.status == 200
        assert r.read() == b"imgdata"


def test_signed_media_url_contains_token(server):
    base, token, tmp = server
    url = srv.signed_media_url("images/x.png")
    assert "token=" in url and token in url


def test_media_wrong_query_token_rejected(server):
    base, _, tmp = server
    media = tmp / "outputs" / "images"
    media.mkdir(parents=True, exist_ok=True)
    f = media / "sample3.png"
    f.write_bytes(b"x")
    import urllib.parse
    url = f"{base}/api/media/{urllib.parse.quote('images/sample3.png')}?token=WRONG"
    try:
        urllib.request.urlopen(url, timeout=5)
        assert False
    except urllib.error.HTTPError as e:
        assert e.code == 401


def test_audit_log_written(server):
    base, token, tmp = server
    request(base, "/api/health", token=token)
    audit = tmp / "outputs" / "audit_log.jsonl"
    assert audit.exists()
    lines = audit.read_text().strip().splitlines()
    assert any(json.loads(l)["action"] == "/api/health" for l in lines)
