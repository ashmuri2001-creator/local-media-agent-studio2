"""Local Studio Bridge (127.0.0.1:8787) — hardened v2.0.

Council decisions implemented (R02):
  U-ADR-001 / SEC-001..005 : Pairing Token + Origin allowlist + body cap + rate limit
                             + strict path containment + streamed media (HTTP 206 Range).
  U-ADR-002 / SEC-006      : Full job isolation under jobs/<job_id>/ + single GPU job queue.
  DATA-002                 : Deterministic output binding via job manifest (SHA-256),
                             never mtime guessing in shared folders.
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import shutil
import subprocess
import sys
import threading
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from lma_security import (  # noqa: E402
    AuditLog,
    BodyTooLarge,
    RateLimiter,
    get_or_create_pairing_token,
    load_security_config,
    origin_allowed,
    read_body_with_cap,
    token_ok,
)

VENV_PY = ROOT / ".venv" / "Scripts" / "python.exe"
if VENV_PY.exists() and Path(sys.executable).resolve() != VENV_PY.resolve():
    raise SystemExit(subprocess.call([str(VENV_PY), __file__, *sys.argv[1:]]))

import os  # noqa: E402

OUT_DIR = ROOT / "outputs"
JOBS_DIR = ROOT / "jobs"
WEB_DIR = ROOT / "web"
HOST = "127.0.0.1"
PORT = 8787

SEC_CFG = load_security_config(ROOT)
PAIRING_TOKEN = get_or_create_pairing_token(ROOT, SEC_CFG)
AUDIT = AuditLog(ROOT / str(SEC_CFG.get("audit_log", "outputs/audit_log.jsonl")))
GENERAL_LIMITER = RateLimiter(int(SEC_CFG.get("rate_limit_per_min", 30)))
PRODUCE_LIMITER = RateLimiter(int(SEC_CFG.get("produce_rate_limit_per_min", 6)))
MAX_BODY_BYTES = int(SEC_CFG.get("max_body_bytes", 256 * 1024 * 1024))

JOBS: dict[str, dict] = {}
JOB_LOCK = threading.Lock()
GPU_SEMAPHORE = threading.Semaphore(1)
JOB_HISTORY: deque = __import__("collections").deque(maxlen=200)


def gpu_busy() -> bool:
    with JOB_LOCK:
        return any(j["status"] in ("running", "queued") for j in JOBS.values())


def ensure_folders() -> None:
    for d in (OUT_DIR / "final", OUT_DIR / "images", OUT_DIR / "audio", OUT_DIR / "video", OUT_DIR / "manifests", JOBS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def save_data_url(data_b64: str, target_path: Path) -> Path:
    raw = data_b64.split(",", 1)[-1] if "," in data_b64 else data_b64
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(base64.b64decode(raw))
    return target_path


def resolve_dimensions(quality: str, aspect: str) -> tuple[int, int]:
    base_map = {
        "720p_fast": (832, 480),
        "1080p_cinema": (1280, 704),
        "4k_master": (1920, 1080),
    }
    w, h = base_map.get(quality, (1280, 704))
    if aspect == "9:16":
        return (h, w)
    if aspect == "1:1":
        side = min(w, 1024)
        return (side, side)
    if aspect == "4:3":
        return (1024, 768)
    return (w, h)


def signed_media_url(rel_path: str) -> str:
    return f"http://{HOST}:{PORT}/api/media/{urllib.parse.quote(rel_path)}?token={urllib.parse.quote(PAIRING_TOKEN)}"


def list_recent_outputs() -> list[dict]:
    ensure_folders()
    items = []
    scan_dirs = [
        ("video", OUT_DIR / "final", (".mp4", ".webm")),
        ("image", OUT_DIR / "images", (".png", ".jpg", ".jpeg", ".webp")),
        ("audio", OUT_DIR / "audio", (".wav", ".mp3", ".m4a")),
    ]
    for kind, folder, exts in scan_dirs:
        if not folder.exists():
            continue
        for p in folder.iterdir():
            if p.is_file() and p.suffix.lower() in exts:
                rel = p.relative_to(OUT_DIR).as_posix()
                items.append({
                    "id": f"{kind}_{p.name}_{int(p.stat().st_mtime)}",
                    "type": kind,
                    "filename": p.name,
                    "url": signed_media_url(rel),
                    "size_kb": round(p.stat().st_size / 1024, 1),
                    "mtime": p.stat().st_mtime,
                })
    items.sort(key=lambda x: x["mtime"], reverse=True)
    return items[:24]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_job_workspace(job_id: str, payload: dict) -> tuple[dict, Path]:
    """Create jobs/<job_id>/ with its own config.json, scenes_plan.json and inputs/."""
    job_dir = JOBS_DIR / job_id
    (job_dir / "inputs").mkdir(parents=True, exist_ok=True)

    cfg_path = ROOT / "config.json"
    if cfg_path.exists():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    else:
        cfg = {"project_name": "gemini_studio_output", "pipeline": {}, "endpoints": {}}

    output_type = payload.get("outputType", "video")
    quality = payload.get("quality", "1080p_cinema")
    aspect = payload.get("aspectRatio", "16:9")
    w, h = resolve_dimensions(quality, aspect)

    cfg["project_name"] = f"studio_{job_id}"
    cfg["job_tag"] = job_id
    cfg.setdefault("pipeline", {})
    cfg["pipeline"]["width"] = w
    cfg["pipeline"]["height"] = h
    cfg["pipeline"]["aspect_ratio"] = aspect
    cfg["pipeline"]["output_type"] = output_type
    if payload.get("dialect"):
        cfg["pipeline"]["voice_mode"] = str(payload["dialect"])

    (job_dir / "config.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")

    incoming_scenes = payload.get("scenes")
    if isinstance(incoming_scenes, list) and len(incoming_scenes) > 0:
        scenes_payload = {
            "schema_version": "1.0",
            "project_title": payload.get("titleAr") or cfg["project_name"],
            "aspect_ratio": aspect,
            "scenes": incoming_scenes,
        }
    else:
        duration_sec = float(payload.get("durationSec", 12))
        prompt = str(payload.get("prompt", "")).strip()
        visual_en = str(payload.get("visualPromptEn") or prompt).strip()
        narration_ar = str(payload.get("arabicNarration") or prompt).strip()
        scenes_payload = {
            "schema_version": "1.0",
            "project_title": payload.get("titleAr") or cfg["project_name"],
            "aspect_ratio": aspect,
            "scenes": [
                {
                    "scene_id": 1,
                    "duration_sec": duration_sec,
                    "shot_type": "Cinematic Medium-Wide",
                    "camera_movement": str(payload.get("camera", "Slow Dolly In")),
                    "lighting": str(payload.get("lighting", "Golden Hour Cinematic")),
                    "visual_prompt_en": f"{visual_en}, {payload.get('camera', 'Slow Dolly In')}, {payload.get('lighting', 'Golden Hour Cinematic')}, photorealistic cinematic 8k",
                    "arabic_narration": narration_ar,
                }
            ],
        }
    (job_dir / "scenes_plan.json").write_text(json.dumps(scenes_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    ref_audio = payload.get("referenceAudio")
    if ref_audio and ref_audio.get("data"):
        ext = ".wav" if "wav" in str(ref_audio.get("mimeType", "")).lower() else ".mp3"
        saved_voice = save_data_url(ref_audio["data"], job_dir / "voices" / f"reference_ar{ext}")
        if ext != ".wav":
            wav_target = job_dir / "voices" / "reference_ar.wav"
            subprocess.run(
                ["ffmpeg", "-y", "-i", str(saved_voice), "-ar", "24000", "-ac", "1", str(wav_target)],
                check=False, timeout=120,
            )

    ref_image = payload.get("referenceImage")
    if ref_image and ref_image.get("data"):
        save_data_url(ref_image["data"], job_dir / "inputs" / "ref_image.png")

    ref_video = payload.get("referenceVideo")
    if ref_video and ref_video.get("data"):
        save_data_url(ref_video["data"], job_dir / "inputs" / "ref_video.mp4")

    return cfg, job_dir


def pick_manifest_output(job_id: str, output_type: str) -> tuple[Path, str] | None:
    manifest_path = OUT_DIR / "manifests" / f"{job_id}.json"
    if not manifest_path.exists():
        return None
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    primary = manifest.get("primary_output") or {}
    if output_type == "video":
        wanted_kind = "video"
    elif output_type == "image":
        wanted_kind = "image"
    else:
        wanted_kind = "audio"
    candidates = manifest.get("files", [])
    chosen = None
    for entry in candidates:
        if entry.get("kind") == wanted_kind:
            chosen = entry
            if entry.get("path") == primary.get("path"):
                break
    if chosen is None:
        chosen = primary if primary else None
    if not chosen:
        return None
    p = Path(chosen["path"])
    if not p.is_file():
        return None
    if sha256_of(p) != chosen.get("sha256"):
        raise RuntimeError(f"SHA-256 mismatch for {p.name}: output corrupted or replaced.")
    return p, chosen["sha256"]


def run_production_job(job_id: str, payload: dict) -> None:
    job = JOBS[job_id]
    try:
        ensure_folders()
        output_type = payload.get("outputType", "video")

        if output_type in ("video", "image"):
            import urllib.request
            comfy_url = "http://127.0.0.1:8188"
            cfg_check = ROOT / "config.json"
            if cfg_check.exists():
                try:
                    comfy_url = json.loads(cfg_check.read_text(encoding="utf-8-sig")).get("endpoints", {}).get("comfyui_url", comfy_url)
                except Exception:
                    pass
            try:
                with urllib.request.urlopen(f"{comfy_url.rstrip('/')}/system_stats", timeout=4) as r:
                    if r.status != 200:
                        raise RuntimeError("ComfyUI responded with non-200")
            except Exception:
                raise RuntimeError(
                    f"ComfyUI غير شغّال حالياً على {comfy_url}. شغّل ComfyUI أولاً (start_studio.bat) ثم أعد المحاولة."
                )

        job["stage"] = "عزل مساحة العمل وإعداد المراجع..."
        job["progress"] = 12
        cfg, job_dir = build_job_workspace(job_id, payload)
        for label in ("ref_image.png", "ref_video.mp4"):
            if (job_dir / "inputs" / label).exists():
                job["logs"].append(f"[Inputs] Isolated reference -> jobs/{job_id}/inputs/{label}")
        if (job_dir / "voices" / "reference_ar.wav").exists():
            job["logs"].append(f"[VoiceRef] Isolated voiceprint -> jobs/{job_id}/voices/reference_ar.wav")

        job["stage"] = "الانتظار في طابور GPU (مهمة واحدة على RTX 4060)..."
        job["progress"] = 20
        with GPU_SEMAPHORE:
            job["stage"] = "تشغيل محرك الإنتاج المحلي (ComfyUI + الصوت العربي + FFmpeg)..."
            job["progress"] = 35

            orchestrator = ROOT / "agent_orchestrator.py"
            if not orchestrator.exists():
                raise RuntimeError("ملف agent_orchestrator.py غير موجود في نفس المجلد.")

            env = os.environ.copy()
            env["LMA_JOB_DIR"] = str(job_dir)
            proc = subprocess.Popen(
                [sys.executable, str(orchestrator), "--job-dir", str(job_dir)],
                cwd=str(ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                clean = line.strip()
                if clean:
                    job["logs"].append(clean)
                    if "[Audio" in clean or "[TTS" in clean:
                        job["stage"] = "توليد الصوت العربي وبصمة الصوت..."
                        job["progress"] = 52
                    elif "[ComfyUI" in clean:
                        job["stage"] = "توليد المشاهد البصرية الجديدة على RTX 4060..."
                        job["progress"] = 72
                    elif "[FFmpeg" in clean:
                        job["stage"] = "الدمج السينمائي بترميز h264_nvenc..."
                        job["progress"] = 90
            rc = proc.wait()
            if rc != 0:
                raise RuntimeError(f"انتهى agent_orchestrator.py برمز خطأ {rc} — راجع سجل التشغيل أعلاه.")

        picked = pick_manifest_output(job_id, output_type)
        if picked is None:
            raise RuntimeError(
                "لم يتم إنتاج ملف جديد خلال هذه المهمة (راجع سجل التشغيل أعلاه و manifest المهمة). تم منع عرض أي ملف قديم."
            )
        media_path, media_sha = picked
        rel = media_path.resolve().relative_to(OUT_DIR.resolve()).as_posix()

        job["status"] = "done"
        job["progress"] = 100
        job["stage"] = "اكتمل الإنتاج المحلي الجديد بنجاح"
        job["media_type"] = output_type
        job["filename"] = media_path.name
        job["sha256"] = media_sha
        job["manifest"] = f"outputs/manifests/{job_id}.json"
        job["media_url"] = signed_media_url(rel)
    except Exception as exc:
        job["status"] = "error"
        job["error"] = str(exc)
        job["stage"] = "تعذّر إكمال التنفيذ المحلي"
    finally:
        with JOB_LOCK:
            JOB_HISTORY.append({k: job.get(k) for k in ("id", "status", "filename", "sha256", "error")})


class StudioBridgeHandler(BaseHTTPRequestHandler):
    server_version = "LocalStudioBridge/2.0"

    def _cors(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin_allowed(origin, SEC_CFG.get("origin_allowlist", [])):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Studio-Token")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _json(self, code: int, body: dict) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _audit(self, action: str, code: int) -> None:
        AUDIT.record({
            "service": "studio_bridge",
            "client": self.client_address[0],
            "origin": self.headers.get("Origin"),
            "method": self.command,
            "action": action,
            "status": code,
        })

    def _authorized(self, action: str, token_from_query: str | None = None) -> bool:
        provided = (
            self.headers.get("X-Studio-Token")
            or self.headers.get("Authorization", "").removeprefix("Bearer ")
            or token_from_query
        )
        if not token_ok(provided, PAIRING_TOKEN):
            self._json(401, {
                "error": "Unauthorized: missing or invalid pairing token (X-Studio-Token).",
                "غير مصرح": "رمز الاقتران مفقود أو غير صالح (X-Studio-Token).",
                "hint": "افتح واجهة الاستوديو على http://127.0.0.1:8787/ والصق التوكن هناك — أو أرسل التوكن في ترويسة X-Studio-Token.",
            })
            self._audit(action, 401)
            return False
        origin = self.headers.get("Origin")
        if not origin_allowed(origin, SEC_CFG.get("origin_allowlist", [])):
            self._json(403, {"error": f"Origin not allowed: {origin}"})
            self._audit(action, 403)
            return False
        client = self.client_address[0]
        limiter = PRODUCE_LIMITER if action == "produce" else GENERAL_LIMITER
        if not limiter.allow(client):
            self._json(429, {"error": "Rate limit exceeded. Try again shortly."})
            self._audit(action, 429)
            return False
        return True

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        action = parsed.path

        if not action.startswith("/api/"):
            self._serve_static(action)
            return

        if not action.startswith("/api/media/") and not self._authorized(f"GET {action}"):
            return

        if parsed.path == "/api/health":
            self._json(200, {
                "ok": True,
                "root": str(ROOT),
                "has_orchestrator": (ROOT / "agent_orchestrator.py").exists(),
                "gpu_busy": gpu_busy(),
            })
            self._audit(action, 200)
            return

        if parsed.path == "/api/outputs":
            self._json(200, {"items": list_recent_outputs()})
            self._audit(action, 200)
            return

        if parsed.path.startswith("/api/job/"):
            job_id = parsed.path.split("/api/job/", 1)[1]
            job = JOBS.get(job_id)
            if not job:
                self._json(404, {"error": "Job not found"})
                self._audit(action, 404)
                return
            self._json(200, job)
            self._audit(action, 200)
            return

        if parsed.path.startswith("/api/media/"):
            self._serve_media(parsed.path, parsed.query)
            return

        self._json(404, {"error": "Not found"})
        self._audit(action, 404)

    def _serve_static(self, path: str) -> None:
        if not WEB_DIR.exists():
            self._json(404, {"error": "Web UI not found (web/index.html missing)"})
            return
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (WEB_DIR / rel).resolve()
        try:
            target.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._json(403, {"error": "Path traversal blocked"})
            self._audit("static", 403)
            return
        if not target.is_file():
            self._json(404, {"error": "Not found"})
            self._audit("static", 404)
            return
        ctype, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(200)
        self._cors()
        self.send_header("Content-Type", (ctype or "application/octet-stream") + ("; charset=utf-8" if ctype and ctype.startswith("text/") else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)
        self._audit("static", 200)

    def _serve_media(self, path: str, query: str = "") -> None:
        query_token = urllib.parse.parse_qs(query).get("token", [None])[0]
        if not self._authorized("media", token_from_query=query_token):
            return
        rel = urllib.parse.unquote(path.split("/api/media/", 1)[1]).lstrip("/")
        out_root = OUT_DIR.resolve()
        target = (OUT_DIR / rel).resolve()
        try:
            target.relative_to(out_root)
        except ValueError:
            self._json(403, {"error": "Path traversal blocked"})
            self._audit("media", 403)
            return
        if not target.is_file():
            self._json(404, {"error": "Media file not found"})
            self._audit("media", 404)
            return

        ctype, _ = mimetypes.guess_type(str(target))
        size = target.stat().st_size
        range_header = self.headers.get("Range")
        start, end = 0, size - 1
        partial = False
        if range_header and range_header.startswith("bytes="):
            try:
                first, last = range_header[6:].split("-", 1)
                if first:
                    start = int(first)
                if last:
                    end = min(int(last), size - 1)
                if start >= size or start > end:
                    self.send_response(416)
                    self._cors()
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.end_headers()
                    self._audit("media", 416)
                    return
                partial = True
            except ValueError:
                partial = False

        chunk_size = 64 * 1024
        self.send_response(206 if partial else 200)
        self._cors()
        self.send_header("Content-Type", ctype or "application/octet-stream")
        if partial:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(end - start + 1))
        self.end_headers()
        with target.open("rb") as f:
            f.seek(start)
            remaining = end - start + 1
            while remaining > 0:
                chunk = f.read(min(chunk_size, remaining))
                if not chunk:
                    break
                try:
                    self.wfile.write(chunk)
                except (ConnectionAbortedError, BrokenPipeError):
                    return
                remaining -= len(chunk)
        self._audit("media", 206 if partial else 200)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/api/produce":
            self._json(404, {"error": "Not found"})
            self._audit(parsed.path, 404)
            return
        if not self._authorized("produce"):
            return
        try:
            raw = read_body_with_cap(self, MAX_BODY_BYTES)
        except BodyTooLarge as exc:
            self._json(413, {"error": f"Payload too large: {exc}"})
            self._audit("produce", 413)
            return
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError as exc:
            self._json(400, {"error": f"Invalid JSON body: {exc}"})
            self._audit("produce", 400)
            return

        with JOB_LOCK:
            active = sum(1 for j in JOBS.values() if j["status"] in ("running", "queued"))
            if active >= 8:
                self._json(429, {"error": "Too many jobs. Wait for current jobs to finish."})
                self._audit("produce", 429)
                return
            job_id = uuid.uuid4().hex[:10]
            JOBS[job_id] = {
                "id": job_id,
                "status": "queued",
                "progress": 5,
                "stage": "في الطابور...",
                "logs": [],
                "media_url": None,
                "media_type": body.get("outputType", "video"),
                "filename": None,
                "sha256": None,
                "error": None,
            }
        t = threading.Thread(target=run_production_job, args=(job_id, body), daemon=True)
        t.start()
        self._json(200, {"job_id": job_id})
        self._audit("produce", 200)

    def log_message(self, format: str, *args) -> None:
        print(f"[Bridge] {format % args}")


if __name__ == "__main__":
    ensure_folders()
    server = ThreadingHTTPServer((HOST, PORT), StudioBridgeHandler)
    print(f"[Local Studio Bridge] Ready at http://{HOST}:{PORT} (workspace: {ROOT})")
    print(f"[Web UI] Open the studio at: http://{HOST}:{PORT}/")
    print(f"[Web UI] web/index.html: {'FOUND' if (WEB_DIR / 'index.html').exists() else 'MISSING — update your copy!'}")
    print(f"[Security] Pairing token stored in: {ROOT / str(SEC_CFG.get('pairing_token_file', 'bridge_token.json'))}")
    print("[Security] Paste this token once in the studio settings (X-Studio-Token):")
    print(f"[Security] {PAIRING_TOKEN}")
    server.serve_forever()
